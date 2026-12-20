// Basic Linux ABI syscall handlers bridged to BlueKernel primitives.

use crate::{
    scheduler,
    syscall_handlers::{fork_with_stack, vfs_syscalls, Context},
    time,
};

const LINUX_ECHILD: isize = -10;
const LINUX_EAGAIN: isize = -11;
const LINUX_EFAULT: isize = -14;
const LINUX_EINVAL: isize = -22;
const LINUX_ENOSYS: isize = -38;
const LINUX_EAFNOSUPPORT: isize = -97;

#[repr(C)]
struct IoVec {
    iov_base: *const u8,
    iov_len: usize,
}

#[repr(C)]
struct LinuxTimespec {
    tv_sec: i64,
    tv_nsec: i64,
}

#[repr(C)]
struct UtsName {
    sysname: [u8; 65],
    nodename: [u8; 65],
    release: [u8; 65],
    version: [u8; 65],
    machine: [u8; 65],
    domainname: [u8; 65],
}

fn copy_str(dst: &mut [u8; 65], src: &[u8]) {
    let n = src.len().min(64);
    dst[..n].copy_from_slice(&src[..n]);
    dst[n] = 0;
}

fn current_pid() -> usize {
    #[cfg(user_mode)]
    {
        crate::process::current_process()
            .map(|p| (p.pid().0 as usize).saturating_sub(1).max(1))
            .unwrap_or(1)
    }
    #[cfg(not(user_mode))]
    {
        1
    }
}

fn write_fd(fd: i32, buf: *const u8, len: usize) -> isize {
    if len == 0 {
        return 0;
    }
    if buf.is_null() {
        return LINUX_EFAULT;
    }
    if super::sys_unix_sock::is_unix_fd(fd) {
        return super::sys_unix_sock::unix_write(fd, buf, len);
    }
    let ret = vfs_syscalls::write(fd, buf, len);
    if ret < 0 && (fd == 1 || fd == 2) {
        let bytes = unsafe { core::slice::from_raw_parts(buf, len) };
        if let Ok(s) = core::str::from_utf8(bytes) {
            log::info!("[linux fd={}] {}", fd, s.trim_end_matches('\n'));
        } else {
            log::info!("[linux fd={}] ({} raw bytes)", fd, len);
        }
        return len as isize;
    }
    ret
}

pub mod sys_read_linux {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, fd, i32, buf, *mut u8, count, usize);
        if super::super::sys_unix_sock::is_unix_fd(fd) {
            return super::super::sys_unix_sock::unix_read(fd, buf, count) as usize;
        }
        if let Some(r) = super::super::sys_android::sys_eventfd2::try_read(fd, buf, count) {
            return r as usize;
        }
        if let Some(r) = super::super::sys_android::sys_timerfd_create::try_read(fd, buf, count) {
            return r as usize;
        }
        vfs_syscalls::read(fd, buf, count) as usize
    }
}

pub mod sys_close_linux {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, fd, i32);
        if super::super::sys_unix_sock::is_unix_fd(fd) {
            return super::super::sys_unix_sock::unix_close(fd) as usize;
        }
        vfs_syscalls::close(fd) as usize
    }
}

pub mod sys_write {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, fd, i32, buf, *const u8, len, usize);
        if let Some(r) = super::super::sys_android::sys_eventfd2::try_write(fd, buf, len) {
            return r as usize;
        }
        write_fd(fd, buf, len) as usize
    }
}

pub mod sys_writev {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, fd, i32, iov, *const IoVec, iovcnt, i32);
        if iovcnt < 0 {
            return LINUX_EINVAL as usize;
        }
        if iovcnt == 0 {
            return 0;
        }
        if iov.is_null() {
            return LINUX_EFAULT as usize;
        }
        let mut total: isize = 0;
        for i in 0..(iovcnt as usize) {
            let entry = unsafe { &*iov.add(i) };
            if entry.iov_len == 0 {
                continue;
            }
            let n = write_fd(fd, entry.iov_base, entry.iov_len);
            if n < 0 {
                return if total > 0 { total as usize } else { n as usize };
            }
            total += n;
        }
        total as usize
    }
}

pub mod sys_exit {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, status, i32);
        log::info!(
            "linux_abi: pid={} exited with status {}",
            current_pid(),
            status
        );
        scheduler::retire_me();
        0
    }
}

pub mod sys_clone {
    use super::*;

    const CLONE_VM: usize = 0x0000_0100;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            flags,
            usize,
            child_stack,
            usize,
            parent_tidptr,
            usize,
            tls,
            usize,
            child_tidptr,
            usize
        );
        if (flags & CLONE_VM) != 0 {
            return crate::syscall_handlers::clone_thread(
                flags,
                child_stack,
                parent_tidptr,
                tls,
                child_tidptr,
            ) as usize;
        }
        let ret = fork_with_stack(flags, child_stack, parent_tidptr, child_tidptr);
        if ret > 1 {
            (ret - 1) as usize
        } else {
            ret as usize
        }
    }
}

pub mod sys_wait4 {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, _pid, isize, _wstatus, *mut i32, options, i32);
        const WNOHANG: i32 = 1;
        if (options & WNOHANG) != 0 {
            return 0;
        }
        scheduler::suspend_me_for::<()>(time::Tick(10), None);
        LINUX_ECHILD as usize
    }
}

fn sleep_timespec(ts_ptr: *const LinuxTimespec) -> isize {
    if ts_ptr.is_null() {
        return LINUX_EFAULT;
    }
    let ts = unsafe { core::ptr::read(ts_ptr) };
    if ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
        return LINUX_EINVAL;
    }
    let ms = (ts.tv_sec as u64)
        .saturating_mul(1000)
        .saturating_add((ts.tv_nsec as u64) / 1_000_000);
    let ticks = (ms * (blueos_kconfig::CONFIG_TICKS_PER_SECOND as u64) / 1000).max(1) as usize;
    scheduler::suspend_me_for::<()>(time::Tick(ticks), None);
    0
}

pub mod sys_clock_nanosleep {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            _clock_id,
            i32,
            _flags,
            i32,
            rqtp,
            *const LinuxTimespec
        );
        sleep_timespec(rqtp) as usize
    }
}

pub mod sys_nanosleep {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, rqtp, *const LinuxTimespec);
        sleep_timespec(rqtp) as usize
    }
}

pub mod sys_rt_sigprocmask {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            _how,
            i32,
            _set,
            *const u64,
            oldset,
            *mut u64
        );
        if !oldset.is_null() {
            unsafe {
                core::ptr::write(oldset, 0);
            }
        }
        0
    }
}

pub mod sys_rt_sigaction {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            _signum,
            i32,
            _act,
            *const u8,
            oldact,
            *mut u8
        );
        if !oldact.is_null() {
            unsafe {
                core::ptr::write_bytes(oldact, 0, 32);
            }
        }
        0
    }
}

pub mod sys_rt_sigtimedwait {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            _set,
            *const u64,
            _info,
            *mut u8,
            timeout,
            *const LinuxTimespec
        );
        if !timeout.is_null() {
            let _ = sleep_timespec(timeout);
        } else {
            scheduler::suspend_me_for::<()>(time::Tick(500), None);
        }
        LINUX_EAGAIN as usize
    }
}

pub mod sys_setsid {
    use super::*;

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        current_pid()
    }
}

pub mod sys_setpgid {
    use super::*;

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        0
    }
}

pub mod sys_getpgid {
    use super::*;

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        current_pid()
    }
}

pub mod sys_reboot {
    use super::*;

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        0
    }
}

pub mod sys_umask {
    use super::*;

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        0o022
    }
}

pub mod sys_socket {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, domain, i32);
        if domain == 1 {
            // AF_UNIX not implemented yet; fail cleanly so syslog/init falls back to console.
            return LINUX_EAFNOSUPPORT as usize;
        }
        LINUX_ENOSYS as usize
    }
}

pub mod sys_set_tid_address {
    use super::*;

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        current_pid()
    }
}

pub mod sys_set_robust_list {
    use super::*;

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        0
    }
}

pub mod sys_rseq {
    use super::*;

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        LINUX_ENOSYS as usize
    }
}

static THREAD_TIDS: crate::sync::SpinLock<alloc::collections::BTreeMap<usize, i32>> =
    crate::sync::SpinLock::new(alloc::collections::BTreeMap::new());

pub fn register_thread_tid(thread_id: usize, tid: i32) {
    THREAD_TIDS.irqsave_lock().insert(thread_id, tid);
}

pub fn lookup_child_tid() -> Option<i32> {
    let th_id = crate::thread::Thread::id(&*scheduler::current_thread_ref());
    THREAD_TIDS.irqsave_lock().get(&th_id).copied()
}

pub mod sys_gettid {
    use super::*;

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        let th_id = crate::thread::Thread::id(&*scheduler::current_thread_ref());
        if let Some(&tid) = THREAD_TIDS.irqsave_lock().get(&th_id) {
            return tid as usize;
        }
        current_pid()
    }
}

pub mod sys_getpid {
    use super::*;

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        current_pid()
    }
}

pub mod sys_getppid {
    use super::*;

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        0
    }
}

pub mod sys_getuid {
    use super::*;

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        0
    }
}

pub mod sys_uname {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, buf, *mut UtsName);
        if buf.is_null() {
            return LINUX_EFAULT as usize;
        }
        let mut uts = UtsName {
            sysname: [0; 65],
            nodename: [0; 65],
            release: [0; 65],
            version: [0; 65],
            machine: [0; 65],
            domainname: [0; 65],
        };
        copy_str(&mut uts.sysname, b"Linux");
        copy_str(&mut uts.nodename, b"blueos");
        copy_str(&mut uts.release, b"6.12.0-blueos");
        copy_str(&mut uts.version, b"#1 SMP BlueOS");
        copy_str(&mut uts.machine, b"aarch64");
        copy_str(&mut uts.domainname, b"(none)");
        unsafe {
            core::ptr::write(buf, uts);
        }
        0
    }
}

pub mod sys_getrandom {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, buf, *mut u8, buflen, usize);
        if buf.is_null() {
            return LINUX_EFAULT as usize;
        }
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15 ^ (buflen as u64);
        let slice = unsafe { core::slice::from_raw_parts_mut(buf, buflen) };
        for byte in slice.iter_mut() {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *byte = (seed >> 56) as u8;
        }
        buflen
    }
}

#[repr(C)]
struct RLimit64 {
    rlim_cur: u64,
    rlim_max: u64,
}

pub mod sys_prlimit64 {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            _pid,
            i32,
            resource,
            u32,
            _new_limit,
            *const RLimit64,
            old_limit,
            *mut RLimit64
        );
        if !old_limit.is_null() {
            let (cur, max) = match resource {
                3 => (8 * 1024 * 1024, 64 * 1024 * 1024), // RLIMIT_STACK
                7 => (1024, 4096),                        // RLIMIT_NOFILE
                _ => (u64::MAX, u64::MAX),
            };
            unsafe {
                core::ptr::write(
                    old_limit,
                    RLimit64 {
                        rlim_cur: cur,
                        rlim_max: max,
                    },
                );
            }
        }
        0
    }
}
