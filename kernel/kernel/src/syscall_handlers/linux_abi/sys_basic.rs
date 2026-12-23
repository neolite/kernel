// Basic Linux ABI syscall handlers bridged to BlueKernel primitives.

use crate::{
    scheduler,
    syscall_handlers::{fork_with_stack, vfs_syscalls, Context},
    time,
};

use super::wait4::{Child, Wait4Table};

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
        if super::super::sys_fs::lookup_fd_path(fd).as_deref() == Some("/sys/fs/selinux/access") {
            let resp = b"ffffffff ffffffff 0 0 1 1\n";
            let n = resp.len().min(count);
            if !buf.is_null() && n > 0 {
                unsafe { core::ptr::copy_nonoverlapping(resp.as_ptr(), buf, n) };
            }
            return n;
        }
        vfs_syscalls::read(fd, buf, count) as usize
    }
}

pub mod sys_close_linux {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, fd, i32);
        super::super::sys_fs::remove_fd_path(fd);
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
        if matches!(
            super::super::sys_fs::lookup_fd_path(fd).as_deref(),
            Some("/sys/fs/selinux/access" | "/sys/fs/selinux/context")
        ) {
            return len;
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

static CHILDREN: crate::sync::SpinLock<Wait4Table<alloc::vec::Vec<Option<Child>>>> =
    crate::sync::SpinLock::new(Wait4Table(alloc::vec::Vec::new()));

static KILLED_PIDS: crate::sync::SpinLock<alloc::collections::BTreeSet<i32>> =
    crate::sync::SpinLock::new(alloc::collections::BTreeSet::new());
static KILLED_COUNT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

pub(crate) fn mark_process_killed(pid: i32, sig: i32) {
    let mut set = KILLED_PIDS.irqsave_lock();
    if set.insert(pid) {
        KILLED_COUNT.fetch_add(1, core::sync::atomic::Ordering::Release);
    }
    drop(set);
    CHILDREN.irqsave_lock().exit(pid, 128 + sig, true);
}

pub(crate) fn clear_killed_pid(pid: i32) {
    let mut set = KILLED_PIDS.irqsave_lock();
    if set.remove(&pid) {
        KILLED_COUNT.fetch_sub(1, core::sync::atomic::Ordering::Release);
    }
}

#[inline]
pub(crate) fn retire_if_killed() {
    if KILLED_COUNT.load(core::sync::atomic::Ordering::Acquire) == 0 {
        return;
    }
    let pid = current_pid() as i32;
    if pid > 1 && KILLED_PIDS.irqsave_lock().contains(&pid) {
        log::info!("[linux_abi] pid={} retiring on pending SIGKILL/SIGTERM", pid);
        scheduler::retire_me();
    }
}

pub(crate) fn register_child(pid: i32) {
    clear_killed_pid(pid);
    let child = Child::new(current_pid() as i32, pid);
    let mut table = CHILDREN.irqsave_lock();
    if !table.insert(child) {
        table.0.push(Some(child));
    }
}

pub(crate) fn register_child_thread() {
    let pid = current_pid() as i32;
    CHILDREN.irqsave_lock().add_thread(pid);
}

static CLEAR_TID_MAP: crate::sync::SpinLock<alloc::collections::BTreeMap<usize, usize>> =
    crate::sync::SpinLock::new(alloc::collections::BTreeMap::new());

pub(crate) fn register_clear_tid(thread_id: usize, ctid: usize) {
    if ctid != 0 {
        CLEAR_TID_MAP.irqsave_lock().insert(thread_id, ctid);
    }
}

pub(crate) fn unregister_clear_tid(thread_id: usize) {
    CLEAR_TID_MAP.irqsave_lock().remove(&thread_id);
}

pub mod sys_exit {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, status, i32);
        let pid = current_pid() as i32;
        let group = ctx.nr == linux_syscalls::LinuxSysno::ExitGroup as usize;
        let th_id = crate::thread::Thread::id(&*scheduler::current_thread_ref());
        if let Some(ctid) = CLEAR_TID_MAP.irqsave_lock().remove(&th_id) {
            let raw_ctid = ctid & 0x00ff_ffff_ffff_ffff;
            if raw_ctid != 0 && (raw_ctid & 3) == 0 && raw_ctid < 0x0001_0000_0000_0000 {
                let mut wrote = false;
                #[cfg(all(paging, enable_process))]
                if let Some(proc) = crate::process::current_process() {
                    let aspace = proc.address_space();
                    if aspace.find_containing(raw_ctid).is_some() {
                        let zeros = 0u32.to_ne_bytes();
                        let res = if aspace.is_anonymous_vma(raw_ctid) {
                            aspace.write_anonymous_bytes(raw_ctid, &zeros)
                        } else {
                            aspace.write_image(raw_ctid, &zeros)
                        };
                        wrote = res.is_ok();
                    }
                }
                #[cfg(not(all(paging, enable_process)))]
                {
                    unsafe { core::ptr::write_volatile(raw_ctid as *mut u32, 0) };
                    wrote = true;
                }
                if wrote {
                    log::info!("[CLEARTID] pid={} ctid={:#x} -> 0 + wake", pid, ctid);
                    #[cfg(enable_process)]
                    let pid_tag = crate::process::current_process().map_or(0, |p| p.pid().0 as usize);
                    #[cfg(not(enable_process))]
                    let pid_tag = 0usize;
                    super::super::sys_android::sys_futex::wake_clear_tid(pid_tag, ctid);
                }
            }
        }
        if group {
            #[cfg(enable_process)]
            if let Some(proc) = crate::process::current_process() {
                super::super::sys_unix_sock::unix_on_exit(proc.pid().0 as u32);
            }
        }
        CHILDREN.irqsave_lock().exit(pid, status, group);
        log::info!("[linux_abi] pid={} exited with status {}", pid, status);
        scheduler::retire_me();
        0
    }
}

pub mod sys_clone {
    use super::*;

    const CLONE_THREAD: usize = 0x0001_0000;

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
        const CLONE_FILES: usize = 0x0000_0400;
        if (flags & CLONE_THREAD) != 0 {
            if (flags & CLONE_FILES) == 0 {
                // debuggerd crash pseudothread omits CLONE_FILES; never fork_with_stack()
                // on a live multi-threaded process (races with active PTEs and stalls 26s).
                return (-1isize) as usize; // -EPERM
            }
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
        map_args!(ctx.args, 0, pid, i32, wstatus, *mut i32, options, i32);
        const WNOHANG: i32 = 1;
        let parent = current_pid() as i32;
        loop {
            // Claim a zombie atomically, then release the lock before user access or sleep.
            let result = CHILDREN.irqsave_lock().wait(parent, pid, options & WNOHANG != 0);
            if let Some((ret, status)) = result {
                if ret > 0 && !wstatus.is_null() {
                    unsafe { core::ptr::write_unaligned(wstatus, status) };
                }
                return ret as usize;
            }
            scheduler::suspend_me_for::<()>(time::Tick(1), None);
        }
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

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct KernelSigaction {
    pub sa_handler: u64,
    pub sa_flags: u64,
    pub sa_restorer: u64,
    pub sa_mask: u64,
}

static SIGACTIONS: crate::sync::SpinLock<alloc::collections::BTreeMap<(u32, i32), KernelSigaction>> =
    crate::sync::SpinLock::new(alloc::collections::BTreeMap::new());

static SIG_TRAMPOLINES: crate::sync::SpinLock<alloc::collections::BTreeMap<u32, usize>> =
    crate::sync::SpinLock::new(alloc::collections::BTreeMap::new());

fn current_sig_pid() -> u32 {
    #[cfg(enable_process)]
    {
        crate::process::current_process()
            .map(|p| p.pid().0 as u32)
            .unwrap_or(1)
    }
    #[cfg(not(enable_process))]
    {
        1
    }
}

pub fn clone_sigactions(parent_pid: u32, child_pid: u32) {
    let mut map = SIGACTIONS.irqsave_lock();
    let entries: alloc::vec::Vec<(i32, KernelSigaction)> = map
        .iter()
        .filter_map(|(&(p, s), &a)| if p == parent_pid { Some((s, a)) } else { None })
        .collect();
    for (s, a) in entries {
        map.insert((child_pid, s), a);
    }
}

pub fn reset_sigactions_on_exec(pid: u32) {
    let mut map = SIGACTIONS.irqsave_lock();
    map.retain(|&(p, _), act| p != pid || act.sa_handler == 1);
    SIG_TRAMPOLINES.irqsave_lock().remove(&pid);
}

#[cfg(all(target_arch = "aarch64", paging, enable_process))]
pub fn try_deliver_sigsegv(
    context: &mut crate::arch::Context,
    fault_addr: usize,
    is_perm: bool,
) -> bool {
    const SA_RESTORER: u64 = 0x0400_0000;
    const FPSIMD_MAGIC: u32 = 0x4650_8001;
    const FPSIMD_SIZE: u32 = 528;

    let Some(proc) = crate::process::current_process() else {
        return false;
    };
    let pid = proc.pid().0 as u32;
    let act = match SIGACTIONS.irqsave_lock().get(&(pid, 11)).copied() {
        Some(a) => a,
        None => {
            log::warn!("sigsegv: PID {} no SIGSEGV action registered", pid);
            return false;
        }
    };
    let handler = act.sa_handler as usize;
    if handler <= 1 || context.elr == handler {
        log::warn!(
            "sigsegv: PID {} default/ignored/recursive handler={:#x} pc={:#x}",
            pid,
            handler,
            context.elr
        );
        return false;
    }

    // Ensure a W^X-compliant RX rt_sigreturn trampoline (`mov x8, #139; svc #0`).
    let trampoline = if (act.sa_flags & SA_RESTORER) != 0 && act.sa_restorer != 0 {
        act.sa_restorer as usize
    } else {
        let existing = SIG_TRAMPOLINES.irqsave_lock().get(&pid).copied();
        if let Some(addr) = existing {
            addr
        } else {
            let rw_flags =
                crate::mm::MemFlags::READ | crate::mm::MemFlags::WRITE | crate::mm::MemFlags::USER;
            let rx_flags = crate::mm::MemFlags::READ
                | crate::mm::MemFlags::EXECUTE
                | crate::mm::MemFlags::USER;
            let addr = match proc
                .address_space()
                .find_and_load_image_range(4096, 4096, rw_flags)
            {
                Ok(a) => a,
                Err(e) => {
                    log::warn!("sigsegv: PID {} trampoline alloc failed: {:?}", pid, e);
                    return false;
                }
            };
            let insns: [u32; 2] = [0xd280_1168, 0xd400_0001]; // mov x8, #139; svc #0
            let bytes = unsafe { core::slice::from_raw_parts(insns.as_ptr() as *const u8, 8) };
            if let Err(e) = proc.address_space().write_image(addr, bytes) {
                log::warn!("sigsegv: PID {} trampoline write failed: {:?}", pid, e);
                return false;
            }
            if let Err(e) = proc.address_space().protect_image(addr, 4096, rx_flags) {
                log::warn!("sigsegv: PID {} trampoline protect RX failed: {:?}", pid, e);
                return false;
            }
            unsafe {
                core::arch::asm!(
                    "dsb ish",
                    "tlbi vmalle1is",
                    "dsb ish",
                    "ic iallu",
                    "dsb ish",
                    "isb",
                    options(nostack)
                );
            }
            SIG_TRAMPOLINES.irqsave_lock().insert(pid, addr);
            addr
        }
    };

    // Place siginfo_t (128B) + ucontext_t (4560B) on user stack below sp_el0.
    let sp_frame = (context.sp_el0.saturating_sub(4800)) & !15usize;
    let frame_end = sp_frame.saturating_add(4688);
    let sp_ok = sp_frame >= 0x10000
        && proc
            .address_space()
            .find_containing(sp_frame)
            .map_or(false, |vma| {
                vma.flags().contains(crate::mm::MemFlags::WRITE) && frame_end <= vma.end()
            });
    if !sp_ok {
        log::warn!(
            "sigsegv: PID {} invalid/unwritable sp_frame={:#x} (sp_el0={:#x})",
            pid,
            sp_frame,
            context.sp_el0
        );
        return false;
    }

    unsafe {
        let base = sp_frame as *mut u8;
        core::ptr::write_bytes(base, 0, 4688);
        // siginfo_t at +0
        core::ptr::write(base.add(0) as *mut i32, 11); // SIGSEGV
        core::ptr::write(base.add(8) as *mut i32, if is_perm { 2 } else { 1 }); // SEGV_ACCERR / SEGV_MAPERR
        core::ptr::write(base.add(16) as *mut u64, fault_addr as u64);

        // ucontext_t at +128, uc_mcontext (struct sigcontext) at ucontext + 176
        let mc = base.add(128 + 176);
        core::ptr::write(mc.add(0) as *mut u64, fault_addr as u64);
        let regs = mc.add(8) as *mut u64;
        let saved: [usize; 31] = [
            context.x0, context.x1, context.x2, context.x3, context.x4, context.x5, context.x6,
            context.x7, context.x8, context.x9, context.x10, context.x11, context.x12, context.x13,
            context.x14, context.x15, context.x16, context.x17, context.x18, context.x19,
            context.x20, context.x21, context.x22, context.x23, context.x24, context.x25,
            context.x26, context.x27, context.x28, context.fp, context.lr,
        ];
        for (i, &v) in saved.iter().enumerate() {
            core::ptr::write(regs.add(i), v as u64);
        }
        core::ptr::write(mc.add(256) as *mut u64, context.sp_el0 as u64);
        core::ptr::write(mc.add(264) as *mut u64, context.elr as u64);
        core::ptr::write(mc.add(272) as *mut u64, context.spsr as u64);

        // fpsimd_context at sigcontext + 288
        let fp = mc.add(288);
        core::ptr::write(fp.add(0) as *mut u32, FPSIMD_MAGIC);
        core::ptr::write(fp.add(4) as *mut u32, FPSIMD_SIZE);
        core::ptr::write(fp.add(8) as *mut u32, context.fpsr as u32);
        core::ptr::write(fp.add(12) as *mut u32, context.fpcr as u32);
        core::ptr::copy_nonoverlapping(
            (&context.v0 as *const [u64; 2]) as *const u8,
            fp.add(16),
            512,
        );
    }

    log::info!(
        "sigsegv: delivering PID {} pc={:#x} lr={:#x} addr={:#x} handler={:#x} sp_frame={:#x}",
        pid,
        context.elr,
        context.lr,
        fault_addr,
        handler,
        sp_frame
    );
    context.x0 = 11;
    context.x1 = sp_frame;
    context.x2 = sp_frame + 128;
    context.sp_el0 = sp_frame;
    context.elr = handler;
    context.lr = trampoline;
    true
}

pub mod sys_rt_sigaction {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            signum,
            i32,
            act,
            *const KernelSigaction,
            oldact,
            *mut KernelSigaction
        );
        if signum <= 0 || signum >= 65 {
            return LINUX_EINVAL as usize;
        }
        let next = if !act.is_null() {
            Some(unsafe { core::ptr::read(act) })
        } else {
            None
        };
        let pid = current_sig_pid();
        let mut map = SIGACTIONS.irqsave_lock();
        if !oldact.is_null() {
            let prev = map.get(&(pid, signum)).copied().unwrap_or_default();
            unsafe { core::ptr::write(oldact, prev) };
        }
        if let Some(n) = next {
            if signum == 11 {
                log::info!(
                    "rt_sigaction(SIGSEGV): pid={} handler={:#x} flags={:#x} restorer={:#x}",
                    pid,
                    n.sa_handler,
                    n.sa_flags,
                    n.sa_restorer
                );
            }
            map.insert((pid, signum), n);
        }
        0
    }
}

pub mod sys_rt_sigreturn {
    use super::*;

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        #[cfg(all(target_arch = "aarch64", user_mode))]
        unsafe {
            const FPSIMD_MAGIC: u32 = 0x4650_8001;
            let frame = &mut *crate::arch::Context::current_el0_svc_frame();
            let mc = (frame.sp_el0 + 128 + 176) as *const u8;
            let regs = mc.add(8) as *const u64;
            frame.x0 = core::ptr::read(regs.add(0)) as usize;
            frame.x1 = core::ptr::read(regs.add(1)) as usize;
            frame.x2 = core::ptr::read(regs.add(2)) as usize;
            frame.x3 = core::ptr::read(regs.add(3)) as usize;
            frame.x4 = core::ptr::read(regs.add(4)) as usize;
            frame.x5 = core::ptr::read(regs.add(5)) as usize;
            frame.x6 = core::ptr::read(regs.add(6)) as usize;
            frame.x7 = core::ptr::read(regs.add(7)) as usize;
            frame.x8 = core::ptr::read(regs.add(8)) as usize;
            frame.x9 = core::ptr::read(regs.add(9)) as usize;
            frame.x10 = core::ptr::read(regs.add(10)) as usize;
            frame.x11 = core::ptr::read(regs.add(11)) as usize;
            frame.x12 = core::ptr::read(regs.add(12)) as usize;
            frame.x13 = core::ptr::read(regs.add(13)) as usize;
            frame.x14 = core::ptr::read(regs.add(14)) as usize;
            frame.x15 = core::ptr::read(regs.add(15)) as usize;
            frame.x16 = core::ptr::read(regs.add(16)) as usize;
            frame.x17 = core::ptr::read(regs.add(17)) as usize;
            frame.x18 = core::ptr::read(regs.add(18)) as usize;
            frame.x19 = core::ptr::read(regs.add(19)) as usize;
            frame.x20 = core::ptr::read(regs.add(20)) as usize;
            frame.x21 = core::ptr::read(regs.add(21)) as usize;
            frame.x22 = core::ptr::read(regs.add(22)) as usize;
            frame.x23 = core::ptr::read(regs.add(23)) as usize;
            frame.x24 = core::ptr::read(regs.add(24)) as usize;
            frame.x25 = core::ptr::read(regs.add(25)) as usize;
            frame.x26 = core::ptr::read(regs.add(26)) as usize;
            frame.x27 = core::ptr::read(regs.add(27)) as usize;
            frame.x28 = core::ptr::read(regs.add(28)) as usize;
            frame.fp = core::ptr::read(regs.add(29)) as usize;
            frame.lr = core::ptr::read(regs.add(30)) as usize;
            frame.sp_el0 = core::ptr::read(mc.add(256) as *const u64) as usize;
            frame.elr = core::ptr::read(mc.add(264) as *const u64) as usize;
            let pstate = core::ptr::read(mc.add(272) as *const u64) as usize;
            frame.spsr = pstate & 0xf000_0000;
            let fp = mc.add(288);
            if core::ptr::read(fp as *const u32) == FPSIMD_MAGIC {
                frame.fpsr = core::ptr::read(fp.add(8) as *const u32) as u64;
                frame.fpcr = core::ptr::read(fp.add(12) as *const u32) as u64;
                core::ptr::copy_nonoverlapping(
                    fp.add(16),
                    (&mut frame.v0 as *mut [u64; 2]) as *mut u8,
                    512,
                );
            }
            return frame.x0;
        }
        #[cfg(not(all(target_arch = "aarch64", user_mode)))]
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
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, tidptr, usize);
        let th_id = crate::thread::Thread::id(&*scheduler::current_thread_ref());
        register_clear_tid(th_id, tidptr);
        current_linux_tid()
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

pub fn current_linux_tid() -> usize {
    let th_id = crate::thread::Thread::id(&*scheduler::current_thread_ref());
    if let Some(&tid) = THREAD_TIDS.irqsave_lock().get(&th_id) {
        return tid as usize;
    }
    current_pid()
}

pub mod sys_gettid {
    use super::*;

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        current_linux_tid()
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

#[derive(Clone, Copy, Default)]
pub struct ProcCreds {
    pub uid: u32,
    pub euid: u32,
    pub suid: u32,
    pub gid: u32,
    pub egid: u32,
    pub sgid: u32,
}

static PROC_CREDS: crate::sync::SpinLock<alloc::collections::BTreeMap<u32, ProcCreds>> =
    crate::sync::SpinLock::new(alloc::collections::BTreeMap::new());

pub fn creds_of_pid(pid: u32) -> ProcCreds {
    PROC_CREDS
        .irqsave_lock()
        .get(&pid)
        .copied()
        .unwrap_or_default()
}

pub fn euid_of_pid(pid: u32) -> u32 {
    creds_of_pid(pid).euid
}

pub fn clone_creds(parent_pid: u32, child_pid: u32) {
    let mut map = PROC_CREDS.irqsave_lock();
    if let Some(&c) = map.get(&parent_pid) {
        map.insert(child_pid, c);
    }
}

pub mod sys_getuid {
    use super::*;

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        creds_of_pid(current_sig_pid()).uid as usize
    }
}

pub mod sys_geteuid {
    use super::*;

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        creds_of_pid(current_sig_pid()).euid as usize
    }
}

pub mod sys_getgid {
    use super::*;

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        creds_of_pid(current_sig_pid()).gid as usize
    }
}

pub mod sys_getegid {
    use super::*;

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        creds_of_pid(current_sig_pid()).egid as usize
    }
}

pub mod sys_setuid {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, uid, u32);
        let pid = current_sig_pid();
        let mut map = PROC_CREDS.irqsave_lock();
        let entry = map.entry(pid).or_default();
        entry.uid = uid;
        entry.euid = uid;
        entry.suid = uid;
        0
    }
}

pub mod sys_setgid {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, gid, u32);
        let pid = current_sig_pid();
        let mut map = PROC_CREDS.irqsave_lock();
        let entry = map.entry(pid).or_default();
        entry.gid = gid;
        entry.egid = gid;
        entry.sgid = gid;
        0
    }
}

pub mod sys_setreuid {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, ruid, u32, euid, u32);
        let pid = current_sig_pid();
        let mut map = PROC_CREDS.irqsave_lock();
        let entry = map.entry(pid).or_default();
        if ruid != u32::MAX {
            entry.uid = ruid;
        }
        if euid != u32::MAX {
            entry.euid = euid;
        }
        0
    }
}

pub mod sys_setregid {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, rgid, u32, egid, u32);
        let pid = current_sig_pid();
        let mut map = PROC_CREDS.irqsave_lock();
        let entry = map.entry(pid).or_default();
        if rgid != u32::MAX {
            entry.gid = rgid;
        }
        if egid != u32::MAX {
            entry.egid = egid;
        }
        0
    }
}

pub mod sys_setresuid {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, ruid, u32, euid, u32, suid, u32);
        let pid = current_sig_pid();
        let mut map = PROC_CREDS.irqsave_lock();
        let entry = map.entry(pid).or_default();
        if ruid != u32::MAX {
            entry.uid = ruid;
        }
        if euid != u32::MAX {
            entry.euid = euid;
        }
        if suid != u32::MAX {
            entry.suid = suid;
        }
        0
    }
}

pub mod sys_setresgid {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, rgid, u32, egid, u32, sgid, u32);
        let pid = current_sig_pid();
        let mut map = PROC_CREDS.irqsave_lock();
        let entry = map.entry(pid).or_default();
        if rgid != u32::MAX {
            entry.gid = rgid;
        }
        if egid != u32::MAX {
            entry.egid = egid;
        }
        if sgid != u32::MAX {
            entry.sgid = sgid;
        }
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
        copy_str(&mut uts.version, b"#1 SMP PREEMPT Tue Dec 22 08:00:00 UTC 2026");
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
                7 => { // RLIMIT_NOFILE
                    let limit = super::super::sys_unix_sock::NOFILE as u64;
                    (limit, limit)
                }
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
