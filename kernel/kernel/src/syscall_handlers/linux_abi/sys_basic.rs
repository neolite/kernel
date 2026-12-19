// Basic Linux ABI syscall handlers bridged to BlueKernel primitives.

use crate::{scheduler, syscall_handlers::vfs_syscalls, syscall_handlers::Context};

const LINUX_EFAULT: isize = -14;
const LINUX_EINVAL: isize = -22;
const LINUX_ENOSYS: isize = -38;

#[repr(C)]
struct IoVec {
    iov_base: *const u8,
    iov_len: usize,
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

fn write_fd(fd: i32, buf: *const u8, len: usize) -> isize {
    if len == 0 {
        return 0;
    }
    if buf.is_null() {
        return LINUX_EFAULT;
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

pub mod sys_write {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, fd, i32, buf, *const u8, len, usize);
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
        log::info!("linux_abi: process exited with status {}", status);
        scheduler::retire_me();
        0
    }
}

pub mod sys_set_tid_address {
    use super::*;

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        scheduler::current_thread_id() as usize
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

pub mod sys_gettid {
    use super::*;

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        scheduler::current_thread_id() as usize
    }
}

pub mod sys_getpid {
    use super::*;

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        1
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
