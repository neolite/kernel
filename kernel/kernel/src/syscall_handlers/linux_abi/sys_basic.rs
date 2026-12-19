// Basic Linux ABI syscall handlers bridged to BlueKernel primitives.

use crate::{scheduler, syscall_handlers::vfs_syscalls, syscall_handlers::Context};

#[repr(C)]
struct IoVec {
    iov_base: *const u8,
    iov_len: usize,
}

fn write_fd(fd: i32, buf: *const u8, len: usize) -> isize {
    if len == 0 {
        return 0;
    }
    if buf.is_null() {
        return -(libc::EFAULT as isize);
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
            return (-(libc::EINVAL as isize)) as usize;
        }
        if iovcnt == 0 {
            return 0;
        }
        if iov.is_null() {
            return (-(libc::EFAULT as isize)) as usize;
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
