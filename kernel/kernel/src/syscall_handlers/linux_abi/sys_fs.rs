// Linux ABI filesystem syscalls (openat, faccessat, newfstatat, fstat, pread64).

use crate::syscall_handlers::{vfs_syscalls, Context};
use core::ffi::CStr;
use libc::{c_char, c_int, mode_t};

const AT_FDCWD: i32 = -100;
const AT_EMPTY_PATH: i32 = 0x1000;

const LINUX_ENOENT: isize = -2;
const LINUX_EBADF: isize = -9;
const LINUX_EFAULT: isize = -14;
const LINUX_EINVAL: isize = -22;

// Linux AArch64 asm-generic struct stat (128 bytes).
#[repr(C)]
#[derive(Default)]
struct LinuxStat {
    st_dev: u64,
    st_ino: u64,
    st_mode: u32,
    st_nlink: u32,
    st_uid: u32,
    st_gid: u32,
    st_rdev: u64,
    __pad1: u64,
    st_size: i64,
    st_blksize: i32,
    __pad2: i32,
    st_blocks: i64,
    st_atime: i64,
    st_atime_nsec: i64,
    st_mtime: i64,
    st_mtime_nsec: i64,
    st_ctime: i64,
    st_ctime_nsec: i64,
    __unused: [u32; 2],
}

fn fill_linux_stat_from_blueos(src: &vfs_syscalls::Stat) -> LinuxStat {
    LinuxStat {
        st_dev: src.st_dev as u64,
        st_ino: src.st_ino as u64,
        st_mode: src.st_mode as u32,
        st_nlink: src.st_nlink as u32,
        st_uid: src.st_uid as u32,
        st_gid: src.st_gid as u32,
        st_rdev: src.st_rdev as u64,
        __pad1: 0,
        st_size: src.st_size as i64,
        st_blksize: src.st_blksize as i32,
        __pad2: 0,
        st_blocks: src.st_blocks as i64,
        st_atime: src.st_atim.tv_sec as i64,
        st_atime_nsec: src.st_atim.tv_nsec as i64,
        st_mtime: src.st_mtim.tv_sec as i64,
        st_mtime_nsec: src.st_mtim.tv_nsec as i64,
        st_ctime: src.st_ctim.tv_sec as i64,
        st_ctime_nsec: src.st_ctim.tv_nsec as i64,
        __unused: [0; 2],
    }
}

fn translate_linux_open_flags(linux_flags: i32) -> c_int {
    let mut out: c_int = 0;
    match linux_flags & 0x3 {
        0 => out |= libc::O_RDONLY,
        1 => out |= libc::O_WRONLY,
        2 => out |= libc::O_RDWR,
        _ => {}
    }
    // Linux AArch64 O_* constants:
    if (linux_flags & 0o100) != 0 {
        out |= libc::O_CREAT;
    }
    if (linux_flags & 0o200) != 0 {
        out |= libc::O_EXCL;
    }
    if (linux_flags & 0o1000) != 0 {
        out |= libc::O_TRUNC;
    }
    if (linux_flags & 0o2000) != 0 {
        out |= libc::O_APPEND;
    }
    if (linux_flags & 0o4000) != 0 {
        out |= libc::O_NONBLOCK;
    }
    out
}

pub mod sys_openat {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            dirfd,
            i32,
            pathname,
            *const c_char,
            flags,
            i32,
            mode,
            mode_t
        );
        if pathname.is_null() {
            return LINUX_EFAULT as usize;
        }
        let path_str = match unsafe { CStr::from_ptr(pathname).to_str() } {
            Ok(s) => s,
            Err(_) => return LINUX_EINVAL as usize,
        };
        if dirfd != AT_FDCWD && !path_str.starts_with('/') {
            log::warn!(
                "linux_abi: openat relative to dirfd={} path={}",
                dirfd,
                path_str
            );
            return LINUX_ENOENT as usize;
        }
        let bk_flags = translate_linux_open_flags(flags);
        let fd = vfs_syscalls::open(pathname, bk_flags, mode);
        if fd < 0 {
            return LINUX_ENOENT as usize;
        }
        fd as usize
    }
}

pub mod sys_faccessat {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, dirfd, i32, pathname, *const c_char);
        if pathname.is_null() {
            return LINUX_EFAULT as usize;
        }
        let path_str = match unsafe { CStr::from_ptr(pathname).to_str() } {
            Ok(s) => s,
            Err(_) => return LINUX_EINVAL as usize,
        };
        if dirfd != AT_FDCWD && !path_str.starts_with('/') {
            return LINUX_ENOENT as usize;
        }
        let fd = vfs_syscalls::open(pathname, libc::O_RDONLY, 0);
        if fd < 0 {
            return LINUX_ENOENT as usize;
        }
        let _ = vfs_syscalls::close(fd);
        0
    }
}

pub mod sys_fstat {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, fd, i32, statbuf, *mut LinuxStat);
        if statbuf.is_null() {
            return LINUX_EFAULT as usize;
        }
        let mut bk_stat = unsafe { core::mem::zeroed::<vfs_syscalls::Stat>() };
        if vfs_syscalls::fstat(fd, &mut bk_stat) < 0 {
            return LINUX_EBADF as usize;
        }
        let linux_stat = fill_linux_stat_from_blueos(&bk_stat);
        unsafe {
            core::ptr::write(statbuf, linux_stat);
        }
        0
    }
}

pub mod sys_newfstatat {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            dirfd,
            i32,
            pathname,
            *const c_char,
            statbuf,
            *mut LinuxStat,
            flags,
            i32
        );
        if statbuf.is_null() {
            return LINUX_EFAULT as usize;
        }
        let mut bk_stat = unsafe { core::mem::zeroed::<vfs_syscalls::Stat>() };
        let path_str = if pathname.is_null() {
            ""
        } else {
            match unsafe { CStr::from_ptr(pathname).to_str() } {
                Ok(s) => s,
                Err(_) => return LINUX_EINVAL as usize,
            }
        };
        if path_str.is_empty() && (flags & AT_EMPTY_PATH) != 0 {
            if vfs_syscalls::fstat(dirfd, &mut bk_stat) < 0 {
                return LINUX_EBADF as usize;
            }
        } else {
            if dirfd != AT_FDCWD && !path_str.starts_with('/') {
                return LINUX_ENOENT as usize;
            }
            if vfs_syscalls::stat(pathname, &mut bk_stat) < 0 {
                return LINUX_ENOENT as usize;
            }
        }
        let linux_stat = fill_linux_stat_from_blueos(&bk_stat);
        unsafe {
            core::ptr::write(statbuf, linux_stat);
        }
        0
    }
}

pub mod sys_pread64 {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            fd,
            i32,
            buf,
            *mut u8,
            count,
            usize,
            offset,
            i64
        );
        if buf.is_null() {
            return LINUX_EFAULT as usize;
        }
        let saved = vfs_syscalls::lseek(fd, 0, libc::SEEK_CUR);
        if vfs_syscalls::lseek(fd, offset, libc::SEEK_SET) < 0 {
            return LINUX_EINVAL as usize;
        }
        let n = vfs_syscalls::read(fd, buf, count);
        if saved >= 0 {
            let _ = vfs_syscalls::lseek(fd, saved, libc::SEEK_SET);
        }
        n as usize
    }
}
