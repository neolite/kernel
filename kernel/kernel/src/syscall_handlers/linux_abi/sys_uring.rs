//! Astra Ring — lightweight io_uring-compatible submission/completion ring for BlueOS Linux ABI.
//!
//! Syscalls (aarch64 Linux numbers):
//!   - 425 `io_uring_setup(entries, ring_ptr)` -> ring_id (>= 1) or negative errno
//!   - 426 `io_uring_enter(ring_id, to_submit, min_complete, flags)` -> completed count or negative errno
//!
//! Userspace allocates a shared `AstraRing` struct (`magic == 0x5249_4E47`, 32 SQEs + 32 CQEs)
//! and submits batched I/O (dirty-rect fb0 `PWRITE` + `FB_COMMIT` + `INPUT_POLL` + `PREAD`)
//! in a single syscall per frame.

use crate::sync::SpinLock;
use crate::syscall_handlers::{vfs_syscalls, Context};
use core::sync::atomic::{AtomicU32, Ordering};

pub const ASTRA_RING_MAGIC: u32 = 0x5249_4E47; // "RING"
pub const ASTRA_RING_ENTRIES: usize = 32;
pub const ASTRA_RING_MASK: u32 = (ASTRA_RING_ENTRIES as u32) - 1;

pub const OP_NOP: u8 = 0;
pub const OP_READ: u8 = 1;
pub const OP_WRITE: u8 = 2;
pub const OP_PREAD: u8 = 3;
pub const OP_PWRITE: u8 = 4;
pub const OP_IOCTL: u8 = 5;
pub const OP_FB_COMMIT: u8 = 6;
pub const OP_INPUT_POLL: u8 = 7;

const LINUX_EINVAL: isize = -22;
const LINUX_EFAULT: isize = -14;
const LINUX_EBADF: isize = -9;
const LINUX_ENOMEM: isize = -12;
const FBIOPAN_DISPLAY: usize = 0x4606;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct AstraSqe {
    pub opcode: u8,
    pub flags: u8,
    pub resv: u16,
    pub fd: i32,
    pub off: u64,
    pub addr: u64,
    pub len: u32,
    pub _pad: u32,
    pub user_data: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct AstraCqe {
    pub user_data: u64,
    pub res: i32,
    pub flags: u32,
}

#[repr(C)]
pub struct AstraRing {
    pub magic: u32,
    pub version: u32,
    pub sq_head: AtomicU32,
    pub sq_tail: AtomicU32,
    pub sq_mask: u32,
    pub cq_head: AtomicU32,
    pub cq_tail: AtomicU32,
    pub cq_mask: u32,
    pub sqes: [AstraSqe; ASTRA_RING_ENTRIES],
    pub cqes: [AstraCqe; ASTRA_RING_ENTRIES],
}

const MAX_RINGS: usize = 16;

#[derive(Clone, Copy)]
struct RingSlot {
    pid: u32,
    user_ptr: usize,
}

static RINGS: SpinLock<[Option<RingSlot>; MAX_RINGS]> = SpinLock::new([None; MAX_RINGS]);

fn current_pid() -> u32 {
    let dummy = Context { nr: 172, args: [0; 6] };
    crate::syscall_handlers::linux_abi::sys_basic::sys_getpid::handle_context(&dummy) as u32
}

/// syscall 425: io_uring_setup(entries, ring_ptr)
pub fn handle_setup(ctx: &Context) -> usize {
    let entries = ctx.args[0];
    let ring_ptr = ctx.args[1];
    if entries == 0 || entries > ASTRA_RING_ENTRIES || ring_ptr == 0 || (ring_ptr & 7) != 0 {
        return LINUX_EINVAL as usize;
    }
    let ring = unsafe { &mut *(ring_ptr as *mut AstraRing) };
    if ring.magic != ASTRA_RING_MAGIC {
        return LINUX_EINVAL as usize;
    }
    ring.version = 1;
    ring.sq_head.store(0, Ordering::Release);
    ring.sq_tail.store(0, Ordering::Release);
    ring.sq_mask = ASTRA_RING_MASK;
    ring.cq_head.store(0, Ordering::Release);
    ring.cq_tail.store(0, Ordering::Release);
    ring.cq_mask = ASTRA_RING_MASK;

    let pid = current_pid();
    let mut table = RINGS.irqsave_lock();
    for (idx, slot) in table.iter_mut().enumerate() {
        if slot.is_none() {
            *slot = Some(RingSlot {
                pid,
                user_ptr: ring_ptr,
            });
            log::info!(
                "[astra-ring] setup ring_id={} pid={} ptr={:#x} entries={}",
                idx + 1,
                pid,
                ring_ptr,
                entries
            );
            return idx + 1;
        }
    }
    LINUX_ENOMEM as usize
}

fn exec_sqe(sqe: &AstraSqe) -> i32 {
    match sqe.opcode {
        OP_NOP => 0,
        OP_READ | OP_INPUT_POLL => {
            if sqe.addr == 0 {
                return LINUX_EFAULT as i32;
            }
            vfs_syscalls::read(sqe.fd, sqe.addr as *mut u8, sqe.len as usize) as i32
        }
        OP_WRITE => {
            if sqe.addr == 0 {
                return LINUX_EFAULT as i32;
            }
            vfs_syscalls::write(sqe.fd, sqe.addr as *const u8, sqe.len as usize) as i32
        }
        OP_PREAD => {
            if sqe.addr == 0 {
                return LINUX_EFAULT as i32;
            }
            let saved = vfs_syscalls::lseek(sqe.fd, 0, libc::SEEK_CUR);
            if vfs_syscalls::lseek(sqe.fd, sqe.off as i64, libc::SEEK_SET) < 0 {
                return LINUX_EINVAL as i32;
            }
            let n = vfs_syscalls::read(sqe.fd, sqe.addr as *mut u8, sqe.len as usize);
            if saved >= 0 {
                let _ = vfs_syscalls::lseek(sqe.fd, saved, libc::SEEK_SET);
            }
            n as i32
        }
        OP_PWRITE => {
            if sqe.addr == 0 {
                return LINUX_EFAULT as i32;
            }
            let saved = vfs_syscalls::lseek(sqe.fd, 0, libc::SEEK_CUR);
            if vfs_syscalls::lseek(sqe.fd, sqe.off as i64, libc::SEEK_SET) < 0 {
                return LINUX_EINVAL as i32;
            }
            let n = vfs_syscalls::write(sqe.fd, sqe.addr as *const u8, sqe.len as usize);
            if saved >= 0 {
                let _ = vfs_syscalls::lseek(sqe.fd, saved, libc::SEEK_SET);
            }
            n as i32
        }
        OP_IOCTL => {
            let sub = Context {
                nr: 29,
                args: [sqe.fd as usize, sqe.off as usize, sqe.addr as usize, 0, 0, 0],
            };
            crate::syscall_handlers::linux_abi::sys_android::sys_ioctl_linux::handle_context(&sub)
                as isize as i32
        }
        OP_FB_COMMIT => {
            #[cfg(target_board = "sdm660_jason")]
            if sqe.len > 0 {
                crate::boards::framebuffer::commit_page(
                    sqe.flags as usize,
                    sqe.off as usize,
                    sqe.len as usize,
                );
                return 0;
            }
            let sub = Context {
                nr: 29,
                args: [sqe.fd as usize, FBIOPAN_DISPLAY, 0, 0, 0, 0],
            };
            crate::syscall_handlers::linux_abi::sys_android::sys_ioctl_linux::handle_context(&sub)
                as isize as i32
        }
        _ => LINUX_EINVAL as i32,
    }
}

/// syscall 426: io_uring_enter(ring_id, to_submit, min_complete, flags)
pub fn handle_enter(ctx: &Context) -> usize {
    let ring_id = ctx.args[0];
    let to_submit = ctx.args[1];
    if ring_id == 0 || ring_id > MAX_RINGS {
        return LINUX_EBADF as usize;
    }
    let pid = current_pid();
    let user_ptr = {
        let table = RINGS.irqsave_lock();
        match table[ring_id - 1] {
            Some(slot) if slot.pid == pid => slot.user_ptr,
            _ => return LINUX_EBADF as usize,
        }
    };
    let ring = unsafe { &mut *(user_ptr as *mut AstraRing) };
    if ring.magic != ASTRA_RING_MAGIC {
        return LINUX_EFAULT as usize;
    }

    let mut head = ring.sq_head.load(Ordering::Acquire);
    let tail = ring.sq_tail.load(Ordering::Acquire);
    let mut cq_tail = ring.cq_tail.load(Ordering::Acquire);
    let mut done = 0usize;

    while head != tail && done < to_submit && done < ASTRA_RING_ENTRIES {
        let idx = (head & ASTRA_RING_MASK) as usize;
        let sqe = ring.sqes[idx];
        let res = exec_sqe(&sqe);
        let cidx = (cq_tail & ASTRA_RING_MASK) as usize;
        ring.cqes[cidx] = AstraCqe {
            user_data: sqe.user_data,
            res,
            flags: 0,
        };
        head = head.wrapping_add(1);
        cq_tail = cq_tail.wrapping_add(1);
        done += 1;
    }

    ring.sq_head.store(head, Ordering::Release);
    ring.cq_tail.store(cq_tail, Ordering::Release);
    done
}
