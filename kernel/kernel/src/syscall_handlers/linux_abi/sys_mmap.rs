// Copyright (c) 2025 vivo Mobile Communication Co., Ltd.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//       http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use alloc::vec;
use crate::{
    mm::MemFlags,
    scheduler,
    syscall_handlers::{vfs_syscalls, Context},
};

const PAGE_SIZE: usize = 4096;
const PROT_READ: usize = 0x1;
const PROT_WRITE: usize = 0x2;
const PROT_EXEC: usize = 0x4;
const MAP_FIXED: usize = 0x10;
const MAP_ANONYMOUS: usize = 0x20;

const LINUX_EINVAL: isize = -22;
const LINUX_ENOMEM: isize = -12;
const LINUX_EBADF: isize = -9;

/// Large anonymous reservations (e.g. Android CFI shadow / Scudo arenas) use
/// demand-zero paging instead of eagerly allocating physical RAM.
const DEMAND_ANON_THRESHOLD: usize = 16 * 1024 * 1024;

#[inline]
fn untag_user_addr(addr: usize) -> usize {
    if (addr & (1usize << 55)) == 0 {
        addr & 0x00ff_ffff_ffff_ffff
    } else {
        addr
    }
}

fn prot_to_mem_flags(prot: usize) -> MemFlags {
    let mut flags = MemFlags::empty();
    if (prot & PROT_READ) != 0 {
        flags |= MemFlags::READ;
    }
    if (prot & PROT_WRITE) != 0 {
        flags |= MemFlags::WRITE;
    }
    if (prot & PROT_EXEC) != 0 {
        flags |= MemFlags::EXECUTE;
    }
    if !flags.is_empty() {
        flags |= MemFlags::USER;
    }
    flags
}

fn align_up(val: usize) -> Option<usize> {
    val.checked_add(PAGE_SIZE - 1).map(|v| v & !(PAGE_SIZE - 1))
}

#[inline]
fn flush_tlb_and_icache(exec: bool) {
    #[cfg(all(paging, target_arch = "aarch64"))]
    {
        crate::arch::mmu::flush_tlb_all_inner_shareable();
        if exec {
            unsafe {
                core::arch::asm!("dsb ish", "ic ialluis", "dsb ish", "isb", options(nostack));
            }
        }
    }
    #[cfg(not(all(paging, target_arch = "aarch64")))]
    {
        let _ = exec;
    }
}

#[inline]
pub fn do_mmap(
    addr: usize,
    length: usize,
    prot: usize,
    flags: usize,
    fd: i32,
    offset: isize,
) -> isize {
    if length == 0 || offset < 0 || (offset as usize) % PAGE_SIZE != 0 {
        return LINUX_EINVAL;
    }
    let addr = untag_user_addr(addr);
    let Some(aligned_len) = align_up(length) else {
        return LINUX_ENOMEM;
    };

    #[cfg(paging)]
    {
        let thread = scheduler::current_thread();
        let Some(proc) = thread.process() else {
            return LINUX_ENOMEM;
        };
        let aspace = proc.address_space();
        let is_fixed = (flags & MAP_FIXED) != 0;
        let is_anon = (flags & MAP_ANONYMOUS) != 0;

        let target_flags = prot_to_mem_flags(prot);
        let rw_flags = MemFlags::USER | MemFlags::READ | MemFlags::WRITE;

        // Large non-executable anonymous reservations (e.g. Android linker CFI shadow
        // and Scudo allocator arenas) are backed by demand-zero anonymous VMAs so
        // gigabyte virtual reservations consume 0 physical RAM until touched.
        if is_anon && !is_fixed && (prot & PROT_EXEC) == 0 && aligned_len > DEMAND_ANON_THRESHOLD {
            let Some(free_start) = aspace.find_free_range(aligned_len, PAGE_SIZE) else {
                return LINUX_ENOMEM;
            };
            let Some(end) = free_start.checked_add(aligned_len) else {
                return LINUX_ENOMEM;
            };
            if aspace.reserve_anonymous(free_start, end, rw_flags).is_err() {
                return LINUX_ENOMEM;
            }
            return free_start as isize;
        }

        let start = if is_fixed {
            if addr % PAGE_SIZE != 0 || addr == 0 {
                return LINUX_EINVAL;
            }
            if aspace.find_containing(addr).is_some() {
                if aspace.is_anonymous_vma(addr) && is_anon {
                    aspace.zero_anonymous_range(addr, aligned_len);
                    return addr as isize;
                }
                // Subrange remap inside an existing image reservation (e.g. ld.so mapping .so segments).
                if aspace.protect_image(addr, aligned_len, rw_flags).is_err() {
                    return LINUX_ENOMEM;
                }
                flush_tlb_and_icache(false);
                if aspace.zero_image(addr, aligned_len).is_err() {
                    return LINUX_ENOMEM;
                }
            } else if aspace.load_image_range(addr, aligned_len, rw_flags).is_err() {
                return LINUX_ENOMEM;
            }
            addr
        } else {
            let Some(free_start) = aspace.find_free_range(aligned_len, PAGE_SIZE) else {
                return LINUX_ENOMEM;
            };
            if aspace
                .load_image_range(free_start, aligned_len, rw_flags)
                .is_err()
            {
                return LINUX_ENOMEM;
            }
            free_start
        };

        if !is_anon {
            if fd < 0 {
                return LINUX_EBADF;
            }
            let saved_pos = vfs_syscalls::lseek(fd, 0, libc::SEEK_CUR);
            if vfs_syscalls::lseek(fd, offset as i64, libc::SEEK_SET) < 0 {
                // Character devices such as /dev/binder do not support lseek;
                // for offset == 0, expose the zero-initialized ring buffer directly.
                if offset != 0 {
                    return LINUX_EINVAL;
                }
            } else {
                let mut kbuf = vec![0u8; PAGE_SIZE];
                let mut copied = 0usize;
                while copied < length {
                    let chunk = (length - copied).min(PAGE_SIZE);
                    let n = vfs_syscalls::read(fd, kbuf.as_mut_ptr(), chunk);
                    if n <= 0 {
                        break;
                    }
                    let n_usize = n as usize;
                    if aspace.write_image(start + copied, &kbuf[..n_usize]).is_err() {
                        if saved_pos >= 0 {
                            let _ = vfs_syscalls::lseek(fd, saved_pos, libc::SEEK_SET);
                        }
                        return LINUX_ENOMEM;
                    }
                    copied += n_usize;
                }
                if saved_pos >= 0 {
                    let _ = vfs_syscalls::lseek(fd, saved_pos, libc::SEEK_SET);
                }
            }
        }

        if target_flags != rw_flags {
            let _ = aspace.protect_image(start, aligned_len, target_flags);
        }
        flush_tlb_and_icache((prot & PROT_EXEC) != 0);
        start as isize
    }
    #[cfg(not(paging))]
    {
        let _ = (addr, prot, flags, fd, offset, aligned_len);
        LINUX_ENOMEM
    }
}

#[inline]
pub fn handle_context(ctx: &Context) -> usize {
    map_args!(ctx.args, 0, addr, usize);
    map_args!(ctx.args, 1, length, usize);
    map_args!(ctx.args, 2, prot, usize);
    map_args!(ctx.args, 3, flags, usize);
    map_args!(ctx.args, 4, fd, i32);
    map_args!(ctx.args, 5, offset, isize);
    do_mmap(addr, length, prot, flags, fd, offset) as usize
}

pub mod sys_mprotect {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, addr, usize, length, usize, prot, usize);
        if length == 0 {
            return 0;
        }
        let addr = untag_user_addr(addr);
        let Some(aligned_len) = align_up(length) else {
            return LINUX_EINVAL as usize;
        };
        #[cfg(paging)]
        {
            let thread = scheduler::current_thread();
            if let Some(proc) = thread.process() {
                let aspace = proc.address_space();
                let target_flags = prot_to_mem_flags(prot);
                let _ = aspace.protect_image(addr, aligned_len, target_flags);
                flush_tlb_and_icache((prot & PROT_EXEC) != 0);
            }
        }
        0
    }
}
