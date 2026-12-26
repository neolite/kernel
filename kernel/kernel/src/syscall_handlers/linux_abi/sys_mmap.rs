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
const MAP_SHARED: usize = 0x01;
const MAP_FIXED: usize = 0x10;
const MAP_ANONYMOUS: usize = 0x20;

const LINUX_EINVAL: isize = -22;
const LINUX_ENOMEM: isize = -12;
const LINUX_EBADF: isize = -9;
const LINUX_EFAULT: isize = -14;

/// Anonymous reservations >= 64 KiB (pthread stacks, ART arenas, Scudo, CFI shadow)
/// use demand-zero paging instead of eagerly allocating physical RAM.
const DEMAND_ANON_THRESHOLD: usize = 64 * 1024;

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
        // Android 13 uses execute-only (XOM) mappings; BlueKernel requires READ with EXECUTE.
        flags |= MemFlags::READ | MemFlags::EXECUTE;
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
        let is_shared = (flags & MAP_SHARED) != 0;

        let target_flags = prot_to_mem_flags(prot);
        let rw_flags = MemFlags::USER | MemFlags::READ | MemFlags::WRITE;

        // Zero-copy cross-process shared memory for memfd / ashmem / Android properties,
        // including MAP_SHARED | MAP_FIXED (required for ART JIT dual RW+RX code cache).
        if !is_anon && is_shared && fd >= 0 {
            if let Some(p) = super::sys_fs::lookup_fd_path(fd) {
                #[cfg(target_board = "sdm660_jason")]
                if p == "/dev/fb0" {
                    let (fb_phys, fb_bytes) = crate::boards::framebuffer::phys_info();
                    let off = offset as usize;
                    let fb_aligned = (fb_bytes + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
                    if off >= fb_aligned || aligned_len > fb_aligned - off {
                        return LINUX_EINVAL;
                    }
                    let num_pages = aligned_len / PAGE_SIZE;
                    let mut frames = alloc::vec::Vec::with_capacity(num_pages);
                    for i in 0..num_pages {
                        frames.push(crate::mm::PhysicalAddress::new(
                            fb_phys + off + i * PAGE_SIZE,
                        ));
                    }
                    let map_flags = if target_flags.is_empty() { rw_flags } else { target_flags };
                    let Some(free_start) =
                        aspace.find_free_range_from(addr, aligned_len, PAGE_SIZE)
                    else {
                        return LINUX_ENOMEM;
                    };
                    if aspace.map_shared_pages(free_start, &frames, map_flags).is_err() {
                        return LINUX_ENOMEM;
                    }
                    crate::boards::framebuffer::mark_mmapped();
                    log::info!(
                        "[FB0] mmap zero-copy -> va={:#x} len={:#x}",
                        free_start,
                        aligned_len
                    );
                    return free_start as isize;
                }
                let is_prop = p == "/tmp/android_properties.bin"
                    || p == "/dev/__properties__"
                    || p.starts_with("/dev/__properties__/");
                let is_memfd = p.starts_with("/dev/.memfd_")
                    || p.starts_with("/tmp/.memfd_")
                    || p.starts_with("/tmp/.ashmem_");
                if is_memfd || is_prop {
                    if is_fixed {
                        if addr == 0 || (addr % PAGE_SIZE) != 0 {
                            return LINUX_EINVAL;
                        }
                        if addr.checked_add(aligned_len).is_none() {
                            return LINUX_ENOMEM;
                        }
                    }
                    let key_path = if is_prop { "/tmp/android_properties.bin" } else { p.as_str() };
                    let page_off = (offset as usize) / PAGE_SIZE;
                    let num_pages = aligned_len / PAGE_SIZE;
                    let Some(frames) = super::sys_memfd::sys_memfd_create::get_or_alloc_pages_backed(
                        key_path,
                        page_off,
                        num_pages,
                        if is_prop { Some(fd) } else { None },
                    ) else {
                        log::warn!(
                            "memfd mmap: get_or_alloc_pages_backed failed fd={} path={} len={:#x}",
                            fd,
                            key_path,
                            aligned_len
                        );
                        return LINUX_ENOMEM;
                    };
                    let map_flags = if target_flags.is_empty() { rw_flags } else { target_flags };
                    if is_fixed {
                        if let Err(e) = aspace.replace_shared_pages(addr, &frames, map_flags) {
                            log::warn!(
                                "memfd mmap: replace_shared_pages failed fd={} path={} addr={:#x} len={:#x} err={:?}",
                                fd,
                                key_path,
                                addr,
                                aligned_len,
                                e
                            );
                            return LINUX_ENOMEM;
                        }
                        return addr as isize;
                    }
                    // ART maps two writable memfd views without hints, then requests a
                    // low address for its JIT view. Keep the first views out of that
                    // window and honor the hint without replacing existing VMAs.
                    let hint = if addr == 0 && aligned_len >= 16 * 1024 * 1024 {
                        1usize.checked_shl(32).unwrap_or(0)
                    } else {
                        addr
                    };
                    // Retry on EEXIST in case a sibling thread concurrently claimed free_start.
                    let mut mapped_start = None;
                    let mut cur_hint = hint;
                    for _ in 0..8 {
                        let Some(free_start) =
                            aspace.find_free_range_from(cur_hint, aligned_len, PAGE_SIZE)
                        else {
                            log::warn!(
                                "memfd mmap: find_free_range_from failed fd={} path={} hint={:#x} len={:#x}",
                                fd,
                                key_path,
                                cur_hint,
                                aligned_len
                            );
                            return LINUX_ENOMEM;
                        };
                        match aspace.map_shared_pages(free_start, &frames, map_flags) {
                            Ok(()) => {
                                mapped_start = Some(free_start);
                                break;
                            }
                            Err(e) if e == crate::error::code::EEXIST => {
                                cur_hint = free_start.saturating_add(aligned_len);
                                continue;
                            }
                            Err(e) => {
                                log::warn!(
                                    "memfd mmap: map_shared_pages failed fd={} path={} va={:#x} len={:#x} err={:?}",
                                    fd,
                                    key_path,
                                    free_start,
                                    aligned_len,
                                    e
                                );
                                return LINUX_ENOMEM;
                            }
                        }
                    }
                    let Some(free_start) = mapped_start else {
                        log::warn!(
                            "memfd mmap: exhausted EEXIST retries fd={} path={} len={:#x}",
                            fd,
                            key_path,
                            aligned_len
                        );
                        return LINUX_ENOMEM;
                    };
                    if aligned_len >= 32 * 1024 * 1024 {
                        log::info!("memfd mmap len={:#x} hint={:#x} mapped={:#x}", aligned_len, addr, free_start);
                    }
                    return free_start as isize;
                }
            }
        }

        // Large non-executable anonymous reservations (e.g. Android linker CFI shadow
        // and Scudo allocator arenas) are backed by demand-zero anonymous VMAs so
        // gigabyte virtual reservations consume 0 physical RAM until touched.
        if is_anon && !is_fixed && (prot & PROT_EXEC) == 0 && aligned_len >= DEMAND_ANON_THRESHOLD {
            if addr != 0 && (addr % PAGE_SIZE) == 0 {
                if let Some(end) = addr.checked_add(aligned_len) {
                    if aspace.reserve_anonymous(addr, end, rw_flags).is_ok() {
                        return addr as isize;
                    }
                }
            }
            // A large unhinted arena can otherwise consume the last contiguous
            // low-address hole before ART asks for its compressed-pointer region.
            #[cfg(target_pointer_width = "64")]
            if addr == 0 && aligned_len >= 64 * 1024 * 1024 {
                if let Some(start) =
                    aspace.find_free_range_from(1usize << 32, aligned_len, PAGE_SIZE)
                {
                    if aspace.reserve_anonymous(start, start + aligned_len, rw_flags).is_ok() {
                        return start as isize;
                    }
                }
            }
            match aspace.find_and_reserve_anonymous(aligned_len, PAGE_SIZE, rw_flags) {
                Ok(free_start) => return free_start as isize,
                Err(e) => {
                    log::warn!(
                        "linux_abi: mmap ENOMEM(demand-reserve) len={:#x} err={:?}",
                        aligned_len,
                        e
                    );
                    return LINUX_ENOMEM;
                }
            }
        }

        let start = if is_fixed {
            if addr % PAGE_SIZE != 0 || addr == 0 {
                return LINUX_EINVAL;
            }
            let end = match addr.checked_add(aligned_len) {
                Some(e) => e,
                None => return LINUX_ENOMEM,
            };
            if aspace.is_anonymous_vma(addr) && is_anon {
                aspace.zero_anonymous_range(addr, aligned_len);
                return addr as isize;
            }
            // Prepare [addr, end) across any mix of existing VMAs and unmapped gaps.
            let mut cur = addr;
            while cur < end {
                if let Some(vma) = aspace.find_containing(cur) {
                    let chunk_end = end.min(vma.end());
                    let chunk_len = chunk_end - cur;
                    if aspace.is_anonymous_vma(cur) {
                        aspace.zero_anonymous_range(cur, chunk_len);
                    } else {
                        if aspace.protect_image(cur, chunk_len, rw_flags).is_err() {
                            log::warn!(
                                "linux_abi: mmap ENOMEM(fixed-protect) cur={:#x} len={:#x} vma=[{:#x}..{:#x}]",
                                cur, chunk_len, vma.start(), vma.end()
                            );
                            return LINUX_ENOMEM;
                        }
                        flush_tlb_and_icache(false);
                        if aspace.zero_image(cur, chunk_len).is_err() {
                            log::warn!(
                                "linux_abi: mmap ENOMEM(fixed-zero) cur={:#x} len={:#x}",
                                cur, chunk_len
                            );
                            return LINUX_ENOMEM;
                        }
                    }
                    cur = chunk_end;
                } else {
                    // Find how far until the next VMA or `end`, page-by-page if needed.
                    let mut gap_end = cur + PAGE_SIZE;
                    while gap_end < end && aspace.find_containing(gap_end).is_none() {
                        gap_end += PAGE_SIZE;
                    }
                    let gap_len = gap_end - cur;
                    if aspace.load_image_range(cur, gap_len, rw_flags).is_err() {
                        log::warn!(
                            "linux_abi: mmap ENOMEM(fixed-load) cur={:#x} len={:#x} prot={:#x} flags={:#x} fd={}",
                            cur, gap_len, prot, flags, fd
                        );
                        return LINUX_ENOMEM;
                    }
                    cur = gap_end;
                }
            }
            addr
        } else {
            if addr != 0
                && (addr % PAGE_SIZE) == 0
                && aspace.load_image_range(addr, aligned_len, rw_flags).is_ok()
            {
                addr
            } else {
                match aspace.find_and_load_image_range(aligned_len, PAGE_SIZE, rw_flags) {
                    Ok(free_start) => free_start,
                    Err(e) => {
                        log::warn!(
                            "linux_abi: mmap ENOMEM(alloc-load) len={:#x} err={:?}",
                            aligned_len,
                            e
                        );
                        return LINUX_ENOMEM;
                    }
                }
            }
        };

        if !is_anon {
            if fd < 0 {
                return LINUX_EBADF;
            }
            #[cfg(android_compat)]
            let is_binder_dev = if let Some(p) = super::sys_fs::lookup_fd_path(fd) {
                if p == "/dev/binder" || p == "/dev/hwbinder" || p == "/dev/vndbinder" {
                    let pid = crate::process::current_process()
                        .map(|pr| pr.pid().0 as u32)
                        .unwrap_or(1);
                    crate::devices::binder::register_binder_mmap(pid, &p, start, aligned_len);
                    true
                } else {
                    false
                }
            } else {
                false
            };
            #[cfg(not(android_compat))]
            let is_binder_dev = false;
            if !is_binder_dev {
                let saved_pos = vfs_syscalls::lseek(fd, 0, libc::SEEK_CUR);
                if vfs_syscalls::lseek(fd, offset as i64, libc::SEEK_SET) < 0 {
                    // Character devices do not support lseek; for offset == 0, expose zeroed buffer.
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
                        let dst = start + copied;
                        let write_res = if aspace.is_anonymous_vma(dst) {
                            aspace.write_anonymous_bytes(dst, &kbuf[..n_usize])
                        } else {
                            aspace.write_image(dst, &kbuf[..n_usize])
                        };
                        if write_res.is_err() {
                            log::warn!(
                                "linux_abi: mmap ENOMEM(write-image) start={:#x} copied={:#x} n={:#x}",
                                start, copied, n_usize
                            );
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
        }

        if target_flags != rw_flags {
            let end = start + aligned_len;
            let mut cur = start;
            while cur < end {
                if let Some(vma) = aspace.find_containing(cur) {
                    let chunk_end = end.min(vma.end());
                    if aspace.is_anonymous_vma(cur) {
                        aspace.protect_anonymous_pages(cur, chunk_end - cur, target_flags);
                    } else {
                        let _ = aspace.protect_image(cur, chunk_end - cur, target_flags);
                    }
                    cur = chunk_end;
                } else {
                    cur += PAGE_SIZE;
                }
            }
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
                if aspace.is_anonymous_vma(addr) {
                    aspace.protect_anonymous_pages(addr, aligned_len, target_flags);
                } else if let Err(e) = aspace.protect_image(addr, aligned_len, target_flags) {
                    log::warn!(
                        "linux_abi: mprotect failed addr={:#x} len={:#x} prot={:#x} err={:?}",
                        addr, aligned_len, prot, e
                    );
                }
                flush_tlb_and_icache((prot & PROT_EXEC) != 0);
            }
        }
        0
    }
}

pub mod sys_mremap {
    use super::*;

    const MREMAP_FIXED: usize = 0x2;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            old_addr,
            usize,
            old_size,
            usize,
            new_size,
            usize,
            flags,
            usize,
            new_addr,
            usize
        );
        if old_size == 0 || new_size == 0 {
            return LINUX_EINVAL as usize;
        }
        let old_addr = untag_user_addr(old_addr);
        let new_addr = untag_user_addr(new_addr);
        let copy_len = old_size.min(new_size);
        let Some(aligned_old) = align_up(old_size) else {
            return LINUX_ENOMEM as usize;
        };
        let Some(aligned_new) = align_up(new_size) else {
            return LINUX_ENOMEM as usize;
        };

        #[cfg(paging)]
        {
            let thread = scheduler::current_thread();
            let Some(proc) = thread.process() else {
                return LINUX_ENOMEM as usize;
            };
            let aspace = proc.address_space();

            if (flags & MREMAP_FIXED) != 0 {
                if new_addr == 0 || new_addr % PAGE_SIZE != 0 {
                    return LINUX_EINVAL as usize;
                }
                if old_addr.checked_add(copy_len).is_none()
                    || new_addr.checked_add(aligned_new).is_none()
                {
                    return LINUX_EFAULT as usize;
                }
                let mut kbuf = vec![0u8; copy_len];
                aspace.read_mapped_bytes(old_addr, &mut kbuf);

                if aspace.is_anonymous_vma(new_addr) {
                    if aspace.write_anonymous_bytes(new_addr, &kbuf).is_err() {
                        return LINUX_ENOMEM as usize;
                    }
                } else {
                    let rw_flags = MemFlags::USER | MemFlags::READ | MemFlags::WRITE;
                    if aspace.find_containing(new_addr).is_none() {
                        if aspace.load_image_range(new_addr, aligned_new, rw_flags).is_err() {
                            return LINUX_ENOMEM as usize;
                        }
                    } else {
                        let _ = aspace.protect_image(new_addr, aligned_new, rw_flags);
                    }
                    if aspace.write_image(new_addr, &kbuf).is_err() {
                        return LINUX_ENOMEM as usize;
                    }
                }
                aspace.release_image(old_addr, aligned_old);
                aspace.release_anonymous(old_addr, aligned_old);
                flush_tlb_and_icache(false);
                return new_addr;
            }

            if new_size <= old_size {
                return old_addr;
            }
            let dst = do_mmap(
                0,
                new_size,
                PROT_READ | PROT_WRITE,
                MAP_ANONYMOUS | 0x02,
                -1,
                0,
            );
            if dst < 0 {
                return dst as usize;
            }
            let dst_addr = dst as usize;
            let mut kbuf = vec![0u8; copy_len];
            aspace.read_mapped_bytes(old_addr, &mut kbuf);
            if aspace.is_anonymous_vma(dst_addr) {
                let _ = aspace.write_anonymous_bytes(dst_addr, &kbuf);
            } else {
                let _ = aspace.write_image(dst_addr, &kbuf);
            }
            aspace.release_image(old_addr, aligned_old);
            aspace.release_anonymous(old_addr, aligned_old);
            flush_tlb_and_icache(false);
            return dst_addr;
        }
        #[cfg(not(paging))]
        {
            let _ = (old_addr, new_addr, copy_len, aligned_old, aligned_new, flags);
            LINUX_ENOMEM as usize
        }
    }
}
