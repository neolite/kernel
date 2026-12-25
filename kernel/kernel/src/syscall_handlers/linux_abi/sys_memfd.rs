// Copyright (c) 2026 vivo Mobile Communication Co., Ltd.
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

//! Generic Linux `memfd_create` zero-copy shared memory backing (used by both Astra OS and Android).

use crate::syscall_handlers::Context;
use core::ffi::c_char;
use core::sync::atomic::{AtomicUsize, Ordering};

const LINUX_EINVAL: isize = -22;

pub mod sys_memfd_create {
    use super::*;

    static MEMFD_SEQ: AtomicUsize = AtomicUsize::new(1);

    #[cfg(paging)]
    static MEMFD_PAGES: crate::sync::SpinLock<
        alloc::collections::BTreeMap<alloc::string::String, alloc::vec::Vec<crate::mm::PhysicalAddress>>,
    > = crate::sync::SpinLock::new(alloc::collections::BTreeMap::new());

    static MEMFD_SIZES: crate::sync::SpinLock<
        alloc::collections::BTreeMap<alloc::string::String, u64>,
    > = crate::sync::SpinLock::new(alloc::collections::BTreeMap::new());

    pub fn set_memfd_size(path: &str, size: u64) {
        MEMFD_SIZES
            .irqsave_lock()
            .insert(alloc::string::String::from(path), size);
    }

    pub fn get_memfd_size(path: &str) -> Option<u64> {
        MEMFD_SIZES.irqsave_lock().get(path).copied()
    }

    /// Reclaim physical frames backing a deleted `/dev/.memfd_*` or `/tmp/.ashmem_*` object
    /// (safe with CoW/shared refcounts via `FirstFitFrameAllocator::free_frame`).
    #[cfg(paging)]
    pub fn release_memfd(path: &str) {
        MEMFD_SIZES.irqsave_lock().remove(path);
        let removed = MEMFD_PAGES.irqsave_lock().remove(path);
        if let Some(frames) = removed {
            let alloc = crate::mm::paging::first_fit::FirstFitFrameAllocator::instance();
            for pa in frames {
                unsafe {
                    let _ = alloc.free_frame(pa);
                }
            }
        }
    }

    /// Ensure `/dev/.memfd_*` has at least `page_offset + num_pages` shared physical frames
    /// and return the slice for `MAP_SHARED` zero-copy mapping across processes.
    #[cfg(paging)]
    pub fn get_or_alloc_pages(
        path: &str,
        page_offset: usize,
        num_pages: usize,
    ) -> Option<alloc::vec::Vec<crate::mm::PhysicalAddress>> {
        get_or_alloc_pages_backed(path, page_offset, num_pages, None)
    }

    #[cfg(paging)]
    pub fn get_or_alloc_pages_backed(
        path: &str,
        page_offset: usize,
        num_pages: usize,
        init_fd: Option<i32>,
    ) -> Option<alloc::vec::Vec<crate::mm::PhysicalAddress>> {
        let need = page_offset.checked_add(num_pages)?;
        let mut map = MEMFD_PAGES.irqsave_lock();
        let frames = map.entry(alloc::string::String::from(path)).or_default();
        let alloc = crate::mm::paging::first_fit::FirstFitFrameAllocator::instance();
        let old_len = frames.len();
        while frames.len() < need {
            let Some(pa) = alloc.alloc_frame() else {
                while frames.len() > old_len {
                    if let Some(p) = frames.pop() {
                        unsafe {
                            alloc.free_frame(p);
                        }
                    }
                }
                return None;
            };
            let kva = crate::mm::kernel_phys_to_virt(pa);
            unsafe {
                core::ptr::write_bytes(kva.into_raw() as *mut u8, 0, 4096);
            }
            frames.push(pa);
        }
        let result = frames[page_offset..need].to_vec();
        let should_init = old_len == 0 && init_fd.is_some();
        drop(map);
        if should_init {
            if let Some(fd) = init_fd {
                let _ = crate::syscall_handlers::vfs_syscalls::lseek(
                    fd,
                    (page_offset * 4096) as i64,
                    libc::SEEK_SET,
                );
                for &pa in &result {
                    let kva = crate::mm::kernel_phys_to_virt(pa);
                    let mut filled = 0usize;
                    while filled < 4096 {
                        let n = crate::syscall_handlers::vfs_syscalls::read(
                            fd,
                            unsafe { (kva.into_raw() as *mut u8).add(filled) },
                            4096 - filled,
                        );
                        if n <= 0 {
                            break;
                        }
                        filled += n as usize;
                    }
                    if filled < 4096 {
                        break;
                    }
                }
                let _ = crate::syscall_handlers::vfs_syscalls::lseek(fd, 0, libc::SEEK_SET);
            }
        }
        Some(result)
    }

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        let id = MEMFD_SEQ.fetch_add(1, Ordering::Relaxed);
        let name = alloc::format!("/tmp/.memfd_{}", id);
        let path = alloc::format!("{}\0", name);
        let fd = crate::syscall_handlers::vfs_syscalls::open(
            path.as_ptr() as *const c_char,
            libc::O_CREAT | libc::O_RDWR,
            0o666,
        );
        if fd < 0 {
            return LINUX_EINVAL as usize;
        }
        super::super::sys_fs::record_fd_path(fd, &name);
        fd as usize
    }
}
