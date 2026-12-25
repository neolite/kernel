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

//! Demand-zero user data pages.

use super::{AddressSpace, AddressSpaceState, PageEntry, Vma};
use crate::{
    arch::mmu::flush_tlb_all_inner_shareable,
    error,
    mm::{
        page_fault::{FaultAccess, PageFaultInfo, PageFaultKind, UserFaultError},
        paging::{mapper::FrameInit, FrameAllocator, PageFormat},
        CachePolicy, MemAttribute, MemFlags, MemType, VirtualAddress, MAX_USERSPACE_VADDR,
    },
};

impl AddressSpace {
    /// Reserve page-aligned private user data. Backing is allocated on first access
    /// and remains owned by the address space until destruction.
    pub fn reserve_anonymous(
        &self,
        start: usize,
        end: usize,
        flags: MemFlags,
    ) -> Result<Vma, error::Error> {
        let read = MemFlags::USER | MemFlags::READ;
        if !start.is_multiple_of(PageEntry::PAGE_SIZE)
            || !end.is_multiple_of(PageEntry::PAGE_SIZE)
            || !(flags == read || flags == (read | MemFlags::WRITE))
        {
            return Err(error::code::EINVAL);
        }
        let mut vma = Vma::new(start, end, flags)?;
        vma.anonymous = true;
        self.insert(vma)?;
        Ok(vma)
    }

    /// Atomically find a free virtual range and reserve it as a demand-zero anonymous VMA.
    /// Eliminates concurrent multi-thread `mmap()` races between `find_free_range` and `insert`.
    pub fn find_and_reserve_anonymous(
        &self,
        len: usize,
        align: usize,
        flags: MemFlags,
    ) -> Result<usize, error::Error> {
        let read = MemFlags::USER | MemFlags::READ;
        if !(flags == read || flags == (read | MemFlags::WRITE)) {
            return Err(error::code::EINVAL);
        }
        let mut state = self.state.irqsave_lock();
        let Some(start) = state.find_free_range(self.mmap_min, self.user_end(), len, align) else {
            return Err(error::code::ENOMEM);
        };
        let end = start.checked_add(len).ok_or(error::code::ENOMEM)?;
        let mut vma = Vma::new(start, end, flags)?;
        vma.anonymous = true;
        state.vmas.insert(start, vma);
        Ok(start)
    }

    pub fn is_anonymous_vma(&self, addr: usize) -> bool {
        let state = self.state.irqsave_lock();
        state
            .vmas
            .range(..=addr)
            .next_back()
            .is_some_and(|(_, vma)| vma.contains(addr) && vma.anonymous)
    }

    pub fn zero_anonymous_range(&self, start: usize, len: usize) {
        let end = start.saturating_add(len);
        let state = self.state.irqsave_lock();
        for &page_va in &state.anonymous_pages {
            if page_va >= start && page_va < end {
                if let Some(pa) = state.mapper.translate(page_va) {
                    let kva = crate::mm::kernel_phys_to_virt(pa);
                    unsafe {
                        core::ptr::write_bytes(kva.into_raw() as *mut u8, 0, PageEntry::PAGE_SIZE);
                    }
                }
            }
        }
    }

    pub fn release_anonymous(&self, start: usize, len: usize) {
        let end = start.saturating_add(len);
        let mut state = self.state.irqsave_lock();
        if !state
            .vmas
            .get(&start)
            .is_some_and(|vma| vma.anonymous && vma.len() == len)
        {
            return;
        }
        let mut i = 0;
        while i < state.anonymous_pages.len() {
            let page_va = state.anonymous_pages[i];
            if page_va >= start && page_va < end {
                unsafe {
                    state.mapper.release_owned_range(
                        VirtualAddress::new(page_va),
                        PageEntry::PAGE_SIZE,
                        flush_tlb_all_inner_shareable,
                    );
                }
                state.anonymous_pages.swap_remove(i);
            } else {
                i += 1;
            }
        }
        state.vmas.remove(&start);
    }

    /// Read `len` bytes from any currently mapped user virtual range into `out`
    /// via the kernel direct map (safe even if pages are RO). Unmapped pages read as 0.
    pub fn read_mapped_bytes(&self, start: usize, out: &mut [u8]) {
        let state = self.state.irqsave_lock();
        let mut copied = 0;
        while copied < out.len() {
            let va = start + copied;
            let page_off = va % PageEntry::PAGE_SIZE;
            let chunk = (PageEntry::PAGE_SIZE - page_off).min(out.len() - copied);
            if let Some(pa) = state.mapper.translate(va) {
                let src = crate::mm::kernel_phys_to_virt(pa).into_raw() as *const u8;
                unsafe {
                    core::ptr::copy_nonoverlapping(src, out.as_mut_ptr().add(copied), chunk);
                }
            } else {
                out[copied..copied + chunk].fill(0);
            }
            copied += chunk;
        }
    }

    /// Write `bytes` into an anonymous VMA range, demand-allocating any unfaulted pages.
    pub fn write_anonymous_bytes(&self, start: usize, bytes: &[u8]) -> Result<(), error::Error> {
        let mut state = self.state.irqsave_lock();
        let page = PageEntry::PAGE_SIZE;
        let mut written = 0;
        while written < bytes.len() {
            let va = start + written;
            let base = va & !(page - 1);
            let page_off = va - base;
            let chunk = (page - page_off).min(bytes.len() - written);
            let vma = state
                .vmas
                .range(..=va)
                .next_back()
                .map(|(_, vma)| *vma)
                .filter(|vma| vma.contains(va) && vma.anonymous)
                .ok_or(error::code::EINVAL)?;
            if state.mapper.translate(base).is_none() {
                state
                    .anonymous_pages
                    .try_reserve(1)
                    .map_err(|_| error::code::ENOMEM)?;
                unsafe {
                    state.mapper.map_owned_range(
                        VirtualAddress::new(base),
                        page,
                        attributes(vma.flags()),
                        FrameInit::Zeroed,
                        flush_tlb_all_inner_shareable,
                    )
                }
                .map_err(|_| error::code::ENOMEM)?;
                state.anonymous_pages.push(base);
            }
            let pa = state.mapper.translate(va).ok_or(error::code::EINVAL)?;
            let dst = crate::mm::kernel_phys_to_virt(pa).into_raw() as *mut u8;
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr().add(written), dst, chunk);
            }
            written += chunk;
        }
        Ok(())
    }

    pub fn protect_anonymous_pages(&self, start: usize, len: usize, flags: MemFlags) {
        let mut state = self.state.irqsave_lock();
        let page = PageEntry::PAGE_SIZE;
        let end = start.saturating_add(len);
        let mut va = start & !(page - 1);
        while va < end {
            if let Some(pa) = state.mapper.translate(va) {
                // Keep CoW-shared pages read-only in the PTE so the next write triggers CoW.
                let mut pte_flags = flags;
                if pte_flags.contains(MemFlags::WRITE)
                    && crate::mm::paging::first_fit::cow_is_shared(pa)
                {
                    pte_flags.remove(MemFlags::WRITE);
                }
                let _ = unsafe {
                    state.mapper.reprotect_range(
                        VirtualAddress::new(va),
                        page,
                        attributes(pte_flags),
                        flush_tlb_all_inner_shareable,
                    )
                };
            }
            va = va.saturating_add(page);
        }
    }

    pub(crate) fn resolve_page_fault(&self, fault: &PageFaultInfo) -> Result<(), UserFaultError> {
        self.state.irqsave_lock().resolve_page_fault(fault)
    }
}

fn attributes(flags: MemFlags) -> MemAttribute {
    MemAttribute {
        flags,
        memory_type: MemType::Normal(CachePolicy::WriteBack),
    }
}

impl<F: FrameAllocator> AddressSpaceState<F> {
    fn resolve_page_fault(&mut self, fault: &PageFaultInfo) -> Result<(), UserFaultError> {
        let raw_addr = fault
            .fault_address
            .ok_or(UserFaultError::Unsupported)?
            .into_raw();
        let addr = if (raw_addr & (1usize << 55)) == 0 {
            raw_addr & 0x00ff_ffff_ffff_ffff
        } else {
            raw_addr
        };
        if addr > MAX_USERSPACE_VADDR || fault.kind == Some(PageFaultKind::AddressSize) {
            return Err(UserFaultError::Unmapped);
        }
        let vma = self
            .vmas
            .range(..=addr)
            .next_back()
            .map(|(_, vma)| *vma)
            .filter(|vma| vma.contains(addr))
            .ok_or(UserFaultError::Unmapped)?;
        let access = match fault.access {
            FaultAccess::Read => MemFlags::READ,
            FaultAccess::Write => MemFlags::WRITE,
            FaultAccess::Execute => MemFlags::EXECUTE,
            FaultAccess::CacheMaintenanceOrAddressTranslation => {
                return Err(UserFaultError::Unsupported)
            }
        };
        // Copy-on-Write write fault: VMA allows WRITE, but PTE was marked read-only at fork().
        if fault.kind == Some(PageFaultKind::Permission)
            && fault.access == FaultAccess::Write
            && vma.flags().contains(MemFlags::USER | MemFlags::WRITE)
            && !vma.shared
        {
            let page = PageEntry::PAGE_SIZE;
            let base = addr & !(page - 1);
            if let Some(old_pa) = self.mapper.translate(base) {
                let write_flags = self
                    .mapper
                    .leaf_mem_flags(base)
                    .unwrap_or(vma.flags())
                    | MemFlags::WRITE;
                if !crate::mm::paging::first_fit::cow_is_shared(old_pa) {
                    // Sole owner: upgrade PTE back to writable without copying.
                    unsafe {
                        self.mapper.reprotect_range(
                            VirtualAddress::new(base),
                            page,
                            attributes(write_flags),
                            flush_tlb_all_inner_shareable,
                        )
                    }
                    .map_err(|_| UserFaultError::AccessDenied)?;
                    return Ok(());
                }
                let new_pa = crate::mm::paging::first_fit::FirstFitFrameAllocator::instance()
                    .alloc_frame()
                    .ok_or(UserFaultError::OutOfMemory)?;
                unsafe {
                    let src = crate::mm::kernel_phys_to_virt(old_pa).into_raw() as *const u8;
                    let dst = crate::mm::kernel_phys_to_virt(new_pa).into_raw() as *mut u8;
                    core::ptr::copy_nonoverlapping(src, dst, page);
                    self.mapper.unmap_shared_range(
                        VirtualAddress::new(base),
                        page,
                        flush_tlb_all_inner_shareable,
                    );
                    if self
                        .mapper
                        .map_range(
                            VirtualAddress::new(base),
                            new_pa,
                            page,
                            attributes(write_flags),
                        )
                        .is_err()
                    {
                        let _ = crate::mm::paging::first_fit::FirstFitFrameAllocator::instance()
                            .free_frame(new_pa);
                        return Err(UserFaultError::OutOfMemory);
                    }
                    flush_tlb_all_inner_shareable();
                    // Decrement CoW refcount (frees old_pa only if last owner).
                    let _ = crate::mm::paging::first_fit::FirstFitFrameAllocator::instance()
                        .free_frame(old_pa);
                }
                return Ok(());
            }
        }
        if fault.kind == Some(PageFaultKind::Permission)
            || !vma.flags().contains(MemFlags::USER | access)
        {
            return Err(UserFaultError::AccessDenied);
        }
        if fault.kind != Some(PageFaultKind::Translation) {
            return Err(UserFaultError::Unsupported);
        }
        let page = PageEntry::PAGE_SIZE;
        let base = addr & !(page - 1);
        let is_stack = self
            .user_stack
            .is_some_and(|layout| layout.bottom() <= addr && addr < layout.top());
        if is_stack {
            if self.mapper.translate(base).is_some() {
                return Ok(());
            }
            self.stack_pages
                .try_reserve(1)
                .map_err(|_| UserFaultError::OutOfMemory)?;
            unsafe {
                self.mapper.map_owned_range(
                    VirtualAddress::new(base),
                    page,
                    attributes(vma.flags()),
                    FrameInit::Zeroed,
                    flush_tlb_all_inner_shareable,
                )
            }
            .map_err(|_| UserFaultError::OutOfMemory)?;
            self.stack_pages.push(base);
            return Ok(());
        }
        if !vma.anonymous {
            return Err(UserFaultError::Unsupported);
        }
        // Another CPU may have published this page while we waited for the lock.
        // Anonymous data pages retain the VMA's permissions for their lifetime.
        if self.mapper.translate(base).is_some() {
            return Ok(());
        }
        self.anonymous_pages
            .try_reserve(1)
            .map_err(|_| UserFaultError::OutOfMemory)?;
        // The VMA owns the whole page. Initialization precedes publication of
        // the leaf, and synchronization covers walkers on every active CPU.
        unsafe {
            self.mapper.map_owned_range(
                VirtualAddress::new(base),
                page,
                attributes(vma.flags()),
                FrameInit::Zeroed,
                flush_tlb_all_inner_shareable,
            )
        }
        .map_err(|_| UserFaultError::OutOfMemory)?;
        self.anonymous_pages.push(base);
        Ok(())
    }

    pub(super) fn copy_anonymous_pages(
        &mut self,
        parent: &mut Self,
        vma: Vma,
    ) -> Result<(), error::Error> {
        let mut cow_shared: usize = 0;

        let addrs: alloc::vec::Vec<usize> = parent
            .anonymous_pages
            .iter()
            .copied()
            .filter(|&addr| vma.contains(addr))
            .collect();

        for addr in addrs {
            if self.mapper.translate(addr).is_some() {
                continue;
            }
            let Some(pa) = parent.mapper.translate(addr) else {
                continue;
            };
            // Preserve actual per-page PTE permissions (e.g. mprotect RW -> RX code segments).
            let page_flags = parent.mapper.leaf_mem_flags(addr).unwrap_or(vma.flags());
            let page_was_writable = page_flags.contains(MemFlags::WRITE);
            let mut page_ro_flags = page_flags;
            page_ro_flags.remove(MemFlags::WRITE);
            let page_ro_attr = attributes(page_ro_flags);

            self.anonymous_pages
                .try_reserve(1)
                .map_err(|_| error::code::ENOMEM)?;
            if page_was_writable {
                unsafe {
                    parent.mapper.reprotect_range(
                        VirtualAddress::new(addr),
                        PageEntry::PAGE_SIZE,
                        page_ro_attr,
                        flush_tlb_all_inner_shareable,
                    )
                }
                .map_err(|_| error::code::ENOMEM)?;
            }
            self.mapper
                .map_range(
                    VirtualAddress::new(addr),
                    pa,
                    PageEntry::PAGE_SIZE,
                    page_ro_attr,
                )
                .map_err(|_| error::code::ENOMEM)?;
            crate::mm::paging::first_fit::cow_inc(pa);
            self.anonymous_pages.push(addr);
            cow_shared += 1;
        }
        if cow_shared >= 16 {
            log::info!(
                "[CoW] fork shared {} anonymous pages ({} KiB) zero-copy",
                cow_shared,
                cow_shared * 4
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use blueos_test_macro::test;

    fn translation(addr: usize, access: FaultAccess) -> PageFaultInfo {
        PageFaultInfo {
            fault_address: Some(VirtualAddress::new(addr)),
            kind: Some(PageFaultKind::Translation),
            access,
            level: None,
        }
    }

    #[test]
    fn anonymous_faults_respect_reservations_and_fork_sparse_pages() {
        let p = PageEntry::PAGE_SIZE;
        let parent = AddressSpace::new().unwrap();
        let read = MemFlags::READ | MemFlags::USER;
        let rw = read | MemFlags::WRITE;
        let end = parent.user_end();
        let start = end - 2 * p;
        assert!(parent.reserve_anonymous(start + 1, end, rw).is_err());
        assert!(parent
            .reserve_anonymous(start, end, rw | MemFlags::GLOBAL)
            .is_err());
        parent.reserve_anonymous(start, end, rw).unwrap();
        parent.reserve_anonymous(p, 2 * p, read).unwrap();
        parent.reserve(2 * p, 3 * p, rw).unwrap();
        for (addr, access, reason) in [
            (end, FaultAccess::Read, UserFaultError::Unmapped),
            (p, FaultAccess::Write, UserFaultError::AccessDenied),
            (start, FaultAccess::Execute, UserFaultError::AccessDenied),
            (2 * p, FaultAccess::Read, UserFaultError::Unsupported),
        ] {
            assert_eq!(
                parent.resolve_page_fault(&translation(addr, access)),
                Err(reason)
            );
        }

        let last = translation(end - 1, FaultAccess::Write);
        parent.resolve_page_fault(&last).unwrap();
        assert!(parent
            .protect_image(start, 2 * p, MemFlags::empty())
            .is_err());
        parent.release_image(start, 2 * p);
        parent.write_image(end - 1, &[0xa5]).unwrap();
        parent.resolve_page_fault(&last).unwrap();
        assert_eq!(parent.state.irqsave_lock().anonymous_pages.len(), 1);

        // The ordinary reservation carries no backing and is not part of this fork.
        parent.remove(2 * p).unwrap();
        let child = AddressSpace::new().unwrap();
        child.duplicate_from(&parent).unwrap();
        let mut byte = [0];
        child.read_image(end - 1, &mut byte).unwrap();
        assert_eq!(byte, [0xa5]);
        child.write_image(end - 1, &[1]).unwrap();
        parent.read_image(end - 1, &mut byte).unwrap();
        assert_eq!(byte, [0xa5]);
        assert_eq!(child.state.irqsave_lock().anonymous_pages.len(), 1);
        child
            .resolve_page_fault(&translation(start, FaultAccess::Read))
            .unwrap();
        child.read_image(start, &mut byte).unwrap();
        assert_eq!(byte, [0]);
    }

    #[test]
    fn concurrent_anonymous_faults_share_one_frame() {
        use crate::sync::ConstBarrier;
        use alloc::sync::Arc;
        let space = Arc::new(AddressSpace::new().unwrap());
        let base = PageEntry::PAGE_SIZE;
        space
            .reserve_anonymous(base, 2 * base, MemFlags::USER | MemFlags::READ)
            .unwrap();
        let start = Arc::new(ConstBarrier::<3>::new());
        let done = Arc::new(ConstBarrier::<3>::new());
        for _ in 0..2 {
            let (space, start, done) = (space.clone(), start.clone(), done.clone());
            crate::thread::spawn(move || {
                start.wait();
                space
                    .resolve_page_fault(&translation(base, FaultAccess::Read))
                    .unwrap();
                done.wait();
            })
            .unwrap();
        }
        start.wait();
        done.wait();
        let state = space.state.irqsave_lock();
        assert_eq!(state.anonymous_pages.as_slice(), &[base]);
        assert!(state.mapper.translate(base).is_some());
    }

    #[test]
    fn anonymous_fault_oom_returns_allocated_tables() {
        use crate::mm::paging::first_fit::{tests::Fixture, FrameState};
        let fixture = Fixture::new([FrameState::Free; 2]);
        let allocator = fixture.frame_allocator();
        let mut state = AddressSpaceState::new(allocator).unwrap();
        let p = PageEntry::PAGE_SIZE;
        let mut vma = Vma::new(p, 2 * p, MemFlags::USER | MemFlags::READ).unwrap();
        vma.anonymous = true;
        state.vmas.insert(p, vma);
        let free = allocator.frame_stats().unwrap().free;
        assert_eq!(
            state.resolve_page_fault(&translation(p, FaultAccess::Read)),
            Err(UserFaultError::OutOfMemory)
        );
        assert!(state.anonymous_pages.is_empty());
        assert!(state.mapper.translate(p).is_none());
        assert_eq!(allocator.frame_stats().unwrap().free, free);
    }
}
