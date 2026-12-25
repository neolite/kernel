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

use crate::{
    devices::block::init_virtio_block,
    mm::{kernel_phys_to_virt, kernel_virt_to_phys, PhysicalAddress, VirtualAddress},
};
use alloc::alloc::{alloc_zeroed, dealloc, handle_alloc_error};
use core::{alloc::Layout, mem::size_of, ptr::NonNull};
use flat_device_tree::Fdt;
use log::{debug, error, warn};
use virtio_drivers::{
    device::{blk::VirtIOBlk, gpu::VirtIOGpu, input::VirtIOInput},
    transport::{
        mmio::{MmioError, MmioTransport, VirtIOHeader},
        DeviceType, DeviceTypeError, SomeTransport, Transport,
    },
    BufferDirection, Hal, PhysAddr, PAGE_SIZE,
};
#[cfg(user_mode)]
use {crate::sync::SpinLock, spin::Once, virtio_drivers::device::rng::VirtIORng};

use crate::devices::net::virtio_net_device::register_virtio_net_device;

const VIRTIO_MMIO_COMPATIBLE: &str = "virtio,mmio";
static VIRTIO_INPUT: spin::Once<crate::sync::SpinLock<VirtIOInput<VirtioHal, SomeTransport<'static>>>> =
    spin::Once::new();
static VIRTIO_INPUT2: spin::Once<crate::sync::SpinLock<VirtIOInput<VirtioHal, SomeTransport<'static>>>> =
    spin::Once::new();

pub fn poll_virtio_input() {
    for slot in [&VIRTIO_INPUT, &VIRTIO_INPUT2] {
        if let Some(lock) = slot.get() {
            let mut inp = lock.irqsave_lock();
            while let Some(ev) = inp.pop_pending_event() {
                crate::devices::input::push_event(ev.event_type, ev.code, ev.value as i32);
            }
        }
    }
}
#[cfg(user_mode)]
static ENTROPY_SOURCE: Once<SpinLock<VirtIORng<VirtioHal, SomeTransport<'static>>>> = Once::new();

#[cfg(user_mode)]
pub(crate) fn startup_random_bytes() -> Option<[u8; 16]> {
    let mut rng = ENTROPY_SOURCE.get()?.irqsave_lock();
    let mut bytes = [0; 16];
    let mut remaining = bytes.as_mut_slice();
    while !remaining.is_empty() {
        let count = rng.request_entropy(remaining).ok()?;
        if count == 0 {
            return None;
        }
        remaining = remaining.get_mut(count..)?;
    }
    Some(bytes)
}

pub fn init_virtio(fdt: &Fdt) {
    find_virtio_mmio_devices(fdt);
}
fn find_virtio_mmio_devices(fdt: &Fdt) {
    for node in fdt.all_nodes() {
        if let Some(compatible) = node.compatible()
            && compatible.all().any(|c| c == VIRTIO_MMIO_COMPATIBLE)
        {
            debug!("Found VirtIO MMIO device {}", node.name);
            if let Some(region) = node.reg().next() {
                let region_size = region.size.unwrap_or(0);
                if region_size < size_of::<VirtIOHeader>() {
                    warn!(
                        "VirtIO MMIO device {} region smaller than VirtIO header size ({} < {})",
                        node.name,
                        region_size,
                        size_of::<VirtIOHeader>()
                    );
                } else {
                    let header = NonNull::new(
                        kernel_phys_to_virt(PhysicalAddress::new(region.starting_address as usize))
                            .into_raw() as *mut VirtIOHeader,
                    )
                    .unwrap();
                    // SAFETY: device tree is correct, VirtIO MMIO devices are mapped.
                    match unsafe { MmioTransport::new(header, region_size) } {
                        Err(MmioError::InvalidDeviceID(DeviceTypeError::InvalidDeviceType(0))) => {
                            warn!("Ignoring VirtIO device with zero device ID.");
                        }
                        Err(e) => {
                            warn!("Error creating VirtIO transport: {}", e);
                        }
                        Ok(mut transport) => {
                            debug!(
                                    "Detected virtio MMIO device with device type {:?}, vendor ID {:#x}, version {:?}, features {:#018x}",
                                    transport.device_type(),
                                    transport.vendor_id(),
                                    transport.version(),
                                    transport.read_device_features(),
                                );
                            init_virtio_device(transport.into());
                        }
                    }
                }
            } else {
                warn!("VirtIO MMIO device {} missing region", node.name);
            }
        }
    }
}

fn init_virtio_device(transport: SomeTransport<'static>) {
    match transport.device_type() {
        DeviceType::Network => {
            crate::devices::net::virtio_net_device::register_virtio_net_device(transport);
        }
        DeviceType::Block => {
            if let Err(e) = init_virtio_block(VirtIOBlk::new(transport).unwrap()) {
                error!("Failed to init virtio blk, {:?}", e);
            }
        }
        #[cfg(user_mode)]
        DeviceType::EntropySource => {
            if let Err(error) = ENTROPY_SOURCE.try_call_once(|| {
                let mut rng = VirtIORng::new(transport)?;
                rng.disable_interrupts();
                Ok::<_, virtio_drivers::Error>(SpinLock::new(rng))
            }) {
                warn!("Failed to initialize VirtIO RNG: {:?}", error);
            }
        }
        DeviceType::GPU => {
            init_virtio_gpu(transport);
        }
        DeviceType::Input => {
            if let Ok(inp) = VirtIOInput::<VirtioHal, SomeTransport<'static>>::new(transport) {
                if !VIRTIO_INPUT.is_completed() {
                    let _ = VIRTIO_INPUT.call_once(|| crate::sync::SpinLock::new(inp));
                    crate::kprintln!("[virtio-input] initialized VirtIO input device #1");
                } else if !VIRTIO_INPUT2.is_completed() {
                    let _ = VIRTIO_INPUT2.call_once(|| crate::sync::SpinLock::new(inp));
                    crate::kprintln!("[virtio-input] initialized VirtIO input device #2");
                }
            }
        }
        t => {
            debug!("Ignoring unsupported VirtIO device type {:?}", t);
        }
    }
}

struct VirtioGpuFramebuffer {
    gpu: VirtIOGpu<VirtioHal, SomeTransport<'static>>,
    fb_ptr: *mut u8,
    fb_len: usize,
    width: u32,
    height: u32,
}

unsafe impl Send for VirtioGpuFramebuffer {}
unsafe impl Sync for VirtioGpuFramebuffer {}

impl crate::devices::framebuffer::FramebufferOps for VirtioGpuFramebuffer {
    fn fixed_info(
        &self,
    ) -> Result<crate::devices::framebuffer::FramebufferFixedInfo, embedded_io::ErrorKind> {
        let mut info = crate::devices::framebuffer::FramebufferFixedInfo::default();
        let name = b"virtio-gpu\0";
        for (dst, &src) in info.id.iter_mut().zip(name.iter()) {
            *dst = src as libc::c_char;
        }
        info.smem_len = self.fb_len as u32;
        info.line_length = self.width * 4;
        info.visual = 2; // FB_VISUAL_TRUECOLOR
        Ok(info)
    }

    fn variable_info(
        &self,
    ) -> Result<crate::devices::framebuffer::FramebufferVariableInfo, embedded_io::ErrorKind> {
        use crate::devices::framebuffer::{FramebufferBitfield, FramebufferVariableInfo};
        Ok(FramebufferVariableInfo {
            xres: self.width,
            yres: self.height,
            xres_virtual: self.width,
            yres_virtual: self.height,
            bits_per_pixel: 32,
            blue: FramebufferBitfield {
                offset: 0,
                length: 8,
                msb_right: 0,
            },
            green: FramebufferBitfield {
                offset: 8,
                length: 8,
                msb_right: 0,
            },
            red: FramebufferBitfield {
                offset: 16,
                length: 8,
                msb_right: 0,
            },
            transp: FramebufferBitfield {
                offset: 24,
                length: 8,
                msb_right: 0,
            },
            ..Default::default()
        })
    }

    fn set_variable_info(
        &mut self,
        _variable_info: &crate::devices::framebuffer::FramebufferVariableInfo,
    ) -> Result<crate::devices::framebuffer::FramebufferVariableInfo, embedded_io::ErrorKind> {
        self.variable_info()
    }

    fn read_bytes(
        &mut self,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, embedded_io::ErrorKind> {
        let off = offset as usize;
        if off >= self.fb_len {
            return Ok(0);
        }
        let n = buf.len().min(self.fb_len - off);
        unsafe {
            core::ptr::copy_nonoverlapping(self.fb_ptr.add(off), buf.as_mut_ptr(), n);
        }
        Ok(n)
    }

    fn write_bytes(&mut self, offset: u64, buf: &[u8]) -> Result<usize, embedded_io::ErrorKind> {
        let off = offset as usize;
        if off >= self.fb_len {
            return Ok(0);
        }
        let n = buf.len().min(self.fb_len - off);
        unsafe {
            core::ptr::copy_nonoverlapping(buf.as_ptr(), self.fb_ptr.add(off), n);
        }
        let _ = self.gpu.flush();
        Ok(n)
    }

    fn byte_len(&self) -> Result<u64, embedded_io::ErrorKind> {
        Ok(self.fb_len as u64)
    }
}

fn init_virtio_gpu(transport: SomeTransport<'static>) {
    let mut gpu = match VirtIOGpu::<VirtioHal, SomeTransport<'static>>::new(transport) {
        Ok(g) => g,
        Err(e) => {
            warn!("virtio-gpu: failed to create device: {:?}", e);
            return;
        }
    };
    let (width, height) = match gpu.resolution() {
        Ok(res) => res,
        Err(e) => {
            warn!("virtio-gpu: failed to query resolution: {:?}", e);
            return;
        }
    };
    let (fb_ptr, fb_len) = match gpu.setup_framebuffer() {
        Ok(fb) => {
            draw_boot_splash(fb, width as usize, height as usize);
            (fb.as_mut_ptr(), fb.len())
        }
        Err(e) => {
            warn!("virtio-gpu: failed to setup framebuffer: {:?}", e);
            return;
        }
    };
    let _ = gpu.flush();
    let ops = alloc::sync::Arc::new(blueos_infra::tinyrwlock::RwLock::new(
        VirtioGpuFramebuffer {
            gpu,
            fb_ptr,
            fb_len,
            width,
            height,
        },
    ));
    match crate::devices::framebuffer::FramebufferDevice::register(0, ops) {
        Ok(()) => {
            crate::kprintln!(
                "[virtio-gpu] initialized {}x{} framebuffer ({} bytes) at /dev/fb0",
                width,
                height,
                fb_len
            );
            crate::devices::input::EvdevDevice::register_default(width as i32, height as i32);
        }
        Err(e) => crate::kprintln!("[virtio-gpu] failed to register /dev/fb0: {:?}", e),
    }
}

fn glyph_5x7(ch: u8) -> [u8; 7] {
    match ch {
        b'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        b'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        b'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        b'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        b'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        b'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        b'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        b'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        b'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        b'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        b'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        b'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        b'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        b'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        b'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        b'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        b'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        b'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        b'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        b'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        b'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        b'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        b'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        b'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        b'0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        b'1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        b'2' => [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
        b'3' => [0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E],
        b'4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        b'5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        b'6' => [0x0E, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x0E],
        b'8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        b'+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        b'-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        b'/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        b':' => [0x00, 0x04, 0x00, 0x00, 0x00, 0x04, 0x00],
        _ => [0x00; 7],
    }
}

fn put_rect(fb: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, bgra: [u8; 4]) {
    let x1 = (x0 + rw).min(w);
    let y1 = (y0 + rh).min(h);
    for y in y0..y1 {
        for x in x0..x1 {
            let idx = (y * w + x) * 4;
            if idx + 4 <= fb.len() {
                fb[idx..idx + 4].copy_from_slice(&bgra);
            }
        }
    }
}

fn draw_text(fb: &mut [u8], w: usize, h: usize, mut x: usize, y: usize, scale: usize, text: &str, bgra: [u8; 4]) {
    for b in text.bytes() {
        let g = glyph_5x7(b);
        for (row, &bits) in g.iter().enumerate() {
            for col in 0..5 {
                if (bits & (1 << (4 - col))) != 0 {
                    put_rect(fb, w, h, x + col * scale, y + row * scale, scale, scale, bgra);
                }
            }
        }
        x += 6 * scale;
    }
}

fn draw_boot_splash(fb: &mut [u8], w: usize, h: usize) {
    // Deep navy-to-slate vertical gradient (BGRA)
    for y in 0..h {
        let r = (10 + (y * 12) / h.max(1)) as u8;
        let g = (18 + (y * 22) / h.max(1)) as u8;
        let b = (34 + (y * 36) / h.max(1)) as u8;
        let px = [b, g, r, 0xFF];
        for x in 0..w {
            let idx = (y * w + x) * 4;
            if idx + 4 <= fb.len() {
                fb[idx..idx + 4].copy_from_slice(&px);
            }
        }
    }
    // Card frame & Android green + BlueOS cyan accents
    put_rect(fb, w, h, 80, 140, w.saturating_sub(160), 6, [0x84, 0xDC, 0x3D, 0xFF]);
    put_rect(fb, w, h, 80, 152, w.saturating_sub(160), 3, [0xF8, 0xBD, 0x38, 0xFF]);
    put_rect(fb, w, h, 80, 620, w.saturating_sub(160), 4, [0xF8, 0xBD, 0x38, 0xFF]);

    let white = [0xFF, 0xFF, 0xFF, 0xFF];
    let green = [0x84, 0xDC, 0x3D, 0xFF];
    let cyan = [0xF8, 0xBD, 0x38, 0xFF];
    let muted = [0xCC, 0xC0, 0xB0, 0xFF];

    draw_text(fb, w, h, 100, 210, 5, "BLUEOS KERNEL + ANDROID 13", white);
    draw_text(fb, w, h, 100, 285, 3, "AARCH64 RUST KERNEL / LINUX ABI", cyan);
    draw_text(fb, w, h, 100, 365, 3, "PHASE 1: BUSYBOX INIT + FORK/EXECVE", green);
    draw_text(fb, w, h, 100, 415, 3, "PHASE 2: BIONIC LINKER64 + TOYBOX", green);
    draw_text(fb, w, h, 100, 465, 3, "PHASE 3: /DEV/BINDER + SERVICEMANAGER", green);
    draw_text(fb, w, h, 100, 515, 3, "PHASE 4: VIRTIO-GPU 1280X800 /DEV/FB0", green);
    draw_text(fb, w, h, 100, 650, 2, "QEMU VIRT64 AARCH64 8-CORE SMP 512M", muted);
}

#[derive(Debug)]
pub struct VirtioHal;

// SAFETY: VirtIO MMIO devices are mapped.
unsafe impl Hal for VirtioHal {
    fn dma_alloc(pages: usize, _direction: BufferDirection) -> (PhysAddr, NonNull<u8>) {
        debug_assert!(pages > 0);
        let layout = Layout::from_size_align(pages * PAGE_SIZE, PAGE_SIZE).unwrap();
        #[cfg(paging)]
        {
            let physical = crate::mm::paging::first_fit::FirstFitFrameAllocator::instance()
                .alloc_frames(pages)
                .unwrap_or_else(|| handle_alloc_error(layout));
            let ptr = kernel_phys_to_virt(physical).into_raw() as *mut u8;
            // SAFETY: `physical` is a run of `pages` frames exclusively allocated
            // by the frame allocator above, so nothing else references the range;
            // `kernel_phys_to_virt` yields the direct-map VA for it, and
            // `layout.size() == pages * PAGE_SIZE` bytes stay within the run. The
            // zeroes initialize the buffer before it is handed to the driver.
            unsafe {
                ptr.write_bytes(0, layout.size());
            }
            (physical.into_raw(), NonNull::new(ptr).unwrap())
        }
        #[cfg(not(paging))]
        {
            let vaddr = unsafe { alloc_zeroed(layout) };
            if vaddr.is_null() {
                handle_alloc_error(layout);
            }
            let paddr = kernel_virt_to_phys(VirtualAddress::new(vaddr as usize)).into_raw();
            (paddr, NonNull::new(vaddr).unwrap())
        }
    }

    unsafe fn dma_dealloc(paddr: PhysAddr, vaddr: NonNull<u8>, pages: usize) -> i32 {
        #[cfg(paging)]
        unsafe {
            crate::mm::paging::first_fit::FirstFitFrameAllocator::instance()
                .free_frames(PhysicalAddress::new(paddr), pages)
                .expect("release DMA pages");
        }
        #[cfg(not(paging))]
        unsafe {
            dealloc(
                vaddr.as_ptr(),
                Layout::from_size_align(pages * PAGE_SIZE, PAGE_SIZE).unwrap(),
            );
        }
        0
    }

    unsafe fn mmio_phys_to_virt(paddr: PhysAddr, _size: usize) -> NonNull<u8> {
        NonNull::new(kernel_phys_to_virt(PhysicalAddress::new(paddr)).into_raw() as *mut u8)
            .unwrap()
    }

    unsafe fn share(buffer: NonNull<[u8]>, direction: BufferDirection) -> PhysAddr {
        #[cfg(paging)]
        {
            let len = buffer.len();
            if len == 0 {
                return 0;
            }
            let (physical, bounce) = unsafe { Self::dma_alloc(len.div_ceil(PAGE_SIZE), direction) };
            if direction != BufferDirection::DeviceToDriver {
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        buffer.as_ptr() as *const u8,
                        bounce.as_ptr(),
                        len,
                    );
                }
            }
            physical
        }
        #[cfg(not(paging))]
        kernel_virt_to_phys(VirtualAddress::new(buffer.as_ptr() as *mut u8 as usize)).into_raw()
    }

    unsafe fn unshare(paddr: PhysAddr, buffer: NonNull<[u8]>, direction: BufferDirection) {
        #[cfg(paging)]
        {
            let len = buffer.len();
            if len == 0 {
                return;
            }
            let bounce = NonNull::new(
                kernel_phys_to_virt(PhysicalAddress::new(paddr)).into_raw() as *mut u8
            )
            .unwrap();
            if direction != BufferDirection::DriverToDevice {
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        bounce.as_ptr(),
                        buffer.as_ptr() as *mut u8,
                        len,
                    );
                }
            }
            unsafe {
                Self::dma_dealloc(paddr, bounce, len.div_ceil(PAGE_SIZE));
            }
        }
    }
}

#[cfg(all(test, paging))]
mod tests {
    use super::*;
    use blueos_test_macro::test;

    #[test]
    fn dma_allocations_keep_contiguous_physical_backing() {
        let (physical, virtual_start) = VirtioHal::dma_alloc(3, BufferDirection::Both);
        for offset in (0..3 * PAGE_SIZE).step_by(PAGE_SIZE) {
            assert_eq!(
                kernel_virt_to_phys(VirtualAddress::new(
                    virtual_start.as_ptr() as usize + offset
                ))
                .into_raw(),
                physical + offset
            );
        }
        let bytes = unsafe { core::slice::from_raw_parts(virtual_start.as_ptr(), 3 * PAGE_SIZE) };
        assert!(bytes.iter().all(|b| *b == 0));
        unsafe { VirtioHal::dma_dealloc(physical, virtual_start, 3) };
    }

    #[test]
    fn dma_sharing_copies_only_in_the_requested_direction() {
        for direction in [
            BufferDirection::DriverToDevice,
            BufferDirection::DeviceToDriver,
            BufferDirection::Both,
        ] {
            let mut original = alloc::vec![0x2au8;PAGE_SIZE+17];
            let buffer = NonNull::from(original.as_mut_slice());
            let physical = unsafe { VirtioHal::share(buffer, direction) };
            let bounce = kernel_phys_to_virt(PhysicalAddress::new(physical)).into_raw() as *mut u8;
            let bytes = unsafe { core::slice::from_raw_parts_mut(bounce, original.len()) };
            let input = if direction == BufferDirection::DeviceToDriver {
                0
            } else {
                0x2a
            };
            assert!(bytes.iter().all(|b| *b == input));
            bytes.fill(0x73);
            unsafe { VirtioHal::unshare(physical, buffer, direction) };
            let output = if direction == BufferDirection::DriverToDevice {
                0x2a
            } else {
                0x73
            };
            assert!(original.iter().all(|b| *b == output));
        }
    }
}
