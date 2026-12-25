// /dev/fb0 FramebufferOps driver for Xiaomi Mi Note 3 (SDM660, Sharp TD4322 1080x1920 32bpp XRGB8888)
// Backed by LK cont_splash_mem (0x9d40_0000) + MDSS MDP_CTL0_FLUSH/START.

use super::config::{FB_HEIGHT, FB_VIRT_ADDR, FB_WIDTH, MDP_CTL0_FLUSH_VIRT, MDP_CTL0_START_VIRT};
use crate::devices::framebuffer::{
    FramebufferBitfield, FramebufferDevice, FramebufferFixedInfo, FramebufferOps,
    FramebufferVariableInfo,
};
use alloc::sync::Arc;
use blueos_infra::tinyrwlock::RwLock;
use core::ptr::{read_volatile, write_volatile};
use embedded_io::ErrorKind;

const FB_BPP: usize = 4;
const FB_BYTE_LEN: usize = FB_WIDTH * FB_HEIGHT * FB_BPP;
pub const FB_BUF_STRIDE: usize = 8 * 1024 * 1024; // 8 MiB per buffer (2 buffers = 16 MiB @ 0x9d40_0000..0x9e40_0000)
const FB_DOUBLE_LEN: usize = 2 * FB_BUF_STRIDE;

static MDP_COMMIT_COUNT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static FB_MMAPPED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static ACTIVE_BUF_OFFSET: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

pub fn active_fb_virt() -> usize {
    FB_VIRT_ADDR + ACTIVE_BUF_OFFSET.load(core::sync::atomic::Ordering::Acquire)
}
static SSPP_SRC0_VIRTS: [core::sync::atomic::AtomicUsize; 4] = [
    core::sync::atomic::AtomicUsize::new(0),
    core::sync::atomic::AtomicUsize::new(0),
    core::sync::atomic::AtomicUsize::new(0),
    core::sync::atomic::AtomicUsize::new(0),
];
static SSPP_SRC0_COUNT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

pub fn phys_info() -> (usize, usize) {
    (super::config::FB_PHYS_ADDR, FB_DOUBLE_LEN)
}

pub fn mark_mmapped() {
    super::fb_console::freeze_console();
    FB_MMAPPED.store(true, core::sync::atomic::Ordering::Release);
}

fn discover_sspp_src0() {
    use crate::mm::{kernel_phys_to_virt, PhysicalAddress};
    // Probe ONLY the exact 3 valid SDM660 MDSS SSPP_SRC0_ADDR registers (VIG0, RGB0, DMA0)
    // — never linearly scan MDSS MMIO holes (unimplemented offsets fault the AHB bus!).
    const CANDIDATES: [usize; 3] = [
        0x0c90_5014, // VIG0_SRC0_ADDR
        0x0c91_5014, // RGB0_SRC0_ADDR
        0x0c92_5014, // DMA0_SRC0_ADDR
    ];
    let target = super::config::FB_PHYS_ADDR as u32;
    let mut found = 0usize;
    for &phys in &CANDIDATES {
        let va = kernel_phys_to_virt(PhysicalAddress::new(phys)).into_raw();
        let val = unsafe { read_volatile(va as *const u32) };
        if val == target {
            SSPP_SRC0_VIRTS[found].store(va, core::sync::atomic::Ordering::Release);
            found += 1;
            crate::kearly_println!("[FB0] FOUND MDP SSPP_SRC0_ADDR @ {:#010x} (val={:#x})", phys, val);
        }
    }
    SSPP_SRC0_COUNT.store(found, core::sync::atomic::Ordering::Release);
    if found == 0 {
        crate::kearly_println!("[FB0] INFO: none of VIG0/RGB0/DMA0 matched {:#x}; staying single-buffered", target);
    }
}

pub fn commit_page(buf_idx: usize, off: usize, len: usize) {
    let n_pipes = SSPP_SRC0_COUNT.load(core::sync::atomic::Ordering::Acquire);
    let active_buf = if n_pipes > 0 { buf_idx & 1 } else { 0 };
    let buf_off = active_buf * FB_BUF_STRIDE;
    let clamped_off = off.min(FB_BYTE_LEN);
    let clamped_len = len.min(FB_BYTE_LEN - clamped_off);
    if clamped_len > 0 {
        clean_dcache_range(FB_VIRT_ADDR + buf_off + clamped_off, clamped_len);
    }
    // Wait for previous VIG0 flush (BIT 0) to latch at hardware VSYNC before updating VIG0_SRC0_ADDR
    // — prevents mid-frame DSI Command Mode underrun ("white ryab").
    super::fb_console::wait_vig0_vsync();
    if n_pipes > 0 {
        let new_phys = (super::config::FB_PHYS_ADDR + buf_off) as u32;
        for i in 0..n_pipes {
            let va = SSPP_SRC0_VIRTS[i].load(core::sync::atomic::Ordering::Relaxed);
            if va != 0 {
                unsafe { write_volatile(va as *mut u32, new_phys) };
            }
        }
        unsafe { core::arch::asm!("dsb sy", options(nostack)) };
        ACTIVE_BUF_OFFSET.store(buf_off, core::sync::atomic::Ordering::Release);
    }
    let count = JasonFramebuffer::kick_mdp();
    if count <= 5 {
        crate::kearly_println!(
            "[FB0] commit #{} -> MDP_CTL0_START (vsync buf={} {} KB, pipes={}) ok",
            count,
            active_buf,
            clamped_len / 1024,
            n_pipes
        );
    }
}

pub fn commit_range(off: usize, len: usize) {
    commit_page(0, off, len);
}

#[inline]
pub fn clean_dcache_range(addr: usize, len: usize) {
    if len == 0 {
        return;
    }
    let mut p = addr & !63usize;
    let end = addr.saturating_add(len);
    while p < end {
        unsafe {
            core::arch::asm!("dc cvac, {0}", in(reg) p, options(nostack, preserves_flags));
        }
        p += 64;
    }
    unsafe {
        core::arch::asm!("dsb sy", options(nostack, preserves_flags));
    }
}

pub struct JasonFramebuffer {
    dirty: bool,
    dirty_lo: usize,
    dirty_hi: usize,
}

impl JasonFramebuffer {
    fn kick_mdp() -> u64 {
        super::fb_console::kick_mdp_sync();
        MDP_COMMIT_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1
    }
}

impl FramebufferOps for JasonFramebuffer {
    fn fixed_info(&self) -> Result<FramebufferFixedInfo, ErrorKind> {
        let mut info = FramebufferFixedInfo::default();
        let name = b"sdm660-mdp-fb\0";
        for (dst, &src) in info.id.iter_mut().zip(name.iter()) {
            *dst = src as libc::c_char;
        }
        info.smem_len = FB_BYTE_LEN as u32;
        info.line_length = (FB_WIDTH * FB_BPP) as u32;
        info.visual = 2; // FB_VISUAL_TRUECOLOR
        Ok(info)
    }

    fn variable_info(&self) -> Result<FramebufferVariableInfo, ErrorKind> {
        super::sdhci::dump_saved_log();
        super::usb_adb::dump_saved_log();
        Ok(FramebufferVariableInfo {
            xres: FB_WIDTH as u32,
            yres: FB_HEIGHT as u32,
            xres_virtual: FB_WIDTH as u32,
            yres_virtual: FB_HEIGHT as u32,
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
        _variable_info: &FramebufferVariableInfo,
    ) -> Result<FramebufferVariableInfo, ErrorKind> {
        self.variable_info()
    }

    fn read_bytes(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, ErrorKind> {
        let off = offset as usize;
        if off >= FB_BYTE_LEN {
            return Ok(0);
        }
        let n = buf.len().min(FB_BYTE_LEN - off);
        for (i, dst) in buf[..n].iter_mut().enumerate() {
            *dst = unsafe { read_volatile((FB_VIRT_ADDR + off + i) as *const u8) };
        }
        Ok(n)
    }

    fn write_bytes(&mut self, offset: u64, buf: &[u8]) -> Result<usize, ErrorKind> {
        super::fb_console::freeze_console();
        let off = offset as usize;
        if off >= FB_BYTE_LEN {
            return Ok(0);
        }
        let n = buf.len().min(FB_BYTE_LEN - off);
        // Cached Write-Back framebuffer: fast memcpy, cleaned via `dc cvac` on commit().
        unsafe {
            core::ptr::copy_nonoverlapping(buf.as_ptr(), (FB_VIRT_ADDR + off) as *mut u8, n);
        }
        self.dirty = true;
        if off < self.dirty_lo {
            self.dirty_lo = off;
        }
        if off + n > self.dirty_hi {
            self.dirty_hi = off + n;
        }
        Ok(n)
    }

    fn commit(&mut self) -> Result<(), ErrorKind> {
        if self.dirty {
            self.dirty = false;
            if self.dirty_hi > self.dirty_lo {
                clean_dcache_range(FB_VIRT_ADDR + self.dirty_lo, self.dirty_hi - self.dirty_lo);
            }
            self.dirty_lo = usize::MAX;
            self.dirty_hi = 0;
            let count = Self::kick_mdp();
            if count <= 5 {
                crate::kearly_println!("[FB0] commit #{} -> MDP_CTL0_START (WB+dc_cvac) ok", count);
            }
        } else if FB_MMAPPED.load(core::sync::atomic::Ordering::Acquire) {
            commit_range(0, FB_BYTE_LEN);
        }
        Ok(())
    }

    fn byte_len(&self) -> Result<u64, ErrorKind> {
        Ok(FB_BYTE_LEN as u64)
    }
}

pub fn register() {
    discover_sspp_src0();
    let ops = Arc::new(RwLock::new(JasonFramebuffer {
        dirty: false,
        dirty_lo: usize::MAX,
        dirty_hi: 0,
    }));
    match FramebufferDevice::register(0, ops) {
        Ok(()) => {
            crate::kearly_println!(
                "[FB0] REGISTERED /dev/fb0 ({}x{} 32bpp XRGB8888 @ 0x9D400000)",
                FB_WIDTH,
                FB_HEIGHT
            );
        }
        Err(e) => {
            crate::kearly_println!("[FB0] FAILED TO REGISTER /dev/fb0: {:?}", e);
        }
    }
}
