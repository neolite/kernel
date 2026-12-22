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

static MDP_COMMIT_COUNT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub struct JasonFramebuffer {
    dirty: bool,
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
        // Fast 32-bit word writes when aligned (standard 32bpp row writes)
        if ((FB_VIRT_ADDR + off) & 3) == 0 && (n & 3) == 0 {
            let words = n / 4;
            let dst = (FB_VIRT_ADDR + off) as *mut u32;
            for w in 0..words {
                let px = u32::from_le_bytes([
                    buf[w * 4],
                    buf[w * 4 + 1],
                    buf[w * 4 + 2],
                    buf[w * 4 + 3],
                ]);
                unsafe { write_volatile(dst.add(w), px) };
            }
        } else {
            for (i, &b) in buf[..n].iter().enumerate() {
                unsafe { write_volatile((FB_VIRT_ADDR + off + i) as *mut u8, b) };
            }
        }
        self.dirty = true;
        // Decoupled write/commit (VioletOS Flip pattern):
        // Do NOT kick MDP on partial row writes (prevents 1920 * 100ms = 192s stalls).
        // Explicit FBIOPAN_DISPLAY calls commit(); full single-shot writes at end-of-frame
        // remain supported via commit() without double-kicking.
        Ok(n)
    }

    fn commit(&mut self) -> Result<(), ErrorKind> {
        if self.dirty {
            self.dirty = false;
            let count = Self::kick_mdp();
            if count <= 5 {
                crate::kearly_println!("[FB0] commit #{} -> MDP_CTL0_START ok", count);
            }
        }
        Ok(())
    }

    fn byte_len(&self) -> Result<u64, ErrorKind> {
        Ok(FB_BYTE_LEN as u64)
    }
}

pub fn register() {
    let ops = Arc::new(RwLock::new(JasonFramebuffer { dirty: false }));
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
