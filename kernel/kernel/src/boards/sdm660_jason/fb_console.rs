// Live 1080x1920 32bpp XRGB8888 Framebuffer Console for Xiaomi Mi Note 3 (SDM660)
// Implements blueos_hal::uart::Uart so all kearly_println!/kprintln!/log::info! output
// renders directly on the real smartphone display via cont_splash_mem + MDP_CTL0_START.

use super::config::{FB_HEIGHT, FB_VIRT_ADDR, FB_WIDTH, MDP_CTL0_FLUSH_VIRT, MDP_CTL0_START_VIRT};
use crate::sync::SpinLock;
use blueos_driver::uart::{InterruptType, UartConfig, UartCtrlStatus};
use blueos_hal::{
    err::{HalError, Result},
    uart::Uart,
    Configuration, Has8bitDataReg, HasFifo, HasInterruptReg, HasLineStatusReg, PlatPeri,
};
use core::ptr::write_volatile;

#[path = "dmesg.rs"]
mod dmesg;
pub(super) use self::dmesg::CAPACITY as DMESG_CAPACITY;

static DMESG: SpinLock<dmesg::ConsoleRing> = SpinLock::new(dmesg::ConsoleRing::new());

/// Copy the retained console bytes oldest first, without consuming them.
pub fn copy_dmesg(out: &mut [u8]) -> usize {
    DMESG.irqsave_lock().copy_into(out)
}

const SCALE: usize = 3;
const CHAR_W: usize = 6 * SCALE; // 18 px
const CHAR_H: usize = 9 * SCALE; // 27 px
const MARGIN_X: usize = 24;
const MARGIN_Y: usize = 80;
const MAX_COLS: usize = (FB_WIDTH - MARGIN_X * 2) / CHAR_W; // 57 cols
const MAX_ROWS: usize = (FB_HEIGHT - MARGIN_Y * 2) / CHAR_H; // 65 rows

const BG_COLOR: u32 = 0xFF0A_162E;
const FG_COLOR: u32 = 0xFF00_FFAA;
const HDR_COLOR: u32 = 0xFF00_E5FF;

struct FbState {
    initialized: bool,
    col: usize,
    row: usize,
}

static FB_STATE: SpinLock<FbState> = SpinLock::new(FbState {
    initialized: false,
    col: 0,
    row: 0,
});

fn glyph_5x7(c: u8) -> [u8; 7] {
    match c {
        b'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        b'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        b'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        b'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        b'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        b'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        b'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0E],
        b'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        b'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        b'J' => [0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C],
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
        b'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        b'0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        b'1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        b'2' => [0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F],
        b'3' => [0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E],
        b'4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        b'5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        b'6' => [0x0E, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x0E],
        b'7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        b'8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        b'9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x01, 0x0E],
        b'-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        b':' => [0x00, 0x04, 0x04, 0x00, 0x04, 0x04, 0x00],
        b'.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x04],
        b',' => [0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x08],
        b'/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        b'(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        b')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        b'[' => [0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E],
        b']' => [0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E],
        b'!' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
        b'=' => [0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00],
        b'+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        b'_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        b'x' => [0x00, 0x00, 0x11, 0x0A, 0x04, 0x0A, 0x11],
        _ => [0; 7],
    }
}

#[inline(always)]
fn put_pixel(x: usize, y: usize, color: u32) {
    if x < FB_WIDTH && y < FB_HEIGHT {
        let p = (FB_VIRT_ADDR + (y * FB_WIDTH + x) * 4) as *mut u32;
        unsafe { write_volatile(p, color) };
    }
}

fn fill_rect(x0: usize, y0: usize, w: usize, h: usize, color: u32) {
    for y in y0..(y0 + h).min(FB_HEIGHT) {
        for x in x0..(x0 + w).min(FB_WIDTH) {
            put_pixel(x, y, color);
        }
    }
}

static LAST_CONSOLE_KICK: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static MDP_KICK_LOCK: SpinLock<()> = SpinLock::new(());
static FB_CONSOLE_FROZEN: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Hand scanout ownership to `/dev/fb0` so kernel/console output cannot race with user frames.
pub fn freeze_console() {
    FB_CONSOLE_FROZEN.store(true, core::sync::atomic::Ordering::Release);
}

/// Non-blocking rate-limited MDP kickoff for console output (NEVER spins inside irqsave_lock!).
pub fn kick_mdp() {
    if FB_CONSOLE_FROZEN.load(core::sync::atomic::Ordering::Acquire) {
        return;
    }
    let _guard = MDP_KICK_LOCK.irqsave_lock();
    let (now, frq): (u64, u64);
    unsafe {
        core::arch::asm!(
            "mrs {0}, cntpct_el0",
            "mrs {1}, cntfrq_el0",
            out(reg) now,
            out(reg) frq,
            options(nomem, nostack),
        );
    }
    let min_gap = (frq / 8).max(2_400_000); // max 8 Hz (~125ms) — keeps Sharp TD4322 DSI idle (no ryab!)
    let prev = LAST_CONSOLE_KICK.load(core::sync::atomic::Ordering::Relaxed);
    if prev != 0 && now.wrapping_sub(prev) < min_gap {
        return;
    }
    LAST_CONSOLE_KICK.store(now, core::sync::atomic::Ordering::Relaxed);
    super::framebuffer::clean_dcache_range(FB_VIRT_ADDR, FB_WIDTH * FB_HEIGHT * 4);
    wait_vig0_vsync();
    unsafe {
        core::arch::asm!("dsb sy", options(nostack));
        write_volatile(MDP_CTL0_FLUSH_VIRT as *mut u32, 0x0002_0041);
        core::arch::asm!("dsb sy", options(nostack));
        write_volatile(MDP_CTL0_START_VIRT as *mut u32, 1);
        core::arch::asm!("dsb sy", options(nostack));
    }
}

/// Wait for VIG0 flush latch (BIT 0 of MDP_CTL0_FLUSH) to clear at hardware VSYNC.
/// Capped at ~18ms so display never stalls if DSI is idle.
pub fn wait_vig0_vsync() {
    let (mut now, frq): (u64, u64);
    unsafe {
        core::arch::asm!(
            "mrs {0}, cntpct_el0",
            "mrs {1}, cntfrq_el0",
            out(reg) now,
            out(reg) frq,
            options(nomem, nostack),
        );
    }
    let deadline = now.wrapping_add((frq / 55).max(350_000));
    while now < deadline {
        let pending = unsafe { core::ptr::read_volatile(MDP_CTL0_FLUSH_VIRT as *const u32) };
        if (pending & 0x1) == 0 {
            break;
        }
        core::hint::spin_loop();
        unsafe {
            core::arch::asm!("mrs {0}, cntpct_el0", out(reg) now, options(nomem, nostack));
        }
    }
}

/// Guaranteed final frame kickoff for `/dev/fb0` (called inside Astra Ring OP_FB_COMMIT).
pub fn kick_mdp_sync() {
    // Hardware VSYNC + 60.0 Hz minimum interval (mask 0x0002_0041 = VIG0 | LM0 | CTL0).
    let (mut now, frq): (u64, u64);
    unsafe {
        core::arch::asm!(
            "mrs {0}, cntpct_el0",
            "mrs {1}, cntfrq_el0",
            out(reg) now,
            out(reg) frq,
            options(nomem, nostack),
        );
    }
    let min_gap = (frq / 60).max(320_000); // exact 60.0 Hz (~16.67ms) matching Sharp TD4322 panel
    let prev = LAST_CONSOLE_KICK.load(core::sync::atomic::Ordering::Acquire);
    if prev != 0 {
        while now.wrapping_sub(prev) < min_gap {
            core::hint::spin_loop();
            unsafe {
                core::arch::asm!("mrs {0}, cntpct_el0", out(reg) now, options(nomem, nostack));
            }
        }
    }
    let _guard = MDP_KICK_LOCK.irqsave_lock();
    LAST_CONSOLE_KICK.store(now, core::sync::atomic::Ordering::Release);
    unsafe {
        core::arch::asm!("dsb sy", options(nostack));
        write_volatile(MDP_CTL0_FLUSH_VIRT as *mut u32, 0x0002_0041);
        core::arch::asm!("dsb sy", options(nostack));
        write_volatile(MDP_CTL0_START_VIRT as *mut u32, 1);
        core::arch::asm!("dsb sy", options(nostack));
    }
}

fn clear_screen() {
    fill_rect(0, 0, FB_WIDTH, FB_HEIGHT, BG_COLOR);
    fill_rect(20, 48, FB_WIDTH - 40, 6, HDR_COLOR);
    fill_rect(20, FB_HEIGHT - 48, FB_WIDTH - 40, 6, HDR_COLOR);
}

fn draw_char(col: usize, row: usize, ch: u8, color: u32) {
    let x0 = MARGIN_X + col * CHAR_W;
    let y0 = MARGIN_Y + row * CHAR_H;
    fill_rect(x0, y0, CHAR_W, CHAR_H, BG_COLOR);
    let up = if ch.is_ascii_lowercase() && ch != b'x' {
        ch - 32
    } else {
        ch
    };
    let rows = glyph_5x7(up);
    for (ry, &bits) in rows.iter().enumerate() {
        for rx in 0..5 {
            if (bits & (1 << (4 - rx))) != 0 {
                fill_rect(x0 + rx * SCALE, y0 + ry * SCALE, SCALE, SCALE, color);
            }
        }
    }
}

static PANIC_IN_PROGRESS: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Lock-free, allocation-free fatal banner on the bottom row of the display.
/// Safe to call even if `FB_STATE` is already held during a panic or sync fault.
pub fn panic_write_line(msg: &str) {
    if PANIC_IN_PROGRESS
        .compare_exchange(
            false,
            true,
            core::sync::atomic::Ordering::Acquire,
            core::sync::atomic::Ordering::Relaxed,
        )
        .is_err()
    {
        return;
    }
    if let Some(mut ring) = DMESG.try_irqsave_lock() {
        ring.push(b'\n');
        for &b in msg.as_bytes() {
            ring.push(b);
        }
        ring.push(b'\n');
    }
    const BANNER_ROWS: usize = 6;
    let y0 = FB_HEIGHT - (BANNER_ROWS * CHAR_H + 30);
    fill_rect(0, y0 - 10, FB_WIDTH, BANNER_ROWS * CHAR_H + 20, 0xFF8B_0000);
    for (i, &b) in msg
        .as_bytes()
        .iter()
        .take(MAX_COLS * BANNER_ROWS)
        .enumerate()
    {
        let row = i / MAX_COLS;
        let col = i % MAX_COLS;
        let x0 = MARGIN_X + col * CHAR_W;
        let cy = y0 + row * CHAR_H;
        let up = if b.is_ascii_lowercase() && b != b'x' {
            b - 32
        } else {
            b
        };
        let rows = glyph_5x7(up);
        for (ry, &bits) in rows.iter().enumerate() {
            for rx in 0..5 {
                if (bits & (1 << (4 - rx))) != 0 {
                    fill_rect(x0 + rx * SCALE, cy + ry * SCALE, SCALE, SCALE, 0xFFFF_FFFF);
                }
            }
        }
    }
    LAST_CONSOLE_KICK.store(0, core::sync::atomic::Ordering::Relaxed);
    kick_mdp();
}

pub struct FbConsoleUart;

impl FbConsoleUart {
    pub const fn new() -> Self {
        Self
    }
}

unsafe impl Sync for FbConsoleUart {}
unsafe impl Send for FbConsoleUart {}

impl Configuration<UartConfig> for FbConsoleUart {
    type Target = ();
    fn configure(&self, _param: &UartConfig) -> Result<()> {
        Ok(())
    }
}

impl Uart<UartConfig, (), InterruptType, UartCtrlStatus> for FbConsoleUart {
    fn set_break_signal(&self, _enable: bool) -> Result<()> {
        Ok(())
    }
}

impl Has8bitDataReg for FbConsoleUart {
    fn read_data8(&self) -> Result<u8> {
        Err(HalError::NotReady)
    }

    fn write_data8(&self, data: u8) {
        DMESG.irqsave_lock().push(data);
        if FB_CONSOLE_FROZEN.load(core::sync::atomic::Ordering::Acquire) {
            return;
        }
        let mut st = FB_STATE.irqsave_lock();
        if !st.initialized {
            st.initialized = true;
            clear_screen();
        }
        match data {
            b'\r' => {
                st.col = 0;
            }
            b'\n' => {
                st.col = 0;
                st.row += 1;
                if st.row >= MAX_ROWS {
                    st.row = 0;
                    clear_screen();
                }
                kick_mdp();
            }
            0x20..=0x7e => {
                let color = if st.row < 2 { HDR_COLOR } else { FG_COLOR };
                draw_char(st.col, st.row, data, color);
                st.col += 1;
                if st.col >= MAX_COLS {
                    st.col = 0;
                    st.row += 1;
                    if st.row >= MAX_ROWS {
                        st.row = 0;
                        clear_screen();
                    }
                }
            }
            _ => {}
        }
    }

    fn is_data_ready(&self) -> bool {
        false
    }
}

impl HasLineStatusReg for FbConsoleUart {
    fn is_bus_busy(&self) -> bool {
        false
    }
}

impl HasFifo for FbConsoleUart {
    fn enable_fifo(&self, _num: u8) -> Result<()> {
        Ok(())
    }
    fn is_tx_fifo_full(&self) -> bool {
        false
    }
    fn is_rx_fifo_empty(&self) -> bool {
        true
    }
}

impl HasInterruptReg for FbConsoleUart {
    type InterruptType = InterruptType;
    fn clear_interrupt(&self, _int_type: Self::InterruptType) {}
    fn disable_interrupt(&self, _intr: Self::InterruptType) {}
    fn enable_interrupt(&self, _intr: Self::InterruptType) {}
    fn get_interrupt(&self) -> Self::InterruptType {
        InterruptType::Unknown
    }
}

impl PlatPeri for FbConsoleUart {
    fn enable(&self) {}
    fn disable(&self) {}
}
