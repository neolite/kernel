//! Inline Synaptics TD4322 (RMI4 F12) touchscreen driver over SDM660 BLSP1 QUP4 I2C (0x20).
//! Polled inline from `EvdevDevice::read()` (no separate kernel thread) so I2C4 and
//! MDSS DSI `MDP_CTL0_START` never collide on the shared TD4322 In-Cell TDDI controller.

use super::config::{GCC_BASE, QUP_I2C4_BASE, TLMM_NORTH_BASE};
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};

const CONFIG: usize = 0x000;
const STATE: usize = 0x004;
const IO_MODE: usize = 0x008;
const SW_RESET: usize = 0x00c;
const OPERATIONAL: usize = 0x018;
const ERROR_FLAGS: usize = 0x01c;
const HW_VERSION: usize = 0x030;
const OUT_FIFO: usize = 0x110;
const WRITE_COUNT: usize = 0x150;
const READ_COUNT: usize = 0x208;
const IN_FIFO: usize = 0x218;
const CLK_CTL: usize = 0x400;
const I2C_STATUS: usize = 0x404;
const MASTER_GEN: usize = 0x408;

const BUS_ACTIVE: u32 = 1 << 8;
const VALID: u32 = 1 << 2;
const MASTER: u32 = 1 << 4;
const RUN: u32 = 1;
const PAUSE: u32 = 3;
const POLLS: usize = 16_384;
// 400 kHz I2C from 19.2 MHz QUP4 apps clock (per jason DTB qcom,clk-freq-out = <400000>).
const I2C_CLK_400KHZ: u32 = (3 << 8) | 21;

#[inline]
fn read(offset: usize) -> u32 {
    unsafe { read_volatile((QUP_I2C4_BASE + offset) as *const u32) }
}

#[inline]
fn write(offset: usize, value: u32) {
    unsafe { write_volatile((QUP_I2C4_BASE + offset) as *mut u32, value) }
}

#[inline]
fn cntpct() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, cntpct_el0", out(reg) v, options(nomem, nostack)) };
    v
}

#[inline]
fn cntfrq() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) v, options(nomem, nostack)) };
    v.max(19_200_000)
}

fn wait_state(expected: u32) -> Result<(), &'static str> {
    for _ in 0..POLLS {
        if read(STATE) & (MASTER | VALID | 3) == (MASTER | VALID | expected) {
            return Ok(());
        }
    }
    Err("QUP master state timeout")
}

fn check_status(status: u32) -> Result<(), &'static str> {
    if status & (1 << 3) != 0 {
        return Err("NACK at 0x20");
    }
    if status & 0x0380_00fc != 0 || read(ERROR_FLAGS) & 0x7c != 0 {
        return Err("I2C or FIFO error");
    }
    Ok(())
}

fn clear_errors() {
    write(ERROR_FLAGS, 0x7c);
    write(I2C_STATUS, 0x0380_00fc);
}

fn reset_qup_hard() -> Result<(), &'static str> {
    write(SW_RESET, 1);
    wait_state(0)?;
    clear_errors();
    Ok(())
}

fn reset_qup_soft() -> Result<(), &'static str> {
    write(STATE, 0);
    if wait_state(0).is_err() {
        return reset_qup_hard();
    }
    clear_errors();
    Ok(())
}

/// Generic QUP v2 I2C transaction that always ends with a READ_STOP so hardware
/// guarantees `MAX_INPUT_DONE_FLAG` fires strictly after real bus STOP.
fn i2c_xfer(tx: &[u8], rx_bytes: usize, out: &mut [u8]) -> Result<(), &'static str> {
    if rx_bytes > 30 || out.len() < rx_bytes {
        return Err("I2C rx too large");
    }
    reset_qup_soft()?;
    write(CONFIG, (2 << 8) | 7); // I2C mini-core, 8 bits per item
    write(MASTER_GEN, 1); // QUP v2 tags
    write(IO_MODE, (1 << 15) | (1 << 14)); // packed FIFO both directions
    write(WRITE_COUNT, tx.len() as u32);
    write(READ_COUNT, (rx_bytes + 2) as u32); // 2-byte response tag + payload
    write(STATE, RUN);
    wait_state(RUN)?;
    write(CLK_CTL, I2C_CLK_400KHZ);
    write(STATE, PAUSE);
    wait_state(PAUSE)?;
    for chunk in tx.chunks(4) {
        if read(OPERATIONAL) & (1 << 6) != 0 {
            let _ = reset_qup_hard();
            return Err("output FIFO full");
        }
        let mut word = [0u8; 4];
        word[..chunk.len()].copy_from_slice(chunk);
        write(OUT_FIFO, u32::from_le_bytes(word));
    }
    write(STATE, RUN);
    wait_state(RUN)?;
    for _ in 0..POLLS {
        let op = read(OPERATIONAL);
        let status = read(I2C_STATUS);
        if let Err(e) = check_status(status) {
            let _ = reset_qup_hard();
            return Err(e);
        }
        if op & (1 << 11) == 0 || status & BUS_ACTIVE != 0 {
            continue;
        }
        let mut raw = [0u8; 32];
        let total = rx_bytes + 2;
        let words = (total + 3) / 4;
        for w in 0..words {
            if read(OPERATIONAL) & (1 << 5) == 0 {
                let _ = reset_qup_hard();
                return Err("short I2C response");
            }
            let bytes = read(IN_FIFO).to_le_bytes();
            let dst = w * 4;
            let n = (total - dst).min(4);
            raw[dst..dst + n].copy_from_slice(&bytes[..n]);
        }
        out[..rx_bytes].copy_from_slice(&raw[2..2 + rx_bytes]);
        let _ = reset_qup_soft();
        return Ok(());
    }
    let _ = reset_qup_hard();
    Err("I2C read timeout")
}

fn read_reg_bytes(reg: u8, out: &mut [u8]) -> Result<(), &'static str> {
    const START: u8 = 0x81;
    const WRITE: u8 = 0x82;
    const READ_STOP: u8 = 0x87;
    const ADDR: u8 = 0x20 << 1;
    let tx = [START, ADDR, WRITE, 1, reg, START, ADDR | 1, READ_STOP, out.len() as u8];
    i2c_xfer(&tx, out.len(), out)
}

/// Atomic register write + repeated-START readback (never uses QUP_NO_INPUT / READ_COUNT=0).
fn write_reg_byte_readback(reg: u8, val: u8) -> Result<u8, &'static str> {
    const START: u8 = 0x81;
    const WRITE: u8 = 0x82;
    const READ_STOP: u8 = 0x87;
    const ADDR: u8 = 0x20 << 1;
    let tx = [START, ADDR, WRITE, 2, reg, val, START, ADDR | 1, READ_STOP, 1];
    let mut rb = [0u8; 1];
    i2c_xfer(&tx, 1, &mut rb)?;
    Ok(rb[0])
}

fn enable_blsp_clocks() -> Result<(), &'static str> {
    // GCC_BLSP1_AHB_CBCR (0x17004) is BRANCH_HALT_VOTED: vote via GCC_APCS_CLOCK_BRANCH_ENA_VOTE (0x52004) BIT(17).
    let ahb_cbcr = (GCC_BASE + 0x17004) as *const u32;
    if unsafe { read_volatile(ahb_cbcr) } & (1 << 31) != 0 {
        let vote = (GCC_BASE + 0x52004) as *mut u32;
        let cur = unsafe { read_volatile(vote) };
        unsafe { write_volatile(vote, cur | (1 << 17)) };
        let mut ready = false;
        for _ in 0..8192 {
            if unsafe { read_volatile(ahb_cbcr) } & (1 << 31) == 0 {
                ready = true;
                break;
            }
        }
        if !ready {
            return Err("BLSP1 AHB clock off");
        }
    }
    // GCC_BLSP1_QUP4_I2C_APPS_CBCR (0x1f008): normal branch enable BIT(0).
    let apps_cbcr = (GCC_BASE + 0x1f008) as *mut u32;
    let val = unsafe { read_volatile(apps_cbcr) };
    if (val & 1) == 0 {
        unsafe { write_volatile(apps_cbcr, val | 1) };
    }
    for _ in 0..8192 {
        if unsafe { read_volatile(apps_cbcr) } & (1 << 31) == 0 {
            return Ok(());
        }
    }
    Err("QUP4 I2C apps clock off")
}

fn configure_i2c4_pins() {
    // SDM660 TLMM NORTH tile (0x0390_0000): GPIO 14 (SDA) & GPIO 15 (SCL) -> func 2 (blsp_i2c4).
    for gpio in [14usize, 15usize] {
        let cfg_ptr = (TLMM_NORTH_BASE + gpio * 0x1000) as *mut u32;
        let old = unsafe { read_volatile(cfg_ptr) };
        if (old & 0x3c) != (2 << 2) {
            let new = (old & !0x3ff) | (2 << 2);
            unsafe { write_volatile(cfg_ptr, new) };
            crate::kearly_println!(
                "[TOUCH] TLMM gpio{} cfg {:#x} -> {:#x}",
                gpio,
                old,
                unsafe { read_volatile(cfg_ptr) }
            );
        }
    }
}

struct PdtLayout {
    func: u8,
    query_reg: u8,
    data_reg: u8,
    f01_ctrl: u8,
    f01_data: u8,
}

fn init_hardware() -> Result<PdtLayout, &'static str> {
    enable_blsp_clocks()?;
    configure_i2c4_pins();
    let version = read(HW_VERSION);
    if version == 0 || version == u32::MAX {
        return Err("QUP unavailable");
    }
    reset_qup_hard()?;

    // Select RMI4 page 0 explicitly (reg 0xff = 0x00) and read first PDT entry.
    let _ = write_reg_byte_readback(0xff, 0x00)?;

    let mut reg = 0xe9u8;
    let mut f01_ctrl = 0u8;
    let mut f01_data = 0u8;
    let mut touch: Option<(u8, u8, u8)> = None;
    for _ in 0..8 {
        let mut pdt = [0u8; 6];
        if read_reg_bytes(reg, &mut pdt).is_err() {
            break;
        }
        let func = pdt[5];
        if func == 0 || func == 0xff {
            break;
        }
        crate::kearly_println!(
            "[TOUCH] PDT @{:#x}: F{:02x} q={:#x} c={:#x} d={:#x}",
            reg,
            func,
            pdt[0],
            pdt[2],
            pdt[3]
        );
        if func == 0x01 {
            f01_ctrl = pdt[2];
            f01_data = pdt[3];
        } else if (func == 0x12 || func == 0x11) && touch.is_none() {
            touch = Some((func, pdt[0], pdt[3]));
        }
        reg = reg.wrapping_sub(6);
    }
    let (func, query_reg, mut data_reg) = touch.ok_or("no F12/F11 in PDT")?;

    if func == 0x12 {
        let mut q7 = [0u8; 1];
        let mut q8 = [0u8; 4];
        if read_reg_bytes(query_reg.wrapping_add(7), &mut q7).is_ok() {
            let q8_len = (q7[0] as usize).clamp(2, 4);
            if read_reg_bytes(query_reg.wrapping_add(8), &mut q8[..q8_len]).is_ok() {
                let data1_off = q8[1] & 1;
                data_reg = data_reg.wrapping_add(data1_off);
                crate::kearly_println!(
                    "[TOUCH] F12 data1_off={} data_reg={:#x}",
                    data1_off,
                    data_reg
                );
            }
        }
    }

    // Set F01 Configured | NoSleep | Normal Mode via atomic write+readback.
    if f01_ctrl != 0 {
        let mut ctrl = [0u8; 1];
        if read_reg_bytes(f01_ctrl, &mut ctrl).is_ok() {
            let next = (ctrl[0] & !0x03) | 0x84;
            match write_reg_byte_readback(f01_ctrl, next) {
                Ok(rb) => crate::kearly_println!(
                    "[TOUCH] F01 wake @{:#x}: {:#x} -> {:#x} (rb={:#x})",
                    f01_ctrl,
                    ctrl[0],
                    next,
                    rb
                ),
                Err(e) => crate::kearly_println!("[TOUCH] F01 wake err: {}", e),
            }
        }
    }

    // Clear initial latched ATTN/Unconfigured interrupt status.
    if f01_data != 0 {
        let mut irq = [0u8; 2];
        let _ = read_reg_bytes(f01_data, &mut irq);
    }

    Ok(PdtLayout {
        func,
        query_reg,
        data_reg,
        f01_ctrl,
        f01_data,
    })
}

// 0 = uninitialized, 1 = ready, 2 = failed/disabled
static INIT_STATE: AtomicU8 = AtomicU8::new(0);
static IN_POLL: AtomicBool = AtomicBool::new(false);
static LAST_POLL_TICK: AtomicU64 = AtomicU64::new(0);
static TOUCH_FUNC: AtomicU8 = AtomicU8::new(0);
static TOUCH_DATA_REG: AtomicU8 = AtomicU8::new(0);
static TOUCH_F01_DATA: AtomicU8 = AtomicU8::new(0);

static WAS_DOWN: AtomicBool = AtomicBool::new(false);
static LAST_ABS_X: AtomicU32 = AtomicU32::new(0);
static LAST_ABS_Y: AtomicU32 = AtomicU32::new(0);
static CONSEC_ERRS: AtomicU32 = AtomicU32::new(0);
static TOUCH_LOGS: AtomicU32 = AtomicU32::new(0);

pub fn register_input() {
    crate::devices::input::EvdevDevice::register_default(
        super::config::FB_WIDTH as i32,
        super::config::FB_HEIGHT as i32,
    );
}

/// Called inline from `EvdevDevice::read()` with interrupts enabled (before EVENT_QUEUE lock).
/// Rate-limited to ~100 Hz (10 ms) via `cntpct_el0`; non-blocking via `IN_POLL`.
pub fn poll_once() {
    if INIT_STATE.load(Ordering::Relaxed) == 2 {
        return;
    }
    let now = cntpct();
    let min_gap = cntfrq() / 100; // 10 ms
    let last = LAST_POLL_TICK.load(Ordering::Relaxed);
    if last != 0 && now.wrapping_sub(last) < min_gap {
        return;
    }
    if IN_POLL
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    LAST_POLL_TICK.store(now, Ordering::Relaxed);

    if INIT_STATE.load(Ordering::Acquire) == 0 {
        match init_hardware() {
            Ok(layout) => {
                TOUCH_FUNC.store(layout.func, Ordering::Release);
                TOUCH_DATA_REG.store(layout.data_reg, Ordering::Release);
                TOUCH_F01_DATA.store(layout.f01_data, Ordering::Release);
                INIT_STATE.store(1, Ordering::Release);
                crate::kearly_println!(
                    "[TOUCH] inline TD4322 READY (F{:02x} data={:#x} f01={:#x} @400kHz)",
                    layout.func,
                    layout.data_reg,
                    layout.f01_data
                );
            }
            Err(e) => {
                INIT_STATE.store(2, Ordering::Release);
                crate::kearly_println!("[TOUCH] inline init skipped: {}", e);
            }
        }
        IN_POLL.store(false, Ordering::Release);
        return;
    }

    let func = TOUCH_FUNC.load(Ordering::Relaxed);
    let data_reg = TOUCH_DATA_REG.load(Ordering::Relaxed);
    let f01_data = TOUCH_F01_DATA.load(Ordering::Relaxed);
    let was_down = WAS_DOWN.load(Ordering::Relaxed);

    // Clear F01 interrupt latch; if no interrupt and finger not down, skip F12 read.
    if f01_data != 0 {
        let mut irq = [0u8; 2];
        if read_reg_bytes(f01_data, &mut irq).is_ok() && irq[1] == 0 && !was_down {
            IN_POLL.store(false, Ordering::Release);
            return;
        }
    }

    let mut buf = [0u8; 16];
    if read_reg_bytes(data_reg, &mut buf).is_ok() {
        CONSEC_ERRS.store(0, Ordering::Relaxed);
        let (down, x, y, down2, x2, y2) = if func == 0x12 {
            // RMI4 F12_2D_DATA1: 2 finger slots (8 bytes each), valid object types 0x01, 0x02, 0x06.
            let obj0 = buf[0] & 0x0f;
            let down0 = matches!(obj0, 0x01 | 0x02 | 0x06);
            let x0 = ((buf[2] as i32) << 8) | (buf[1] as i32);
            let y0 = ((buf[4] as i32) << 8) | (buf[3] as i32);
            let obj1 = buf[8] & 0x0f;
            let down1 = matches!(obj1, 0x01 | 0x02 | 0x06);
            let x1 = ((buf[10] as i32) << 8) | (buf[9] as i32);
            let y1 = ((buf[12] as i32) << 8) | (buf[11] as i32);
            (down0, x0, y0, down1, x1, y1)
        } else {
            let down = (buf[0] & 0x03) != 0;
            let x = ((buf[1] as i32) << 4) | ((buf[3] as i32) & 0x0f);
            let y = ((buf[2] as i32) << 4) | (((buf[3] as i32) >> 4) & 0x0f);
            (down, x, y, false, 0, 0)
        };
        static WAS_DOWN2: AtomicBool = AtomicBool::new(false);
        let was_down2 = WAS_DOWN2.load(Ordering::Relaxed);
        let mut emit_sync = false;
        if down {
            let abs_x = (x.clamp(0, 1079) * 32767) / 1079;
            let abs_y = (y.clamp(0, 1919) * 32767) / 1919;
            LAST_ABS_X.store(abs_x as u32, Ordering::Relaxed);
            LAST_ABS_Y.store(abs_y as u32, Ordering::Relaxed);
            crate::devices::input::push_event(3, 47, 0); // ABS_MT_SLOT 0
            if !was_down {
                crate::devices::input::push_event(3, 57, 1); // ABS_MT_TRACKING_ID
            }
            crate::devices::input::push_event(3, 53, abs_x);
            crate::devices::input::push_event(3, 54, abs_y);
            crate::devices::input::push_event(3, 0, abs_x);
            crate::devices::input::push_event(3, 1, abs_y);
            if !was_down {
                crate::devices::input::push_event(1, 0x14a, 1);
                let n = TOUCH_LOGS.fetch_add(1, Ordering::Relaxed);
                if n < 12 {
                    crate::kearly_println!("[TOUCH] DOWN ({}, {}) mt2={} raw={:02x?}", x, y, down2, &buf[..8]);
                }
            }
            WAS_DOWN.store(true, Ordering::Relaxed);
            emit_sync = true;
        } else if was_down {
            // VioletOS TouchState pattern: preserve last valid (x, y) on lift.
            let abs_x = LAST_ABS_X.load(Ordering::Relaxed) as i32;
            let abs_y = LAST_ABS_Y.load(Ordering::Relaxed) as i32;
            crate::devices::input::push_event(3, 47, 0);
            crate::devices::input::push_event(3, 57, -1);
            crate::devices::input::push_event(3, 0, abs_x);
            crate::devices::input::push_event(3, 1, abs_y);
            crate::devices::input::push_event(1, 0x14a, 0);
            WAS_DOWN.store(false, Ordering::Relaxed);
            emit_sync = true;
        }
        // Multitouch Slot 1 (2nd finger).
        if down2 {
            let abs_x2 = (x2.clamp(0, 1079) * 32767) / 1079;
            let abs_y2 = (y2.clamp(0, 1919) * 32767) / 1919;
            crate::devices::input::push_event(3, 47, 1); // ABS_MT_SLOT 1
            if !was_down2 {
                crate::devices::input::push_event(3, 57, 2); // ABS_MT_TRACKING_ID 2
            }
            crate::devices::input::push_event(3, 53, abs_x2);
            crate::devices::input::push_event(3, 54, abs_y2);
            WAS_DOWN2.store(true, Ordering::Relaxed);
            emit_sync = true;
        } else if was_down2 {
            crate::devices::input::push_event(3, 47, 1);
            crate::devices::input::push_event(3, 57, -1);
            WAS_DOWN2.store(false, Ordering::Relaxed);
            emit_sync = true;
        }
        if emit_sync {
            crate::devices::input::push_event(0, 0, 0);
        }
    } else {
        let errs = CONSEC_ERRS.fetch_add(1, Ordering::Relaxed) + 1;
        // VioletOS stuck-finger recovery: emit clean synthetic UP after transient I2C errors.
        if was_down && errs >= 5 {
            let abs_x = LAST_ABS_X.load(Ordering::Relaxed) as i32;
            let abs_y = LAST_ABS_Y.load(Ordering::Relaxed) as i32;
            crate::devices::input::push_event(3, 0, abs_x);
            crate::devices::input::push_event(3, 1, abs_y);
            crate::devices::input::push_event(1, 0x14a, 0);
            crate::devices::input::push_event(0, 0, 0);
            WAS_DOWN.store(false, Ordering::Relaxed);
        }
    }

    IN_POLL.store(false, Ordering::Release);
}
