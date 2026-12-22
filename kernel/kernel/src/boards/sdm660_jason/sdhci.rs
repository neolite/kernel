//! Single-user early boot probe. No DMA, data-out mode or card writes.
use super::{
    config::SDHCI_BASE,
    gpt::{self, Sector, Table},
};
use crate::kearly_println;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const LOG_CAP: usize = 2048;
static mut LOG_BUF: [u8; LOG_CAP] = [0; LOG_CAP];
static LOG_LEN: AtomicUsize = AtomicUsize::new(0);
static LOG_SHOWN: AtomicBool = AtomicBool::new(false);

struct LogBuf;
impl core::fmt::Write for LogBuf {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let len = LOG_LEN.load(Ordering::Relaxed);
        let avail = LOG_CAP.saturating_sub(len);
        let n = bytes.len().min(avail);
        if n > 0 {
            unsafe {
                LOG_BUF[len..len + n].copy_from_slice(&bytes[..n]);
            }
            LOG_LEN.store(len + n, Ordering::Release);
        }
        Ok(())
    }
}

macro_rules! emmc_log {
    ($($arg:tt)*) => {{
        kearly_println!($($arg)*);
        let _ = writeln!(LogBuf, $($arg)*);
    }};
}

/// The sole boot writer publishes an immutable prefix after each append.
pub fn saved_log_bytes() -> &'static [u8] {
    let len = LOG_LEN.load(Ordering::Acquire).min(LOG_CAP);
    unsafe { &LOG_BUF[..len] }
}

pub fn dump_saved_log() {
    if LOG_SHOWN.swap(true, Ordering::AcqRel) {
        return;
    }
    let slice = saved_log_bytes();
    if let Ok(text) = core::str::from_utf8(slice) {
        for line in text.lines() {
            kearly_println!("{}", line);
        }
    }
}

type Result<T> = core::result::Result<T, &'static str>;
const BLOCK: usize = 0x04;
const ONE_SECTOR: u32 = (1 << 16) | 512;
const MODE_CMD: usize = 0x0c;
const READ_COUNTED: u32 = (1 << 4) | (1 << 1); // READ | BLK_CNT_EN, DMA off
const HOST_CTRL: usize = 0x28;
const DMA_SEL: u8 = 0x18;
const STATE: usize = 0x24;
const POWER: usize = 0x29;
const CLOCK: usize = 0x2c;
const IRQ: usize = 0x30;
const ENABLE: usize = 0x34;
const SIGNAL: usize = 0x38;
// MSM v5 (MCI removed) maps these in HC, not the adjacent legacy core page.
const PWR_STATUS: usize = 0x240;
const PWR_CLEAR: usize = 0x248;
const PWR_ACK: usize = 0x24c;
const DONE: u32 = 1;
const TRANSFER: u32 = 2;
const READY: u32 = 1 << 5;
const ERRORS: u32 = 0x07ff_8000;
const EVENTS: u32 = ERRORS | DONE | TRANSFER | READY;
const SW_RESET: usize = 0x2f;
const LK_RCAS: [u32; 2] = [2 << 16, 1 << 16];

// All callers use naturally aligned offsets in the mapped HC page.
macro_rules! registers {
    ($read:ident, $write:ident, $ty:ty) => {
        fn $read(offset: usize) -> $ty {
            unsafe { core::ptr::read_volatile((SDHCI_BASE + offset) as *const $ty) }
        }
        fn $write(offset: usize, value: $ty) {
            unsafe { core::ptr::write_volatile((SDHCI_BASE + offset) as *mut $ty, value) }
        }
    };
}
registers!(byte, write8, u8);
registers!(half, write16, u16);
registers!(reg, write, u32);

fn failure(reason: &'static str) -> &'static str {
    emmc_log!(
        "[eMMC] CMD{} STATE={:08x} IRQ/ERR={:08x}",
        half(0xe) >> 8,
        reg(STATE),
        reg(IRQ)
    );
    emmc_log!(
        "RESP={:08x} PWRSTS={:08x} ACK={:08x}",
        reg(0x10),
        reg(PWR_STATUS),
        reg(PWR_ACK)
    );
    emmc_log!(
        "CLK={:04x} PWR={:02x} AUTOERR={:04x}",
        half(CLOCK),
        byte(POWER),
        half(0x3c)
    );
    emmc_log!(
        "BLK={:08x} MODECMD={:08x} H1={:02x}",
        reg(BLOCK),
        reg(MODE_CMD),
        byte(HOST_CTRL)
    );
    reason
}

fn ticks() -> u64 {
    let n: u64;
    unsafe {
        core::arch::asm!("mrs {}, cntpct_el0",out(reg)n,options(nostack));
    }
    n
}
fn elapsed(start: u64, ms: u64) -> bool {
    let hz: u64;
    unsafe {
        core::arch::asm!("mrs {}, cntfrq_el0",out(reg)hz,options(nostack));
    }
    ticks().wrapping_sub(start) >= (hz / 1000) * ms
}

fn wait(offset: usize, mask: u32, want: u32, reason: &'static str) -> Result<()> {
    let start = ticks();
    for _ in 0..10_000_000 {
        if reg(IRQ) & ERRORS != 0 {
            return Err(failure("controller error"));
        }
        if reg(offset) & mask == want {
            return Ok(());
        }
        if elapsed(start, 250) {
            break;
        }
        core::hint::spin_loop();
    }
    Err(failure(reason))
}

fn power_on() -> Result<()> {
    let power = byte(POWER);
    if power & 1 != 0 {
        return Ok(());
    }
    // Only resume a retained voltage selection. Never guess a PMIC rail
    // or acknowledge a request to change I/O voltage.
    if !matches!(power & 14, 10 | 12 | 14) || reg(PWR_STATUS) & 15 != 0 {
        return Err(failure("unknown supply or pending power event"));
    }
    write8(POWER, power | 1);
    wait(PWR_STATUS, 2, 2, "BUS_ON timeout")?;
    let pending = reg(PWR_STATUS) & 15;
    // Qualcomm requires retrying CLEAR until the latch drops.
    for _ in 0..10 {
        write(PWR_CLEAR, pending);
        if reg(PWR_STATUS) & 15 == 0 {
            if pending != 2 {
                write(PWR_ACK, 10u32); // BUS_FAIL | IO_FAIL
                return Err(failure("unsupported power transition"));
            }
            write(PWR_ACK, 5u32); // BUS_SUCCESS | IO_SUCCESS
            return wait(0x28, 1 << 8, 1 << 8, "power latch timeout");
        }
    }
    Err(failure("power clear timeout"))
}

fn command(cmd: u8, arg: u32) -> Result<u32> {
    if !gpt::allowed(cmd) {
        return Err("forbidden command");
    }
    let flags: u32 = match cmd {
        0 => 0,
        1 => 2,     // R3
        2 => 9,     // R2
        7 => 0x1b,  // R1b
        17 => 0x3a, // R1 with data
        _ => 0x1a,
    };
    wait(STATE, 3, 0, "inhibit timeout")?;
    write(IRQ, EVENTS);
    let mode = if cmd == 17 {
        // Normalize LK's DMA selection without changing bus width or timing.
        write8(HOST_CTRL, byte(HOST_CTRL) & !DMA_SEL);
        write(BLOCK, ONE_SECTOR);
        let blk = reg(BLOCK);
        let host = byte(HOST_CTRL);
        let invalid = blk != ONE_SECTOR || host & DMA_SEL != 0;
        if arg == 0 || invalid {
            emmc_log!("[eMMC] PIO BLK={:08x} H1={:02x}", blk, host);
        }
        if invalid {
            return Err("PIO setup readback");
        }
        READ_COUNTED
    } else {
        0
    };
    write(8, arg);
    // Latch the transfer mode in the same bus transaction that starts CMD.
    write(MODE_CMD, (cmd as u32) << 24 | flags << 16 | mode);
    wait(IRQ, DONE, DONE, "command timeout")?;
    write(IRQ, DONE);
    let response = reg(0x10);
    if cmd >= 3 && response & 0xfffb_a080 != 0 {
        return Err(failure("card status error"));
    }
    if cmd == 7 {
        wait(STATE, 2, 0, "select busy timeout")?;
    }
    Ok(response)
}

fn reset_lines() {
    write8(SW_RESET, 0x06); // SW_RESET_CMD | SW_RESET_DAT
    let start = ticks();
    for _ in 0..100_000 {
        if byte(SW_RESET) & 0x06 == 0 || elapsed(start, 20) {
            break;
        }
        core::hint::spin_loop();
    }
    write(IRQ, EVENTS);
}

fn identify(rca: u32) -> Result<()> {
    // Only restart in legacy, one-bit identification mode. Require a
    // conservative divider for a source clock up to 400 MHz.
    let clk = half(CLOCK);
    let div = (clk >> 8) | ((clk & 0xc0) << 2);
    if byte(0x28) & 0x26 != 0 || half(0x3e) & 7 != 0 || div < 500 || clk & 0x20 != 0 {
        return Err("need LK legacy identification clock");
    }
    // Allow more than 74 initial clocks after enabling card clock.
    let start = ticks();
    for _ in 0..1_000_000 {
        if elapsed(start, 2) {
            break;
        }
        core::hint::spin_loop();
    }
    if !elapsed(start, 2) {
        return Err(failure("timer stalled"));
    }
    command(0, 0)?;
    let start = ticks();
    for _ in 0..1000 {
        let ocr = command(1, 0x40ff_8080)?;
        if ocr >> 31 != 0 {
            if ocr & (1 << 30) == 0 {
                return Err("byte-addressed eMMC");
            }
            command(2, 0)?;
            command(3, rca)?;
            return Ok(());
        }
        if elapsed(start, 1200) {
            break;
        }
        let pause = ticks();
        for _ in 0..100_000 {
            if elapsed(pause, 1) {
                break;
            }
            core::hint::spin_loop();
        }
    }
    Err(failure("CMD1 timeout"))
}

fn prepare(cold: bool) -> Result<()> {
    power_on()?;
    let clk = half(CLOCK);
    if clk & 1 == 0 {
        return Err(failure("internal clock off"));
    }
    wait(CLOCK, 2, 2, "clock unstable")?;
    if clk & 4 == 0 {
        write16(CLOCK, clk | 4);
    }
    if cold {
        identify(LK_RCAS[0])?;
    }
    let mut active_rca = None;
    let mut last_err = "CMD13 failed";
    for &rca in &LK_RCAS {
        match command(13, rca) {
            Ok(resp) => {
                active_rca = Some((rca, (resp >> 9) & 15));
                break;
            }
            Err(e) => {
                last_err = e;
                reset_lines();
            }
        }
    }
    let (rca, state) = match active_rca {
        Some(v) => v,
        None => return Err(last_err),
    };
    emmc_log!("[eMMC] RCA={} STATE={}", rca >> 16, state);
    match state {
        4 => {}
        3 => {
            command(7, rca)?;
        }
        0..=2 if !cold => {
            identify(rca)?;
            command(7, rca)?;
        }
        _ => return Err(failure("unsupported card state")),
    }
    if command(13, rca)? & 0x1f00 != 0x900 {
        return Err(failure("card not ready"));
    }
    // High-capacity eMMC 5.1 uses fixed 512-byte blocks; CMD16 is illegal in DDR/HS400.
    let host2 = half(0x3e) & 7;
    if host2 != 4 && host2 != 5 {
        command(16, 512)?;
    }
    Ok(())
}

fn block(lba: u32, data: &mut Sector) -> Result<()> {
    command(17, lba)?;
    wait(IRQ, READY, READY, "read ready timeout")?;
    wait(STATE, 1 << 11, 1 << 11, "FIFO timeout")?;
    write(IRQ, READY);
    for chunk in data.chunks_exact_mut(4) {
        chunk.copy_from_slice(&reg(0x20).to_le_bytes());
    }
    if let Err(reason) = wait(IRQ, TRANSFER, TRANSFER, "transfer timeout") {
        emmc_log!(
            "LBA={} HEAD={:08x}{:08x} END={:02x}{:02x}",
            lba,
            u32::from_be_bytes(data[..4].try_into().unwrap()),
            u32::from_be_bytes(data[4..8].try_into().unwrap()),
            data[510],
            data[511]
        );
        return Err(reason);
    }
    write(IRQ, TRANSFER);
    Ok(())
}

fn dump() -> Result<()> {
    let mut sector = [0; 512];
    block(0, &mut sector)?;
    if sector[510..] != [0x55, 0xaa]
        || !sector[446..510]
            .chunks_exact(16)
            .any(|p| p[4] == 0xee && p[8..12] == [1, 0, 0, 0])
    {
        return Err("missing protective MBR");
    }
    block(1, &mut sector)?;
    let table = Table::parse(&sector).ok_or("invalid GPT header")?;
    emmc_log!("[GPT] {} slots   start LBA   size", table.count());
    let mut cached = None;
    for i in 0..table.count() {
        let (lba, _) = table.location(i).ok_or("invalid GPT slot")?;
        if cached != Some(lba) {
            block(lba, &mut sector)?;
            cached = Some(lba);
        }
        if let Some((first, blocks, raw)) = table.entry(&sector, i) {
            let mut name = [0; 36];
            for (dst, pair) in name.iter_mut().zip(raw.chunks_exact(2)) {
                if pair == [0, 0] {
                    break;
                }
                *dst = if pair[1] == 0 { pair[0] } else { b'?' };
            }
            let label = core::str::from_utf8(&name)
                .unwrap_or("")
                .trim_end_matches('\0');
            let base = label
                .strip_suffix("_a")
                .or_else(|| label.strip_suffix("_b"))
                .unwrap_or(label);
            if matches!(
                base,
                "boot"
                    | "system"
                    | "vendor"
                    | "userdata"
                    | "recovery"
                    | "persist"
                    | "cache"
                    | "modem"
                    | "dtbo"
                    | "vbmeta"
                    | "super"
                    | "misc"
                    | "cust"
            ) {
                emmc_log!("{:<12} {:>10}  {} MiB", label, first, blocks / 2048);
            }
        }
    }
    Ok(())
}

pub fn probe_and_dump_gpt() -> Result<()> {
    let power = byte(POWER);
    emmc_log!("[eMMC] VER={:04x} CAP={:08x}", half(0xfe), reg(0x40));
    emmc_log!(
        "STATE={:08x} CLK={:04x} PWR={:02x} H1={:02x} H2={:04x}",
        reg(STATE),
        half(CLOCK),
        power,
        byte(0x28),
        half(0x3e)
    );
    let enable = reg(ENABLE);
    let signal = reg(SIGNAL);
    write(SIGNAL, 0u32);
    write(ENABLE, enable | EVENTS);
    write(IRQ, EVENTS);
    let result = prepare(power & 1 == 0).and_then(|_| dump());
    if let Err(reason) = result {
        emmc_log!("[eMMC] skipped: {}", reason);
    }
    write(IRQ, EVENTS);
    write(ENABLE, enable);
    write(SIGNAL, signal);
    result
}
