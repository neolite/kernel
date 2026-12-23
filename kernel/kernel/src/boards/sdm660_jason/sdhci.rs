//! Serialized GPT probe and read-only system and vendor partitions. Single-sector ADMA2 reads only.
use super::{
    config::{SDHCI_BASE, SDHCI_DMA_PHYS, SDHCI_DMA_SIZE, SDHCI_DMA_VIRT},
    gpt::{self, PartitionSlice, Sector, Table},
};
use crate::{
    devices::{
        block::{Block, BlockDriverOps, ErrorType},
        DeviceId, DeviceManager,
    },
    kearly_println,
    sync::SpinLock,
};
use alloc::{string::String, sync::Arc};
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

static CONTROLLER: SpinLock<Option<PartitionSlice>> = SpinLock::new(None);
static VENDOR_SLICE: SpinLock<Option<PartitionSlice>> = SpinLock::new(None);
static CACHE_SLICE: SpinLock<Option<PartitionSlice>> = SpinLock::new(None);
static LOG_LOCK: SpinLock<()> = SpinLock::new(());
static USE_CMD18: AtomicBool = AtomicBool::new(true);
static LOGGED_CMD18_OK: AtomicBool = AtomicBool::new(false);

const LOG_CAP: usize = 8192;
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
                // Never form a mutable reference overlapping a published log slice.
                let dst = core::ptr::addr_of_mut!(LOG_BUF).cast::<u8>().add(len);
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, n);
            }
            LOG_LEN.store(len + n, Ordering::Release);
        }
        Ok(())
    }
}

macro_rules! emmc_log {
    ($($arg:tt)*) => {{
        append_log(format_args!($($arg)*));
    }};
}

pub fn append_log(args: core::fmt::Arguments<'_>) {
    let _guard = LOG_LOCK.lock();
    kearly_println!("{}", args);
    let _ = writeln!(LogBuf, "{}", args);
}

/// Writers only extend the published prefix, never overwrite it.
pub fn saved_log_bytes() -> &'static [u8] {
    let len = LOG_LEN.load(Ordering::Acquire).min(LOG_CAP);
    unsafe { core::slice::from_raw_parts(core::ptr::addr_of!(LOG_BUF).cast::<u8>(), len) }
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
const MAX_MULTI_SECTORS: usize = 64; // 32 KiB per CMD18 transaction
const MODE_CMD: usize = 0x0c;
const READ_COUNTED: u32 = (1 << 4) | (1 << 1) | 1; // READ | BLK_CNT_EN | DMA_EN
const READ_MULTI_AUTO12: u32 = (1 << 5) | (1 << 4) | (1 << 2) | (1 << 1) | 1; // MULTI | READ | AUTO_CMD12 | BLK_CNT_EN | DMA_EN
const WRITE_COUNTED: u32 = (1 << 1) | 1; // BLK_CNT_EN | DMA_EN (DATA_OUT)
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
const ADMA_ERR: usize = 0x54;
const ADMA_LO: usize = 0x58;
const ADMA_HI: usize = 0x5c;
const ADMA64: u8 = 0x18;
const DATA_OFFSET: usize = 0x100;
const _: () = assert!(DATA_OFFSET + MAX_MULTI_SECTORS * 512 <= SDHCI_DMA_SIZE);
const ERRORS: u32 = 0x07ff_8000;
const EVENTS: u32 = ERRORS | DONE | TRANSFER;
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
    command_data(cmd, arg, 1)
}

fn command_data(cmd: u8, arg: u32, sectors: usize) -> Result<u32> {
    if !gpt::allowed(cmd) && !gpt::allowed_write_lba(cmd, arg, *CACHE_SLICE.lock()) {
        return Err("forbidden command");
    }
    let flags: u32 = match cmd {
        0 => 0,
        1 => 2,               // R3
        2 => 9,               // R2
        7 => 0x1b,            // R1b
        17 | 18 | 24 => 0x3a, // R1 with data
        _ => 0x1a,
    };
    wait(STATE, 3, 0, "inhibit timeout")?;
    write(IRQ, EVENTS);
    let mode = if cmd == 17 || cmd == 18 || cmd == 24 {
        let count = if cmd == 18 { sectors } else { 1 };
        if count == 0 || count > MAX_MULTI_SECTORS {
            return Err("invalid sector count");
        }
        let byte_len = (count * 512) as u32;
        let blk_reg = ((count as u32) << 16) | 512;
        // SDHCI v3 ADMA64: 12-byte little-endian descriptor, then padding.
        // VALID | END | TRAN, with a byte length in the upper halfword.
        let addr = SDHCI_DMA_PHYS + DATA_OFFSET;
        let desc = [(byte_len << 16) | 0x23, addr as u32, (addr >> 32) as u32, 0];
        for (i, word) in desc.into_iter().enumerate() {
            unsafe { core::ptr::write_volatile((SDHCI_DMA_VIRT + 4 * i) as *mut u32, word) };
        }
        unsafe { core::arch::asm!("dsb sy", options(nostack, preserves_flags)) };
        write8(HOST_CTRL, (byte(HOST_CTRL) & !DMA_SEL) | ADMA64);
        write(ADMA_LO, SDHCI_DMA_PHYS as u32);
        write(ADMA_HI, (SDHCI_DMA_PHYS >> 32) as u32);
        write(BLOCK, blk_reg);
        let blk = reg(BLOCK);
        let host = byte(HOST_CTRL);
        let invalid = blk != blk_reg
            || host & DMA_SEL != ADMA64
            || reg(ADMA_LO) != SDHCI_DMA_PHYS as u32
            || reg(ADMA_HI) != (SDHCI_DMA_PHYS >> 32) as u32;
        if (cmd != 18 && arg == 0) || invalid {
            emmc_log!("[eMMC] ADMA64 BLK={:08x} H1={:02x}", blk, host);
        }
        if invalid {
            return Err("ADMA64 setup readback");
        }
        match cmd {
            17 => READ_COUNTED,
            18 => READ_MULTI_AUTO12,
            _ => WRITE_COUNTED,
        }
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
    let transfer = command(17, lba).and_then(|_| wait(IRQ, TRANSFER, TRANSFER, "transfer timeout"));
    if let Err(reason) = transfer {
        emmc_log!("LBA={} ADMA_ERR={:02x}", lba, byte(ADMA_ERR));
        // Stop any outstanding DMA before restoring the interrupt enables.
        reset_lines();
        return Err(reason);
    }
    // Only consume the uncached buffer once the controller has released it.
    unsafe { core::arch::asm!("dsb sy", options(nostack, preserves_flags)) };
    for (i, chunk) in data.chunks_exact_mut(4).enumerate() {
        let addr = SDHCI_DMA_VIRT + DATA_OFFSET + 4 * i;
        let word = unsafe { core::ptr::read_volatile(addr as *const u32) };
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    write(IRQ, TRANSFER);
    Ok(())
}

fn multi_blocks(lba: u32, dst: &mut [u8]) -> Result<()> {
    let sectors = dst.len() / 512;
    let transfer = command_data(18, lba, sectors)
        .and_then(|_| wait(IRQ, TRANSFER, TRANSFER, "CMD18 transfer timeout"))
        .and_then(|_| {
            if half(0x3c) != 0 {
                Err(failure("auto CMD12 error"))
            } else {
                Ok(())
            }
        });
    if let Err(reason) = transfer {
        emmc_log!("CMD18 LBA={} n={} ADMA_ERR={:02x}", lba, sectors, byte(ADMA_ERR));
        reset_lines();
        return Err(reason);
    }
    unsafe { core::arch::asm!("dsb sy", options(nostack, preserves_flags)) };
    for (i, chunk) in dst.chunks_exact_mut(4).enumerate() {
        let addr = SDHCI_DMA_VIRT + DATA_OFFSET + 4 * i;
        let word = unsafe { core::ptr::read_volatile(addr as *const u32) };
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    write(IRQ, TRANSFER);
    Ok(())
}

fn read_multi_locked(lba: u32, dst: &mut [u8]) -> Result<()> {
    let _guard = CONTROLLER.lock();
    with_events(|| multi_blocks(lba, dst))
}

fn read_blocks_range(first: u32, buf: &mut [u8]) -> core::result::Result<(), EmmcBlockError> {
    let mut off = 0usize;
    let total_sectors = buf.len() / 512;
    while off < total_sectors {
        let remain = total_sectors - off;
        let n = remain.min(MAX_MULTI_SECTORS);
        let lba = first + off as u32;
        let dst = &mut buf[off * 512..(off + n) * 512];
        if n >= 2 && USE_CMD18.load(Ordering::Acquire) {
            match read_multi_locked(lba, dst) {
                Ok(()) => {
                    if !LOGGED_CMD18_OK.swap(true, Ordering::AcqRel) {
                        emmc_log!("[eMMC] CMD18 multi-block active (first n={} LBA={})", n, lba);
                    }
                    off += n;
                    continue;
                }
                Err(reason) => {
                    USE_CMD18.store(false, Ordering::Release);
                    emmc_log!(
                        "[eMMC] CMD18 LBA={} n={} failed ({}) -> fallback CMD17",
                        lba,
                        n,
                        reason
                    );
                }
            }
        }
        for (i, chunk) in dst.chunks_exact_mut(512).enumerate() {
            let slba = lba + i as u32;
            let sector = chunk.try_into().map_err(|_| EmmcBlockError::InvalidRange)?;
            read_sector_locked(slba, sector).map_err(|reason| {
                emmc_log!("[eMMC] CMD17 LBA={} failed: {}", slba, reason);
                EmmcBlockError::Read(reason)
            })?;
        }
        off += n;
    }
    Ok(())
}

fn write_block(lba: u32, data: &Sector) -> Result<()> {
    // Double-check against the locked cache slice before touching DMA or bus.
    if !gpt::allowed_write_lba(24, lba, *CACHE_SLICE.lock()) {
        return Err("write outside cache partition");
    }
    for (i, chunk) in data.chunks_exact(4).enumerate() {
        let word = u32::from_le_bytes(chunk.try_into().unwrap());
        let addr = SDHCI_DMA_VIRT + DATA_OFFSET + 4 * i;
        unsafe { core::ptr::write_volatile(addr as *mut u32, word) };
    }
    unsafe { core::arch::asm!("dsb sy", options(nostack, preserves_flags)) };
    let transfer = command(24, lba)
        .and_then(|_| wait(IRQ, TRANSFER, TRANSFER, "write transfer timeout"))
        .and_then(|_| wait(STATE, 2, 0, "write busy timeout"));
    if let Err(reason) = transfer {
        emmc_log!("WRITE LBA={} ADMA_ERR={:02x}", lba, byte(ADMA_ERR));
        reset_lines();
        return Err(reason);
    }
    write(IRQ, TRANSFER);
    Ok(())
}

fn dump() -> Result<(Option<PartitionSlice>, Option<PartitionSlice>, Option<PartitionSlice>)> {
    let mut cust = None;
    let mut vendor = None;
    let mut system = None;
    let mut cache = None;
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
            if label == "system" {
                if system.is_some() {
                    return Err("duplicate system partition");
                }
                system = Some(PartitionSlice {
                    start: u32::try_from(first).map_err(|_| "system LBA overflow")?,
                    blocks,
                });
            }
            if label == "cache" {
                if cache.is_some() {
                    return Err("duplicate cache partition");
                }
                cache = Some(PartitionSlice {
                    start: u32::try_from(first).map_err(|_| "cache LBA overflow")?,
                    blocks,
                });
            }
            if matches!(label, "cust" | "vendor") {
                if let Ok(start) = u32::try_from(first) {
                    let slot = if label == "cust" {
                        &mut cust
                    } else {
                        &mut vendor
                    };
                    *slot = Some(PartitionSlice { start, blocks });
                } else {
                    emmc_log!("[GPT] skipping {}: LBA overflow", label);
                }
            }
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
    // Jason repurposes cust for vendor. Prefer an explicit vendor if both exist.
    let resolved_vendor = vendor.or(cust);
    let safe_cache = cache.filter(|c| {
        let overlaps = |other: Option<PartitionSlice>| {
            let Some(o) = other else { return false };
            let c_start = u64::from(c.start);
            let c_end = c_start.saturating_add(c.blocks);
            let o_start = u64::from(o.start);
            let o_end = o_start.saturating_add(o.blocks);
            c_start < o_end && o_start < c_end
        };
        if overlaps(system) || overlaps(vendor) || overlaps(cust) {
            emmc_log!("[GPT] REJECTED cache: overlaps system/vendor/cust");
            false
        } else {
            true
        }
    });
    Ok((system, resolved_vendor, safe_cache))
}

pub fn probe_and_dump_gpt() -> Result<()> {
    let mut system = CONTROLLER.lock();
    *system = None;
    *VENDOR_SLICE.lock() = None;
    *CACHE_SLICE.lock() = None;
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
    const REQUIRED: u32 = (1 << 19) | (1 << 28); // ADMA2 and v3 64-bit addressing
    if reg(0x40) & REQUIRED != REQUIRED {
        emmc_log!("[eMMC] ADMA64 unsupported");
        return Err("ADMA64 unsupported");
    }
    let result = with_events(|| {
        prepare(power & 1 == 0)?;
        let (system_slice, vendor_slice, cache_slice) = dump()?;
        *system = system_slice;
        *VENDOR_SLICE.lock() = vendor_slice;
        *CACHE_SLICE.lock() = cache_slice;
        Ok(())
    });
    if let Err(reason) = result {
        emmc_log!("[eMMC] skipped: {}", reason);
    }
    result
}

// Caller holds CONTROLLER for the entire transaction including IRQ cleanup.
fn with_events(operation: impl FnOnce() -> Result<()>) -> Result<()> {
    let enable = reg(ENABLE);
    let signal = reg(SIGNAL);
    write(SIGNAL, 0u32);
    write(ENABLE, enable | EVENTS);
    write(IRQ, EVENTS);
    let result = operation();
    write(IRQ, EVENTS);
    write(ENABLE, enable);
    write(SIGNAL, signal);
    result
}

fn read_sector_locked(lba: u32, sector: &mut Sector) -> Result<()> {
    let _guard = CONTROLLER.lock();
    with_events(|| block(lba, sector))
}

fn write_sector_locked(lba: u32, sector: &Sector) -> Result<()> {
    let _guard = CONTROLLER.lock();
    with_events(|| write_block(lba, sector))
}

#[derive(Debug, thiserror::Error)]
enum EmmcBlockError {
    #[error("read-only eMMC")]
    ReadOnly,
    #[error("invalid eMMC sector range")]
    InvalidRange,
    #[error("eMMC read failed: {0}")]
    Read(&'static str),
}

impl embedded_io::Error for EmmcBlockError {
    fn kind(&self) -> embedded_io::ErrorKind {
        use embedded_io::ErrorKind;
        match self {
            Self::ReadOnly => ErrorKind::PermissionDenied,
            Self::InvalidRange => ErrorKind::InvalidInput,
            Self::Read(_) => ErrorKind::Other,
        }
    }
}

struct EmmcReadOnlyBlock {
    minor: usize,
    slice: PartitionSlice,
}

impl ErrorType for EmmcReadOnlyBlock {
    type Error = EmmcBlockError;
}

impl BlockDriverOps for EmmcReadOnlyBlock {
    fn device_id(&self) -> DeviceId {
        DeviceId::new(179, self.minor)
    }

    fn is_read_only(&self) -> bool {
        !PartitionSlice::allow_write()
    }

    fn capacity(&self) -> u64 {
        self.slice.blocks
    }

    fn sector_size(&self) -> u16 {
        512
    }

    fn read_blocks(
        &mut self,
        block_id: usize,
        buf: &mut [u8],
    ) -> core::result::Result<(), Self::Error> {
        let first = self
            .slice
            .translate(block_id as u64, (buf.len() / 512) as u64);
        let Some(first) = first.filter(|_| buf.len() % 512 == 0) else {
            emmc_log!("[eMMC] invalid block={} bytes={}", block_id, buf.len());
            return Err(EmmcBlockError::InvalidRange);
        };
        read_blocks_range(first, buf)
    }

    fn write_blocks(
        &mut self,
        _block_id: usize,
        _buf: &[u8],
    ) -> core::result::Result<(), Self::Error> {
        Err(EmmcBlockError::ReadOnly)
    }

    fn flush(&mut self) -> core::result::Result<(), Self::Error> {
        Ok(())
    }
}

pub fn register_system_block() -> bool {
    let slice = *CONTROLLER.lock();
    register_partition("emmc-system", 1, slice)
}

pub fn register_vendor_block() -> bool {
    let slice = *VENDOR_SLICE.lock();
    register_partition("emmc-vendor", 2, slice)
}

/// Read-write block device strictly restricted to the GPT `cache` partition (256 MiB).
/// Never aliases `system`, `vendor`/`cust`, `userdata`, `boot`, `recovery`, or `modem`.
struct EmmcCacheBlock {
    minor: usize,
    slice: PartitionSlice,
}

impl ErrorType for EmmcCacheBlock {
    type Error = EmmcBlockError;
}

impl BlockDriverOps for EmmcCacheBlock {
    fn device_id(&self) -> DeviceId {
        DeviceId::new(179, self.minor)
    }

    fn is_read_only(&self) -> bool {
        false
    }

    fn capacity(&self) -> u64 {
        self.slice.blocks
    }

    fn sector_size(&self) -> u16 {
        512
    }

    fn read_blocks(
        &mut self,
        block_id: usize,
        buf: &mut [u8],
    ) -> core::result::Result<(), Self::Error> {
        let first = self
            .slice
            .translate(block_id as u64, (buf.len() / 512) as u64);
        let Some(first) = first.filter(|_| buf.len() % 512 == 0) else {
            return Err(EmmcBlockError::InvalidRange);
        };
        read_blocks_range(first, buf)
    }

    fn write_blocks(
        &mut self,
        block_id: usize,
        buf: &[u8],
    ) -> core::result::Result<(), Self::Error> {
        let first = self
            .slice
            .translate(block_id as u64, (buf.len() / 512) as u64);
        let Some(first) = first.filter(|_| buf.len() % 512 == 0) else {
            return Err(EmmcBlockError::InvalidRange);
        };
        for (index, chunk) in buf.chunks_exact(512).enumerate() {
            let lba = first + index as u32;
            if !gpt::allowed_write_lba(24, lba, Some(self.slice)) {
                return Err(EmmcBlockError::ReadOnly);
            }
            let sector: &Sector = chunk.try_into().map_err(|_| EmmcBlockError::InvalidRange)?;
            write_sector_locked(lba, sector).map_err(|reason| {
                emmc_log!("[eMMC] CMD24 LBA={} failed: {}", lba, reason);
                EmmcBlockError::Read(reason)
            })?;
        }
        Ok(())
    }

    fn flush(&mut self) -> core::result::Result<(), Self::Error> {
        Ok(())
    }
}

pub fn register_cache_block_ro() -> bool {
    let slice = *CACHE_SLICE.lock();
    let ok = register_partition("emmc-cache", 3, slice);
    if ok {
        if let Some(s) = slice {
            emmc_log!("[eMMC] registered RO emmc-cache start={} blocks={}", s.start, s.blocks);
        }
    }
    ok
}

pub fn register_cache_block_rw() -> bool {
    let Some(slice) = *CACHE_SLICE.lock() else {
        emmc_log!("[eMMC] no cache partition");
        return false;
    };
    let driver = Arc::new(SpinLock::new(EmmcCacheBlock { slice, minor: 3 }));
    let result = Block::<EmmcBlockError, 512>::new("emmc-cache", driver).and_then(|block| {
        DeviceManager::get().register_device(String::from("emmc-cache"), Arc::new(block))
    });
    if let Err(err) = result {
        emmc_log!("[eMMC] register emmc-cache failed: {:?}", err);
        return false;
    }
    emmc_log!("[eMMC] registered RW emmc-cache start={} blocks={}", slice.start, slice.blocks);
    true
}

fn register_partition(name: &'static str, minor: usize, slice: Option<PartitionSlice>) -> bool {
    let Some(slice) = slice else {
        emmc_log!("[eMMC] no partition for {}", name);
        return false;
    };
    let driver = Arc::new(SpinLock::new(EmmcReadOnlyBlock { slice, minor }));
    let result = Block::<EmmcBlockError, 512>::new(name, driver).and_then(|block| {
        DeviceManager::get().register_device(String::from(name), Arc::new(block))
    });
    if let Err(err) = result {
        emmc_log!("[eMMC] register {} failed: {:?}", name, err);
        return false;
    }
    true
}
