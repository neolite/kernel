//! One-shot TD4322 PDT read. Leave shared display rails, pins and clocks alone.
use super::config::{GCC_BASE, QUP_I2C4_BASE};
use core::ptr::{read_volatile, write_volatile};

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
// QUP v2: 0x408 enables v2 tags. Bus errors are in 0x404.
const I2C_STATUS: usize = 0x404;
const MASTER_GEN: usize = 0x408;
const BUS_ACTIVE: u32 = 1 << 8;
const VALID: u32 = 1 << 2;
const MASTER: u32 = 1 << 4;
const RUN: u32 = 1;
const PAUSE: u32 = 3;
const POLLS: usize = 32_768;

fn read(offset: usize) -> u32 {
    // SAFETY: callers use aligned registers within the board's mapped QUP page.
    unsafe { read_volatile((QUP_I2C4_BASE + offset) as *const u32) }
}

fn write(offset: usize, value: u32) {
    // SAFETY: only used for the idle, clocked QUP4 during single-threaded boot.
    unsafe { write_volatile((QUP_I2C4_BASE + offset) as *mut u32, value) }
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

fn read_pdt() -> Result<[u8; 6], &'static str> {
    const START: u8 = 0x81;
    const WRITE: u8 = 0x82;
    const READ_STOP: u8 = 0x87;
    const ADDR: u8 = 0x20 << 1;
    // Select RMI page zero, set the first PDT entry pointer, then read
    // six descriptor bytes. Repeated STARTs keep this a single transfer.
    let tx = [
        START,
        ADDR,
        WRITE,
        2,
        0xff,
        0,
        START,
        ADDR,
        WRITE,
        1,
        0xe9,
        START,
        ADDR | 1,
        READ_STOP,
        6,
    ];
    write(CONFIG, (2 << 8) | 7); // I2C mini-core, eight bits per item
    write(MASTER_GEN, 1);
    wait_state(0)?;
    write(IO_MODE, (1 << 15) | (1 << 14)); // packed FIFO in both directions
    write(WRITE_COUNT, tx.len() as u32);
    write(READ_COUNT, 8); // response tag and count precede the descriptor
    write(STATE, RUN);
    wait_state(RUN)?;
    // FS divider 247 gives at most 100 kHz for either 19.2 or 50 MHz.
    write(CLK_CTL, (3 << 8) | 247);
    write(STATE, PAUSE);
    wait_state(PAUSE)?;
    for chunk in tx.chunks(4) {
        if read(OPERATIONAL) & (1 << 6) != 0 {
            return Err("output FIFO full");
        }
        let mut word = [0; 4];
        word[..chunk.len()].copy_from_slice(chunk);
        write(OUT_FIFO, u32::from_le_bytes(word));
    }
    write(STATE, RUN);
    wait_state(RUN)?;
    for _ in 0..POLLS {
        let op = read(OPERATIONAL);
        let status = read(I2C_STATUS);
        check_status(status)?;
        if op & (1 << 11) == 0 || status & BUS_ACTIVE != 0 {
            continue;
        }
        let mut rx = [0; 8];
        for chunk in rx.chunks_mut(4) {
            if read(OPERATIONAL) & (1 << 5) == 0 {
                return Err("short PDT response");
            }
            chunk.copy_from_slice(&read(IN_FIFO).to_le_bytes());
        }
        let [_, _, query, command, control, data, irq, function] = rx;
        if function == 0 || function == 0xff {
            return Err("empty PDT");
        }
        return Ok([query, command, control, data, irq, function]);
    }
    Err("PDT transfer timeout")
}

fn try_probe() -> Result<[u8; 6], &'static str> {
    // SDM660 GCC BLSP1 AHB and QUP4 I2C branch clock registers. A poll
    // limit alone cannot protect against an access to an unclocked block.
    for offset in [0x17004, 0x1f008] {
        // SAFETY: both branch registers lie within the mapped GCC range.
        let branch = unsafe { read_volatile((GCC_BASE + offset) as *const u32) };
        if branch & (1 << 31) != 0 || (offset == 0x1f008 && branch & 1 == 0) {
            return Err("BLSP1 or QUP4 clock off");
        }
    }
    let version = read(HW_VERSION);
    let state = read(STATE);
    let config = read(CONFIG);
    let status = read(I2C_STATUS);
    crate::kearly_println!(
        "[TOUCH] QUP_HW_VERSION={:#x} QUP_STATE={:#x} QUP_CONFIG={:#x} QUP_I2C_STATUS={:#x} MASTER_GEN(0x408)={:#x}",
        version, state, config, status, read(MASTER_GEN)
    );
    if version == 0 || version == u32::MAX || state & (VALID | 3) != VALID {
        return Err("QUP unavailable or not in reset");
    }
    if status & BUS_ACTIVE != 0 || !matches!((config >> 8) & 0xf, 0 | 2) {
        return Err("controller busy");
    }
    check_status(status)?;
    let result = read_pdt();
    // Abort on every error path without waiting for reset completion.
    write(SW_RESET, 1);
    result
}

pub fn probe() {
    match try_probe() {
        Ok(pdt) => crate::kearly_println!(
            "[TOUCH] 0x20 page 0 PDT F{:02x} query={:#x}",
            pdt[5],
            pdt[0]
        ),
        Err(reason) => crate::kearly_println!("[TOUCH] skipped: {}", reason),
    }
}
