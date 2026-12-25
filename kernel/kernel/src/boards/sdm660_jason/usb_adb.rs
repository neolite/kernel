//! Polling USB debug gadget for LK handoff. No shell interpreter or authentication.
//! Only the worker owns the controller and the reserved splash DMA range.
use super::{adb_proto::*, config::*, fb_console, sdhci};
use crate::{arch::aarch64::psci, kearly_println, scheduler, sync::SpinLock, thread, time::Tick};
use core::{
    fmt::{self, Write},
    ptr::{read_volatile, write_volatile},
};

type Result<T> = core::result::Result<T, &'static str>;
fn barrier() {
    unsafe { core::arch::asm!("dsb sy", options(nostack, preserves_flags)) }
}
pub fn reboot_to_fastboot() -> ! {
    crate::vfs::unmount_cache_rw_for_reboot();
    unsafe { write_volatile(IMEM_RESTART_REASON_VIRT as *mut u32, 0x7766_5500) }
    barrier();
    psci::system_reset(0x8400_0000)
}

const GCTL: usize = 0xc110;
const DSBLCLKGTNG: u32 = 1;
const GUSB2PHYCFG: usize = 0xc200;
const SUSPHY: u32 = 1 << 6;
const ENBLSLPM: u32 = 1 << 8;
const PHYSOFTRST: u32 = 1 << 31;
const QGENERAL: usize = 0xf8808;
const QHS: usize = 0xf8810;
const QSS: usize = 0xf8830;
const UTMI_OTG_VBUS_VALID: u32 = 1 << 20;
const SW_SESSVLD_SEL: u32 = 1 << 28;
const LANE0_PWR_PRESENT: u32 = 1 << 24;
const GSNPSID: usize = 0xc120;
const GEVNTADRLO: usize = 0xc400;
const GEVNTADRHI: usize = 0xc404;
const GEVNTSIZ: usize = 0xc408;
const GEVNTCOUNT: usize = 0xc40c;
const DCFG: usize = 0xc700;
const DCTL: usize = 0xc704;
const DEVTEN: usize = 0xc708;
const DSTS: usize = 0xc70c;
const DALEPENA: usize = 0xc720;
const RUN_STOP: u32 = 1 << 31;
const CSFTRST: u32 = 1 << 30;
const DEVCTRLHLT: u32 = 1 << 22;
const ADDR_MASK: u32 = 127 << 3;

fn reg(offset: usize) -> u32 {
    let v = unsafe { read_volatile((DWC3_BASE + offset) as *const u32) };
    barrier();
    v
}
fn write(offset: usize, value: u32) {
    barrier();
    unsafe { write_volatile((DWC3_BASE + offset) as *mut u32, value) };
    barrier()
}
fn wait(offset: usize, mask: u32, want: u32) -> Result<u32> {
    for _ in 0..1_000_000 {
        let v = reg(offset);
        if v & mask == want {
            return Ok(v);
        }
        core::hint::spin_loop();
    }
    Err("DWC3 register timeout")
}

// Only the worker accesses MMIO. The framebuffer replays a consistent copy.
#[derive(Clone, Copy)]
struct Status {
    id: u32,
    dsts: u32,
    dctl: u32,
    qhs: u32,
    general: u32,
    dcfg: u32,
    pd: u32,
    clamp: u32,
    usb2: u32,
    events: u32,
    recent: [u32; 6],
    setup_lo: u32,
    setup_hi: u32,
    error: Option<&'static str>,
}
static SAVED: SpinLock<Result<Status>> = SpinLock::new(Err("worker pending"));

impl Status {
    fn print(self) {
        if let Some(reason) = self.error {
            kearly_println!("[USB] ERR {}", reason);
        } else {
            kearly_println!("[USB] READY");
        }
        kearly_println!(
            "[USB] ID={:08x} DSTS={:08x} DCTL={:08x}",
            self.id,
            self.dsts,
            self.dctl
        );
        kearly_println!(
            "QHS={:08x} GUSB2={:08x} evts={}",
            self.qhs,
            self.usb2,
            self.events
        );
        kearly_println!(
            "EV={:08x} {:08x} {:08x} {:08x} {:08x} {:08x}",
            self.recent[0],
            self.recent[1],
            self.recent[2],
            self.recent[3],
            self.recent[4],
            self.recent[5]
        );
        kearly_println!(
            "SETUP={:08x} {:08x} DCFG={:08x}",
            self.setup_lo,
            self.setup_hi,
            self.dcfg
        );
    }
}

pub fn dump_saved_log() {
    static SHOWN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    if SHOWN.swap(true, core::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let status = *SAVED.irqsave_lock();
    match status {
        Ok(status) => status.print(),
        Err(message) => kearly_println!("[USB] {}", message),
    }
}

fn save_status(events: u32, recent: [u32; 6], error: Option<&'static str>) -> Status {
    let status = Status {
        id: reg(GSNPSID),
        dsts: reg(DSTS),
        dctl: reg(DCTL),
        qhs: reg(QHS),
        general: reg(QGENERAL),
        dcfg: reg(DCFG),
        pd: phy_power(),
        clamp: clamp_state(),
        usb2: reg(GUSB2PHYCFG),
        events,
        recent,
        setup_lo: dma_read_u32(SETUP),
        setup_hi: dma_read_u32(SETUP + 4),
        error,
    };
    *SAVED.irqsave_lock() = Ok(status);
    status
}

// QUSB2 v1, qusb@c012000. Keep the LK clock and regulator votes.
const PHY_POWERDOWN: usize = QUSB2_BASE + 0xb4;
const CLAMP_N_EN: u32 = 1 << 5;
const FREEZIO_N: u32 = 1 << 1;
const POWER_DOWN: u32 = 1;
const JASON_PHY_INIT: [(u32, usize); 10] = [
    (0xf8, 0x80),
    (0x2f, 0x84),
    (0x83, 0x88),
    (0xc0, 0x8c),
    (0x30, 0x08),
    (0x79, 0x0c),
    (0x21, 0x10),
    (0x14, 0x9c),
    (0x9f, 0x1c),
    (0x00, 0x18),
];

fn phy_power() -> u32 {
    unsafe { read_volatile(PHY_POWERDOWN as *const u32) }
}
fn clamp_state() -> u32 {
    unsafe { read_volatile(TCSR_USB2_CLAMP_VIRT as *const u32) }
}
fn phy_delay() {
    let until = crate::time::now() + core::time::Duration::from_millis(1);
    while crate::time::now() < until {
        core::hint::spin_loop();
    }
}

fn init_qusb2() -> Result<()> {
    let clamp = clamp_state();
    let pd = phy_power();
    kearly_println!("[USB] PRE QPHY_PD={:02x} CLAMP={:08x}", pd, clamp);
    // Active-low external clamp. Leave unrelated TCSR bits intact.
    if clamp & 1 == 0 {
        unsafe { write_volatile(TCSR_USB2_CLAMP_VIRT as *mut u32, clamp | 1) };
        barrier();
        if clamp_state() & 1 == 0 {
            return Err("PHY clamp stuck");
        }
    }
    let down = pd | CLAMP_N_EN | FREEZIO_N | POWER_DOWN;
    // All offsets are aligned within the dedicated PHY MMIO page.
    unsafe {
        write_volatile(PHY_POWERDOWN as *mut u32, down);
        barrier();
        for (value, offset) in JASON_PHY_INIT {
            write_volatile((QUSB2_BASE + offset) as *mut u32, value);
        }
        barrier();
        write_volatile(PHY_POWERDOWN as *mut u32, down & !POWER_DOWN);
    }
    barrier();
    phy_delay();
    if phy_power() & POWER_DOWN != 0 {
        return Err("PHY power down");
    }
    write(GUSB2PHYCFG, reg(GUSB2PHYCFG) | PHYSOFTRST);
    phy_delay();
    write(GUSB2PHYCFG, reg(GUSB2PHYCFG) & !PHYSOFTRST);
    Ok(())
}

fn wake_phy() {
    write(GCTL, (reg(GCTL) & !(3 << 12)) | (2 << 12) | DSBLCLKGTNG);
    write(GUSB2PHYCFG, reg(GUSB2PHYCFG) & !(SUSPHY | ENBLSLPM));
}

const ENABLE_CDC_ACM: bool = !cfg!(android_compat);

// Event ring at offset zero. One aligned TRB per physical endpoint.
const RING: usize = 4096;
const SETUP: usize = 0x1100;
const CONTROL: usize = 0x1200;
const OUT: usize = 0x2000;
const INPUT: usize = 0xa000;
const CDC_OUT: usize = 0x12000;
const CDC_IN: usize = 0x13000;
const CDC_BUF_LEN: usize = 4096;
const _: () = assert!(
    INPUT + MAX_PAYLOAD <= CDC_OUT
        && CDC_IN + CDC_BUF_LEN <= DWC3_DMA_SIZE
        && DWC3_DMA_PHYS >= FB_PHYS_ADDR + FB_WIDTH * FB_HEIGHT * 4
);
fn trb(ep: usize) -> usize {
    RING + 16 * ep
}
fn phys(offset: usize) -> u32 {
    (DWC3_DMA_PHYS + offset) as u32
}
fn dma_write_u32(offset: usize, v: u32) {
    assert!(offset % 4 == 0 && offset <= DWC3_DMA_SIZE - 4);
    unsafe { write_volatile((DWC3_DMA_VIRT + offset) as *mut u32, v) };
    barrier()
}
fn dma_read_u32(offset: usize) -> u32 {
    assert!(offset % 4 == 0 && offset <= DWC3_DMA_SIZE - 4);
    barrier();
    let v = unsafe { read_volatile((DWC3_DMA_VIRT + offset) as *const u32) };
    barrier();
    v
}
fn dma_write_bytes(offset: usize, data: &[u8]) {
    assert!(offset <= DWC3_DMA_SIZE && data.len() <= DWC3_DMA_SIZE - offset);
    for (i, &b) in data.iter().enumerate() {
        unsafe { write_volatile((DWC3_DMA_VIRT + offset + i) as *mut u8, b) }
    }
    barrier()
}
fn dma_read_bytes(offset: usize, data: &mut [u8]) {
    assert!(offset <= DWC3_DMA_SIZE && data.len() <= DWC3_DMA_SIZE - offset);
    barrier();
    for (i, b) in data.iter_mut().enumerate() {
        *b = unsafe { read_volatile((DWC3_DMA_VIRT + offset + i) as *const u8) }
    }
    barrier()
}

const DEPCFG: u32 = 1;
const DEPXFERCFG: u32 = 2;
const SETSTALL: u32 = 4;
const CLEARSTALL: u32 = 5;
const STARTTRANSFER: u32 = 6;
const ENDTRANSFER: u32 = 8;
const DEPSTARTCFG: u32 = 9;
fn command(ep: usize, cmd: u32, p0: u32, p1: u32) -> Result<u32> {
    let base = 0xc800 + 16 * ep;
    write(base, 0);
    write(base + 4, p1);
    write(base + 8, p0);
    write(base + 12, cmd | 1 << 10);
    let result = wait(base + 12, 1 << 10, 0)?;
    if result & 0xf000 != 0 {
        kearly_println!("[USB] ep={} cmd={:x} result={:x}", ep, cmd, result);
        return Err("endpoint command failed");
    }
    Ok((result >> 16) & 127)
}
fn configure(ep: usize, mps: u32, modify: bool) -> Result<()> {
    let mut p0 = mps << 3;
    let mut p1 = (ep as u32) << 25 | 1 << 8;
    if ep < 2 {
        p1 |= 1 << 10;
    } else if ep == 7 {
        // EP3 IN Interrupt for CDC-ACM notifications (interval 2^(9-1) microframes = 32ms)
        p0 |= 3 << 1;
        p1 |= 8 << 16;
    } else {
        p0 |= 2 << 1;
    }
    // Unique TX FIFO per IN endpoint: phys 3 -> FIFO 1, phys 5 -> FIFO 2, phys 7 -> FIFO 3
    if ep == 3 {
        p0 |= 1 << 17;
    } else if ep == 5 {
        p0 |= 2 << 17;
    } else if ep == 7 {
        p0 |= 3 << 17;
    }
    if modify {
        p0 |= 2 << 30;
    }
    command(ep, DEPCFG, p0, p1)?;
    if !modify {
        command(ep, DEPXFERCFG, 1, 0)?;
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq)]
enum Stage {
    Setup,
    Data,
    OutData(usize),
    WaitStatus(usize, u32),
    Status,
}
struct Gadget {
    cursor: usize,
    resource: [Option<u32>; 8],
    stage: Stage,
    mps: u32,
    configured: bool,
    line_coding: [u8; 7],
    cdc_need_zlp: bool,
    adb: Session,
}
impl Gadget {
    fn init(&mut self) -> Result<()> {
        let id = reg(GSNPSID);
        kearly_println!("[USB] DWC3 ID={:08x}", id);
        if id >> 16 != 0x5533 {
            return Err("unexpected DWC3 ID");
        }
        write(DCTL, reg(DCTL) & !RUN_STOP);
        wait(DSTS, DEVCTRLHLT, DEVCTRLHLT).map_err(|_| "halt timeout")?;
        wake_phy();
        init_qusb2()?;
        write(DCTL, reg(DCTL) | CSFTRST);
        wait(DCTL, CSFTRST, 0).map_err(|_| "reset timeout")?;
        wake_phy();
        // Restore the Qualcomm software session override after LK disconnect.
        write(QSS, reg(QSS) | LANE0_PWR_PRESENT);
        write(QHS, reg(QHS) | UTMI_OTG_VBUS_VALID | SW_SESSVLD_SEL);
        write(DCFG, reg(DCFG) & !(ADDR_MASK | 7));
        // COUNT subtracts acknowledged bytes. A zero write leaves LK events pending.
        write(GEVNTCOUNT, reg(GEVNTCOUNT) & 0xfffc);
        write(GEVNTADRLO, phys(0));
        write(GEVNTADRHI, 0);
        write(GEVNTSIZ, RING as u32);
        write(DEVTEN, 7);
        command(0, DEPSTARTCFG, 0, 0)?;
        configure(0, 64, false)?;
        configure(1, 64, false)?;
        write(DALEPENA, 3);
        self.setup()?;
        if reg(DCFG) & 7 != 0 {
            return Err("HS speed readback");
        }
        write(DCTL, reg(DCTL) | RUN_STOP);
        wait(DSTS, DEVCTRLHLT, 0).map_err(|_| "run timeout")?;
        if reg(DCTL) & RUN_STOP == 0 {
            return Err("RUN_STOP clear");
        }
        Ok(())
    }
    fn start(&mut self, ep: usize, buf: usize, len: usize, kind: u32) -> Result<()> {
        if self.resource[ep].is_some() {
            return Err("endpoint busy");
        }
        let t = trb(ep);
        dma_write_u32(t, phys(buf));
        dma_write_u32(t + 4, 0);
        dma_write_u32(t + 8, len as u32);
        // IOC, LST, HWO. Publish ownership last.
        dma_write_u32(t + 12, 1 << 11 | kind << 4 | 3);
        self.resource[ep] = Some(command(ep, STARTTRANSFER, 0, phys(t))?);
        Ok(())
    }
    fn stop(&mut self, ep: usize) -> Result<()> {
        if let Some(r) = self.resource[ep].take() {
            command(ep, ENDTRANSFER | (1 << 11) | (r << 16), 0, 0)?;
        }
        Ok(())
    }
    fn setup(&mut self) -> Result<()> {
        self.stage = Stage::Setup;
        self.start(0, SETUP, 8, 2)
    }
    fn disable_bulk(&mut self) -> Result<()> {
        self.stop(2)?;
        self.stop(3)?;
        if ENABLE_CDC_ACM {
            self.stop(4)?;
            self.stop(5)?;
            self.stop(7)?;
            self.cdc_need_zlp = false;
            crate::devices::usb_serial::reset_rings();
        }
        write(DALEPENA, 3);
        self.configured = false;
        self.adb.reset();
        Ok(())
    }
    fn configure_bulk(&mut self) -> Result<()> {
        self.disable_bulk()?;
        command(0, DEPSTARTCFG | 2 << 16, 0, 0)?;
        configure(2, self.mps, false)?;
        configure(3, self.mps, false)?;
        if ENABLE_CDC_ACM {
            configure(4, self.mps, false)?;
            configure(5, self.mps, false)?;
            configure(7, 16, false)?;
            write(DALEPENA, 0x03 | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 7));
        } else {
            write(DALEPENA, 15);
        }
        self.configured = true;
        self.start(2, OUT, MAX_PAYLOAD, 1)?;
        if ENABLE_CDC_ACM {
            self.start(4, CDC_OUT, self.mps as usize, 1)?;
        }
        Ok(())
    }
    fn control(&mut self) -> Result<()> {
        let mut s = [0; 8];
        dma_read_bytes(SETUP, &mut s);
        let value = u16::from_le_bytes([s[2], s[3]]);
        let index = u16::from_le_bytes([s[4], s[5]]);
        let len = u16::from_le_bytes([s[6], s[7]]) as usize;
        let mut reply = [0; 128];
        // CDC-ACM SET_LINE_CODING (host -> device 7-byte OUT data stage; arm 64B for DWC3 alignment)
        if ENABLE_CDC_ACM && s[0] == 0x21 && s[1] == 0x20 && index == 1 && len == 7 {
            self.stage = Stage::OutData(7);
            return self.start(0, CONTROL, 64, 5);
        }
        let size = match (s[0], s[1]) {
            (0x80, 6) => descriptor(value, self.mps, &mut reply),
            (0, 5) if value < 128 && len == 0 => {
                write(DCFG, (reg(DCFG) & !ADDR_MASK) | ((value as u32) << 3));
                Some(0)
            }
            (0, 9) if value <= 1 && len == 0 => {
                if value == 1 {
                    self.configure_bulk()?
                } else {
                    self.disable_bulk()?
                }
                Some(0)
            }
            (0x80..=0x82, 0) => Some(2),
            (0x80, 8) => {
                reply[0] = self.configured as u8;
                Some(1)
            }
            (0x81, 10) => Some(1),
            (1, 11) if value == 0 && len == 0 => Some(0),
            (2, 1) if value == 0 && len == 0 && self.configured => {
                let phys_ep = match s[4] {
                    1 => Some(2),
                    0x81 => Some(3),
                    2 if ENABLE_CDC_ACM => Some(4),
                    0x82 if ENABLE_CDC_ACM => Some(5),
                    0x83 if ENABLE_CDC_ACM => Some(7),
                    _ => None,
                };
                if let Some(ep) = phys_ep {
                    command(ep, CLEARSTALL, 0, 0)?;
                    Some(0)
                } else {
                    None
                }
            }
            (0, 1) if value == 1 && len == 0 => Some(0),
            // CDC-ACM GET_LINE_CODING
            (0xa1, 0x21) if ENABLE_CDC_ACM && index == 1 => {
                reply[..7].copy_from_slice(&self.line_coding);
                Some(7)
            }
            // CDC-ACM SET_CONTROL_LINE_STATE / SEND_BREAK
            (0x21, 0x22) | (0x21, 0x23) if ENABLE_CDC_ACM && index == 1 && len == 0 => Some(0),
            _ => None,
        };
        match size {
            None => {
                command(0, SETSTALL, 0, 0)?;
                self.setup()
            }
            Some(_) if len == 0 => {
                self.stage = Stage::WaitStatus(1, 3);
                Ok(())
            }
            Some(n) => {
                let n = n.min(len);
                dma_write_bytes(CONTROL, &reply[..n]);
                self.stage = Stage::Data;
                self.start(1, CONTROL, n, 5)
            }
        }
    }
    fn device_event(&mut self, event: u32) -> Result<()> {
        match (event >> 8) & 15 {
            0 | 1 => {
                self.disable_bulk()?;
                write(DCFG, reg(DCFG) & !ADDR_MASK);
                // A pending SETUP resource survives bus reset. Never submit it twice.
                if self.stage != Stage::Setup || self.resource[0].is_none() {
                    self.stop(0)?;
                    self.stop(1)?;
                    self.setup()?;
                }
            }
            2 => {
                self.mps = if reg(DSTS) & 7 == 0 { 512 } else { 64 };
                configure(0, 64, true)?;
                configure(1, 64, true)?;
            }
            _ => {}
        }
        Ok(())
    }
    fn poll_once(&mut self) -> Result<Option<u32>> {
        let count = reg(GEVNTCOUNT) & 0xfffc;
        if count == 0 {
            return Ok(None);
        }
        if count > RING as u32 {
            return Err("event overflow");
        }
        let event = dma_read_u32(self.cursor);
        self.cursor = (self.cursor + 4) % RING;
        write(GEVNTCOUNT, 4);
        if event & 1 != 0 {
            if event & 0xff == 1 {
                self.device_event(event)?;
            }
            return Ok(Some(event));
        }
        let ep = ((event >> 1) & 31) as usize;
        let kind = (event >> 6) & 15;
        if kind == 3 && (event >> 12) & 3 == 2 {
            if let Stage::WaitStatus(wait_ep, trb_kind) = self.stage {
                if wait_ep == ep {
                    self.stage = Stage::Status;
                    self.start(ep, CONTROL, 0, trb_kind)?;
                }
            }
        }
        if ep >= 8 || kind != 1 || self.resource[ep].is_none() {
            return Ok(Some(event));
        }
        self.resource[ep] = None;
        if event & (1 << 12) != 0 {
            return Err("USB transfer bus error");
        }
        match ep {
            0 | 1 => match self.stage {
                Stage::Setup => self.control()?,
                Stage::Data => self.stage = Stage::WaitStatus(0, 4),
                Stage::OutData(expected) => {
                    let remaining = (dma_read_u32(trb(0) + 8) & 0xffffff) as usize;
                    let actual = 64usize.saturating_sub(remaining);
                    if expected == 7 && actual == 7 {
                        dma_read_bytes(CONTROL, &mut self.line_coding);
                    }
                    self.stage = Stage::WaitStatus(1, 4);
                }
                Stage::Status => self.setup()?,
                Stage::WaitStatus(_, _) => {}
            },
            2 => {
                let remaining = (dma_read_u32(trb(2) + 8) & 0xffffff) as usize;
                self.adb.received = Some(
                    MAX_PAYLOAD
                        .checked_sub(remaining)
                        .ok_or("bad OUT residual")?,
                );
            }
            3 => self.adb.sent()?,
            4 if ENABLE_CDC_ACM => {
                let cap = self.mps as usize;
                let remaining = (dma_read_u32(trb(4) + 8) & 0xffffff) as usize;
                let n = cap.saturating_sub(remaining);
                if n > 0 {
                    let mut tmp = [0u8; 512];
                    let chunk = n.min(tmp.len());
                    dma_read_bytes(CDC_OUT, &mut tmp[..chunk]);
                    crate::devices::usb_serial::push_rx(&tmp[..chunk]);
                }
                if self.configured {
                    self.start(4, CDC_OUT, cap, 1)?;
                }
            }
            5 | 7 if ENABLE_CDC_ACM => {}
            _ => {}
        }
        if self.configured {
            self.pump()?;
            self.pump_cdc_tx()?;
        }
        Ok(Some(event))
    }
    fn pump_cdc_tx(&mut self) -> Result<()> {
        if !ENABLE_CDC_ACM || !self.configured || self.resource[5].is_some() {
            return Ok(());
        }
        let mps = self.mps as usize;
        let mut buf = [0u8; 512];
        let max_len = mps.min(buf.len());
        let n = crate::devices::usb_serial::pop_tx(&mut buf[..max_len]);
        if n > 0 {
            self.cdc_need_zlp = n == mps && !crate::devices::usb_serial::has_tx_data();
            dma_write_bytes(CDC_IN, &buf[..n]);
            self.start(5, CDC_IN, n, 1)?;
        } else if self.cdc_need_zlp {
            self.cdc_need_zlp = false;
            self.start(5, CDC_IN, 0, 1)?;
        }
        Ok(())
    }
    fn pump(&mut self) -> Result<()> {
        // Delay consuming an OUT completion until the IN buffer is free.
        if self.resource[3].is_some() {
            return Ok(());
        }
        let a = &mut self.adb;
        if a.tx == Tx::Idle {
            if let Some(n) = a.received.take() {
                a.receive(n)?;
                self.start(2, OUT, MAX_PAYLOAD, 1)?;
            }
        }
        let a = &self.adb;
        match a.tx {
            Tx::Idle => Ok(()),
            Tx::Header => {
                dma_write_bytes(INPUT, &a.header.encode());
                self.start(3, INPUT, 24, 1)
            }
            Tx::Payload => {
                let n = a.header.data_length as usize;
                dma_write_bytes(INPUT, &a.data[..n]);
                self.start(3, INPUT, n, 1)
            }
        }
    }
}

fn descriptor(value: u16, mps: u32, out: &mut [u8; 128]) -> Option<usize> {
    let bytes: &[u8] = match value {
        0x100 => {
            if ENABLE_CDC_ACM {
                // Composite IAD device (bDeviceClass=0xEF/0x02/0x01), PID 0x4ee8 for Astra OS
                &[
                    18, 1, 0, 2, 0xef, 0x02, 0x01, 64, 0xd1, 0x18, 0xe8, 0x4e, 0, 1, 1, 2, 3, 1,
                ]
            } else {
                &[
                    18, 1, 0, 2, 0, 0, 0, 64, 0xd1, 0x18, 0xe7, 0x4e, 0, 1, 1, 2, 3, 1,
                ]
            }
        }
        0x200 | 0x700 => {
            let packet = if value == 0x200 { mps } else { 576 - mps };
            let [l, h] = (packet as u16).to_le_bytes();
            if ENABLE_CDC_ACM {
                // 9 (Cfg) + 23 (ADB Intf 0) + 8 (IAD) + 35 (CDC Comm Intf 1) + 23 (CDC Data Intf 2) = 98
                let cfg: [u8; 98] = [
                    // Configuration Descriptor (9)
                    9, (value >> 8) as u8, 98, 0, 3, 1, 0, 0x80, 250,
                    // Interface 0: ADB (9 + 7 + 7 = 23)
                    9, 4, 0, 0, 2, 0xff, 0x42, 1, 0,
                    7, 5, 0x01, 2, l, h, 0,
                    7, 5, 0x81, 2, l, h, 0,
                    // IAD: CDC-ACM binds Interface 1 + Interface 2 (8)
                    8, 0x0b, 1, 2, 0x02, 0x02, 0x01, 0,
                    // Interface 1: CDC Control (9 + 5 + 5 + 4 + 5 + 7 = 35)
                    9, 4, 1, 0, 1, 0x02, 0x02, 0x01, 0,
                    5, 0x24, 0x00, 0x10, 0x01, // Header Functional (CDC 1.10)
                    5, 0x24, 0x01, 0x00, 2,    // Call Management (data intf 2)
                    4, 0x24, 0x02, 0x02,       // ACM (line coding + control line state)
                    5, 0x24, 0x06, 1, 2,       // Union (master=1, slave=2)
                    7, 5, 0x83, 3, 16, 0, 9,   // EP3 IN Interrupt (16B)
                    // Interface 2: CDC Data (9 + 7 + 7 = 23)
                    9, 4, 2, 0, 2, 0x0a, 0x00, 0x00, 0,
                    7, 5, 0x02, 2, l, h, 0,    // EP2 OUT Bulk
                    7, 5, 0x82, 2, l, h, 0,    // EP2 IN Bulk
                ];
                out[..cfg.len()].copy_from_slice(&cfg);
                return Some(cfg.len());
            }
            let cfg = [
                9,
                (value >> 8) as u8,
                32,
                0,
                1,
                1,
                0,
                0x80,
                250,
                9,
                4,
                0,
                0,
                2,
                0xff,
                0x42,
                1,
                0,
                7,
                5,
                1,
                2,
                l,
                h,
                0,
                7,
                5,
                0x81,
                2,
                l,
                h,
                0,
            ];
            out[..32].copy_from_slice(&cfg);
            return Some(32);
        }
        0x300 => &[4, 3, 9, 4],
        0x301..=0x303 => {
            let prod = if ENABLE_CDC_ACM {
                "Astra OS ADB+Serial"
            } else {
                "Mi Note 3 ADB"
            };
            let name = ["Vivo BlueOS", prod, "7279068"][(value - 0x301) as usize];
            out[0] = (2 + 2 * name.len()) as u8;
            out[1] = 3;
            for (i, b) in name.bytes().enumerate() {
                out[2 + i * 2] = b;
                out[3 + i * 2] = 0;
            }
            return Some(out[0] as usize);
        }
        0x600 => {
            if ENABLE_CDC_ACM {
                &[10, 6, 0, 2, 0xef, 2, 1, 64, 1, 0]
            } else {
                &[10, 6, 0, 2, 0, 0, 0, 64, 1, 0]
            }
        }
        _ => return None,
    };
    out[..bytes.len()].copy_from_slice(bytes);
    Some(bytes.len())
}

const BANNER: &[u8] =
    b"device::ro.product.name=jason;ro.product.model=Mi Note 3;ro.product.device=jason;\0";
const HELP: &[u8] =
    b"shell: log emmc dmesg status fb\nexec:screencap framebuffer: reboot:bootloader reboot:\n";
const FRAME_BYTES: usize = FB_WIDTH * FB_HEIGHT * 4;
#[derive(Clone, Copy, PartialEq)]
enum Tx {
    Idle,
    Header,
    Payload,
}

// One active stream on the USB worker. Keep the snapshot off its stack.
static DMESG_SNAPSHOT: SpinLock<[u8; fb_console::DMESG_CAPACITY]> =
    SpinLock::new([0; fb_console::DMESG_CAPACITY]);

// One logical stream. A second OPEN is refused without replacing the first.
struct Session {
    rx: [u8; 24 + MAX_PAYLOAD],
    used: usize,
    received: Option<usize>,
    tx: Tx,
    header: AdbHeader,
    data: [u8; MAX_PAYLOAD],
    status: [u8; 2048],
    status_len: usize,
    dmesg_len: usize,
    connected: bool,
    local: u32,
    remote: u32,
    service: AdbService,
    offset: usize,
    limit: usize,
    upload_inode: Option<alloc::sync::Arc<dyn crate::vfs::inode::InodeOps>>,
}
impl Session {
    fn new() -> Self {
        Self {
            rx: [0; 24 + MAX_PAYLOAD],
            used: 0,
            received: None,
            tx: Tx::Idle,
            header: AdbHeader::new(0, 0, 0, &[]),
            data: [0; MAX_PAYLOAD],
            status: [0; 2048],
            status_len: 0,
            dmesg_len: 0,
            connected: false,
            local: 0,
            remote: 0,
            service: AdbService::ShellHelp,
            offset: 0,
            limit: MAX_PAYLOAD,
            upload_inode: None,
        }
    }
    fn reset(&mut self) {
        self.used = 0;
        self.received = None;
        self.tx = Tx::Idle;
        self.connected = false;
        self.remote = 0;
    }
    fn send(&mut self, cmd: u32, a: u32, b: u32, len: usize) {
        self.header = AdbHeader::new(cmd, a, b, &self.data[..len]);
        self.tx = Tx::Header;
    }
    fn receive(&mut self, n: usize) -> Result<()> {
        if n == 0 {
            return Ok(());
        } // optional OUT ZLP
        let end = self.used + n;
        if end > self.rx.len() {
            return Err("oversized ADB packet");
        }
        dma_read_bytes(OUT, &mut self.rx[self.used..end]);
        self.used = end;
        if end < 24 {
            return Ok(());
        }
        let mut raw = [0; 24];
        raw.copy_from_slice(&self.rx[..24]);
        let h = AdbHeader::parse(&raw).ok_or("invalid ADB header")?;
        let total = 24 + h.data_length as usize;
        if end < total {
            return Ok(());
        }
        self.used = 0;
        if end != total {
            return Err("invalid ADB length");
        }
        let data = &self.rx[24..end];
        // New hosts can omit only the initial checksum before version negotiation.
        if !(h.command == A_CNXN && h.arg0 >= 0x0100_0001 && h.data_check == 0)
            && !h.validate_payload(data)
        {
            return Err("bad ADB checksum");
        }
        match h.command {
            A_CNXN if h.arg1 >= BANNER.len() as u32 => {
                self.connected = true;
                self.remote = 0;
                self.limit = MAX_PAYLOAD.min(h.arg1 as usize);
                self.data[..BANNER.len()].copy_from_slice(BANNER);
                self.send(A_CNXN, ADB_VERSION, MAX_PAYLOAD as u32, BANNER.len())
            }
            A_OPEN if self.connected && h.arg0 != 0 && h.arg1 == 0 => {
                if self.remote != 0 {
                    self.send(A_CLSE, 0, h.arg0, 0)
                } else {
                    self.service = parse_service(data);
                    self.offset = 0;
                    self.upload_inode = None;
                    if matches!(self.service, AdbService::ShellLog | AdbService::ShellStatus) {
                        self.status_len = snapshot(&mut self.status);
                    } else if self.service == AdbService::ShellDmesg {
                        self.dmesg_len = fb_console::copy_dmesg(&mut DMESG_SNAPSHOT.lock()[..]);
                    } else if let AdbService::InjectTap(x, y) = self.service {
                        let abs_x = (x.clamp(0, FB_WIDTH as i32 - 1) * 32767) / (FB_WIDTH as i32 - 1);
                        let abs_y = (y.clamp(0, FB_HEIGHT as i32 - 1) * 32767) / (FB_HEIGHT as i32 - 1);
                        crate::devices::input::push_event(3, 0, abs_x);
                        crate::devices::input::push_event(3, 1, abs_y);
                        crate::devices::input::push_event(1, 0x14a, 1);
                        crate::devices::input::push_event(0, 0, 0);
                        crate::devices::input::push_event(1, 0x14a, 0);
                        crate::devices::input::push_event(0, 0, 0);
                    } else if matches!(
                        self.service,
                        AdbService::UploadModel | AdbService::UploadAid | AdbService::UploadUi
                    ) {
                        use crate::vfs::inode_mode::{InodeFileType, InodeMode};
                        let root = crate::vfs::get_root_dir().inode();
                        let (dir_name, file_name, mode) = match self.service {
                            AdbService::UploadAid => ("bin", "astra_aid", 0o755),
                            AdbService::UploadUi => ("bin", "astra_ui_new", 0o755),
                            _ => ("tmp", "qwen3.gguf", 0o644),
                        };
                        if self.service == AdbService::UploadUi {
                            if let Ok(tmp) = root.lookup("tmp") {
                                let _ = tmp.unlink("ui_reload.ready");
                            }
                        }
                        if let Ok(dir) = root.lookup(dir_name) {
                            if self.service == AdbService::UploadModel {
                                let _ = dir.unlink("qwen3.gguf.ready");
                            }
                            let inode = if let Ok(existing) = dir.lookup(file_name) {
                                let _ = existing.resize(0);
                                Ok(existing)
                            } else {
                                dir.create(file_name, InodeFileType::Regular, InodeMode::from(mode))
                            };
                            if let Ok(f) = inode {
                                self.upload_inode = Some(f);
                                crate::kearly_println!("[USB] upload started -> /{}/{}", dir_name, file_name);
                            }
                        }
                    }
                    self.local = self.local.wrapping_add(1).max(1);
                    self.remote = h.arg0;
                    self.send(A_OKAY, self.local, self.remote, 0)
                }
            }
            A_OKAY if self.remote != 0 && h.arg0 == self.remote && h.arg1 == self.local => {
                if !matches!(
                    self.service,
                    AdbService::UploadModel | AdbService::UploadAid | AdbService::UploadUi
                ) {
                    self.next_chunk()
                }
            }
            A_CLSE
                if self.remote != 0
                    && h.arg1 == self.local
                    && (h.arg0 == self.remote || h.arg0 == 0) =>
            {
                if self.service == AdbService::UploadModel && self.upload_inode.is_some() {
                    use crate::vfs::inode_mode::{InodeFileType, InodeMode};
                    if let Ok(tmp) = crate::vfs::get_root_dir().inode().lookup("tmp") {
                        let _ = tmp.create("qwen3.gguf.ready", InodeFileType::Regular, InodeMode::from(0o644));
                    }
                    crate::kearly_println!("[USB] upload complete -> /tmp/qwen3.gguf ({} bytes)", self.offset);
                } else if self.service == AdbService::UploadAid && self.upload_inode.is_some() {
                    crate::kearly_println!("[USB] upload complete -> /bin/astra_aid ({} bytes)", self.offset);
                } else if self.service == AdbService::UploadUi && self.upload_inode.is_some() {
                    use crate::vfs::inode_mode::{InodeFileType, InodeMode};
                    if let Ok(tmp) = crate::vfs::get_root_dir().inode().lookup("tmp") {
                        let _ = tmp.create("ui_reload.ready", InodeFileType::Regular, InodeMode::from(0o644));
                    }
                    crate::kearly_println!("[USB] upload complete -> /bin/astra_ui_new ({} bytes) — hot-reload ready", self.offset);
                }
                self.upload_inode = None;
                self.service = AdbService::ShellHelp;
                self.send(A_CLSE, self.local, self.remote, 0)
            }
            A_WRTE if self.remote != 0 && h.arg0 == self.remote && h.arg1 == self.local => {
                if let Some(inode) = &self.upload_inode {
                    let _ = inode.write_at(self.offset, data, false);
                    self.offset += data.len();
                }
                self.send(A_OKAY, self.local, self.remote, 0)
            }
            _ => {}
        }
        Ok(())
    }
    fn sent(&mut self) -> Result<()> {
        if self.tx == Tx::Header && self.header.data_length != 0 {
            self.tx = Tx::Payload;
            return Ok(());
        }
        self.tx = Tx::Idle;
        match self.header.command {
            A_OKAY
                if self.offset == 0
                    && !matches!(
                        self.service,
                        AdbService::UploadModel | AdbService::UploadAid | AdbService::UploadUi
                    ) =>
            {
                self.next_chunk()
            }
            A_CLSE if self.header.arg0 != 0 => {
                self.remote = 0;
                if matches!(
                    self.service,
                    AdbService::RebootBootloader | AdbService::RebootNormal
                ) {
                    let ticks = (blueos_kconfig::CONFIG_TICKS_PER_SECOND as usize + 19) / 20;
                    scheduler::suspend_me_for::<()>(Tick(ticks + 1), None);
                    if self.service == AdbService::RebootBootloader {
                        reboot_to_fastboot()
                    }
                    crate::vfs::unmount_cache_rw_for_reboot();
                    unsafe { write_volatile(IMEM_RESTART_REASON_VIRT as *mut u32, 0) }
                    barrier();
                    psci::system_reset(0x8400_0000)
                }
            }
            _ => {}
        }
        Ok(())
    }
    fn next_chunk(&mut self) {
        use AdbService::*;
        let n = match self.service {
            Framebuffer if self.offset == 0 => {
                let fields = [
                    1u32,
                    32,
                    FRAME_BYTES as u32,
                    FB_WIDTH as u32,
                    FB_HEIGHT as u32,
                    16,
                    8,
                    0,
                    8,
                    8,
                    8,
                    24,
                    8,
                ];
                for (word, value) in self.data.chunks_exact_mut(4).zip(fields.iter()) {
                    word.copy_from_slice(&value.to_le_bytes());
                }
                52
            }
            Framebuffer => {
                let pos = self.offset - 52;
                let n = (FRAME_BYTES - pos).min(self.limit & !3);
                let fb_base = super::framebuffer::active_fb_virt();
                barrier();
                for (i, word) in self.data[..n].chunks_exact_mut(4).enumerate() {
                    let pixel =
                        unsafe { read_volatile((fb_base + pos + 4 * i) as *const u32) };
                    word.copy_from_slice(&pixel.to_le_bytes());
                }
                barrier();
                n
            }
            ShellDmesg => {
                let n = self.limit.min(self.dmesg_len - self.offset);
                self.data[..n]
                    .copy_from_slice(&DMESG_SNAPSHOT.lock()[self.offset..self.offset + n]);
                n
            }
            ShellLog | ShellStatus | ShellHelp => {
                let log = sdhci::saved_log_bytes();
                let (source, pos) = match self.service {
                    ShellHelp => (HELP, self.offset),
                    ShellLog if self.offset < log.len() => (log, self.offset),
                    ShellLog => (&self.status[..self.status_len], self.offset - log.len()),
                    _ => (&self.status[..self.status_len], self.offset),
                };
                let n = self.limit.min(source.len() - pos);
                self.data[..n].copy_from_slice(&source[pos..pos + n]);
                n
            }
            _ => 0,
        };
        self.offset += n;
        self.send(
            if n == 0 { A_CLSE } else { A_WRTE },
            self.local,
            self.remote,
            n,
        );
    }
}
fn snapshot(data: &mut [u8]) -> usize {
    let mem = crate::allocator::memory_info();
    let mut buf = StatusBuf { data, len: 0 };
    let _ = writeln!(buf, "[kernel] BlueOS sdm660_jason Mi Note 3");
    let _ = writeln!(
        buf,
        "CPU {} / {} cores SMP",
        crate::arch::current_cpu_id(),
        CPU_AFFINITIES.len()
    );
    let _ = writeln!(buf, "RAM heap {} / {} bytes used", mem.used, mem.total);
    let _ = writeln!(
        buf,
        "[USB] DWC3 ID={:08x} DSTS={:08x}",
        reg(GSNPSID),
        reg(DSTS)
    );
    let _ = writeln!(buf, "[eMMC] log {} bytes", sdhci::saved_log_bytes().len());
    #[cfg(syscall_mode = "linux_abi")]
    {
        let mut active = [(0usize, 0usize, 0usize); 32];
        let n = crate::syscall_handlers::linux_abi::sys_android::sys_futex::active_syscalls(
            &mut active,
        );
        let _ = writeln!(buf, "[SYSCALLS] {} active threads:", n);
        for &(tid, nr, arg0) in &active[..n] {
            let _ = writeln!(buf, "  tid={} nr={} arg0={:#x}", tid, nr, arg0);
        }
    }
    buf.len
}

struct StatusBuf<'a> {
    data: &'a mut [u8],
    len: usize,
}
impl Write for StatusBuf<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len + s.len();
        self.data
            .get_mut(self.len..end)
            .ok_or(fmt::Error)?
            .copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

extern "C" fn worker() {
    *SAVED.irqsave_lock() = Err("initializing");
    let mut g = Gadget {
        cursor: 0,
        resource: [None; 8],
        stage: Stage::Setup,
        mps: 512,
        configured: false,
        line_coding: [0x00, 0xc2, 0x01, 0x00, 0, 0, 8], // 115200 8N1
        cdc_need_zlp: false,
        adb: Session::new(),
    };
    loop {
        g.cursor = 0;
        g.resource = [None; 8];
        g.adb.reset();
        g.configured = false;
        g.cdc_need_zlp = false;
        if ENABLE_CDC_ACM {
            crate::devices::usb_serial::reset_rings();
        }
        if let Err(reason) = g.init() {
            save_status(0, [0; 6], Some(reason)).print();
            return;
        }
        let mut events = 0u32;
        let mut recent = [0u32; 6];
        save_status(events, recent, None).print();
        let mut idle = 0;
        let mut burst = 0;
        loop {
            match g.poll_once() {
                Ok(Some(ev)) => {
                    if (events as usize) < recent.len() {
                        recent[events as usize] = ev;
                    } else {
                        recent.rotate_left(1);
                        recent[5] = ev;
                    }
                    events = events.saturating_add(1);
                    idle = 0;
                    burst += 1;
                    if burst == 128 {
                        save_status(events, recent, None);
                        burst = 0;
                        scheduler::yield_me();
                    }
                }
                Ok(None) if idle < 2048 => {
                    if ENABLE_CDC_ACM
                        && g.configured
                        && (g.cdc_need_zlp || crate::devices::usb_serial::has_tx_data())
                    {
                        let _ = g.pump_cdc_tx();
                    }
                    if idle == 0 {
                        save_status(events, recent, None);
                        burst = 0;
                    }
                    idle += 1;
                    scheduler::yield_me();
                }
                Ok(None) => {
                    if ENABLE_CDC_ACM
                        && g.configured
                        && (g.cdc_need_zlp || crate::devices::usb_serial::has_tx_data())
                    {
                        let _ = g.pump_cdc_tx();
                        idle = 0;
                    } else {
                        scheduler::suspend_me_for::<()>(Tick(1), None);
                    }
                }
                Err(reason) => {
                    save_status(events, recent, Some(reason)).print();
                    write(DCTL, reg(DCTL) & !RUN_STOP);
                    scheduler::suspend_me_for::<()>(Tick(2), None);
                    break;
                }
            }
        }
    }
}
pub fn start_usb_adb_thread() {
    if ENABLE_CDC_ACM {
        crate::devices::usb_serial::UsbSerialDevice::register_default();
    }
    let stack = thread::Stack::from_size(192 * 1024).expect("USB worker stack");
    let node = thread::Builder::new(thread::Entry::C(worker))
        .set_stack(stack)
        .build();
    // IDLE is the expected pre-queue state. Builder defaults to normal
    // priority (MAX_THREAD_PRIORITY / 2), including after timer wakeups.
    if scheduler::queue_ready_thread(thread::IDLE, node).is_err() {
        *SAVED.irqsave_lock() = Err("ERR failed to queue worker");
        kearly_println!("[USB] ERR failed to queue worker");
    }
}
