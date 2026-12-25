// USB CDC-ACM serial gadget character device (/dev/ttyGS0) for Astra OS telematics / CAN / CLI.

use crate::devices::{Device, DeviceClass, DeviceId, DeviceManager};
use crate::sync::SpinLock;
use alloc::{collections::VecDeque, string::String, sync::Arc};
use embedded_io::ErrorKind;

pub const USB_SERIAL_MAJOR: usize = 240;
pub const USB_SERIAL_MINOR: usize = 0;
const RING_CAP: usize = 8192;

static RX_RING: SpinLock<VecDeque<u8>> = SpinLock::new(VecDeque::new());
static TX_RING: SpinLock<VecDeque<u8>> = SpinLock::new(VecDeque::new());

/// Called by the USB gadget driver when host sends bytes on CDC-ACM Bulk OUT.
pub fn push_rx(data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let mut rx = RX_RING.irqsave_lock();
    for &b in data {
        if rx.len() >= RING_CAP {
            let _ = rx.pop_front();
        }
        rx.push_back(b);
    }
    drop(rx);
    crate::syscall_handlers::linux_abi::sys_android::notify_epoll_io();
}

/// Called by the USB gadget driver to drain queued device->host bytes for CDC-ACM Bulk IN.
pub fn pop_tx(out: &mut [u8]) -> usize {
    let mut tx = TX_RING.irqsave_lock();
    let mut n = 0usize;
    while n < out.len() {
        if let Some(b) = tx.pop_front() {
            out[n] = b;
            n += 1;
        } else {
            break;
        }
    }
    n
}

pub fn has_rx_data() -> bool {
    !RX_RING.irqsave_lock().is_empty()
}

pub fn has_tx_data() -> bool {
    !TX_RING.irqsave_lock().is_empty()
}

pub fn has_tx_space() -> bool {
    TX_RING.irqsave_lock().len() < RING_CAP
}

pub fn reset_rings() {
    RX_RING.irqsave_lock().clear();
    TX_RING.irqsave_lock().clear();
}

pub struct UsbSerialDevice {
    name: String,
    id: DeviceId,
}

impl UsbSerialDevice {
    pub fn register_default() {
        let dev = Arc::new(Self {
            name: String::from("ttyGS0"),
            id: DeviceId::new(USB_SERIAL_MAJOR, USB_SERIAL_MINOR),
        });
        let _ = DeviceManager::get().register_device(dev.name.clone(), dev);
        crate::kearly_println!("[usb-serial] registered /dev/ttyGS0 (CDC-ACM)");
    }
}

impl Device for UsbSerialDevice {
    fn name(&self) -> String {
        self.name.clone()
    }

    fn class(&self) -> DeviceClass {
        DeviceClass::Char
    }

    fn id(&self) -> DeviceId {
        self.id
    }

    fn read(&self, _pos: u64, buf: &mut [u8], _is_nonblocking: bool) -> Result<usize, ErrorKind> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut rx = RX_RING.irqsave_lock();
        if rx.is_empty() {
            return Err(ErrorKind::TimedOut);
        }
        let mut n = 0usize;
        while n < buf.len() {
            if let Some(b) = rx.pop_front() {
                buf[n] = b;
                n += 1;
            } else {
                break;
            }
        }
        Ok(n)
    }

    fn write(&self, _pos: u64, buf: &[u8], _is_nonblocking: bool) -> Result<usize, ErrorKind> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut tx = TX_RING.irqsave_lock();
        let avail = RING_CAP.saturating_sub(tx.len());
        if avail == 0 {
            return Err(ErrorKind::TimedOut);
        }
        let n = buf.len().min(avail);
        for &b in &buf[..n] {
            tx.push_back(b);
        }
        Ok(n)
    }

    fn ioctl(&self, request: u32, arg: usize) -> Result<(), ErrorKind> {
        self.ioctl_ret(request, arg).map(|_| ())
    }

    fn ioctl_ret(&self, request: u32, arg: usize) -> Result<i32, ErrorKind> {
        match request {
            // TCGETS (0x5401): return minimal raw 8N1 115200 termios (36 bytes on Linux AArch64)
            0x5401 => {
                if arg == 0 {
                    return Err(ErrorKind::InvalidInput);
                }
                let out = unsafe { core::slice::from_raw_parts_mut(arg as *mut u8, 36) };
                out.fill(0);
                // c_cflag = CS8 (0x30) | CREAD (0x80) | CLOCAL (0x800) | B115200 (0x1002)
                let cflag: u32 = 0x18b2;
                out[8..12].copy_from_slice(&cflag.to_le_bytes());
                Ok(0)
            }
            // TCSETS / TCSETSW / TCSETSF / TCFLSH
            0x5402 | 0x5403 | 0x5404 | 0x540b => Ok(0),
            // TIOCGWINSZ (0x5413)
            0x5413 => {
                if arg == 0 {
                    return Err(ErrorKind::InvalidInput);
                }
                let ws: [u16; 4] = [24, 80, 0, 0];
                unsafe { core::ptr::write(arg as *mut [u16; 4], ws) };
                Ok(0)
            }
            // FIONREAD (0x541b)
            0x541b => {
                if arg == 0 {
                    return Err(ErrorKind::InvalidInput);
                }
                let n = RX_RING.irqsave_lock().len() as i32;
                unsafe { core::ptr::write(arg as *mut i32, n) };
                Ok(0)
            }
            _ => Err(ErrorKind::InvalidData),
        }
    }
}
