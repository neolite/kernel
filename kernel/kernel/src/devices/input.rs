// Linux evdev (/dev/input/event0) character device for Android InputReader / EventHub.

use crate::devices::{Device, DeviceClass, DeviceId, DeviceManager};
use crate::sync::SpinLock;
use alloc::{collections::VecDeque, string::String, sync::Arc};
use embedded_io::ErrorKind;

pub const INPUT_MAJOR: usize = 13;
pub const EVDEV_MINOR_BASE: usize = 64;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct LinuxInputEvent {
    pub tv_sec: i64,
    pub tv_usec: i64,
    pub type_: u16,
    pub code: u16,
    pub value: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct LinuxInputId {
    bustype: u16,
    vendor: u16,
    product: u16,
    version: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct LinuxInputAbsinfo {
    value: i32,
    minimum: i32,
    maximum: i32,
    fuzz: i32,
    flat: i32,
    resolution: i32,
}

static EVENT_QUEUE: SpinLock<VecDeque<LinuxInputEvent>> = SpinLock::new(VecDeque::new());

pub fn has_pending_events() -> bool {
    #[cfg(virtio)]
    crate::devices::virtio::poll_virtio_input();
    !EVENT_QUEUE.irqsave_lock().is_empty()
}

pub fn push_event(type_: u16, code: u16, value: i32) {
    let ticks = crate::time::Tick::now().0 as u64;
    let tps = blueos_kconfig::CONFIG_TICKS_PER_SECOND as u64;
    let tv_sec = (ticks / tps) as i64;
    let tv_usec = ((ticks % tps) * 1_000_000 / tps) as i64;
    let mut q = EVENT_QUEUE.irqsave_lock();
    if q.len() < 256 {
        q.push_back(LinuxInputEvent {
            tv_sec,
            tv_usec,
            type_,
            code,
            value,
        });
    }
}

pub struct EvdevDevice {
    name: String,
    id: DeviceId,
    width: i32,
    height: i32,
}

impl EvdevDevice {
    pub fn register_default(width: i32, height: i32) {
        let dev = Arc::new(Self {
            name: String::from("input/event0"),
            id: DeviceId::new(INPUT_MAJOR, EVDEV_MINOR_BASE),
            width,
            height,
        });
        let _ = DeviceManager::get().register_device(dev.name.clone(), dev);
        crate::kprintln!(
            "[evdev] registered /dev/input/event0 ({}x{} virtual touchscreen)",
            width,
            height
        );
    }
}

fn set_bit(buf: &mut [u8], bit: usize) {
    let byte = bit / 8;
    if byte < buf.len() {
        buf[byte] |= 1u8 << (bit % 8);
    }
}

impl Device for EvdevDevice {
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
        let ev_size = core::mem::size_of::<LinuxInputEvent>();
        if buf.len() < ev_size {
            return Err(ErrorKind::InvalidInput);
        }
        #[cfg(virtio)]
        crate::devices::virtio::poll_virtio_input();

        let mut q = EVENT_QUEUE.irqsave_lock();
        if q.is_empty() {
            return Err(ErrorKind::TimedOut);
        }
        let mut written = 0usize;
        while written + ev_size <= buf.len() {
            if let Some(ev) = q.pop_front() {
                let bytes = unsafe {
                    core::slice::from_raw_parts(
                        (&ev as *const LinuxInputEvent) as *const u8,
                        ev_size,
                    )
                };
                buf[written..written + ev_size].copy_from_slice(bytes);
                written += ev_size;
            } else {
                break;
            }
        }
        Ok(written)
    }

    fn write(&self, _pos: u64, buf: &[u8], _is_nonblocking: bool) -> Result<usize, ErrorKind> {
        Ok(buf.len())
    }

    fn ioctl(&self, request: u32, arg: usize) -> Result<(), ErrorKind> {
        self.ioctl_ret(request, arg).map(|_| ())
    }

    fn ioctl_ret(&self, request: u32, arg: usize) -> Result<i32, ErrorKind> {
        if arg == 0 {
            return Err(ErrorKind::InvalidInput);
        }
        let ioc_type = ((request >> 8) & 0xff) as u8;
        let ioc_nr = (request & 0xff) as u8;
        let ioc_size = ((request >> 16) & 0x3fff) as usize;
        if ioc_type != b'E' {
            return Err(ErrorKind::InvalidData);
        }

        match ioc_nr {
            // EVIOCGVERSION
            0x01 => {
                if ioc_size < 4 {
                    return Err(ErrorKind::InvalidInput);
                }
                unsafe { core::ptr::write(arg as *mut u32, 0x0001_0001) };
                Ok(0)
            }
            // EVIOCGID
            0x02 => {
                if ioc_size < core::mem::size_of::<LinuxInputId>() {
                    return Err(ErrorKind::InvalidInput);
                }
                let id = LinuxInputId {
                    bustype: 0x0006, // BUS_VIRTUAL
                    vendor: 0x1af4,
                    product: 0x0001,
                    version: 0x0001,
                };
                unsafe { core::ptr::write(arg as *mut LinuxInputId, id) };
                Ok(0)
            }
            // EVIOCGNAME
            0x06 => {
                let s = b"BlueOS Virtual Touchscreen\0";
                let n = s.len().min(ioc_size);
                unsafe { core::ptr::copy_nonoverlapping(s.as_ptr(), arg as *mut u8, n) };
                Ok(n as i32)
            }
            // EVIOCGPHYS / EVIOCGUNIQ
            0x07 | 0x08 => {
                let s = b"virtio-input-0\0";
                let n = s.len().min(ioc_size);
                unsafe { core::ptr::copy_nonoverlapping(s.as_ptr(), arg as *mut u8, n) };
                Ok(n as i32)
            }
            // EVIOCGPROP
            0x09 => {
                let out = unsafe { core::slice::from_raw_parts_mut(arg as *mut u8, ioc_size) };
                out.fill(0);
                set_bit(out, 1); // INPUT_PROP_DIRECT
                Ok(ioc_size as i32)
            }
            // EVIOCGBIT(ev, len) = 0x20 + ev
            0x20..=0x3f => {
                let ev = ioc_nr - 0x20;
                let out = unsafe { core::slice::from_raw_parts_mut(arg as *mut u8, ioc_size) };
                out.fill(0);
                match ev {
                    0 => {
                        set_bit(out, 0); // EV_SYN
                        set_bit(out, 1); // EV_KEY
                        set_bit(out, 3); // EV_ABS
                    }
                    1 => {
                        set_bit(out, 1);   // KEY_ESC
                        set_bit(out, 28);  // KEY_ENTER
                        set_bit(out, 102); // KEY_HOME
                        set_bit(out, 158); // KEY_BACK
                        set_bit(out, 330); // BTN_TOUCH
                    }
                    3 => {
                        set_bit(out, 0);  // ABS_X
                        set_bit(out, 1);  // ABS_Y
                        set_bit(out, 47); // ABS_MT_SLOT
                        set_bit(out, 53); // ABS_MT_POSITION_X
                        set_bit(out, 54); // ABS_MT_POSITION_Y
                        set_bit(out, 57); // ABS_MT_TRACKING_ID
                    }
                    _ => {}
                }
                Ok(ioc_size as i32)
            }
            // EVIOCGABS(abs) = 0x40 + abs
            0x40..=0x7f => {
                if ioc_size < core::mem::size_of::<LinuxInputAbsinfo>() {
                    return Err(ErrorKind::InvalidInput);
                }
                let abs = ioc_nr - 0x40;
                let info = match abs {
                    0 | 53 => LinuxInputAbsinfo {
                        value: 0,
                        minimum: 0,
                        maximum: (self.width - 1).max(1),
                        fuzz: 0,
                        flat: 0,
                        resolution: 1,
                    },
                    1 | 54 => LinuxInputAbsinfo {
                        value: 0,
                        minimum: 0,
                        maximum: (self.height - 1).max(1),
                        fuzz: 0,
                        flat: 0,
                        resolution: 1,
                    },
                    47 => LinuxInputAbsinfo {
                        value: 0,
                        minimum: 0,
                        maximum: 9,
                        fuzz: 0,
                        flat: 0,
                        resolution: 0,
                    },
                    57 => LinuxInputAbsinfo {
                        value: 0,
                        minimum: 0,
                        maximum: 65535,
                        fuzz: 0,
                        flat: 0,
                        resolution: 0,
                    },
                    _ => LinuxInputAbsinfo::default(),
                };
                unsafe { core::ptr::write(arg as *mut LinuxInputAbsinfo, info) };
                Ok(0)
            }
            // EVIOCSCLOCKID (0xa0) — Android EventHub sets CLOCK_MONOTONIC
            0xa0 => Ok(0),
            // EVIOCGKEY (0x18), EVIOCGLED (0x19), EVIOCGSW (0x1b) — return zeroed bitmask
            0x18 | 0x19 | 0x1b => {
                let out = unsafe { core::slice::from_raw_parts_mut(arg as *mut u8, ioc_size) };
                out.fill(0);
                Ok(ioc_size as i32)
            }
            _ => Err(ErrorKind::InvalidData),
        }
    }
}
