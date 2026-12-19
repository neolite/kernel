// Minimal Android Binder (/dev/binder, /dev/hwbinder, /dev/vndbinder)
// plus /dev/urandom and /dev/kmsg character devices for AOSP userspace.

use crate::devices::{Device, DeviceClass, DeviceId, DeviceManager};
use alloc::{string::String, sync::Arc};
use core::sync::atomic::{AtomicU64, Ordering};
use embedded_io::ErrorKind;

// Standard Android Binder ioctl command numbers (64-bit).
const BINDER_WRITE_READ: u32 = 0xc030_6201;
const BINDER_SET_IDLE_TIMEOUT: u32 = 0x4008_6203;
const BINDER_SET_MAX_THREADS: u32 = 0x4004_6205;
const BINDER_SET_IDLE_PRIORITY: u32 = 0x4004_6206;
const BINDER_SET_CONTEXT_MGR: u32 = 0x4004_6207;
const BINDER_THREAD_EXIT: u32 = 0x4004_6208;
const BINDER_VERSION: u32 = 0xc004_6209;
const BINDER_SET_CONTEXT_MGR_EXT: u32 = 0x4018_620d;
const BINDER_ENABLE_ONEWAY_SPAM_DETECTION: u32 = 0x4004_6210;
const BINDER_CURRENT_PROTOCOL_VERSION: i32 = 8;

#[repr(C)]
struct BinderWriteRead {
    write_size: u64,
    write_consumed: u64,
    write_buffer: u64,
    read_size: u64,
    read_consumed: u64,
    read_buffer: u64,
}

pub struct BinderDevice {
    name: &'static str,
    minor: usize,
}

impl BinderDevice {
    pub fn register_all() -> Result<(), ErrorKind> {
        for (name, minor) in [("binder", 50), ("hwbinder", 51), ("vndbinder", 52)] {
            let dev = Arc::new(Self { name, minor });
            let _ = DeviceManager::get().register_device(String::from(name), dev);
        }
        let _ = DeviceManager::get().register_device(String::from("urandom"), Arc::new(UrandomDevice));
        let _ = DeviceManager::get().register_device(String::from("kmsg"), Arc::new(KmsgDevice));
        Ok(())
    }
}

impl Device for BinderDevice {
    fn name(&self) -> String {
        String::from(self.name)
    }

    fn class(&self) -> DeviceClass {
        DeviceClass::Char
    }

    fn id(&self) -> DeviceId {
        DeviceId::new(10, self.minor)
    }

    fn read(&self, _pos: u64, _buf: &mut [u8], _is_nonblocking: bool) -> Result<usize, ErrorKind> {
        Ok(0)
    }

    fn write(&self, _pos: u64, buf: &[u8], _is_nonblocking: bool) -> Result<usize, ErrorKind> {
        Ok(buf.len())
    }

    fn ioctl(&self, request: u32, arg: usize) -> Result<(), ErrorKind> {
        match request {
            BINDER_VERSION => {
                if arg != 0 {
                    unsafe {
                        core::ptr::write(arg as *mut i32, BINDER_CURRENT_PROTOCOL_VERSION);
                    }
                }
                Ok(())
            }
            BINDER_SET_MAX_THREADS
            | BINDER_SET_IDLE_TIMEOUT
            | BINDER_SET_IDLE_PRIORITY
            | BINDER_SET_CONTEXT_MGR
            | BINDER_SET_CONTEXT_MGR_EXT
            | BINDER_ENABLE_ONEWAY_SPAM_DETECTION
            | BINDER_THREAD_EXIT => {
                log::info!("binder({}): ioctl {:#x} ok", self.name, request);
                Ok(())
            }
            BINDER_WRITE_READ => {
                if arg != 0 {
                    let bwr = unsafe { &mut *(arg as *mut BinderWriteRead) };
                    bwr.write_consumed = bwr.write_size;
                    bwr.read_consumed = 0;
                }
                Ok(())
            }
            _ => {
                log::warn!("binder({}): unsupported ioctl {:#x}", self.name, request);
                Err(ErrorKind::Unsupported)
            }
        }
    }
}

static URANDOM_SEED: AtomicU64 = AtomicU64::new(0x9e37_79b9_7f4a_7c15);

pub struct UrandomDevice;

impl Device for UrandomDevice {
    fn name(&self) -> String {
        String::from("urandom")
    }

    fn class(&self) -> DeviceClass {
        DeviceClass::Char
    }

    fn id(&self) -> DeviceId {
        DeviceId::new(1, 9)
    }

    fn read(&self, _pos: u64, buf: &mut [u8], _is_nonblocking: bool) -> Result<usize, ErrorKind> {
        let mut s = URANDOM_SEED.load(Ordering::Relaxed);
        for b in buf.iter_mut() {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *b = (s >> 56) as u8;
        }
        URANDOM_SEED.store(s, Ordering::Relaxed);
        Ok(buf.len())
    }

    fn write(&self, _pos: u64, buf: &[u8], _is_nonblocking: bool) -> Result<usize, ErrorKind> {
        Ok(buf.len())
    }
}

pub struct KmsgDevice;

impl Device for KmsgDevice {
    fn name(&self) -> String {
        String::from("kmsg")
    }

    fn class(&self) -> DeviceClass {
        DeviceClass::Char
    }

    fn id(&self) -> DeviceId {
        DeviceId::new(1, 11)
    }

    fn read(&self, _pos: u64, _buf: &mut [u8], _is_nonblocking: bool) -> Result<usize, ErrorKind> {
        Ok(0)
    }

    fn write(&self, _pos: u64, buf: &[u8], _is_nonblocking: bool) -> Result<usize, ErrorKind> {
        if let Ok(s) = core::str::from_utf8(buf) {
            log::info!("[kmsg] {}", s.trim_end_matches('\n'));
        }
        Ok(buf.len())
    }
}
