// Minimal Android Binder (/dev/binder, /dev/hwbinder, /dev/vndbinder)
// plus /dev/urandom and /dev/kmsg character devices for AOSP userspace.

use crate::devices::{Device, DeviceClass, DeviceId, DeviceManager};
use crate::sync::SpinLock;
use alloc::{
    collections::{BTreeMap, VecDeque},
    string::String,
    sync::Arc,
    vec::Vec,
};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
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

// Binder driver command protocol (BC_*) and return protocol (BR_*)
const BC_TRANSACTION: u32 = 0x4040_6300;
const BC_REPLY: u32 = 0x4040_6301;
const BC_FREE_BUFFER: u32 = 0x4008_6303;
const BC_INCREFS: u32 = 0x4004_6304;
const BC_ACQUIRE: u32 = 0x4004_6305;
const BC_RELEASE: u32 = 0x4004_6306;
const BC_DECREFS: u32 = 0x4004_6307;
const BC_REGISTER_LOOPER: u32 = 0x0000_630b;
const BC_ENTER_LOOPER: u32 = 0x0000_630c;
const BC_EXIT_LOOPER: u32 = 0x0000_630d;

const BR_TRANSACTION: u32 = 0x8040_7202;
const BR_REPLY: u32 = 0x8040_7203;
const BR_TRANSACTION_COMPLETE: u32 = 0x0000_7206;

#[repr(C)]
#[derive(Clone, Copy)]
struct BinderTransactionData {
    target_handle: u64,
    cookie: u64,
    code: u32,
    flags: u32,
    sender_pid: i32,
    sender_euid: u32,
    data_size: u64,
    offsets_size: u64,
    data_buffer: u64,
    offsets_buffer: u64,
}

struct QueuedBinderMsg {
    is_reply: bool,
    code: u32,
    flags: u32,
    sender_pid: i32,
    payload: Vec<u8>,
}

static CONTEXT_MGR_PID: AtomicU32 = AtomicU32::new(0);
static BINDER_QUEUES: SpinLock<BTreeMap<u32, VecDeque<QueuedBinderMsg>>> =
    SpinLock::new(BTreeMap::new());
static LAST_CALLER_PID: AtomicU32 = AtomicU32::new(0);

fn current_binder_pid() -> u32 {
    #[cfg(enable_process)]
    {
        crate::process::current_process()
            .map(|p| p.pid().0 as u32)
            .unwrap_or(1)
    }
    #[cfg(not(enable_process))]
    {
        1
    }
}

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
            BINDER_SET_CONTEXT_MGR | BINDER_SET_CONTEXT_MGR_EXT => {
                let pid = current_binder_pid();
                CONTEXT_MGR_PID.store(pid, Ordering::SeqCst);
                log::info!("binder({}): ioctl {:#x} ok (context_mgr pid={})", self.name, request, pid);
                Ok(())
            }
            BINDER_SET_MAX_THREADS
            | BINDER_SET_IDLE_TIMEOUT
            | BINDER_SET_IDLE_PRIORITY
            | BINDER_ENABLE_ONEWAY_SPAM_DETECTION
            | BINDER_THREAD_EXIT => {
                log::info!("binder({}): ioctl {:#x} ok", self.name, request);
                Ok(())
            }
            BINDER_WRITE_READ => {
                if arg != 0 {
                    let bwr = unsafe { &mut *(arg as *mut BinderWriteRead) };
                    let pid = current_binder_pid();
                    let mut send_complete = false;

                    // Process outgoing BC_* commands in write_buffer
                    let mut off = bwr.write_consumed as usize;
                    let wsize = bwr.write_size as usize;
                    while off + 4 <= wsize && bwr.write_buffer != 0 {
                        let cmd = unsafe {
                            core::ptr::read_unaligned((bwr.write_buffer as usize + off) as *const u32)
                        };
                        off += 4;
                        match cmd {
                            BC_TRANSACTION | BC_REPLY => {
                                let sz = core::mem::size_of::<BinderTransactionData>();
                                if off + sz <= wsize {
                                    let tr = unsafe {
                                        core::ptr::read_unaligned(
                                            (bwr.write_buffer as usize + off)
                                                as *const BinderTransactionData,
                                        )
                                    };
                                    off += sz;
                                    let mut payload = Vec::new();
                                    let dlen = (tr.data_size as usize).min(4096);
                                    if dlen > 0 && tr.data_buffer != 0 {
                                        payload.resize(dlen, 0);
                                        unsafe {
                                            core::ptr::copy_nonoverlapping(
                                                tr.data_buffer as *const u8,
                                                payload.as_mut_ptr(),
                                                dlen,
                                            );
                                        }
                                    }
                                    let is_reply = cmd == BC_REPLY;
                                    let target_pid = if is_reply {
                                        LAST_CALLER_PID.load(Ordering::SeqCst)
                                    } else {
                                        LAST_CALLER_PID.store(pid, Ordering::SeqCst);
                                        if tr.target_handle == 0 {
                                            CONTEXT_MGR_PID.load(Ordering::SeqCst)
                                        } else {
                                            tr.target_handle as u32
                                        }
                                    };
                                    if target_pid != 0 {
                                        let mut qs = BINDER_QUEUES.irqsave_lock();
                                        qs.entry(target_pid).or_default().push_back(
                                            QueuedBinderMsg {
                                                is_reply,
                                                code: tr.code,
                                                flags: tr.flags,
                                                sender_pid: pid as i32,
                                                payload,
                                            },
                                        );
                                    }
                                    send_complete = true;
                                } else {
                                    break;
                                }
                            }
                            BC_FREE_BUFFER => off = (off + 8).min(wsize),
                            BC_INCREFS | BC_ACQUIRE | BC_RELEASE | BC_DECREFS => {
                                off = (off + 4).min(wsize)
                            }
                            BC_REGISTER_LOOPER | BC_ENTER_LOOPER | BC_EXIT_LOOPER => {}
                            _ => {
                                off = wsize;
                                break;
                            }
                        }
                    }
                    bwr.write_consumed = bwr.write_size;

                    // Deliver pending BR_* events into read_buffer
                    let mut rcons = 0usize;
                    let rsize = bwr.read_size as usize;
                    if send_complete && rcons + 4 <= rsize && bwr.read_buffer != 0 {
                        unsafe {
                            core::ptr::write_unaligned(
                                (bwr.read_buffer as usize + rcons) as *mut u32,
                                BR_TRANSACTION_COMPLETE,
                            );
                        }
                        rcons += 4;
                    }
                    let next_msg = {
                        let mut qs = BINDER_QUEUES.irqsave_lock();
                        qs.get_mut(&pid).and_then(|q| q.pop_front())
                    };
                    if let Some(msg) = next_msg {
                        let sz = core::mem::size_of::<BinderTransactionData>();
                        if rcons + 4 + sz <= rsize && bwr.read_buffer != 0 {
                            let br_cmd = if msg.is_reply { BR_REPLY } else { BR_TRANSACTION };
                            let tr = BinderTransactionData {
                                target_handle: 0,
                                cookie: 0,
                                code: msg.code,
                                flags: msg.flags,
                                sender_pid: msg.sender_pid,
                                sender_euid: 0,
                                data_size: msg.payload.len() as u64,
                                offsets_size: 0,
                                data_buffer: 0,
                                offsets_buffer: 0,
                            };
                            unsafe {
                                core::ptr::write_unaligned(
                                    (bwr.read_buffer as usize + rcons) as *mut u32,
                                    br_cmd,
                                );
                                core::ptr::write_unaligned(
                                    (bwr.read_buffer as usize + rcons + 4)
                                        as *mut BinderTransactionData,
                                    tr,
                                );
                            }
                            rcons += 4 + sz;
                        }
                    }
                    bwr.read_consumed = rcons as u64;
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
