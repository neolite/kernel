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

#[derive(Clone, Copy, Debug)]
struct SlotState {
    x: i32,
    y: i32,
    tracking_id: i32,
}

impl SlotState {
    const fn empty() -> Self {
        Self {
            x: 0,
            y: 0,
            tracking_id: -1,
        }
    }
}

const MAX_MT_SLOTS: usize = 10;

struct TouchState {
    width: i32,
    height: i32,
    cur_x: i32,
    cur_y: i32,
    touching: bool,
    dirty_move: bool,
    tracking_id: i32,
    slots: [SlotState; MAX_MT_SLOTS],
}

static TOUCH_STATE: SpinLock<TouchState> = SpinLock::new(TouchState {
    width: 1280,
    height: 800,
    cur_x: 0,
    cur_y: 0,
    touching: false,
    dirty_move: false,
    tracking_id: 1,
    slots: [SlotState::empty(); MAX_MT_SLOTS],
});

fn poll_input_sources() {
    #[cfg(virtio)]
    crate::devices::virtio::poll_virtio_input();
    #[cfg(target_board = "sdm660_jason")]
    crate::boards::touch::poll_once();
}

pub fn has_pending_events() -> bool {
    poll_input_sources();
    !EVENT_QUEUE.irqsave_lock().is_empty()
}

/// Submit a complete native multi-touch Protocol B frame in pixel coordinates
/// (`0..width-1`, `0..height-1`), bypassing the QEMU virtio-tablet translator.
/// Updates per-slot state atomically for `EVIOCGMTSLOTS` / `EVIOCGABS` / `EVIOCGKEY`.
pub fn push_mt_frame(contacts: &[Option<(i32, i32)>]) {
    const EV_SYN: u16 = 0;
    const EV_KEY: u16 = 1;
    const EV_ABS: u16 = 3;
    const SYN_REPORT: u16 = 0;
    const BTN_TOUCH: u16 = 0x14a;
    const ABS_X: u16 = 0;
    const ABS_Y: u16 = 1;
    const ABS_MT_SLOT: u16 = 47;
    const ABS_MT_POSITION_X: u16 = 53;
    const ABS_MT_POSITION_Y: u16 = 54;
    const ABS_MT_TRACKING_ID: u16 = 57;

    let ticks = crate::time::Tick::now().0 as u64;
    let tps = blueos_kconfig::CONFIG_TICKS_PER_SECOND as u64;
    let tv_sec = (ticks / tps) as i64;
    let tv_usec = ((ticks % tps) * 1_000_000 / tps) as i64;

    let mut st = TOUCH_STATE.irqsave_lock();
    let mut q = EVENT_QUEUE.irqsave_lock();
    let max_x = (st.width - 1).max(1);
    let max_y = (st.height - 1).max(1);
    let was_any = st.slots.iter().any(|s| s.tracking_id >= 0);
    let mut emitted = false;
    let mut slot0_updated = false;

    let count = contacts.len().min(MAX_MT_SLOTS);
    for (idx, contact) in contacts.iter().take(count).enumerate() {
        let was_active = st.slots[idx].tracking_id >= 0;
        match *contact {
            Some((raw_x, raw_y)) => {
                let x = raw_x.clamp(0, max_x);
                let y = raw_y.clamp(0, max_y);
                if !was_active {
                    let tid = st.tracking_id;
                    st.tracking_id = st.tracking_id.wrapping_add(1).max(1);
                    st.slots[idx] = SlotState {
                        x,
                        y,
                        tracking_id: tid,
                    };
                    push_raw(&mut q, tv_sec, tv_usec, EV_ABS, ABS_MT_SLOT, idx as i32);
                    push_raw(&mut q, tv_sec, tv_usec, EV_ABS, ABS_MT_TRACKING_ID, tid);
                    push_raw(&mut q, tv_sec, tv_usec, EV_ABS, ABS_MT_POSITION_X, x);
                    push_raw(&mut q, tv_sec, tv_usec, EV_ABS, ABS_MT_POSITION_Y, y);
                    emitted = true;
                    if idx == 0 {
                        slot0_updated = true;
                    }
                } else if x != st.slots[idx].x || y != st.slots[idx].y {
                    let dx = x != st.slots[idx].x;
                    let dy = y != st.slots[idx].y;
                    st.slots[idx].x = x;
                    st.slots[idx].y = y;
                    push_raw(&mut q, tv_sec, tv_usec, EV_ABS, ABS_MT_SLOT, idx as i32);
                    if dx {
                        push_raw(&mut q, tv_sec, tv_usec, EV_ABS, ABS_MT_POSITION_X, x);
                    }
                    if dy {
                        push_raw(&mut q, tv_sec, tv_usec, EV_ABS, ABS_MT_POSITION_Y, y);
                    }
                    emitted = true;
                    if idx == 0 {
                        slot0_updated = true;
                    }
                }
            }
            None => {
                if was_active {
                    st.slots[idx].tracking_id = -1;
                    push_raw(&mut q, tv_sec, tv_usec, EV_ABS, ABS_MT_SLOT, idx as i32);
                    push_raw(&mut q, tv_sec, tv_usec, EV_ABS, ABS_MT_TRACKING_ID, -1);
                    emitted = true;
                }
            }
        }
    }

    if slot0_updated {
        st.cur_x = st.slots[0].x;
        st.cur_y = st.slots[0].y;
        push_raw(&mut q, tv_sec, tv_usec, EV_ABS, ABS_X, st.cur_x);
        push_raw(&mut q, tv_sec, tv_usec, EV_ABS, ABS_Y, st.cur_y);
    }

    let is_any = st.slots.iter().any(|s| s.tracking_id >= 0);
    st.touching = is_any;
    if is_any && !was_any {
        push_raw(&mut q, tv_sec, tv_usec, EV_KEY, BTN_TOUCH, 1);
        emitted = true;
    } else if !is_any && was_any {
        push_raw(&mut q, tv_sec, tv_usec, EV_KEY, BTN_TOUCH, 0);
        emitted = true;
    }

    if emitted {
        push_raw(&mut q, tv_sec, tv_usec, EV_SYN, SYN_REPORT, 0);
    }
}

fn push_raw(q: &mut VecDeque<LinuxInputEvent>, tv_sec: i64, tv_usec: i64, type_: u16, code: u16, value: i32) {
    if q.len() < 512 {
        q.push_back(LinuxInputEvent {
            tv_sec,
            tv_usec,
            type_,
            code,
            value,
        });
    }
}

pub fn push_event(type_: u16, code: u16, value: i32) {
    let ticks = crate::time::Tick::now().0 as u64;
    let tps = blueos_kconfig::CONFIG_TICKS_PER_SECOND as u64;
    let tv_sec = (ticks / tps) as i64;
    let tv_usec = ((ticks % tps) * 1_000_000 / tps) as i64;

    // Translate QEMU virtio-tablet-device (ABS_X/Y 0..32767 + BTN_LEFT 0x110)
    // into Linux Multi-Touch Protocol B events expected by Android MultiTouchInputMapper.
    const EV_SYN: u16 = 0;
    const EV_KEY: u16 = 1;
    const EV_ABS: u16 = 3;
    const SYN_REPORT: u16 = 0;
    const BTN_LEFT: u16 = 0x110;
    const BTN_TOUCH: u16 = 0x14a;
    const ABS_X: u16 = 0;
    const ABS_Y: u16 = 1;
    const ABS_MT_SLOT: u16 = 47;
    const ABS_MT_POSITION_X: u16 = 53;
    const ABS_MT_POSITION_Y: u16 = 54;
    const ABS_MT_TRACKING_ID: u16 = 57;

    let mut st = TOUCH_STATE.irqsave_lock();
    let mut q = EVENT_QUEUE.irqsave_lock();
    match (type_, code) {
        (EV_ABS, ABS_X) => {
            let x = ((value.clamp(0, 32767) as i64) * ((st.width - 1).max(1) as i64) / 32767) as i32;
            if x != st.cur_x {
                st.cur_x = x;
                if st.touching {
                    st.dirty_move = true;
                    push_raw(&mut q, tv_sec, tv_usec, EV_ABS, ABS_MT_POSITION_X, x);
                }
                push_raw(&mut q, tv_sec, tv_usec, EV_ABS, ABS_X, x);
            }
        }
        (EV_ABS, ABS_Y) => {
            let y = ((value.clamp(0, 32767) as i64) * ((st.height - 1).max(1) as i64) / 32767) as i32;
            if y != st.cur_y {
                st.cur_y = y;
                if st.touching {
                    st.dirty_move = true;
                    push_raw(&mut q, tv_sec, tv_usec, EV_ABS, ABS_MT_POSITION_Y, y);
                }
                push_raw(&mut q, tv_sec, tv_usec, EV_ABS, ABS_Y, y);
            }
        }
        (EV_KEY, BTN_LEFT) | (EV_KEY, BTN_TOUCH) => {
            if value != 0 && !st.touching {
                st.touching = true;
                st.dirty_move = false;
                let tid = st.tracking_id;
                st.tracking_id = st.tracking_id.wrapping_add(1).max(1);
                push_raw(&mut q, tv_sec, tv_usec, EV_ABS, ABS_MT_SLOT, 0);
                push_raw(&mut q, tv_sec, tv_usec, EV_ABS, ABS_MT_TRACKING_ID, tid);
                push_raw(&mut q, tv_sec, tv_usec, EV_ABS, ABS_MT_POSITION_X, st.cur_x);
                push_raw(&mut q, tv_sec, tv_usec, EV_ABS, ABS_MT_POSITION_Y, st.cur_y);
                push_raw(&mut q, tv_sec, tv_usec, EV_KEY, BTN_TOUCH, 1);
                push_raw(&mut q, tv_sec, tv_usec, EV_ABS, ABS_X, st.cur_x);
                push_raw(&mut q, tv_sec, tv_usec, EV_ABS, ABS_Y, st.cur_y);
                push_raw(&mut q, tv_sec, tv_usec, EV_SYN, SYN_REPORT, 0);
                log::info!(
                    "[touch-trace] T1_push DOWN tid={} ({},{}) us={}",
                    tid,
                    st.cur_x,
                    st.cur_y,
                    crate::time::Tick::now().as_micros()
                );
            } else if value == 0 && st.touching {
                st.touching = false;
                st.dirty_move = false;
                push_raw(&mut q, tv_sec, tv_usec, EV_ABS, ABS_MT_SLOT, 0);
                push_raw(&mut q, tv_sec, tv_usec, EV_ABS, ABS_MT_TRACKING_ID, -1);
                push_raw(&mut q, tv_sec, tv_usec, EV_KEY, BTN_TOUCH, 0);
                push_raw(&mut q, tv_sec, tv_usec, EV_SYN, SYN_REPORT, 0);
                log::info!(
                    "[touch-trace] T1_push UP ({},{}) us={}",
                    st.cur_x,
                    st.cur_y,
                    crate::time::Tick::now().as_micros()
                );
            }
        }
        (EV_SYN, SYN_REPORT) => {
            if st.touching && st.dirty_move {
                st.dirty_move = false;
                push_raw(&mut q, tv_sec, tv_usec, EV_SYN, SYN_REPORT, 0);
            }
        }
        _ => {
            push_raw(&mut q, tv_sec, tv_usec, type_, code, value);
        }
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
        {
            let mut st = TOUCH_STATE.irqsave_lock();
            st.width = width;
            st.height = height;
        }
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
        poll_input_sources();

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
            // EVIOCGMTSLOTS(len) — read current multi-touch slot values for requested ABS_MT_* code
            0x0a => {
                if ioc_size < 4 {
                    return Err(ErrorKind::InvalidInput);
                }
                let code = unsafe { core::ptr::read(arg as *const u32) };
                let n_slots = ((ioc_size - 4) / 4).min(MAX_MT_SLOTS);
                let st = TOUCH_STATE.irqsave_lock();
                let vals = unsafe {
                    core::slice::from_raw_parts_mut((arg + 4) as *mut i32, (ioc_size - 4) / 4)
                };
                for (i, slot_out) in vals.iter_mut().enumerate() {
                    *slot_out = if i < n_slots {
                        match code {
                            53 => st.slots[i].x,
                            54 => st.slots[i].y,
                            57 => st.slots[i].tracking_id,
                            _ => 0,
                        }
                    } else if code == 57 {
                        -1
                    } else {
                        0
                    };
                }
                Ok(0)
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
                let st = TOUCH_STATE.irqsave_lock();
                let info = match abs {
                    0 | 53 => LinuxInputAbsinfo {
                        value: st.cur_x,
                        minimum: 0,
                        maximum: (self.width - 1).max(1),
                        fuzz: 0,
                        flat: 0,
                        resolution: 1,
                    },
                    1 | 54 => LinuxInputAbsinfo {
                        value: st.cur_y,
                        minimum: 0,
                        maximum: (self.height - 1).max(1),
                        fuzz: 0,
                        flat: 0,
                        resolution: 1,
                    },
                    47 => LinuxInputAbsinfo {
                        value: 0,
                        minimum: 0,
                        maximum: (MAX_MT_SLOTS - 1) as i32,
                        fuzz: 0,
                        flat: 0,
                        resolution: 0,
                    },
                    57 => LinuxInputAbsinfo {
                        value: st.slots[0].tracking_id,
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
            // EVIOCGKEY (0x18), EVIOCGLED (0x19), EVIOCGSW (0x1b)
            0x18 => {
                let out = unsafe { core::slice::from_raw_parts_mut(arg as *mut u8, ioc_size) };
                out.fill(0);
                if TOUCH_STATE.irqsave_lock().touching {
                    set_bit(out, 330); // BTN_TOUCH
                }
                Ok(ioc_size as i32)
            }
            0x19 | 0x1b => {
                let out = unsafe { core::slice::from_raw_parts_mut(arg as *mut u8, ioc_size) };
                out.fill(0);
                Ok(ioc_size as i32)
            }
            _ => Err(ErrorKind::InvalidData),
        }
    }
}
