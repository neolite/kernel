// Standalone host tests for the kernel's real Binder ioctl path. No guest memory,
// timers or device registry are needed for transactions with empty payloads.
#![allow(dead_code, unused_variables, unused_mut)]
extern crate alloc;
extern crate self as embedded_io;
extern crate self as log;
pub use std::io::ErrorKind;
#[macro_export]
macro_rules! info {
    ($($arg:tt)*) => {{}};
}
#[macro_export]
macro_rules! warn {
    ($($arg:tt)*) => {{}};
}
mod sync {
    pub struct SpinLock<T>(std::sync::Mutex<T>);
    impl<T> SpinLock<T> {
        pub const fn new(v: T) -> Self {
            Self(std::sync::Mutex::new(v))
        }
        pub fn irqsave_lock(&self) -> std::sync::MutexGuard<'_, T> {
            self.0.lock().unwrap()
        }
    }
}
mod time {
    pub struct Tick(pub usize);
}
mod scheduler {
    thread_local! { pub static ID: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
    pub fn current_thread_id() -> usize {
        ID.get()
    }
    pub fn suspend_me_for<T>(_: crate::time::Tick, _: Option<T>) {}
}
mod process {
    pub struct Process;
    pub struct Pid(pub usize);
    pub fn current_process() -> Option<Process> {
        Some(Process)
    }
    impl Process {
        pub fn pid(&self) -> Pid {
            Pid(crate::scheduler::current_thread_id() / 100)
        }
    }
}
mod devices {
    use super::ErrorKind;
    pub enum DeviceClass {
        Char,
    }
    pub struct DeviceId;
    impl DeviceId {
        pub fn new(_: usize, _: usize) -> Self {
            Self
        }
    }
    pub struct DeviceManager;
    impl DeviceManager {
        pub fn get() -> Self {
            Self
        }
        pub fn register_device<T>(&self, _: String, _: T) {}
    }
    pub trait Device {
        fn name(&self) -> String;
        fn class(&self) -> DeviceClass;
        fn id(&self) -> DeviceId;
        fn read(&self, p: u64, b: &mut [u8], n: bool) -> Result<usize, ErrorKind>;
        fn write(&self, p: u64, b: &[u8], n: bool) -> Result<usize, ErrorKind>;
        fn ioctl(&self, _: u32, _: usize) -> Result<(), ErrorKind> {
            unreachable!()
        }
    }
}
mod driver {
    include!("../kernel/kernel/src/devices/binder.rs");
    fn device() -> Arc<BinderDevice> {
        BinderDevice::register_all().unwrap();
        BINDER_DEVICES.irqsave_lock()["binder"].clone()
    }
    // Each synthetic tid encodes the process in its hundreds digits.
    fn step(d: &BinderDevice, tid: usize, cmd: u32, target: u32, flags: u32) -> Vec<u32> {
        crate::scheduler::ID.set(tid);
        d.context_mgr_pid.store(target, Ordering::SeqCst);
        let mut w = [0u32; 17];
        w[0] = cmd;
        w[6] = flags;
        let mut r = [0u32; 64];
        let mut b = BinderWriteRead {
            write_size: match cmd {
                0 => 0,
                BC_TRANSACTION | BC_REPLY => 68,
                _ => 4,
            },
            write_consumed: 0,
            write_buffer: w.as_ptr() as u64,
            read_size: 256,
            read_buffer: r.as_mut_ptr() as u64,
            read_consumed: 0,
        };
        d.ioctl(BINDER_WRITE_READ, &mut b as *mut _ as usize)
            .unwrap();
        let mut out = vec![];
        let mut i = 0;
        while i < b.read_consumed as usize / 4 {
            out.push(r[i]);
            i += 1 + ((r[i] >> 16) & 0x3fff) as usize / 4;
        }
        out
    }
    #[test]
    fn sync_wait_survives_second_ioctl() {
        let d = device();
        step(&d, 201, BC_ENTER_LOOPER, 0, 0);
        step(&d, 201, BC_TRANSACTION, 3, 0);
        step(&d, 401, BC_TRANSACTION, 2, 0);
        assert!(step(&d, 201, 0, 0, 0).is_empty());
        assert_eq!(step(&d, 202, BC_ENTER_LOOPER, 0, 0), [BR_TRANSACTION]);
    }
    #[test]
    fn oneway_completion_does_not_take_another_clients_request() {
        let d = device();
        step(&d, 301, BC_TRANSACTION, 2, 0);
        assert_eq!(step(&d, 201, BC_ENTER_LOOPER, 0, 0), [BR_TRANSACTION]);
        step(&d, 401, BC_TRANSACTION, 2, 0);
        assert_eq!(
            step(&d, 201, BC_TRANSACTION, 3, 1),
            [BR_TRANSACTION_COMPLETE]
        );
        assert_eq!(step(&d, 201, BC_REPLY, 0, 0), [BR_TRANSACTION_COMPLETE]);
        assert_eq!(step(&d, 301, 0, 0, 0), [BR_REPLY]);
        assert_eq!(step(&d, 201, 0, 0, 0), [BR_TRANSACTION]);
    }
    #[test]
    fn nested_callback_then_outer_reply() {
        let d = device();
        step(&d, 201, BC_TRANSACTION, 3, 0);
        assert_eq!(step(&d, 301, BC_ENTER_LOOPER, 0, 0), [BR_TRANSACTION]);
        step(&d, 301, BC_TRANSACTION, 2, 0);
        assert_eq!(step(&d, 201, 0, 0, 0), [BR_TRANSACTION]);
        step(&d, 201, BC_REPLY, 0, 0);
        assert_eq!(step(&d, 301, 0, 0, 0), [BR_REPLY]);
        step(&d, 301, BC_REPLY, 0, 0);
        assert_eq!(step(&d, 201, 0, 0, 0), [BR_REPLY]);
    }
    #[test]
    fn only_idle_loopers_take_process_work() {
        let d = device();
        step(&d, 301, BC_TRANSACTION, 2, 0);
        assert!(step(&d, 201, 0, 0, 0).is_empty());
        assert_eq!(step(&d, 201, BC_REGISTER_LOOPER, 0, 0), [BR_TRANSACTION]);
        step(&d, 401, BC_TRANSACTION, 2, 0);
        assert!(step(&d, 201, 0, 0, 0).is_empty());
        assert_eq!(step(&d, 202, BC_ENTER_LOOPER, 0, 0), [BR_TRANSACTION]);
        step(&d, 202, BC_REPLY, 0, 0);
        step(&d, 202, BC_EXIT_LOOPER, 0, 0);
        step(&d, 501, BC_TRANSACTION, 2, 0);
        assert!(step(&d, 202, 0, 0, 0).is_empty());
        step(&d, 201, BC_REPLY, 0, 0);
        assert_eq!(step(&d, 201, 0, 0, 0), [BR_TRANSACTION]);
    }
    #[test]
    fn thread_exit_clears_wait_and_looper_state() {
        let d = device();
        step(&d, 201, BC_ENTER_LOOPER, 0, 0);
        step(&d, 201, BC_TRANSACTION, 3, 0);
        d.ioctl(BINDER_THREAD_EXIT, 0).unwrap();
        step(&d, 401, BC_TRANSACTION, 2, 0);
        assert!(step(&d, 201, 0, 0, 0).is_empty());
        assert_eq!(step(&d, 201, BC_ENTER_LOOPER, 0, 0), [BR_TRANSACTION]);
    }
}
