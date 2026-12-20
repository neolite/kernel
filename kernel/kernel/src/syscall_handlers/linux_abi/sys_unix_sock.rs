// In-kernel AF_UNIX (PF_LOCAL) stream & datagram sockets for Android userspace
// (Zygote /dev/socket/zygote, logd, socketpair, sendmsg/recvmsg).

use crate::{scheduler, sync::SpinLock, syscall_handlers::Context, time};
use alloc::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
    vec::Vec,
};

pub const UNIX_FD_BASE: i32 = 1024;

const AF_UNIX: i32 = 1;
const LINUX_EAGAIN: isize = -11;
const LINUX_EBADF: isize = -9;
const LINUX_EFAULT: isize = -14;
const LINUX_EINVAL: isize = -22;
const LINUX_EMFILE: isize = -24;
const LINUX_EAFNOSUPPORT: isize = -97;
const LINUX_ECONNREFUSED: isize = -111;
const LINUX_ENOTCONN: isize = -107;
const LINUX_ENOENT: isize = -2;

struct UnixPipe {
    buf: VecDeque<u8>,
    closed: bool,
}

impl UnixPipe {
    fn new() -> Arc<SpinLock<Self>> {
        Arc::new(SpinLock::new(Self {
            buf: VecDeque::new(),
            closed: false,
        }))
    }
}

struct UnixSocket {
    bound_path: Option<Vec<u8>>,
    listening: bool,
    is_logd: bool,
    accept_queue: VecDeque<i32>,
    rx: Option<Arc<SpinLock<UnixPipe>>>,
    tx: Option<Arc<SpinLock<UnixPipe>>>,
}

struct UnixSocketTable {
    next_fd: i32,
    sockets: BTreeMap<i32, UnixSocket>,
    listeners: BTreeMap<Vec<u8>, i32>,
}

impl UnixSocketTable {
    const fn new() -> Self {
        Self {
            next_fd: UNIX_FD_BASE,
            sockets: BTreeMap::new(),
            listeners: BTreeMap::new(),
        }
    }

    fn alloc_fd(&mut self) -> Option<i32> {
        let fd = self.next_fd;
        if fd >= UNIX_FD_BASE + 1024 {
            return None;
        }
        self.next_fd += 1;
        Some(fd)
    }
}

static UNIX_TABLE: SpinLock<UnixSocketTable> = SpinLock::new(UnixSocketTable::new());

#[inline]
pub fn is_unix_fd(fd: i32) -> bool {
    fd >= UNIX_FD_BASE
}

pub fn unix_has_data(fd: i32) -> bool {
    let rx = {
        let tbl = UNIX_TABLE.irqsave_lock();
        tbl.sockets.get(&fd).and_then(|s| s.rx.clone())
    };
    let Some(rx) = rx else {
        return false;
    };
    let pipe = rx.irqsave_lock();
    !pipe.buf.is_empty() || pipe.closed
}

fn read_sockaddr_un(addr: *const u8, addrlen: usize) -> Option<Vec<u8>> {
    if addr.is_null() || addrlen < 3 {
        return None;
    }
    let family = unsafe { core::ptr::read_unaligned(addr as *const u16) };
    if family != AF_UNIX as u16 {
        return None;
    }
    let path_len = (addrlen - 2).min(108);
    let raw = unsafe { core::slice::from_raw_parts(addr.add(2), path_len) };
    if raw.is_empty() {
        return None;
    }
    // Abstract namespace starts with NUL byte; filesystem path is NUL-terminated.
    if raw[0] == 0 {
        let end = raw[1..].iter().position(|&b| b == 0).map_or(raw.len(), |i| i + 1);
        Some(raw[..end].to_vec())
    } else {
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        Some(raw[..end].to_vec())
    }
}

pub fn unix_write(fd: i32, buf: *const u8, len: usize) -> isize {
    if buf.is_null() {
        return LINUX_EFAULT;
    }
    let (tx, is_logd) = {
        let tbl = UNIX_TABLE.irqsave_lock();
        match tbl.sockets.get(&fd) {
            Some(s) => (s.tx.clone(), s.is_logd),
            None => return LINUX_EBADF,
        }
    };
    if is_logd {
        // Print printable logcat payload from /dev/socket/logdw directly to console!
        let data = unsafe { core::slice::from_raw_parts(buf, len) };
        if data.len() > 11 {
            let msg = &data[11..];
            let mut text = alloc::string::String::new();
            for &b in msg {
                if (0x20..=0x7e).contains(&b) {
                    text.push(b as char);
                } else if b == 0 && !text.is_empty() && !text.ends_with(' ') {
                    text.push(' ');
                }
            }
            if !text.trim().is_empty() {
                log::info!("[logcat] {}", text.trim());
            }
        }
        return len as isize;
    }
    let Some(tx) = tx else {
        return LINUX_ENOTCONN;
    };
    let data = unsafe { core::slice::from_raw_parts(buf, len) };
    let mut pipe = tx.irqsave_lock();
    pipe.buf.extend(data.iter().copied());
    len as isize
}

pub fn unix_read(fd: i32, buf: *mut u8, len: usize) -> isize {
    if buf.is_null() {
        return LINUX_EFAULT;
    }
    let rx = {
        let tbl = UNIX_TABLE.irqsave_lock();
        match tbl.sockets.get(&fd) {
            Some(s) => s.rx.clone(),
            None => return LINUX_EBADF,
        }
    };
    let Some(rx) = rx else {
        return LINUX_ENOTCONN;
    };
    let mut pipe = rx.irqsave_lock();
    if pipe.buf.is_empty() {
        if pipe.closed {
            return 0;
        }
        return LINUX_EAGAIN;
    }
    let n = len.min(pipe.buf.len());
    let out = unsafe { core::slice::from_raw_parts_mut(buf, n) };
    for b in out.iter_mut() {
        *b = pipe.buf.pop_front().unwrap_or(0);
    }
    n as isize
}

pub fn unix_dup(fd: i32) -> isize {
    let mut tbl = UNIX_TABLE.irqsave_lock();
    let Some(orig) = tbl.sockets.get(&fd) else {
        return LINUX_EBADF;
    };
    let cloned = UnixSocket {
        bound_path: None,
        listening: orig.listening,
        is_logd: orig.is_logd,
        accept_queue: VecDeque::new(),
        rx: orig.rx.clone(),
        tx: orig.tx.clone(),
    };
    let Some(new_fd) = tbl.alloc_fd() else {
        return LINUX_EMFILE;
    };
    tbl.sockets.insert(new_fd, cloned);
    new_fd as isize
}

pub fn unix_close(fd: i32) -> isize {
    let mut tbl = UNIX_TABLE.irqsave_lock();
    if let Some(sock) = tbl.sockets.remove(&fd) {
        if let Some(path) = sock.bound_path {
            tbl.listeners.remove(&path);
        }
        if let Some(tx) = sock.tx {
            // Only mark pipe closed when this is the last writer holding `tx`
            // (peer's `rx` holds 1 Arc, this socket holds 1 Arc -> strong_count <= 2).
            if Arc::strong_count(&tx) <= 2 {
                tx.irqsave_lock().closed = true;
            }
        }
        0
    } else {
        LINUX_EBADF
    }
}

pub mod sys_socket {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, domain, i32, _sock_type, i32, _proto, i32);
        if domain != AF_UNIX {
            return LINUX_EAFNOSUPPORT as usize;
        }
        let mut tbl = UNIX_TABLE.irqsave_lock();
        let Some(fd) = tbl.alloc_fd() else {
            return LINUX_EMFILE as usize;
        };
        tbl.sockets.insert(
            fd,
            UnixSocket {
                bound_path: None,
                listening: false,
                is_logd: false,
                accept_queue: VecDeque::new(),
                rx: None,
                tx: None,
            },
        );
        fd as usize
    }
}

pub mod sys_socketpair {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, domain, i32, _sock_type, i32, _proto, i32, sv, *mut i32);
        if domain != AF_UNIX {
            return LINUX_EAFNOSUPPORT as usize;
        }
        if sv.is_null() {
            return LINUX_EFAULT as usize;
        }
        let mut tbl = UNIX_TABLE.irqsave_lock();
        let (Some(fd0), Some(fd1)) = (tbl.alloc_fd(), tbl.alloc_fd()) else {
            return LINUX_EMFILE as usize;
        };
        let p01 = UnixPipe::new();
        let p10 = UnixPipe::new();
        tbl.sockets.insert(
            fd0,
            UnixSocket {
                bound_path: None,
                listening: false,
                is_logd: false,
                accept_queue: VecDeque::new(),
                rx: Some(p10.clone()),
                tx: Some(p01.clone()),
            },
        );
        tbl.sockets.insert(
            fd1,
            UnixSocket {
                bound_path: None,
                listening: false,
                is_logd: false,
                accept_queue: VecDeque::new(),
                rx: Some(p01),
                tx: Some(p10),
            },
        );
        unsafe {
            *sv.add(0) = fd0;
            *sv.add(1) = fd1;
        }
        0
    }
}

pub mod sys_bind {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, fd, i32, addr, *const u8, addrlen, usize);
        let Some(path) = read_sockaddr_un(addr, addrlen) else {
            return LINUX_EINVAL as usize;
        };
        let mut tbl = UNIX_TABLE.irqsave_lock();
        if let Some(sock) = tbl.sockets.get_mut(&fd) {
            sock.bound_path = Some(path.clone());
            tbl.listeners.insert(path, fd);
            0
        } else {
            LINUX_EBADF as usize
        }
    }
}

pub mod sys_listen {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, fd, i32, _backlog, i32);
        let mut tbl = UNIX_TABLE.irqsave_lock();
        if let Some(sock) = tbl.sockets.get_mut(&fd) {
            sock.listening = true;
            0
        } else {
            LINUX_EBADF as usize
        }
    }
}

pub mod sys_connect {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, fd, i32, addr, *const u8, addrlen, usize);
        let Some(path) = read_sockaddr_un(addr, addrlen) else {
            return LINUX_EINVAL as usize;
        };
        let mut tbl = UNIX_TABLE.irqsave_lock();
        if path.as_slice() == b"/dev/socket/logdw" {
            if let Some(client) = tbl.sockets.get_mut(&fd) {
                client.is_logd = true;
                return 0;
            }
            return LINUX_EBADF as usize;
        }
        let Some(&server_fd) = tbl.listeners.get(&path) else {
            return LINUX_ENOENT as usize;
        };
        let Some(peer_fd) = tbl.alloc_fd() else {
            return LINUX_EMFILE as usize;
        };
        let c2s = UnixPipe::new();
        let s2c = UnixPipe::new();
        if let Some(client) = tbl.sockets.get_mut(&fd) {
            client.tx = Some(c2s.clone());
            client.rx = Some(s2c.clone());
        } else {
            return LINUX_EBADF as usize;
        }
        tbl.sockets.insert(
            peer_fd,
            UnixSocket {
                bound_path: None,
                listening: false,
                is_logd: false,
                accept_queue: VecDeque::new(),
                rx: Some(c2s),
                tx: Some(s2c),
            },
        );
        if let Some(srv) = tbl.sockets.get_mut(&server_fd) {
            srv.accept_queue.push_back(peer_fd);
            0
        } else {
            LINUX_ECONNREFUSED as usize
        }
    }
}

pub mod sys_accept4 {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, fd, i32, _addr, *mut u8, _addrlen, *mut u32, _flags, i32);
        for _ in 0..5 {
            let popped = {
                let mut tbl = UNIX_TABLE.irqsave_lock();
                match tbl.sockets.get_mut(&fd) {
                    Some(s) => s.accept_queue.pop_front(),
                    None => return LINUX_EBADF as usize,
                }
            };
            if let Some(peer_fd) = popped {
                return peer_fd as usize;
            }
            scheduler::suspend_me_for::<()>(time::Tick(2), None);
        }
        LINUX_EAGAIN as usize
    }
}

pub mod sys_sendto {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, fd, i32, buf, *const u8, len, usize);
        if is_unix_fd(fd) {
            return unix_write(fd, buf, len) as usize;
        }
        LINUX_EBADF as usize
    }
}

pub mod sys_recvfrom {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, fd, i32, buf, *mut u8, len, usize);
        if is_unix_fd(fd) {
            return unix_read(fd, buf, len) as usize;
        }
        LINUX_EBADF as usize
    }
}

pub mod sys_sockopt_noop {
    use super::*;

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        0
    }
}
