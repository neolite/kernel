// In-kernel AF_UNIX (PF_LOCAL) stream & datagram sockets for Android userspace
// (Zygote /dev/socket/zygote, logd, socketpair, sendmsg/recvmsg).

use crate::{scheduler, sync::SpinLock, syscall_handlers::Context, time};
use alloc::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
    vec::Vec,
};

#[path = "unix_fd_range.rs"]
mod fd_range;
pub use fd_range::{NOFILE, UNIX_FD_BASE};

// A cold Zygote fork can take minutes under emulation.
fn read_wait_ticks(nonblock: bool, dontwait: bool) -> usize {
    if nonblock || dontwait {
        0
    } else {
        time::Tick::from_millis(300_000).0
    }
}

const AF_UNIX: i32 = 1;
const SOCK_DGRAM: i32 = 2;
const SOCK_SEQPACKET: i32 = 5;
const LINUX_EAGAIN: isize = -11;
const LINUX_EBADF: isize = -9;
const LINUX_EFAULT: isize = -14;
const LINUX_EINVAL: isize = -22;
const LINUX_EMFILE: isize = -24;
const LINUX_EAFNOSUPPORT: isize = -97;
const LINUX_ECONNREFUSED: isize = -111;
const LINUX_ENOTCONN: isize = -107;
const LINUX_ENOENT: isize = -2;

enum PassedFd {
    Unix(i32),
    #[cfg(enable_vfs)]
    Vfs {
        file: Arc<dyn crate::vfs::file::FileOps>,
        path: Option<alloc::string::String>,
    },
}

struct UnixPipe {
    packet_mode: bool,
    buf: VecDeque<u8>,
    packets: VecDeque<Vec<u8>>,
    fds: VecDeque<PassedFd>,
    closed: bool,
}

impl UnixPipe {
    fn new() -> Arc<SpinLock<Self>> {
        Self::new_with_mode(false)
    }

    fn new_with_mode(packet_mode: bool) -> Arc<SpinLock<Self>> {
        Arc::new(SpinLock::new(Self {
            packet_mode,
            buf: VecDeque::new(),
            packets: VecDeque::new(),
            fds: VecDeque::new(),
            closed: false,
        }))
    }
}

struct UnixSocket {
    bound_path: Option<Vec<u8>>,
    listening: bool,
    is_logd: bool,
    is_lmkd: bool,
    is_netlink: bool,
    packet_mode: bool,
    nonblock: bool,
    accept_queue: VecDeque<i32>,
    rx: Option<Arc<SpinLock<UnixPipe>>>,
    tx: Option<Arc<SpinLock<UnixPipe>>>,
    peer_cred: (i32, u32, u32),
    owners: Vec<u32>,
}

fn current_blueos_pid() -> u32 {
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

pub fn unix_on_fork(parent_pid: u32, child_pid: u32) {
    let mut tbl = UNIX_TABLE.irqsave_lock();
    let inherited: Vec<_> = tbl
        .aliases
        .range((parent_pid, 0)..=(parent_pid, i32::MAX))
        .map(|(&(_, fd), &entry)| ((child_pid, fd), entry))
        .collect();
    tbl.aliases.extend(inherited);
    for sock in tbl.sockets.values_mut() {
        if sock.owners.contains(&parent_pid) && !sock.owners.contains(&child_pid) {
            sock.owners.push(child_pid);
        }
    }
}

fn current_peer_cred() -> (i32, u32, u32) {
    #[cfg(enable_process)]
    let pid = crate::process::current_process()
        .map(|p| p.pid().0 as u32)
        .unwrap_or(1);
    #[cfg(not(enable_process))]
    let pid = 1u32;
    let c = super::sys_basic::creds_of_pid(pid);
    let linux_pid = if pid > 1 { (pid - 1) as i32 } else { pid as i32 };
    (linux_pid, c.euid, c.egid)
}

struct UnixSocketTable {
    next_fd: i32,
    sockets: BTreeMap<i32, UnixSocket>,
    // dup3 targets are process-local even when another process owns the same number.
    // (pid, fd) -> (private socket key, close-on-exec)
    aliases: BTreeMap<(u32, i32), (i32, bool)>,
    listeners: BTreeMap<Vec<u8>, i32>,
}

impl UnixSocketTable {
    const fn new() -> Self {
        Self {
            next_fd: UNIX_FD_BASE,
            sockets: BTreeMap::new(),
            aliases: BTreeMap::new(),
            listeners: BTreeMap::new(),
        }
    }

    fn key(&self, fd: i32) -> Option<i32> {
        let pid = current_blueos_pid();
        if let Some(&(key, _)) = self.aliases.get(&(pid, fd)) {
            return Some(key);
        }
        (fd >= UNIX_FD_BASE && self.sockets.get(&fd)?.owners.contains(&pid)).then_some(fd)
    }

    fn get(&self, fd: i32) -> Option<&UnixSocket> {
        self.sockets.get(&self.key(fd)?)
    }

    fn get_mut(&mut self, fd: i32) -> Option<&mut UnixSocket> {
        let key = self.key(fd)?;
        self.sockets.get_mut(&key)
    }

    fn alloc_fd_from(&mut self, min: i32, used: impl Fn(i32) -> bool) -> Option<i32> {
        let pid = current_blueos_pid();
        fd_range::allocate(&mut self.next_fd, min, |fd| {
            used(fd) || self.sockets.contains_key(&fd) || self.aliases.contains_key(&(pid, fd))
        })
    }

    fn alloc_pair(&mut self, used: impl Fn(i32) -> bool) -> Option<(i32, i32)> {
        let first = self.alloc_fd_from(UNIX_FD_BASE, &used)?;
        let second = self.alloc_fd_from(UNIX_FD_BASE, &used)?;
        // Neither endpoint has been inserted yet. A full scan can wrap back to first.
        (first != second).then_some((first, second))
    }
}

// Lock the VFS first, as in dup3. A high fd can now be occupied by a VFS file.
macro_rules! vfs_slots {
    ($used:ident) => {
        #[cfg(all(enable_process, enable_vfs))]
        let proc = crate::process::current_process();
        #[cfg(all(enable_process, enable_vfs))]
        let files = proc.as_ref().map(|p| p.fd_manager().irqsave_lock());
        #[cfg(all(enable_process, enable_vfs))]
        let $used = |fd| files.as_ref().is_some_and(|f| f.is_valid_fd(fd));
        #[cfg(not(all(enable_process, enable_vfs)))]
        let $used = |_: i32| false;
    };
}

static UNIX_TABLE: SpinLock<UnixSocketTable> = SpinLock::new(UnixSocketTable::new());

#[inline]
pub fn is_unix_fd(fd: i32) -> bool {
    fd >= 0 && UNIX_TABLE.irqsave_lock().key(fd).is_some()
}

pub fn unix_cloexec(fd: i32) -> bool {
    UNIX_TABLE
        .irqsave_lock()
        .aliases
        .get(&(current_blueos_pid(), fd))
        .is_some_and(|v| v.1)
}

pub fn unix_close_cloexec() {
    let pid = current_blueos_pid();
    let mut tbl = UNIX_TABLE.irqsave_lock();
    let fds: Vec<_> = tbl
        .aliases
        .iter()
        .filter_map(|(&(owner, fd), &(_, cloexec))| (owner == pid && cloexec).then_some(fd))
        .collect();
    for fd in fds {
        detach(&mut tbl, fd);
    }
}

pub fn unix_receive_fd(fd: i32) -> Option<i32> {
    vfs_slots!(used);
    let mut tbl = UNIX_TABLE.irqsave_lock();
    let pid = current_blueos_pid();
    // The sender's duplicate number may already be occupied in this process.
    let target = if used(fd) || tbl.aliases.contains_key(&(pid, fd)) {
        tbl.alloc_fd_from(UNIX_FD_BASE, used)?
    } else {
        fd
    };
    let mut sock = tbl.sockets.remove(&fd)?;
    sock.owners.clear();
    sock.owners.push(pid);
    tbl.sockets.insert(target, sock);
    Some(target)
}

pub fn unix_has_data(fd: i32) -> bool {
    let (rx, has_accept) = {
        let tbl = UNIX_TABLE.irqsave_lock();
        match tbl.get(fd) {
            Some(s) => (s.rx.clone(), s.listening && !s.accept_queue.is_empty()),
            None => return false,
        }
    };
    if has_accept {
        return true;
    }
    let Some(rx) = rx else {
        return false;
    };
    let pipe = rx.irqsave_lock();
    !pipe.buf.is_empty() || !pipe.packets.is_empty() || !pipe.fds.is_empty() || pipe.closed
}

pub fn unix_poll_events(fd: i32) -> u32 {
    let (rx, tx, has_accept) = {
        let tbl = UNIX_TABLE.irqsave_lock();
        match tbl.get(fd) {
            Some(s) => (
                s.rx.clone(),
                s.tx.clone(),
                s.listening && !s.accept_queue.is_empty(),
            ),
            None => return 0,
        }
    };
    let mut ev = 0u32;
    if has_accept {
        ev |= 1; // EPOLLIN
    }
    if let Some(rx) = rx {
        let pipe = rx.irqsave_lock();
        if !pipe.buf.is_empty() || !pipe.packets.is_empty() || !pipe.fds.is_empty() {
            ev |= 1; // EPOLLIN
        }
        if pipe.closed {
            ev |= 1 | 16; // EPOLLIN | EPOLLHUP
        }
    }
    if let Some(tx) = tx {
        let pipe = tx.irqsave_lock();
        if pipe.closed {
            ev |= 8 | 16; // EPOLLERR | EPOLLHUP
        } else {
            ev |= 4; // EPOLLOUT
        }
    }
    ev
}

pub fn unix_on_exit(pid: u32) {
    let mut closed_any = false;
    {
        let mut tbl = UNIX_TABLE.irqsave_lock();
        tbl.aliases.retain(|&(owner, _), _| owner != pid);
        let mut dead_keys = Vec::new();
        for (&k, sock) in tbl.sockets.iter_mut() {
            if let Some(pos) = sock.owners.iter().position(|&p| p == pid) {
                sock.owners.remove(pos);
                if sock.owners.is_empty() {
                    dead_keys.push(k);
                }
            }
        }
        let mut dead_tx = Vec::new();
        for k in dead_keys {
            if let Some(sock) = tbl.sockets.remove(&k) {
                if let Some(path) = sock.bound_path {
                    if tbl.listeners.get(&path) == Some(&k) {
                        tbl.listeners.remove(&path);
                    }
                }
                if let Some(tx) = sock.tx {
                    dead_tx.push(tx);
                }
            }
        }
        for tx in dead_tx {
            let has_writer = tbl.sockets.values().any(|s| {
                s.tx.as_ref().is_some_and(|other| Arc::ptr_eq(other, &tx))
            });
            if !has_writer {
                tx.irqsave_lock().closed = true;
                closed_any = true;
            }
        }
    }
    if closed_any {
        super::sys_android::notify_epoll_io();
    }
}

pub fn unix_set_nonblock(fd: i32, nonblock: bool) {
    let mut tbl = UNIX_TABLE.irqsave_lock();
    if let Some(key) = tbl.key(fd) {
        if let Some(sock) = tbl.sockets.get_mut(&key) {
            sock.nonblock = nonblock;
        }
    }
}

pub fn unix_get_nonblock(fd: i32) -> bool {
    let tbl = UNIX_TABLE.irqsave_lock();
    tbl.get(fd).is_some_and(|s| s.nonblock)
}

pub fn unix_create_pipe(nonblock: bool) -> Result<(i32, i32), isize> {
    vfs_slots!(used);
    let mut tbl = UNIX_TABLE.irqsave_lock();
    let Some((rfd, wfd)) = tbl.alloc_pair(used) else {
        return Err(LINUX_EMFILE);
    };
    let cred = current_peer_cred();
    let p = UnixPipe::new();
    tbl.sockets.insert(
        rfd,
        UnixSocket {
            bound_path: None,
            listening: false,
            is_logd: false,
            is_lmkd: false,
            is_netlink: false,
            packet_mode: false,
            nonblock,
            accept_queue: VecDeque::new(),
            rx: Some(p.clone()),
            tx: None,
            peer_cred: cred,
            owners: alloc::vec![current_blueos_pid()],
        },
    );
    tbl.sockets.insert(
        wfd,
        UnixSocket {
            bound_path: None,
            listening: false,
            is_logd: false,
            is_lmkd: false,
            is_netlink: false,
            packet_mode: false,
            nonblock,
            accept_queue: VecDeque::new(),
            rx: None,
            tx: Some(p),
            peer_cred: cred,
            owners: alloc::vec![current_blueos_pid()],
        },
    );
    Ok((rfd, wfd))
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
    let (tx, rx, is_logd, is_lmkd) = {
        let tbl = UNIX_TABLE.irqsave_lock();
        match tbl.get(fd) {
            Some(s) => (s.tx.clone(), s.rx.clone(), s.is_logd, s.is_lmkd),
            None => return LINUX_EBADF,
        }
    };
    if is_lmkd {
        if len >= 4 {
            let data = unsafe { core::slice::from_raw_parts(buf, len) };
            let cmd = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
            // LMK_GETKILLCNT (4) and LMK_UPDATE_PROPS (7) expect an 8-byte ack reply.
            if cmd == 4 || cmd == 7 {
                if let Some(rx_pipe) = rx {
                    let mut reply = [0u8; 8];
                    reply[0..4].copy_from_slice(&cmd.to_be_bytes());
                    let mut p = rx_pipe.irqsave_lock();
                    if p.packet_mode {
                        p.packets.push_back(reply.to_vec());
                    } else {
                        p.buf.extend(reply);
                    }
                }
            }
        }
        return len as isize;
    }
    if is_logd {
        // Print printable logcat payload from /dev/socket/logdw directly to console!
        let data = unsafe { core::slice::from_raw_parts(buf, len) };
        if data.len() > 1 && !(data.len() == 11 && data[0] < 8) {
            let msg = if data.len() > 12 && data[0] < 8 && data[1] == 0 {
                &data[11..]
            } else {
                data
            };
            let mut text = alloc::string::String::new();
            for &b in msg {
                if (0x20..=0x7e).contains(&b) {
                    text.push(b as char);
                } else if b == 0 && !text.is_empty() && !text.ends_with(' ') {
                    text.push(' ');
                }
            }
            let trimmed = text.trim();
            let is_settings_trace = trimmed.contains("providers.settings");
            let is_restorecon_err = trimmed.contains("SELinux: Could not set context")
                || trimmed.contains("Failed recursive restorecon")
                || trimmed.contains("Failed to restorecon");
            let show_restorecon = if is_restorecon_err {
                static RESTORECON_SHOWN: core::sync::atomic::AtomicUsize =
                    core::sync::atomic::AtomicUsize::new(0);
                RESTORECON_SHOWN.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 10
            } else {
                false
            };
            if is_settings_trace
                || show_restorecon
                || (trimmed.len() >= 4
                    && !trimmed.contains("lowmemorykiller")
                    && !trimmed.contains("lmkd")
                    && !trimmed.contains("camera service")
                    && !trimmed.contains("ice is unavailable")
                    && !trimmed.contains("Failed to set layer")
                    && !trimmed.contains("dirty-image-objects")
                    && !trimmed.contains("Class not found:")
                    && !trimmed.contains("Couldn't find field")
                    && !trimmed.contains("failed to find resource")
                    && !trimmed.contains("failed to parse idmap header")
                    && !trimmed.contains("Read Aconfig default flag value")
                    && trimmed != "AconfigFlags"
                    && !trimmed.contains("CameraManagerGlobal")
                    && trimmed != "media.camera"
                    && trimmed != "SELinux"
                    && !is_restorecon_err
                    && trimmed != "installd"
                    && trimmed != "TENS"
                    && trimmed != "121035042")
            {
                log::info!("[logcat] {}", trimmed);
            }
        }
        return len as isize;
    }
    let Some(tx) = tx else {
        return LINUX_ENOTCONN;
    };
    let data = unsafe { core::slice::from_raw_parts(buf, len) };
    let mut pipe = tx.irqsave_lock();
    if pipe.packet_mode {
        if len == 304 {
            let msg_type = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
            let seq = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
            log::info!(
                "[touch-trace] T5_send fd={} type={} seq={} len={} us={}",
                fd,
                msg_type,
                seq,
                len,
                time::Tick::now().as_micros()
            );
        }
        pipe.packets.push_back(data.to_vec());
    } else {
        if fd == 1 && data.len() <= 512 {
            if let Ok(s) = core::str::from_utf8(data) {
                if s.contains("idmap") {
                    log::info!("[pipe-stdout] {}", s.trim());
                }
            }
        }
        pipe.buf.extend(data.iter().copied());
    }
    drop(pipe);
    super::sys_android::notify_epoll_io();
    len as isize
}

pub fn unix_read(fd: i32, buf: *mut u8, len: usize) -> isize {
    unix_read_flags(fd, buf, len, false)
}

pub fn unix_read_flags(fd: i32, buf: *mut u8, len: usize, dontwait: bool) -> isize {
    if buf.is_null() {
        return LINUX_EFAULT;
    }
    if len == 0 {
        return 0;
    }
    let (rx, nonblock) = {
        let tbl = UNIX_TABLE.irqsave_lock();
        match tbl.get(fd) {
            Some(s) => (s.rx.clone(), s.nonblock),
            None => return LINUX_EBADF,
        }
    };
    let Some(rx) = rx else {
        return LINUX_ENOTCONN;
    };
    let max_waits = read_wait_ticks(nonblock, dontwait);
    for attempt in 0..=max_waits {
        {
            let mut pipe = rx.irqsave_lock();
            if pipe.packet_mode {
                if let Some(pkt) = pipe.packets.pop_front() {
                    let n = len.min(pkt.len());
                    let out = unsafe { core::slice::from_raw_parts_mut(buf, n) };
                    out.copy_from_slice(&pkt[..n]);
                    if pkt.len() == 304 {
                        let msg_type = u32::from_le_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
                        let seq = u32::from_le_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
                        log::info!(
                            "[touch-trace] T7_recv fd={} type={} seq={} len={} us={}",
                            fd,
                            msg_type,
                            seq,
                            pkt.len(),
                            time::Tick::now().as_micros()
                        );
                    }
                    return n as isize;
                }
            } else if !pipe.buf.is_empty() {
                let n = len.min(pipe.buf.len());
                let out = unsafe { core::slice::from_raw_parts_mut(buf, n) };
                for b in out.iter_mut() {
                    *b = pipe.buf.pop_front().unwrap_or(0);
                }
                return n as isize;
            }
            if pipe.closed {
                return 0;
            }
        }
        if attempt == max_waits {
            break;
        }
        scheduler::suspend_me_for::<()>(time::Tick(1), None);
    }
    LINUX_EAGAIN
}

pub fn unix_dup(fd: i32) -> isize {
    unix_dup_from(fd, 0)
}

pub fn unix_dup_from(fd: i32, min: i32) -> isize {
    if !(0..NOFILE).contains(&min) {
        return LINUX_EINVAL;
    }
    vfs_slots!(used);
    let mut tbl = UNIX_TABLE.irqsave_lock();
    let Some(orig) = tbl.get(fd) else {
        return LINUX_EBADF;
    };
    let cloned = duplicate(orig);
    let Some(new_fd) = tbl.alloc_fd_from(min, used) else {
        return LINUX_EMFILE;
    };
    tbl.sockets.insert(new_fd, cloned);
    new_fd as isize
}

fn duplicate(orig: &UnixSocket) -> UnixSocket {
    UnixSocket {
        bound_path: None,
        listening: orig.listening,
        is_logd: orig.is_logd,
        is_lmkd: orig.is_lmkd,
        is_netlink: orig.is_netlink,
        packet_mode: orig.packet_mode,
        nonblock: orig.nonblock,
        accept_queue: VecDeque::new(),
        rx: orig.rx.clone(),
        tx: orig.tx.clone(),
        peer_cred: orig.peer_cred,
        owners: alloc::vec![current_blueos_pid()],
    }
}

pub fn unix_dup3(oldfd: i32, newfd: i32, cloexec: bool) -> isize {
    let mut tbl = UNIX_TABLE.irqsave_lock();
    let Some(orig) = tbl.get(oldfd) else {
        return LINUX_EBADF;
    };
    let cloned = duplicate(orig);
    // Negative keys cannot collide with descriptors allocated for userspace.
    let Some(key) = (-i32::MAX..0).rev().find(|k| !tbl.sockets.contains_key(k)) else {
        return LINUX_EMFILE;
    };
    detach(&mut tbl, newfd);
    tbl.sockets.insert(key, cloned);
    tbl.aliases.insert((current_blueos_pid(), newfd), (key, cloexec));
    newfd as isize
}

pub fn unix_close(fd: i32) -> isize {
    detach(&mut UNIX_TABLE.irqsave_lock(), fd)
}

fn detach(tbl: &mut UnixSocketTable, fd: i32) -> isize {
    let cur_pid = current_blueos_pid();
    let Some(key) = tbl.key(fd) else {
        return LINUX_EBADF;
    };
    tbl.aliases.remove(&(cur_pid, fd));
    let fd = key;
    let should_remove = match tbl.sockets.get_mut(&fd) {
        Some(sock) => {
            if let Some(pos) = sock.owners.iter().position(|&p| p == cur_pid) {
                sock.owners.remove(pos);
            }
            sock.owners.is_empty()
        }
        None => return LINUX_EBADF,
    };
    if !should_remove {
        return 0;
    }
    if let Some(sock) = tbl.sockets.remove(&fd) {
        if let Some(path) = sock.bound_path {
            if tbl.listeners.get(&path) == Some(&fd) {
                tbl.listeners.remove(&path);
            }
        }
        if let Some(tx) = sock.tx {
            // A blocked reader also holds an Arc. Only other writers prevent EOF.
            let has_writer = tbl.sockets.values().any(|s| {
                s.tx.as_ref().is_some_and(|other| Arc::ptr_eq(other, &tx))
            });
            if !has_writer {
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
        map_args!(ctx.args, 0, domain, i32, sock_type, i32, _proto, i32);
        const AF_KEY: i32 = 15;
        const AF_NETLINK: i32 = 16;
        if domain != AF_UNIX && domain != AF_NETLINK && domain != AF_KEY {
            return LINUX_EAFNOSUPPORT as usize;
        }
        let is_netlink = domain == AF_NETLINK || domain == AF_KEY;
        let nonblock = (sock_type & 0x800) != 0;
        let base_type = sock_type & 0xff;
        let packet_mode = is_netlink || base_type == SOCK_DGRAM || base_type == SOCK_SEQPACKET;
        vfs_slots!(used);
        let mut tbl = UNIX_TABLE.irqsave_lock();
        let Some(fd) = tbl.alloc_fd_from(UNIX_FD_BASE, used) else {
            return LINUX_EMFILE as usize;
        };
        tbl.sockets.insert(
            fd,
            UnixSocket {
                bound_path: None,
                listening: false,
                is_logd: false,
                is_lmkd: false,
                is_netlink,
                packet_mode,
                nonblock,
                accept_queue: VecDeque::new(),
                rx: if is_netlink { Some(UnixPipe::new_with_mode(true)) } else { None },
                tx: None,
                peer_cred: current_peer_cred(),
                owners: alloc::vec![current_blueos_pid()],
            },
        );
        fd as usize
    }
}

pub mod sys_socketpair {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, domain, i32, sock_type, i32, _proto, i32, sv, *mut i32);
        if domain != AF_UNIX {
            return LINUX_EAFNOSUPPORT as usize;
        }
        if sv.is_null() {
            return LINUX_EFAULT as usize;
        }
        let nonblock = (sock_type & 0x800) != 0;
        let base_type = sock_type & 0xff;
        let packet_mode = base_type == SOCK_DGRAM || base_type == SOCK_SEQPACKET;
        vfs_slots!(used);
        let mut tbl = UNIX_TABLE.irqsave_lock();
        let Some((fd0, fd1)) = tbl.alloc_pair(used) else {
            return LINUX_EMFILE as usize;
        };
        let cred = current_peer_cred();
        let p01 = UnixPipe::new_with_mode(packet_mode);
        let p10 = UnixPipe::new_with_mode(packet_mode);
        tbl.sockets.insert(
            fd0,
            UnixSocket {
                bound_path: None,
                listening: false,
                is_logd: false,
                is_lmkd: false,
                is_netlink: false,
                packet_mode,
                nonblock,
                accept_queue: VecDeque::new(),
                rx: Some(p10.clone()),
                tx: Some(p01.clone()),
                peer_cred: cred,
                owners: alloc::vec![current_blueos_pid()],
            },
        );
        tbl.sockets.insert(
            fd1,
            UnixSocket {
                bound_path: None,
                listening: false,
                is_logd: false,
                is_lmkd: false,
                is_netlink: false,
                packet_mode,
                nonblock,
                accept_queue: VecDeque::new(),
                rx: Some(p01),
                tx: Some(p10),
                peer_cred: cred,
                owners: alloc::vec![current_blueos_pid()],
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
        {
            let tbl = UNIX_TABLE.irqsave_lock();
            if let Some(key) = tbl.key(fd) {
                if tbl.sockets.get(&key).is_some_and(|s| s.is_netlink) {
                    return 0;
                }
            }
        }
        let Some(path) = read_sockaddr_un(addr, addrlen) else {
            return LINUX_EINVAL as usize;
        };
        let mut tbl = UNIX_TABLE.irqsave_lock();
        let Some(key) = tbl.key(fd) else {
            return LINUX_EBADF as usize;
        };
        if let Some(sock) = tbl.sockets.get_mut(&key) {
            sock.bound_path = Some(path.clone());
            tbl.listeners.insert(path, key);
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
        if let Some(sock) = tbl.get_mut(fd) {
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
        {
            let tbl = UNIX_TABLE.irqsave_lock();
            if let Some(key) = tbl.key(fd) {
                if tbl.sockets.get(&key).is_some_and(|s| s.is_netlink) {
                    return 0;
                }
            }
        }
        let Some(path) = read_sockaddr_un(addr, addrlen) else {
            return LINUX_EINVAL as usize;
        };
        vfs_slots!(used);
        let mut tbl = UNIX_TABLE.irqsave_lock();
        if path.as_slice() == b"/dev/socket/logdw" {
            if let Some(client) = tbl.get_mut(fd) {
                client.is_logd = true;
                return 0;
            }
            return LINUX_EBADF as usize;
        }
        if path.as_slice() == b"/dev/socket/lmkd" {
            if let Some(client) = tbl.get_mut(fd) {
                client.is_lmkd = true;
                client.rx = Some(UnixPipe::new_with_mode(client.packet_mode));
                return 0;
            }
            return LINUX_EBADF as usize;
        }
        let Some(&server_fd) = tbl.listeners.get(&path) else {
            return LINUX_ENOENT as usize;
        };
        let Some(peer_fd) = tbl.alloc_fd_from(UNIX_FD_BASE, used) else {
            return LINUX_EMFILE as usize;
        };
        let client_packet = tbl.get(fd).map_or(false, |s| s.packet_mode);
        let c2s = UnixPipe::new_with_mode(client_packet);
        let s2c = UnixPipe::new_with_mode(client_packet);
        if let Some(client) = tbl.get_mut(fd) {
            client.tx = Some(c2s.clone());
            client.rx = Some(s2c.clone());
        } else {
            return LINUX_EBADF as usize;
        }
        let caller_cred = current_peer_cred();
        tbl.sockets.insert(
            peer_fd,
            UnixSocket {
                bound_path: None,
                listening: false,
                is_logd: false,
                is_lmkd: false,
                is_netlink: false,
                packet_mode: client_packet,
                nonblock: false,
                accept_queue: VecDeque::new(),
                rx: Some(c2s),
                tx: Some(s2c),
                peer_cred: caller_cred,
                owners: Vec::new(),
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
        loop {
            let (popped, nonblock) = {
                let mut tbl = UNIX_TABLE.irqsave_lock();
                match tbl.get_mut(fd) {
                    Some(s) => (s.accept_queue.pop_front(), s.nonblock),
                    None => return LINUX_EBADF as usize,
                }
            };
            if let Some(peer_fd) = popped {
                let mut tbl = UNIX_TABLE.irqsave_lock();
                if let Some(ps) = tbl.sockets.get_mut(&peer_fd) {
                    ps.owners.clear();
                    ps.owners.push(current_blueos_pid());
                }
                return peer_fd as usize;
            }
            if nonblock {
                return LINUX_EAGAIN as usize;
            }
            scheduler::suspend_me_for::<()>(time::Tick(5), None);
        }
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
        map_args!(ctx.args, 0, fd, i32, buf, *mut u8, len, usize, flags, i32);
        if is_unix_fd(fd) {
            return unix_read_flags(fd, buf, len, (flags & 0x40) != 0) as usize;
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

pub mod sys_getsockname {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, fd, i32, addr, *mut u8, addrlen, *mut u32);
        if !is_unix_fd(fd) {
            return LINUX_EBADF as usize;
        }
        if !addr.is_null() && !addrlen.is_null() {
            let max_len = unsafe { core::ptr::read_unaligned(addrlen) } as usize;
            let (is_netlink, bound) = {
                let tbl = UNIX_TABLE.irqsave_lock();
                match tbl.get(fd) {
                    Some(s) => (s.is_netlink, s.bound_path.clone()),
                    None => (false, None),
                }
            };
            if is_netlink {
                // struct sockaddr_nl { u16 nl_family; u16 nl_pad; u32 nl_pid; u32 nl_groups; }
                let mut nl = [0u8; 12];
                nl[0..2].copy_from_slice(&16u16.to_le_bytes()); // AF_NETLINK
                nl[4..8].copy_from_slice(&current_blueos_pid().to_le_bytes());
                let n = max_len.min(12);
                unsafe {
                    core::ptr::copy_nonoverlapping(nl.as_ptr(), addr, n);
                    core::ptr::write_unaligned(addrlen, 12u32);
                }
                return 0;
            }
            if max_len >= 2 {
                unsafe {
                    core::ptr::write_unaligned(addr as *mut u16, AF_UNIX as u16);
                }
                let mut written = 2usize;
                if let Some(p) = bound {
                    let n = p.len().min(max_len.saturating_sub(3));
                    unsafe {
                        core::ptr::copy_nonoverlapping(p.as_ptr(), addr.add(2), n);
                        *addr.add(2 + n) = 0;
                    }
                    written = 2 + n + 1;
                }
                unsafe {
                    core::ptr::write_unaligned(addrlen, written as u32);
                }
            }
        }
        0
    }
}

pub mod sys_getsockopt {
    use super::*;

    const SOL_SOCKET: i32 = 1;
    const SO_ERROR: i32 = 4;
    const SO_SNDBUF: i32 = 7;
    const SO_RCVBUF: i32 = 8;
    const SO_PEERCRED: i32 = 17;
    const SO_ACCEPTCONN: i32 = 30;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            fd,
            i32,
            level,
            i32,
            optname,
            i32,
            optval,
            *mut u8,
            optlen,
            *mut u32
        );
        if optval.is_null() || optlen.is_null() {
            return 0;
        }
        let max_len = unsafe { core::ptr::read_unaligned(optlen) } as usize;
        if level == SOL_SOCKET {
            match optname {
                SO_ERROR => {
                    if max_len >= 4 {
                        unsafe {
                            core::ptr::write_unaligned(optval as *mut i32, 0);
                            core::ptr::write_unaligned(optlen, 4);
                        }
                    }
                }
                SO_SNDBUF | SO_RCVBUF => {
                    if max_len >= 4 {
                        unsafe {
                            core::ptr::write_unaligned(optval as *mut i32, 262_144);
                            core::ptr::write_unaligned(optlen, 4);
                        }
                    }
                }
                SO_PEERCRED => {
                    if max_len >= 12 {
                        let (pid, uid, gid) = UNIX_TABLE
                            .irqsave_lock()
                            .get(fd)
                            .map(|s| s.peer_cred)
                            .unwrap_or_else(current_peer_cred);
                        unsafe {
                            core::ptr::write_unaligned(optval as *mut i32, pid);
                            core::ptr::write_unaligned(optval.add(4) as *mut u32, uid);
                            core::ptr::write_unaligned(optval.add(8) as *mut u32, gid);
                            core::ptr::write_unaligned(optlen, 12);
                        }
                    }
                }
                SO_ACCEPTCONN => {
                    let listening = UNIX_TABLE
                        .irqsave_lock()
                        .get(fd)
                        .map_or(false, |s| s.listening);
                    if max_len >= 4 {
                        unsafe {
                            core::ptr::write_unaligned(optval as *mut i32, listening as i32);
                            core::ptr::write_unaligned(optlen, 4);
                        }
                    }
                }
                _ => {
                    if max_len >= 4 {
                        unsafe {
                            core::ptr::write_unaligned(optval as *mut i32, 0);
                            core::ptr::write_unaligned(optlen, 4);
                        }
                    }
                }
            }
        }
        0
    }
}

#[repr(C)]
struct LinuxIoVec {
    iov_base: *mut u8,
    iov_len: usize,
}

#[repr(C)]
struct LinuxMsgHdr {
    msg_name: *mut u8,
    msg_namelen: u32,
    _pad0: u32,
    msg_iov: *const LinuxIoVec,
    msg_iovlen: usize,
    msg_control: *mut u8,
    msg_controllen: usize,
    msg_flags: i32,
    _pad1: i32,
}

#[repr(C)]
struct LinuxCMsgHdr {
    cmsg_len: usize,
    cmsg_level: i32,
    cmsg_type: i32,
}

const SOL_SOCKET_CMSG: i32 = 1;
const SCM_RIGHTS: i32 = 1;

pub mod sys_sendmsg {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, fd, i32, msg_ptr, *const LinuxMsgHdr, _flags, i32);
        if msg_ptr.is_null() {
            return LINUX_EFAULT as usize;
        }
        if !is_unix_fd(fd) {
            return LINUX_EBADF as usize;
        }
        let msg = unsafe { core::ptr::read_unaligned(msg_ptr) };
        let mut total: isize = 0;
        if !msg.msg_iov.is_null() && msg.msg_iovlen > 0 {
            let iovs = unsafe { core::slice::from_raw_parts(msg.msg_iov, msg.msg_iovlen.min(64)) };
            let (is_packet, is_special) = {
                let tbl = UNIX_TABLE.irqsave_lock();
                match tbl.get(fd) {
                    Some(s) => (s.packet_mode, s.is_logd || s.is_lmkd),
                    None => return LINUX_EBADF as usize,
                }
            };
            if is_packet && !is_special {
                let mut combined = Vec::new();
                for iov in iovs {
                    if !iov.iov_base.is_null() && iov.iov_len > 0 {
                        let s = unsafe {
                            core::slice::from_raw_parts(iov.iov_base as *const u8, iov.iov_len)
                        };
                        combined.extend_from_slice(s);
                    }
                }
                if !combined.is_empty() {
                    let r = unix_write(fd, combined.as_ptr(), combined.len());
                    if r < 0 {
                        return r as usize;
                    }
                    total = r;
                }
            } else {
                for iov in iovs {
                    if !iov.iov_base.is_null() && iov.iov_len > 0 {
                        let r = unix_write(fd, iov.iov_base as *const u8, iov.iov_len);
                        if r < 0 {
                            return if total > 0 { total as usize } else { r as usize };
                        }
                        total += r;
                    }
                }
            }
        }
        // Handle SCM_RIGHTS FD passing in msg_control
        if !msg.msg_control.is_null() && msg.msg_controllen >= 16 {
            let mut off = 0usize;
            let mut fds_to_send: Vec<PassedFd> = Vec::new();
            while off + 16 <= msg.msg_controllen {
                let cmsg = unsafe {
                    core::ptr::read_unaligned(msg.msg_control.add(off) as *const LinuxCMsgHdr)
                };
                if cmsg.cmsg_len < 16 || off + cmsg.cmsg_len > msg.msg_controllen {
                    break;
                }
                if cmsg.cmsg_level == SOL_SOCKET_CMSG && cmsg.cmsg_type == SCM_RIGHTS {
                    let data_len = cmsg.cmsg_len - 16;
                    let nfds = data_len / 4;
                    for k in 0..nfds {
                        let sfd = unsafe {
                            core::ptr::read_unaligned(
                                msg.msg_control.add(off + 16 + k * 4) as *const i32,
                            )
                        };
                        if is_unix_fd(sfd) {
                            let d = unix_dup(sfd);
                            if d >= 0 {
                                fds_to_send.push(PassedFd::Unix(d as i32));
                            }
                        } else {
                            #[cfg(all(enable_process, enable_vfs))]
                            if let Some(proc) = crate::process::current_process() {
                                if let Some(file) = proc
                                    .fd_manager()
                                    .irqsave_lock()
                                    .get_file_ops(sfd as libc::c_int)
                                {
                                    let path = super::super::sys_fs::lookup_fd_path(sfd);
                                    fds_to_send.push(PassedFd::Vfs { file, path });
                                }
                            }
                        }
                    }
                }
                let step = (cmsg.cmsg_len + 7) & !7;
                if step == 0 {
                    break;
                }
                off += step;
            }
            if !fds_to_send.is_empty() {
                let tx = UNIX_TABLE
                    .irqsave_lock()
                    .get(fd)
                    .and_then(|s| s.tx.clone());
                if let Some(tx) = tx {
                    let mut pipe = tx.irqsave_lock();
                    for f in fds_to_send {
                        pipe.fds.push_back(f);
                    }
                }
            }
        }
        total as usize
    }
}

pub mod sys_recvmsg {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, fd, i32, msg_ptr, *mut LinuxMsgHdr, flags, i32);
        if msg_ptr.is_null() {
            return LINUX_EFAULT as usize;
        }
        if !is_unix_fd(fd) {
            return LINUX_EBADF as usize;
        }
        let peek = (flags & 0x2) != 0;
        let dontwait = (flags & 0x40) != 0;
        let mut msg = unsafe { core::ptr::read_unaligned(msg_ptr) };
        let mut total: isize = 0;
        let mut out_msg_flags: i32 = 0;
        if !msg.msg_iov.is_null() && msg.msg_iovlen > 0 {
            let iovs = unsafe { core::slice::from_raw_parts(msg.msg_iov, msg.msg_iovlen.min(64)) };
            let (rx_opt, nonblock, is_packet) = {
                let tbl = UNIX_TABLE.irqsave_lock();
                match tbl.get(fd) {
                    Some(s) => (s.rx.clone(), s.nonblock, s.packet_mode),
                    None => return LINUX_EBADF as usize,
                }
            };
            if is_packet {
                let Some(rx) = rx_opt else {
                    return LINUX_ENOTCONN as usize;
                };
                let max_waits = read_wait_ticks(nonblock, dontwait);
                let mut pkt_opt: Option<Vec<u8>> = None;
                let mut eof = false;
                for attempt in 0..=max_waits {
                    {
                        let mut pipe = rx.irqsave_lock();
                        let next_pkt = if peek {
                            pipe.packets.front().cloned()
                        } else {
                            pipe.packets.pop_front()
                        };
                        if let Some(pkt) = next_pkt {
                            pkt_opt = Some(pkt);
                            break;
                        }
                        if pipe.closed {
                            eof = true;
                            break;
                        }
                    }
                    if attempt == max_waits {
                        break;
                    }
                    scheduler::suspend_me_for::<()>(time::Tick(1), None);
                }
                if let Some(pkt) = pkt_opt {
                    let mut off = 0usize;
                    for iov in iovs {
                        if off >= pkt.len() {
                            break;
                        }
                        if !iov.iov_base.is_null() && iov.iov_len > 0 {
                            let n = iov.iov_len.min(pkt.len() - off);
                            let out = unsafe { core::slice::from_raw_parts_mut(iov.iov_base, n) };
                            out.copy_from_slice(&pkt[off..off + n]);
                            off += n;
                            total += n as isize;
                        }
                    }
                    if off < pkt.len() {
                        out_msg_flags |= 0x20; // MSG_TRUNC
                    }
                } else if !eof {
                    return LINUX_EAGAIN as usize;
                }
            } else {
                for iov in iovs {
                    if !iov.iov_base.is_null() && iov.iov_len > 0 {
                        let r = unix_read_flags(fd, iov.iov_base, iov.iov_len, dontwait || total > 0);
                        if r < 0 {
                            if total > 0 {
                                break;
                            }
                            return r as usize;
                        }
                        total += r;
                        if (r as usize) < iov.iov_len {
                            break;
                        }
                    }
                }
            }
        }
        let mut out_ctrl_len = 0usize;
        if !msg.msg_control.is_null() && msg.msg_controllen >= 20 {
            let rx = UNIX_TABLE
                .irqsave_lock()
                .get(fd)
                .and_then(|s| s.rx.clone());
            if let Some(rx) = rx {
                let max_fds = (msg.msg_controllen - 16) / 4;
                let mut received: Vec<i32> = Vec::new();
                {
                    // Release the pipe before acquiring the descriptor or socket table.
                    while received.len() < max_fds {
                        let Some(pfd) = rx.irqsave_lock().fds.pop_front() else {
                            break;
                        };
                        match pfd {
                            PassedFd::Unix(ufd) => {
                                if let Some(fd) = unix_receive_fd(ufd) {
                                    received.push(fd);
                                }
                            }
                            #[cfg(enable_vfs)]
                            PassedFd::Vfs { file, path } => {
                                #[cfg(enable_process)]
                                if let Some(proc) = crate::process::current_process() {
                                    let new_fd = proc.fd_manager().irqsave_lock().alloc_fd(file);
                                    if let Some(p) = path {
                                        super::super::sys_fs::record_fd_path(new_fd, &p);
                                    }
                                    received.push(new_fd);
                                }
                            }
                        }
                    }
                }
                if !received.is_empty() {
                    let cmsg_len = 16 + received.len() * 4;
                    unsafe {
                        core::ptr::write_unaligned(
                            msg.msg_control as *mut LinuxCMsgHdr,
                            LinuxCMsgHdr {
                                cmsg_len,
                                cmsg_level: SOL_SOCKET_CMSG,
                                cmsg_type: SCM_RIGHTS,
                            },
                        );
                        for (k, &rfd) in received.iter().enumerate() {
                            core::ptr::write_unaligned(
                                msg.msg_control.add(16 + k * 4) as *mut i32,
                                rfd,
                            );
                        }
                    }
                    out_ctrl_len = (cmsg_len + 7) & !7;
                }
            }
        }
        msg.msg_controllen = out_ctrl_len;
        msg.msg_flags = out_msg_flags;
        unsafe { core::ptr::write_unaligned(msg_ptr, msg) };
        total as usize
    }
}
