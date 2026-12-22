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
const BC_INCREFS_DONE: u32 = 0x4010_6308;
const BC_ACQUIRE_DONE: u32 = 0x4010_6309;
const BC_REGISTER_LOOPER: u32 = 0x0000_630b;
const BC_ENTER_LOOPER: u32 = 0x0000_630c;
const BC_EXIT_LOOPER: u32 = 0x0000_630d;
const BC_REQUEST_DEATH_NOTIFICATION: u32 = 0x400c_630e;
const BC_CLEAR_DEATH_NOTIFICATION: u32 = 0x400c_630f;
const BC_DEAD_BINDER_DONE: u32 = 0x4008_6310;
const BC_TRANSACTION_SG: u32 = 0x4048_6311;
const BC_REPLY_SG: u32 = 0x4048_6312;

const BR_TRANSACTION: u32 = 0x8040_7202;
const BR_REPLY: u32 = 0x8040_7203;
#[allow(dead_code)]
const BR_DEAD_REPLY: u32 = 0x0000_7205;
const BR_TRANSACTION_COMPLETE: u32 = 0x0000_7206;
const BR_INCREFS: u32 = 0x8010_7207;
const BR_ACQUIRE: u32 = 0x8010_7208;
const BR_SPAWN_LOOPER: u32 = 0x0000_720d;
const BR_FAILED_REPLY: u32 = 0x0000_7211;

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

const BINDER_TYPE_BINDER: u32 = 0x7362_2a85;
const BINDER_TYPE_WEAK_BINDER: u32 = 0x7762_2a85;
const BINDER_TYPE_HANDLE: u32 = 0x7368_2a85;
const BINDER_TYPE_WEAK_HANDLE: u32 = 0x7768_2a85;
const BINDER_TYPE_FD: u32 = 0x6664_2a85;
const BINDER_TYPE_FDA: u32 = 0x6664_6185;
const BINDER_TYPE_PTR: u32 = 0x7074_2a85;
const BINDER_BUFFER_FLAG_HAS_PARENT: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy)]
struct BinderFdArrayObject {
    hdr_type: u32,
    pad: u32,
    num_fds: u64,
    parent: u64,
    parent_offset: u64,
}

enum FdPatchTarget {
    PayloadOffset(usize),
    SgOffset { sg_idx: usize, byte_off: usize },
}

struct PendingFd {
    target: FdPatchTarget,
    #[cfg(enable_vfs)]
    file: Option<Arc<dyn crate::vfs::file::FileOps>>,
    path: Option<String>,
    unix_fd: Option<i32>,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct BinderBufferObject {
    hdr_type: u32,
    flags: u32,
    buffer: u64,
    length: u64,
    parent: u64,
    parent_offset: u64,
}

struct SgBuffer {
    obj_index: usize,
    payload_off: usize,
    flags: u32,
    parent: u64,
    parent_offset: u64,
    bytes: Vec<u8>,
}

#[derive(Clone, Copy)]
struct BinderNode {
    id: u64,
    owner_pid: u32,
    ptr: u64,
    cookie: u64,
}

struct ProcRefs {
    handle_to_node: BTreeMap<u32, u64>,
    node_to_handle: BTreeMap<u64, u32>,
    next_handle: u32,
}

impl ProcRefs {
    fn new() -> Self {
        Self {
            handle_to_node: BTreeMap::new(),
            node_to_handle: BTreeMap::new(),
            next_handle: 1, // handle 0 is reserved for context_mgr
        }
    }
}

struct BinderObjectTable {
    next_node_id: u64,
    nodes: BTreeMap<u64, BinderNode>,
    owner_ptr_to_node: BTreeMap<(u32, u64), u64>,
    proc_refs: BTreeMap<u32, ProcRefs>,
}

impl BinderObjectTable {
    fn new() -> Self {
        Self {
            next_node_id: 1,
            nodes: BTreeMap::new(),
            owner_ptr_to_node: BTreeMap::new(),
            proc_refs: BTreeMap::new(),
        }
    }

    fn get_or_create_node(&mut self, owner_pid: u32, ptr: u64, cookie: u64) -> (u64, bool) {
        if let Some(&id) = self.owner_ptr_to_node.get(&(owner_pid, ptr)) {
            return (id, false);
        }
        let id = self.next_node_id;
        self.next_node_id += 1;
        self.nodes.insert(
            id,
            BinderNode {
                id,
                owner_pid,
                ptr,
                cookie,
            },
        );
        self.owner_ptr_to_node.insert((owner_pid, ptr), id);
        (id, true)
    }

    fn get_or_create_handle(&mut self, target_pid: u32, node_id: u64) -> u32 {
        let refs = self.proc_refs.entry(target_pid).or_insert_with(ProcRefs::new);
        if let Some(&h) = refs.node_to_handle.get(&node_id) {
            return h;
        }
        let h = refs.next_handle;
        refs.next_handle += 1;
        refs.handle_to_node.insert(h, node_id);
        refs.node_to_handle.insert(node_id, h);
        h
    }

    fn resolve_handle(&self, sender_pid: u32, handle: u32) -> Option<BinderNode> {
        let node_id = *self.proc_refs.get(&sender_pid)?.handle_to_node.get(&handle)?;
        self.nodes.get(&node_id).copied()
    }
}

struct QueuedBinderMsg {
    is_reply: bool,
    is_failed_reply: bool,
    target_ptr: u64,
    target_cookie: u64,
    code: u32,
    flags: u32,
    sender_pid: i32,
    caller_tid: Option<u64>,
    caller_chain: Vec<(u32, u64)>,
    payload: Vec<u8>,
    offsets: Vec<u8>,
    sg_buffers: Vec<SgBuffer>,
    pending_fds: Vec<PendingFd>,
}

struct BinderMmapRegion {
    base: usize,
    size: usize,
    cursor: usize,
    live: BTreeMap<usize, usize>,
}

impl BinderMmapRegion {
    fn alloc_extent(&mut self, len: usize) -> Option<usize> {
        if len > self.size {
            return None;
        }
        let try_range = |live: &BTreeMap<usize, usize>, start: usize, end: usize| -> Option<usize> {
            let mut cur = start;
            for (&off, &sz) in live.iter() {
                if off + sz <= cur {
                    continue;
                }
                if cur + len <= off {
                    return Some(cur);
                }
                cur = (off + sz + 7) & !7;
                if cur + len > end {
                    return None;
                }
            }
            if cur + len <= end {
                Some(cur)
            } else {
                None
            }
        };
        let off = try_range(&self.live, self.cursor, self.size)
            .or_else(|| try_range(&self.live, 0, self.size))?;
        self.live.insert(off, len);
        self.cursor = (off + len + 7) & !7;
        if self.cursor >= self.size {
            self.cursor = 0;
        }
        Some(self.base + off)
    }

    fn free_addr(&mut self, addr: usize) {
        if addr >= self.base && addr < self.base + self.size {
            self.live.remove(&(addr - self.base));
        }
    }
}

static BINDER_DEVICES: SpinLock<BTreeMap<&'static str, Arc<BinderDevice>>> =
    SpinLock::new(BTreeMap::new());

fn dev_name_from_path(path: &str) -> Option<&'static str> {
    match path {
        "/dev/binder" => Some("binder"),
        "/dev/hwbinder" => Some("hwbinder"),
        "/dev/vndbinder" => Some("vndbinder"),
        _ => None,
    }
}

pub fn register_binder_mmap(pid: u32, path: &str, base: usize, size: usize) {
    if let Some(name) = dev_name_from_path(path) {
        let dev = BINDER_DEVICES.irqsave_lock().get(name).cloned();
        if let Some(dev) = dev {
            dev.mmap_regions.irqsave_lock().insert(
                pid,
                BinderMmapRegion {
                    base,
                    size,
                    cursor: 0,
                    live: BTreeMap::new(),
                },
            );
            log::info!(
                "binder({}): registered mmap pid={} base={:#x} size={:#x}",
                name,
                pid,
                base,
                size
            );
        }
    }
}

pub fn has_pending_for_pid_path(pid: u32, path: &str) -> bool {
    if let Some(name) = dev_name_from_path(path) {
        let dev = BINDER_DEVICES.irqsave_lock().get(name).cloned();
        if let Some(dev) = dev {
            return dev
                .queues
                .irqsave_lock()
                .get(&pid)
                .map_or(false, |q| !q.is_empty());
        }
    }
    false
}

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

fn current_binder_tid() -> u64 {
    crate::scheduler::current_thread_id() as u64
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
    context_mgr_pid: AtomicU32,
    queues: SpinLock<BTreeMap<u32, VecDeque<QueuedBinderMsg>>>,
    reply_queues: SpinLock<BTreeMap<u64, VecDeque<QueuedBinderMsg>>>,
    reply_stacks: SpinLock<BTreeMap<u64, Vec<(u32, u64, Vec<(u32, u64)>)>>>,
    sync_wait_depth: SpinLock<BTreeMap<u64, usize>>,
    spawned_loopers: SpinLock<BTreeMap<u32, usize>>,
    max_threads: SpinLock<BTreeMap<u32, usize>>,
    async_active: SpinLock<BTreeMap<(u32, u64), VecDeque<QueuedBinderMsg>>>,
    async_buf_node: SpinLock<BTreeMap<(u32, u64), (u32, u64)>>,
    objects: SpinLock<BinderObjectTable>,
    mmap_regions: SpinLock<BTreeMap<u32, BinderMmapRegion>>,
}

impl BinderDevice {
    pub fn register_all() -> Result<(), ErrorKind> {
        for (name, minor) in [("binder", 50), ("hwbinder", 51), ("vndbinder", 52)] {
            let dev = Arc::new(Self {
                name,
                minor,
                context_mgr_pid: AtomicU32::new(0),
                queues: SpinLock::new(BTreeMap::new()),
                reply_queues: SpinLock::new(BTreeMap::new()),
                reply_stacks: SpinLock::new(BTreeMap::new()),
                sync_wait_depth: SpinLock::new(BTreeMap::new()),
                spawned_loopers: SpinLock::new(BTreeMap::new()),
                max_threads: SpinLock::new(BTreeMap::new()),
                async_active: SpinLock::new(BTreeMap::new()),
                async_buf_node: SpinLock::new(BTreeMap::new()),
                objects: SpinLock::new(BinderObjectTable::new()),
                mmap_regions: SpinLock::new(BTreeMap::new()),
            });
            BINDER_DEVICES.irqsave_lock().insert(name, dev.clone());
            let _ = DeviceManager::get().register_device(String::from(name), dev);
        }
        let _ = DeviceManager::get().register_device(String::from("urandom"), Arc::new(UrandomDevice));
        let _ = DeviceManager::get().register_device(String::from("kmsg"), Arc::new(KmsgDevice));
        Ok(())
    }

    fn alloc_and_write_rx(
        &self,
        pid: u32,
        sender_pid: u32,
        mut data: Vec<u8>,
        offsets: &[u8],
        mut sg_buffers: Vec<SgBuffer>,
        pending_fds: Vec<PendingFd>,
    ) -> (u64, u64) {
        let data_aligned = (data.len() + 7) & !7;
        let off_aligned = (offsets.len() + 7) & !7;
        let mut sg_total = 0usize;
        for sg in &sg_buffers {
            sg_total += (sg.bytes.len() + 7) & !7;
        }
        let total = data_aligned + off_aligned + sg_total;
        let alloc_len = total.max(8);
        let data_addr = {
            let mut regions = self.mmap_regions.irqsave_lock();
            let Some(reg) = regions.get_mut(&pid) else {
                return (0, 0);
            };
            match reg.alloc_extent(alloc_len) {
                Some(addr) => addr,
                None => return (0, 0),
            }
        };
        let offsets_addr = if offsets.is_empty() {
            0
        } else {
            data_addr + data_aligned
        };

        // Translate BINDER_TYPE_BINDER <-> BINDER_TYPE_HANDLE via per-domain BinderObjectTable
        // so every HAL object gets a unique handle per process and preserves original (ptr, cookie).
        let num_objs = offsets.len() / 8;
        if num_objs > 0 {
            let mut objs = self.objects.irqsave_lock();
            for i in 0..num_objs {
                let obj_off =
                    u64::from_le_bytes(offsets[i * 8..i * 8 + 8].try_into().unwrap()) as usize;
                if obj_off + 24 <= data.len() {
                    let hdr = u32::from_le_bytes(data[obj_off..obj_off + 4].try_into().unwrap());
                    match hdr {
                        BINDER_TYPE_BINDER | BINDER_TYPE_WEAK_BINDER => {
                            let ptr = u64::from_le_bytes(
                                data[obj_off + 8..obj_off + 16].try_into().unwrap(),
                            );
                            let cookie = u64::from_le_bytes(
                                data[obj_off + 16..obj_off + 24].try_into().unwrap(),
                            );
                            if sender_pid != pid {
                                let (node_id, _is_new) =
                                    objs.get_or_create_node(sender_pid, ptr, cookie);
                                let handle = objs.get_or_create_handle(pid, node_id);
                                let new_hdr = if hdr == BINDER_TYPE_BINDER {
                                    BINDER_TYPE_HANDLE
                                } else {
                                    BINDER_TYPE_WEAK_HANDLE
                                };
                                data[obj_off..obj_off + 4].copy_from_slice(&new_hdr.to_le_bytes());
                                data[obj_off + 8..obj_off + 12]
                                    .copy_from_slice(&handle.to_le_bytes());
                                data[obj_off + 12..obj_off + 24].fill(0);
                            }
                        }
                        BINDER_TYPE_HANDLE | BINDER_TYPE_WEAK_HANDLE => {
                            let handle = u32::from_le_bytes(
                                data[obj_off + 8..obj_off + 12].try_into().unwrap(),
                            );
                            if handle != 0 {
                                if let Some(node) = objs.resolve_handle(sender_pid, handle) {
                                    if node.owner_pid == pid {
                                        let new_hdr = if hdr == BINDER_TYPE_HANDLE {
                                            BINDER_TYPE_BINDER
                                        } else {
                                            BINDER_TYPE_WEAK_BINDER
                                        };
                                        data[obj_off..obj_off + 4]
                                            .copy_from_slice(&new_hdr.to_le_bytes());
                                        data[obj_off + 8..obj_off + 16]
                                            .copy_from_slice(&node.ptr.to_le_bytes());
                                        data[obj_off + 16..obj_off + 24]
                                            .copy_from_slice(&node.cookie.to_le_bytes());
                                    } else {
                                        let new_handle = objs.get_or_create_handle(pid, node.id);
                                        data[obj_off + 8..obj_off + 12]
                                            .copy_from_slice(&new_handle.to_le_bytes());
                                        data[obj_off + 12..obj_off + 24].fill(0);
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        // Install duplicated FDs (BINDER_TYPE_FD / BINDER_TYPE_FDA) into receiver's FdManager
        // and patch the new fd numbers into `data` or parent `sg_buffers` before writing to mmap.
        #[cfg(all(enable_process, enable_vfs))]
        if !pending_fds.is_empty() {
            if let Some(recv_proc) = crate::process::current_process() {
                for pfd in pending_fds {
                    let new_fd = if let Some(ufd) = pfd.unix_fd {
                        ufd
                    } else if let Some(file) = pfd.file {
                        let fd = recv_proc.fd_manager().irqsave_lock().alloc_fd(file);
                        #[cfg(syscall_mode = "linux_abi")]
                        if let Some(path) = pfd.path {
                            crate::syscall_handlers::linux_abi::sys_fs::record_fd_path(fd, &path);
                        }
                        fd
                    } else {
                        continue;
                    };
                    match pfd.target {
                        FdPatchTarget::PayloadOffset(off) => {
                            if off + 4 <= data.len() {
                                data[off..off + 4].copy_from_slice(&(new_fd as u32).to_le_bytes());
                            }
                        }
                        FdPatchTarget::SgOffset { sg_idx, byte_off } => {
                            if sg_idx < sg_buffers.len()
                                && byte_off + 4 <= sg_buffers[sg_idx].bytes.len()
                            {
                                sg_buffers[sg_idx].bytes[byte_off..byte_off + 4]
                                    .copy_from_slice(&(new_fd as i32).to_le_bytes());
                            }
                        }
                    }
                }
            }
        }
        #[cfg(not(all(enable_process, enable_vfs)))]
        let _ = pending_fds;

        // Assign receiver mmap addresses for each HIDL BINDER_TYPE_PTR scatter-gather buffer
        // and patch both the BinderBufferObject in `data` and any parent buffer pointer.
        let mut sg_addrs: Vec<(usize, u64)> = Vec::with_capacity(sg_buffers.len());
        let mut sg_cursor = data_addr + data_aligned + off_aligned;
        for sg in &sg_buffers {
            let rx_addr = if sg.bytes.is_empty() { 0 } else { sg_cursor as u64 };
            sg_addrs.push((sg.obj_index, rx_addr));
            if sg.payload_off + core::mem::size_of::<BinderBufferObject>() <= data.len() {
                // Patch `buffer` field (offset +8 in BinderBufferObject)
                let ptr_bytes = rx_addr.to_le_bytes();
                data[sg.payload_off + 8..sg.payload_off + 16].copy_from_slice(&ptr_bytes);
            }
            sg_cursor += (sg.bytes.len() + 7) & !7;
        }
        // Second pass: patch parent pointers for BINDER_BUFFER_FLAG_HAS_PARENT
        for i in 0..sg_buffers.len() {
            if (sg_buffers[i].flags & BINDER_BUFFER_FLAG_HAS_PARENT) != 0 {
                let parent_idx = sg_buffers[i].parent as usize;
                let parent_off = sg_buffers[i].parent_offset as usize;
                let child_rx_addr = sg_addrs[i].1;
                for j in 0..sg_buffers.len() {
                    if sg_buffers[j].obj_index == parent_idx
                        && parent_off
                            .checked_add(8)
                            .is_some_and(|end| end <= sg_buffers[j].bytes.len())
                    {
                        sg_buffers[j].bytes[parent_off..parent_off + 8]
                            .copy_from_slice(&child_rx_addr.to_le_bytes());
                        break;
                    }
                }
            }
        }

        #[cfg(all(enable_process, paging))]
        if let Some(proc) = crate::process::current_process() {
            let aspace = proc.address_space();
            if !data.is_empty() {
                let _ = aspace.write_image(data_addr, &data);
            }
            if !offsets.is_empty() {
                let _ = aspace.write_image(offsets_addr, offsets);
            }
            for (i, sg) in sg_buffers.iter().enumerate() {
                let rx_addr = sg_addrs[i].1 as usize;
                if rx_addr != 0 && !sg.bytes.is_empty() {
                    let _ = aspace.write_image(rx_addr, &sg.bytes);
                }
            }
        }
        (data_addr as u64, offsets_addr as u64)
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
                self.context_mgr_pid.store(pid, Ordering::SeqCst);
                log::info!("binder({}): ioctl {:#x} ok (context_mgr pid={})", self.name, request, pid);
                Ok(())
            }
            BINDER_SET_MAX_THREADS => {
                if arg != 0 {
                    let req = unsafe { core::ptr::read_unaligned(arg as *const u32) } as usize;
                    let pid = current_binder_pid();
                    self.max_threads.irqsave_lock().insert(pid, req.clamp(1, 12));
                }
                Ok(())
            }
            BINDER_SET_IDLE_TIMEOUT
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
                    let tid = current_binder_tid();
                    let mut send_complete = false;
                    let mut waiting_reply = false;
                    let mut spawn_looper = false;
                    let mut local_refs: Vec<(u64, u64)> = Vec::new();

                    // Process outgoing BC_* commands in write_buffer
                    let mut off = bwr.write_consumed as usize;
                    let wsize = bwr.write_size as usize;
                    while off + 4 <= wsize && bwr.write_buffer != 0 {
                        let cmd = unsafe {
                            core::ptr::read_unaligned((bwr.write_buffer as usize + off) as *const u32)
                        };
                        off += 4;
                        match cmd {
                            BC_TRANSACTION | BC_REPLY | BC_TRANSACTION_SG | BC_REPLY_SG => {
                                let is_sg = cmd == BC_TRANSACTION_SG || cmd == BC_REPLY_SG;
                                let sz = core::mem::size_of::<BinderTransactionData>();
                                let extra = if is_sg { 8 } else { 0 };
                                if off + sz + extra <= wsize {
                                    let tr = unsafe {
                                        core::ptr::read_unaligned(
                                            (bwr.write_buffer as usize + off)
                                                as *const BinderTransactionData,
                                        )
                                    };
                                    off += sz + extra;
                                    let mut payload = Vec::new();
                                    let dlen = (tr.data_size as usize).min(65536);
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
                                    let mut offsets = Vec::new();
                                    let olen = (tr.offsets_size as usize).min(4096);
                                    if olen > 0 && tr.offsets_buffer != 0 {
                                        offsets.resize(olen, 0);
                                        unsafe {
                                            core::ptr::copy_nonoverlapping(
                                                tr.offsets_buffer as *const u8,
                                                offsets.as_mut_ptr(),
                                                olen,
                                            );
                                        }
                                    }
                                    let mut sg_buffers = Vec::new();
                                    let num_objs = offsets.len() / 8;
                                    for obj_index in 0..num_objs {
                                        let obj_off = u64::from_le_bytes(
                                            offsets[obj_index * 8..obj_index * 8 + 8]
                                                .try_into()
                                                .unwrap(),
                                        ) as usize;
                                        if obj_off
                                            .checked_add(core::mem::size_of::<BinderBufferObject>())
                                            .is_some_and(|end| end <= payload.len())
                                        {
                                            let bo = unsafe {
                                                core::ptr::read_unaligned(
                                                    payload.as_ptr().add(obj_off)
                                                        as *const BinderBufferObject,
                                                )
                                            };
                                            if bo.hdr_type == BINDER_TYPE_PTR {
                                                let blen = (bo.length as usize).min(65536);
                                                let mut bytes = Vec::new();
                                                if blen > 0 && bo.buffer != 0 {
                                                    bytes.resize(blen, 0);
                                                    unsafe {
                                                        core::ptr::copy_nonoverlapping(
                                                            bo.buffer as *const u8,
                                                            bytes.as_mut_ptr(),
                                                            blen,
                                                        );
                                                    }
                                                }
                                                sg_buffers.push(SgBuffer {
                                                    obj_index,
                                                    payload_off: obj_off,
                                                    flags: bo.flags,
                                                    parent: bo.parent,
                                                    parent_offset: bo.parent_offset,
                                                    bytes,
                                                });
                                            }
                                        }
                                    }
                                    // Capture BINDER_TYPE_FD and BINDER_TYPE_FDA at send time
                                    // (sender may close() its fd immediately after ioctl returns).
                                    let mut pending_fds: Vec<PendingFd> = Vec::new();
                                    #[cfg(all(enable_process, enable_vfs))]
                                    if num_objs > 0 {
                                        let capture_fd = |sender_fd: i32| -> Option<(
                                            Arc<dyn crate::vfs::file::FileOps>,
                                            Option<String>,
                                        )> {
                                            let proc = crate::process::current_process()?;
                                            let file = proc
                                                .fd_manager()
                                                .irqsave_lock()
                                                .get_file_ops(sender_fd as libc::c_int)?;
                                            #[cfg(syscall_mode = "linux_abi")]
                                            let path = crate::syscall_handlers::linux_abi::sys_fs::lookup_fd_path(sender_fd);
                                            #[cfg(not(syscall_mode = "linux_abi"))]
                                            let path = None;
                                            Some((file, path))
                                        };
                                        for obj_index in 0..num_objs {
                                            let obj_off = u64::from_le_bytes(
                                                offsets[obj_index * 8..obj_index * 8 + 8]
                                                    .try_into()
                                                    .unwrap(),
                                            ) as usize;
                                            if obj_off + 4 > payload.len() {
                                                continue;
                                            }
                                            let hdr = u32::from_le_bytes(
                                                payload[obj_off..obj_off + 4].try_into().unwrap(),
                                            );
                                            if (hdr == BINDER_TYPE_BINDER
                                                || hdr == BINDER_TYPE_WEAK_BINDER)
                                                && obj_off + 24 <= payload.len()
                                            {
                                                // Pre-register exported BinderNode at send time so BR_INCREFS/BR_ACQUIRE
                                                // is delivered to the owner BEFORE registerAsService() drops its local sp<T>!
                                                let ptr = u64::from_le_bytes(
                                                    payload[obj_off + 8..obj_off + 16]
                                                        .try_into()
                                                        .unwrap(),
                                                );
                                                let cookie = u64::from_le_bytes(
                                                    payload[obj_off + 16..obj_off + 24]
                                                        .try_into()
                                                        .unwrap(),
                                                );
                                                let (_id, is_new) = self
                                                    .objects
                                                    .irqsave_lock()
                                                    .get_or_create_node(pid, ptr, cookie);
                                                if is_new
                                                    && hdr == BINDER_TYPE_BINDER
                                                    && ptr != 0
                                                    && cookie != 0
                                                {
                                                    local_refs.push((ptr, cookie));
                                                }
                                            } else if hdr == BINDER_TYPE_FD && obj_off + 24 <= payload.len()
                                            {
                                                let sender_fd = i32::from_le_bytes(
                                                    payload[obj_off + 8..obj_off + 12]
                                                        .try_into()
                                                        .unwrap(),
                                                );
                                                #[cfg(syscall_mode = "linux_abi")]
                                                let unix_dup_fd = if crate::syscall_handlers::linux_abi::sys_unix_sock::is_unix_fd(sender_fd) {
                                                    let d = crate::syscall_handlers::linux_abi::sys_unix_sock::unix_dup(sender_fd);
                                                    if d >= 0 { Some(d as i32) } else { None }
                                                } else {
                                                    None
                                                };
                                                #[cfg(not(syscall_mode = "linux_abi"))]
                                                let unix_dup_fd: Option<i32> = None;

                                                if let Some(ufd) = unix_dup_fd {
                                                    pending_fds.push(PendingFd {
                                                        target: FdPatchTarget::PayloadOffset(
                                                            obj_off + 8,
                                                        ),
                                                        file: None,
                                                        path: None,
                                                        unix_fd: Some(ufd),
                                                    });
                                                } else if let Some((file, path)) = capture_fd(sender_fd) {
                                                    pending_fds.push(PendingFd {
                                                        target: FdPatchTarget::PayloadOffset(
                                                            obj_off + 8,
                                                        ),
                                                        file: Some(file),
                                                        path,
                                                        unix_fd: None,
                                                    });
                                                }
                                            } else if hdr == BINDER_TYPE_FDA
                                                && obj_off
                                                    + core::mem::size_of::<BinderFdArrayObject>()
                                                    <= payload.len()
                                            {
                                                let fda = unsafe {
                                                    core::ptr::read_unaligned(
                                                        payload.as_ptr().add(obj_off)
                                                            as *const BinderFdArrayObject,
                                                    )
                                                };
                                                if let Some(sg_idx) = sg_buffers
                                                    .iter()
                                                    .position(|s| s.obj_index == fda.parent as usize)
                                                {
                                                    let nfds = (fda.num_fds as usize).min(64);
                                                    for k in 0..nfds {
                                                        let Some(byte_off) = (fda.parent_offset
                                                            as usize)
                                                            .checked_add(k * 4)
                                                        else {
                                                            break;
                                                        };
                                                        if byte_off
                                                            .checked_add(4)
                                                            .is_some_and(|end| {
                                                                end <= sg_buffers[sg_idx]
                                                                    .bytes
                                                                    .len()
                                                            })
                                                        {
                                                            let sender_fd = i32::from_le_bytes(
                                                                sg_buffers[sg_idx].bytes
                                                                    [byte_off..byte_off + 4]
                                                                    .try_into()
                                                                    .unwrap(),
                                                            );
                                                            if let Some((file, path)) =
                                                                capture_fd(sender_fd)
                                                            {
                                                                pending_fds.push(PendingFd {
                                                                    target: FdPatchTarget::SgOffset {
                                                                        sg_idx,
                                                                        byte_off,
                                                                    },
                                                                    file: Some(file),
                                                                    path,
                                                                    unix_fd: None,
                                                                });
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    let is_reply = cmd == BC_REPLY || cmd == BC_REPLY_SG;
                                    if is_reply {
                                        let caller = self
                                            .reply_stacks
                                            .irqsave_lock()
                                            .get_mut(&tid)
                                            .and_then(|s| s.pop());
                                        if let Some((caller_pid, caller_tid, _chain)) = caller {
                                            if self.name == "binder" && (pid >= 11 || caller_pid >= 11) {
                                                log::info!(
                                                    "binder({}): BC_REPLY pid={} -> pid={} tid={} code={} len={} off={} sg={}",
                                                    self.name,
                                                    pid,
                                                    caller_pid,
                                                    caller_tid,
                                                    tr.code,
                                                    dlen,
                                                    olen,
                                                    sg_buffers.len()
                                                );
                                            } else {
                                                log::debug!(
                                                    "binder({}): BC_REPLY pid={} -> pid={} tid={} code={} len={} off={} sg={}",
                                                    self.name,
                                                    pid,
                                                    caller_pid,
                                                    caller_tid,
                                                    tr.code,
                                                    dlen,
                                                    olen,
                                                    sg_buffers.len()
                                                );
                                            }
                                            let mut rqs = self.reply_queues.irqsave_lock();
                                            rqs.entry(caller_tid).or_default().push_back(
                                                QueuedBinderMsg {
                                                    is_reply: true,
                                                    is_failed_reply: false,
                                                    target_ptr: 0,
                                                    target_cookie: 0,
                                                    code: tr.code,
                                                    flags: tr.flags,
                                                    sender_pid: pid as i32,
                                                    caller_tid: None,
                                                    caller_chain: Vec::new(),
                                                    payload,
                                                    offsets,
                                                    sg_buffers,
                                                    pending_fds,
                                                },
                                            );
                                        }
                                    } else {
                                        let is_oneway = (tr.flags & 0x01) != 0;
                                        let (target_pid, target_ptr, target_cookie) =
                                            if tr.target_handle == 0 {
                                                (self.context_mgr_pid.load(Ordering::SeqCst), 0, 0)
                                            } else if let Some(node) = self
                                                .objects
                                                .irqsave_lock()
                                                .resolve_handle(pid, tr.target_handle as u32)
                                            {
                                                (node.owner_pid, node.ptr, node.cookie)
                                            } else {
                                                (0, 0, 0)
                                            };
                                        if tr.target_handle == 0 || (self.name == "binder" && (pid >= 11 || target_pid >= 11)) {
                                            log::info!(
                                                "binder({}): BC_TRANSACTION pid={} -> pid={} h={} ptr={:#x} code={} len={} off={} sg={}",
                                                self.name,
                                                pid,
                                                target_pid,
                                                tr.target_handle,
                                                target_ptr,
                                                tr.code,
                                                dlen,
                                                olen,
                                                sg_buffers.len()
                                            );
                                        } else {
                                            log::debug!(
                                                "binder({}): BC_TRANSACTION pid={} -> pid={} h={} ptr={:#x} code={} len={} off={} sg={}",
                                                self.name,
                                                pid,
                                                target_pid,
                                                tr.target_handle,
                                                target_ptr,
                                                tr.code,
                                                dlen,
                                                olen,
                                                sg_buffers.len()
                                            );
                                        }
                                        if target_pid == 0 {
                                            if !is_oneway {
                                                log::warn!(
                                                    "binder({}): unresolved sync BC_TRANSACTION pid={} h={} code={} -> BR_FAILED_REPLY",
                                                    self.name,
                                                    pid,
                                                    tr.target_handle,
                                                    tr.code
                                                );
                                                self.reply_queues
                                                    .irqsave_lock()
                                                    .entry(tid)
                                                    .or_default()
                                                    .push_back(QueuedBinderMsg {
                                                        is_reply: true,
                                                        is_failed_reply: true,
                                                        target_ptr: 0,
                                                        target_cookie: 0,
                                                        code: 0,
                                                        flags: 0,
                                                        sender_pid: 0,
                                                        caller_tid: None,
                                                        caller_chain: Vec::new(),
                                                        payload: Vec::new(),
                                                        offsets: Vec::new(),
                                                        sg_buffers: Vec::new(),
                                                        pending_fds: Vec::new(),
                                                    });
                                            }
                                        } else {
                                            let mut caller_chain = Vec::new();
                                            let nested_target_tid = if !is_oneway {
                                                waiting_reply = true;
                                                *self
                                                    .sync_wait_depth
                                                    .irqsave_lock()
                                                    .entry(tid)
                                                    .or_insert(0) += 1;
                                                if let Some(top_chain) = self
                                                    .reply_stacks
                                                    .irqsave_lock()
                                                    .get(&tid)
                                                    .and_then(|s| s.last())
                                                    .map(|(_, _, ch)| ch.clone())
                                                {
                                                    caller_chain = top_chain;
                                                }
                                                let found = caller_chain
                                                    .iter()
                                                    .rev()
                                                    .find(|&&(cpid, _)| cpid == target_pid)
                                                    .map(|&(_, ctid)| ctid);
                                                caller_chain.push((pid, tid));
                                                found
                                            } else {
                                                None
                                            };
                                            let msg = QueuedBinderMsg {
                                                is_reply: false,
                                                is_failed_reply: false,
                                                target_ptr,
                                                target_cookie,
                                                code: tr.code,
                                                flags: tr.flags,
                                                sender_pid: pid as i32,
                                                caller_tid: if is_oneway {
                                                    None
                                                } else {
                                                    Some(tid)
                                                },
                                                caller_chain,
                                                payload,
                                                offsets,
                                                sg_buffers,
                                                pending_fds,
                                            };
                                            if is_oneway {
                                                // Linux binder serializes async (oneway) transactions per
                                                // target Binder node until BC_FREE_BUFFER releases the
                                                // active buffer, preventing out-of-order scheduleTransaction!
                                                let node_key = (target_pid, target_ptr);
                                                let mut aa = self.async_active.irqsave_lock();
                                                if let Some(q) = aa.get_mut(&node_key) {
                                                    q.push_back(msg);
                                                } else {
                                                    aa.insert(node_key, VecDeque::new());
                                                    drop(aa);
                                                    self.queues
                                                        .irqsave_lock()
                                                        .entry(target_pid)
                                                        .or_default()
                                                        .push_back(msg);
                                                }
                                            } else if let Some(target_tid) = nested_target_tid {
                                                self.reply_queues
                                                    .irqsave_lock()
                                                    .entry(target_tid)
                                                    .or_default()
                                                    .push_back(msg);
                                            } else {
                                                self.queues
                                                    .irqsave_lock()
                                                    .entry(target_pid)
                                                    .or_default()
                                                    .push_back(msg);
                                            }
                                        }
                                    }
                                    send_complete = true;
                                } else {
                                    break;
                                }
                            }
                            BC_FREE_BUFFER => {
                                if off + 8 <= wsize {
                                    let data_ptr = unsafe {
                                        core::ptr::read_unaligned(
                                            (bwr.write_buffer as usize + off) as *const u64,
                                        )
                                    };
                                    if let Some(reg) = self.mmap_regions.irqsave_lock().get_mut(&pid) {
                                        reg.free_addr(data_ptr as usize);
                                    }
                                    if let Some(node_key) =
                                        self.async_buf_node.irqsave_lock().remove(&(pid, data_ptr))
                                    {
                                        let next_async = {
                                            let mut aa = self.async_active.irqsave_lock();
                                            if let Some(q) = aa.get_mut(&node_key) {
                                                if let Some(m) = q.pop_front() {
                                                    Some(m)
                                                } else {
                                                    aa.remove(&node_key);
                                                    None
                                                }
                                            } else {
                                                None
                                            }
                                        };
                                        if let Some(m) = next_async {
                                            self.queues
                                                .irqsave_lock()
                                                .entry(node_key.0)
                                                .or_default()
                                                .push_back(m);
                                        }
                                    }
                                }
                                off = (off + 8).min(wsize);
                            }
                            BC_DEAD_BINDER_DONE => off = (off + 8).min(wsize),
                            BC_INCREFS | BC_ACQUIRE | BC_RELEASE | BC_DECREFS => {
                                off = (off + 4).min(wsize)
                            }
                            BC_INCREFS_DONE | BC_ACQUIRE_DONE => off = (off + 16).min(wsize),
                            BC_REQUEST_DEATH_NOTIFICATION | BC_CLEAR_DEATH_NOTIFICATION => {
                                off = (off + 12).min(wsize)
                            }
                            BC_REGISTER_LOOPER | BC_ENTER_LOOPER => {
                                spawn_looper = true;
                            }
                            BC_EXIT_LOOPER => {}
                            _ => {
                                log::warn!("binder({}): unknown BC cmd {:#x}", self.name, cmd);
                                off = wsize;
                                break;
                            }
                        }
                    }
                    bwr.write_consumed = bwr.write_size;

                    // Deliver pending BR_* events into read_buffer
                    let mut rcons = 0usize;
                    let rsize = bwr.read_size as usize;
                    // First deliver any BR_INCREFS + BR_ACQUIRE for strong BINDER_TYPE_BINDER nodes
                    // exported in THIS ioctl so the caller keeps exported HAL/Java services alive
                    // without ever delivering a stale BR_ACQUIRE to another thread after drop.
                    for (ptr, cookie) in local_refs {
                        if rcons + 40 > rsize || bwr.read_buffer == 0 {
                            break;
                        }
                        unsafe {
                            let base = bwr.read_buffer as usize + rcons;
                            core::ptr::write_unaligned(base as *mut u32, BR_INCREFS);
                            core::ptr::write_unaligned((base + 4) as *mut u64, ptr);
                            core::ptr::write_unaligned((base + 12) as *mut u64, cookie);
                            core::ptr::write_unaligned((base + 20) as *mut u32, BR_ACQUIRE);
                            core::ptr::write_unaligned((base + 24) as *mut u64, ptr);
                            core::ptr::write_unaligned((base + 32) as *mut u64, cookie);
                        }
                        rcons += 40;
                    }
                    if spawn_looper && rcons + 4 <= rsize && bwr.read_buffer != 0 {
                        let max_t = self
                            .max_threads
                            .irqsave_lock()
                            .get(&pid)
                            .copied()
                            .unwrap_or(4);
                        let mut sl = self.spawned_loopers.irqsave_lock();
                        let cnt = sl.entry(pid).or_insert(0);
                        if *cnt < max_t {
                            *cnt += 1;
                            unsafe {
                                core::ptr::write_unaligned(
                                    (bwr.read_buffer as usize + rcons) as *mut u32,
                                    BR_SPAWN_LOOPER,
                                );
                            }
                            rcons += 4;
                        }
                    }
                    if send_complete && rcons + 4 <= rsize && bwr.read_buffer != 0 {
                        unsafe {
                            core::ptr::write_unaligned(
                                (bwr.read_buffer as usize + rcons) as *mut u32,
                                BR_TRANSACTION_COMPLETE,
                            );
                        }
                        rcons += 4;
                    }
                    let in_sync_wait = waiting_reply
                        || self
                            .sync_wait_depth
                            .irqsave_lock()
                            .get(&tid)
                            .copied()
                            .unwrap_or(0)
                            > 0;
                    let serving_sync = self
                        .reply_stacks
                        .irqsave_lock()
                        .get(&tid)
                        .is_some_and(|s| !s.is_empty());
                    let wait_for_proc_work = !in_sync_wait && !serving_sync && !send_complete;
                    // Linux binder wait_for_proc_work invariant:
                    // 1) Never piggyback an unrelated proc-queue BR_TRANSACTION onto
                    //    BR_TRANSACTION_COMPLETE for oneway BC_TRANSACTION or BC_REPLY.
                    // 2) While a thread is waiting for a synchronous BR_REPLY (in_sync_wait)
                    //    or currently serving an incoming sync call (serving_sync),
                    //    only deliver its own reply_queues[tid] (replies + nested callbacks),
                    //    never unrelated incoming transactions from queues[pid].
                    let pop_next = || -> Option<QueuedBinderMsg> {
                        if let Some(m) = self
                            .reply_queues
                            .irqsave_lock()
                            .get_mut(&tid)
                            .and_then(|q| q.pop_front())
                        {
                            return Some(m);
                        }
                        if !wait_for_proc_work {
                            return None;
                        }
                        self.queues
                            .irqsave_lock()
                            .get_mut(&pid)
                            .and_then(|q| q.pop_front())
                    };
                    let msg_sz = 4 + core::mem::size_of::<BinderTransactionData>();
                    let has_reply_ready = self
                        .reply_queues
                        .irqsave_lock()
                        .get(&tid)
                        .is_some_and(|q| !q.is_empty());
                    let can_deliver_msg = bwr.read_buffer != 0
                        && rcons + msg_sz <= rsize
                        && (in_sync_wait || has_reply_ready || wait_for_proc_work);
                    let mut next_msg = if can_deliver_msg { pop_next() } else { None };
                    // Wait cleanly with 10ms coarse sleep (avoids yield_me() AArch64 SMP bug
                    // and keeps timer iheap churn 5x lower than 2ms polling).
                    if can_deliver_msg && next_msg.is_none() && (in_sync_wait || rcons == 0) {
                        for _ in 0..15 {
                            crate::scheduler::suspend_me_for::<()>(crate::time::Tick(10), None);
                            next_msg = pop_next();
                            if next_msg.is_some() {
                                break;
                            }
                        }
                    }
                    if let Some(msg) = next_msg {
                        if msg.is_failed_reply {
                            if rcons + 4 <= rsize && bwr.read_buffer != 0 {
                                unsafe {
                                    core::ptr::write_unaligned(
                                        (bwr.read_buffer as usize + rcons) as *mut u32,
                                        BR_FAILED_REPLY,
                                    );
                                }
                                rcons += 4;
                            }
                        } else {
                        let sz = core::mem::size_of::<BinderTransactionData>();
                        if rcons + 4 + sz <= rsize && bwr.read_buffer != 0 {
                            if msg.is_reply {
                                let mut sw = self.sync_wait_depth.irqsave_lock();
                                if let Some(d) = sw.get_mut(&tid) {
                                    *d = d.saturating_sub(1);
                                    if *d == 0 {
                                        sw.remove(&tid);
                                    }
                                }
                            } else {
                                if let Some(ctid) = msg.caller_tid {
                                    self.reply_stacks
                                        .irqsave_lock()
                                        .entry(tid)
                                        .or_default()
                                        .push((msg.sender_pid as u32, ctid, msg.caller_chain));
                                }
                            }
                            let payload_len = msg.payload.len() as u64;
                            let offsets_len = msg.offsets.len() as u64;
                            let (data_buf, off_buf) = self.alloc_and_write_rx(
                                pid,
                                msg.sender_pid as u32,
                                msg.payload,
                                &msg.offsets,
                                msg.sg_buffers,
                                msg.pending_fds,
                            );
                            if !msg.is_reply && (msg.flags & 0x01) != 0 {
                                self.async_buf_node
                                    .irqsave_lock()
                                    .insert((pid, data_buf), (pid, msg.target_ptr));
                            }
                            let br_cmd = if msg.is_reply { BR_REPLY } else { BR_TRANSACTION };
                            #[cfg(all(enable_syscall, syscall_mode = "linux_abi"))]
                            let sender_euid = crate::syscall_handlers::linux_abi::sys_basic::euid_of_pid(
                                msg.sender_pid as u32,
                            );
                            #[cfg(not(all(enable_syscall, syscall_mode = "linux_abi")))]
                            let sender_euid = 0u32;
                            let linux_sender_pid = if msg.sender_pid > 1 {
                                msg.sender_pid - 1
                            } else {
                                msg.sender_pid
                            };
                            let tr = BinderTransactionData {
                                target_handle: msg.target_ptr,
                                cookie: msg.target_cookie,
                                code: msg.code,
                                flags: msg.flags,
                                sender_pid: linux_sender_pid,
                                sender_euid,
                                data_size: payload_len,
                                offsets_size: offsets_len,
                                data_buffer: data_buf,
                                offsets_buffer: off_buf,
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
