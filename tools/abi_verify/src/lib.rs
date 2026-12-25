//! Host-side models of selected BlueOS Linux ABI code paths at 895d907.

use std::ops::Range;

pub mod mmap_fixed;
pub mod properties;

#[cfg(kani)]
mod proofs;

/// Fixed-capacity stack FIFO modeling AF_UNIX SOCK_SEQPACKET receive.
/// Each read consumes one whole record, including any tail that does not fit.
struct Packets<const N: usize, const MAX: usize> {
    slots: [[u8; MAX]; N],
    lens: [usize; N],
    head: usize,
    count: usize,
}

impl<const N: usize, const MAX: usize> Packets<N, MAX> {
    fn new() -> Self {
        Self {
            slots: [[0; MAX]; N],
            lens: [0; N],
            head: 0,
            count: 0,
        }
    }

    fn len(&self) -> usize {
        self.count
    }

    fn send(&mut self, packet: &[u8]) {
        assert!(self.count < N);
        assert!(packet.len() <= MAX);
        let tail = (self.head + self.count) % N;
        self.slots[tail][..packet.len()].copy_from_slice(packet);
        self.lens[tail] = packet.len();
        self.count += 1;
    }

    fn receive(&mut self, out: &mut [u8]) -> Option<usize> {
        if self.count == 0 {
            return None;
        }
        let idx = self.head;
        let pkt_len = self.lens[idx];
        let copied = out.len().min(pkt_len);
        out[..copied].copy_from_slice(&self.slots[idx][..copied]);
        self.head = (self.head + 1) % N;
        self.count -= 1;
        Some(copied)
    }
}

/// Fixed-capacity stack set modeling per-PID AF_UNIX socket ownership.
/// The live set is `pids[..len]`, and `len == 0` means the socket is removed.
struct Owners<const N: usize> {
    pids: [u32; N],
    len: usize,
}

impl<const N: usize> Owners<N> {
    fn new(pid: u32) -> Self {
        assert!(N >= 1);
        let mut pids = [0; N];
        pids[0] = pid;
        Self { pids, len: 1 }
    }

    fn as_slice(&self) -> &[u32] {
        &self.pids[..self.len]
    }

    fn is_live(&self) -> bool {
        self.len > 0
    }

    fn contains(&self, pid: u32) -> bool {
        self.pids[..self.len].contains(&pid)
    }

    fn fork(&mut self, parent: u32, child: u32) {
        if self.len > 0 && self.contains(parent) && !self.contains(child) {
            assert!(self.len < N);
            self.pids[self.len] = child;
            self.len += 1;
        }
    }

    /// Returns whether the socket existed when close was called.
    fn close(&mut self, pid: u32) -> bool {
        if self.len == 0 {
            return false;
        }
        if let Some(index) = self.pids[..self.len].iter().position(|&owner| owner == pid) {
            self.len -= 1;
            self.pids[index] = self.pids[self.len];
        }
        true
    }
}

// ---------------------------------------------------------------------------
// Production arithmetic models for ext4 block cache, Jason /dev/fb0, Binder FDA
// ---------------------------------------------------------------------------

#[allow(dead_code)]
const EXT4_BLOCK_CACHE_SIZE: u64 = 4096;
#[allow(dead_code)]
const EXT4_BLOCK_CACHE_SLOTS: usize = 8192; // 32 MiB direct-mapped cache

/// Checked geometry of `rsext4` cached 4 KiB block read (`vfs/ext4.rs:144-169`).
#[allow(dead_code)]
fn ext4_cached_block_window(
    sector: u64,
    count: u64,
    block_idx: u64,
) -> Option<(usize, Range<u64>, Range<u64>)> {
    if count == 0 || (sector & 7) != 0 || (count & 7) != 0 {
        return None;
    }
    let num_blocks = count >> 3;
    if block_idx >= num_blocks {
        return None;
    }
    let base_blk = sector >> 3;
    let blk = base_blk.checked_add(block_idx)?;
    let dev_off = blk.checked_mul(EXT4_BLOCK_CACHE_SIZE)?;
    let dev_end = dev_off.checked_add(EXT4_BLOCK_CACHE_SIZE)?;
    let buf_off = block_idx.checked_mul(EXT4_BLOCK_CACHE_SIZE)?;
    let buf_end = buf_off.checked_add(EXT4_BLOCK_CACHE_SIZE)?;
    let slot = (blk as usize) & (EXT4_BLOCK_CACHE_SLOTS - 1);
    Some((slot, dev_off..dev_end, buf_off..buf_end))
}

#[allow(dead_code)]
const JASON_FB_WIDTH: usize = 1080;
#[allow(dead_code)]
const JASON_FB_HEIGHT: usize = 1920;
#[allow(dead_code)]
const JASON_FB_BPP: usize = 4;
#[allow(dead_code)]
const JASON_FB_BYTE_LEN: usize = JASON_FB_WIDTH * JASON_FB_HEIGHT * JASON_FB_BPP;

/// Checked write span of `JasonFramebuffer::write_bytes` (`sdm660_jason/framebuffer.rs:88-113`).
/// Returns `(dest_offset, byte_len, word_aligned_fast_path)`.
#[allow(dead_code)]
fn jason_fb_write_span(offset: u64, input_len: usize) -> (usize, usize, bool) {
    if offset >= JASON_FB_BYTE_LEN as u64 {
        return (JASON_FB_BYTE_LEN, 0, false);
    }
    let off = offset as usize;
    let n = input_len.min(JASON_FB_BYTE_LEN - off);
    let fast_word_path = (off & 3) == 0 && (n & 3) == 0;
    (off, n, fast_word_path)
}

/// Checked 4-byte fd slot window inside a Binder SG buffer (`devices/binder.rs:833-845`).
#[allow(dead_code)]
fn binder_fda_slot_window(
    parent_offset: u64,
    num_fds: u64,
    k: u64,
    parent_len: u64,
) -> Option<Range<u64>> {
    let nfds = num_fds.min(64);
    if k >= nfds {
        return None;
    }
    let byte_off = parent_offset.checked_add(k.checked_mul(4)?)?;
    let end = byte_off.checked_add(4)?;
    (end <= parent_len).then_some(byte_off..end)
}

// Binder command parsing caps each copied buffer and processes whole offset
// words. The checked window is the safety requirement for the kernel's
// off + size <= limit predicates, including object and SG parent windows.
const BINDER_DATA_CAP: u64 = 65_536;
const BINDER_OFFSETS_CAP: u64 = 4096;
const BINDER_OFFSET_WIDTH: u64 = 8;
const BINDER_TXN_SIZE: u64 = 64;
const BINDER_BUFFER_OBJECT_SIZE: u64 = 40;
const BINDER_FD_ARRAY_OBJECT_SIZE: u64 = 32;
const BINDER_FLAT_OBJECT_SIZE: u64 = 24;
const BINDER_HEADER_SIZE: u64 = 4;

fn binder_copy_len(len: u64, ptr: u64, cap: u64) -> u64 {
    if ptr == 0 {
        0
    } else {
        len.min(cap)
    }
}

fn checked_window(off: u64, size: u64, limit: u64) -> Option<Range<u64>> {
    let end = off.checked_add(size)?;
    (end <= limit).then_some(off..end)
}

fn binder_offsets(bytes: &[u8]) -> impl Iterator<Item = u64> + '_ {
    bytes
        .chunks_exact(BINDER_OFFSET_WIDTH as usize)
        .map(|word| u64::from_le_bytes(word.try_into().unwrap()))
}

const PAGE_SIZE: u64 = 4096;

fn untag(addr: u64) -> u64 {
    if addr & (1 << 55) == 0 {
        addr & 0x00ff_ffff_ffff_ffff
    } else {
        addr
    }
}

fn align_up(len: u64) -> Option<u64> {
    len.checked_add(PAGE_SIZE - 1).map(|n| n & !(PAGE_SIZE - 1))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MapError {
    Invalid,
    NoMemory,
}

/// Arithmetic of the generic MAP_FIXED path in do_mmap, before VMA work.
fn fixed_mmap(addr: u64, len: u64, offset: i64) -> Result<Range<u64>, MapError> {
    if len == 0 || offset < 0 || offset as u64 % PAGE_SIZE != 0 {
        return Err(MapError::Invalid);
    }
    let addr = untag(addr);
    let len = align_up(len).ok_or(MapError::NoMemory)?;
    if addr == 0 || addr % PAGE_SIZE != 0 {
        return Err(MapError::Invalid);
    }
    let end = addr.checked_add(len).ok_or(MapError::NoMemory)?;
    Ok(addr..end)
}

/// Arithmetic precondition for read_mapped_bytes. A range ending at the
/// final address is valid when its last byte is representable.
fn copy_range_fits(start: u64, len: u64) -> bool {
    len == 0 || start.checked_add(len - 1).is_some()
}

fn copy_page_chunk(start: u64, copied: u64, len: u64) -> Option<(u64, u64)> {
    if copied >= len {
        return None;
    }
    let va = start.checked_add(copied)?;
    Some((va, (PAGE_SIZE - va % PAGE_SIZE).min(len - copied)))
}

type Watch = (i32, u32, u64);

#[derive(Default)]
struct WatchList(Vec<Watch>);

impl WatchList {
    fn ctl(&mut self, op: i32, fd: i32, event: Option<(u32, u64)>, generation: &mut u64) {
        match (op, event) {
            (1 | 3, Some((mask, data))) => {
                self.0.retain(|watch| watch.0 != fd);
                self.0.push((fd, mask, data));
            }
            (2, _) => self.0.retain(|watch| watch.0 != fd),
            _ => {}
        }
        *generation = generation.wrapping_add(1);
    }
}

#[derive(Default)]
struct Snapshot {
    generation: u64,
    watches: Vec<Watch>,
}

impl Snapshot {
    fn new(generation: u64, list: &WatchList) -> Self {
        Self {
            generation,
            watches: list.0.clone(),
        }
    }

    fn refresh(&mut self, generation: u64, list: &WatchList) -> bool {
        if self.generation == generation {
            return false;
        }
        *self = Self::new(generation, list);
        true
    }
}

struct Backoff {
    last_io_generation: u64,
    ticks: u64,
}

impl Backoff {
    fn new(io_generation: u64) -> Self {
        Self {
            last_io_generation: io_generation,
            ticks: 1,
        }
    }

    fn step(&mut self, has_input: bool, io_generation: u64) {
        if has_input || io_generation != self.last_io_generation {
            self.last_io_generation = io_generation;
            self.ticks = 1;
        } else {
            self.ticks = (self.ticks * 2).min(10);
        }
    }
}

fn epoll_timeout_us(timeout_ms: i32) -> u64 {
    let wait = if timeout_ms < 0 {
        u64::MAX
    } else {
        (timeout_ms as u64).min(1000)
    };
    wait.saturating_mul(1000)
}

#[path = "../../../kernel/kernel/src/boards/sdm660_jason/gpt.rs"]
pub mod gpt;

#[test]
fn last_gpt_slot() {
    let mut h = [0; 512];
    h[..8].copy_from_slice(b"EFI PART");
    h[12] = 92;
    h[24] = 1;
    h[32] = 200;
    h[40] = 34;
    h[48] = 166;
    h[72] = 2;
    h[80] = 128;
    h[84] = 128;
    let t = gpt::Table::parse(&h).unwrap();
    assert_eq!(t.location(127), Some((33, 384)));
    assert_eq!(t.location(128), None);
    let mut s = [0; 512];
    s[384] = 1;
    s[416] = 34;
    s[424] = 166;
    assert_eq!(t.entry(&s, 127).unwrap().1, 133);
    h[72] = 3;
    assert!(gpt::Table::parse(&h).is_none());
}

#[path = "../../../kernel/kernel/src/boards/sdm660_jason/adb_proto.rs"]
pub mod adb_proto;

#[cfg(test)]
#[path = "../../../kernel/kernel/src/boards/sdm660_jason/dmesg.rs"]
mod dmesg;

#[test]
fn console_ring_retains_chronological_bytes() {
    use dmesg::{ConsoleRing, CAPACITY};
    let mut ring = ConsoleRing::new();
    let mut out = [0; CAPACITY];
    let input: Vec<_> = (0..CAPACITY * 2 + 37).map(|i| (i % 251) as u8).collect();
    let mut written = 0;
    for end in [0, 7, CAPACITY, CAPACITY + 1, input.len()] {
        for &byte in &input[written..end] {
            ring.push(byte);
        }
        written = end;
        let expected = &input[end.saturating_sub(CAPACITY)..end];
        for size in [0, 23, CAPACITY] {
            let n = ring.copy_into(&mut out[..size]);
            assert_eq!(&out[..n], &expected[..size.min(expected.len())]);
        }
    }
}

#[cfg(test)]
mod adb_tests {
    use super::adb_proto::*;
    #[test]
    fn wire_format() {
        assert_eq!(core::mem::size_of::<AdbHeader>(), 24);
        let h = AdbHeader::new(A_OPEN, 7, 0, b"ab");
        let mut bytes = h.encode();
        assert_eq!(&bytes[..8], b"OPEN\x07\0\0\0");
        assert_eq!(h.data_check, 195);
        assert_eq!(AdbHeader::parse(&bytes), Some(h));
        assert!(h.validate_payload(b"ab"));
        assert!(!h.validate_payload(b"ac"));
        assert!(!h.validate_payload(b"ab\0"));
        bytes[20] ^= 1;
        assert!(AdbHeader::parse(&bytes).is_none());
        for n in [0, MAX_PAYLOAD, MAX_PAYLOAD + 1] {
            let data = vec![255; n];
            let h = AdbHeader::new(A_WRTE, 1, 7, &data);
            assert_eq!(AdbHeader::parse(&h.encode()).is_some(), n <= MAX_PAYLOAD);
            assert_eq!(h.validate_payload(&data), n <= MAX_PAYLOAD);
        }
    }
    #[test]
    fn destinations() {
        use AdbService::*;
        for (s, service) in [
            ("reboot:bootloader\0", RebootBootloader),
            ("reboot:fastboot \n", RebootBootloader),
            ("reboot:", RebootNormal),
            ("reboot", RebootNormal),
            ("shell:status", ShellStatus),
            ("shell:log", ShellLog),
            ("shell:emmc", ShellLog),
            ("shell:dmesg", ShellDmesg),
            ("shell:dmesg \n\0", ShellDmesg),
            ("shell:dmesg -w", ShellLog),
            ("shell:reboot", ShellLog),
            ("framebuffer:", Framebuffer),
            ("shell:fb", Framebuffer),
            ("exec:screencap", Framebuffer),
            ("reboot:bootloader\0x", ShellHelp),
            ("", ShellHelp),
        ] {
            assert_eq!(parse_service(s.as_bytes()), service);
        }
    }
}

#[cfg(any(test, kani))]
#[path = "../../../kernel/kernel/src/syscall_handlers/linux_abi/wait4.rs"]
mod wait4;

#[cfg(any(test, kani))]
fn check_wait4(first: i32, sibling: i32) {
    use wait4::{Child, Wait4Table};
    let mut table = Wait4Table([None; 2]);
    assert!(table.insert(Child::new(1, 2)));
    assert!(table.insert(Child::new(1, 3)));
    table.add_thread(2);
    table.exit(2, 42, false);
    assert_eq!(table.wait(1, 2, true), Some((0, 0)));
    assert_eq!(table.wait(1, -1, false), None);
    table.exit(2, first, false);
    assert_eq!(table.wait(9, 2, true), Some((-10, 0)));
    assert_eq!(table.wait(1, 3, true), Some((0, 0)));
    assert_eq!(
        table.wait(1, 2, true),
        Some((2, i32::from(first as u8) * 256))
    );
    assert_eq!(table.wait(1, 2, true), Some((-10, 0)));
    assert_eq!(table.wait(1, 0, true), Some((0, 0)));
    table.add_thread(3);
    table.exit(3, sibling, true);
    table.exit(3, 0, false);
    assert_eq!(
        table.wait(1, -1, false),
        Some((3, i32::from(sibling as u8) * 256))
    );
    assert_eq!(table.wait(1, -1, true), Some((-10, 0)));
}

#[test]
fn wait4_status_and_siblings() {
    check_wait4(-1, 0x1234);
}

#[cfg(any(test, kani))]
mod display;
