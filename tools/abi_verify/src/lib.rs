//! Host-side models of selected BlueOS Linux ABI code paths at a3322d6.

use std::collections::VecDeque;
use std::ops::Range;

pub mod properties;

#[cfg(kani)]
mod proofs;

/// Ordinary AF_UNIX packet receive. Each read consumes one whole record,
/// including any tail that does not fit in the destination.
#[derive(Default)]
struct Packets(VecDeque<Vec<u8>>);

impl Packets {
    fn send(&mut self, packet: &[u8]) {
        self.0.push_back(packet.to_vec());
    }

    fn receive(&mut self, out: &mut [u8]) -> Option<usize> {
        let packet = self.0.pop_front()?;
        let copied = out.len().min(packet.len());
        out[..copied].copy_from_slice(&packet[..copied]);
        Some(copied)
    }
}

/// The kernel stores one owner per PID, and removes the socket when the
/// last owner closes. This models an established socket in the table.
struct Owners(Option<Vec<u32>>);

impl Owners {
    fn new(pid: u32) -> Self {
        Self(Some(vec![pid]))
    }

    fn fork(&mut self, parent: u32, child: u32) {
        if let Some(owners) = &mut self.0 {
            if owners.contains(&parent) && !owners.contains(&child) {
                owners.push(child);
            }
        }
    }

    /// Returns whether the socket existed when close was called.
    fn close(&mut self, pid: u32) -> bool {
        let Some(owners) = &mut self.0 else {
            return false;
        };
        if let Some(index) = owners.iter().position(|&owner| owner == pid) {
            owners.remove(index);
        }
        if owners.is_empty() {
            self.0 = None;
        }
        true
    }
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
