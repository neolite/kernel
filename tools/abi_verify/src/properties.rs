//! Shared property checks for deterministic tests and libFuzzer.

use super::*;
use std::collections::{BTreeMap, BTreeSet};

struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> u8 {
        let Some((&byte, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        byte
    }

    fn word(&mut self) -> u64 {
        u64::from_le_bytes(std::array::from_fn(|_| self.byte()))
    }

    // Mix arbitrary bits with small offsets, page boundaries and overflow
    // boundaries, which are rarely reached by uniform 64-bit sampling.
    fn boundary(&mut self) -> u64 {
        let kind = self.byte() % 8;
        let word = self.word();
        match kind {
            0 => word % 128,
            1 => word % 65_600,
            2 => u64::MAX - word % 8192,
            3 => word & !4095,
            4 => 4095 + word % 3,
            5 => 0,
            6 => u64::MAX,
            _ => word,
        }
    }
}

fn unix(input: &mut Input<'_>) {
    let mut records = Vec::new();
    let mut packets = Packets::<32, 16>::new();
    let mut next = 0;
    let mut owners = Owners::<4>::new(0);
    let mut expected_owners = BTreeSet::from([0]);
    for _ in 0..32 {
        let op = input.byte() % 4;
        let pid = u32::from(input.byte() % 4);
        let arg = input.byte() % 17;
        match op {
            0 => {
                let bytes: Vec<_> = (0..arg).map(|_| input.byte()).collect();
                packets.send(&bytes);
                records.push(bytes);
            }
            1 => {
                let mut out = [0xa5; 16];
                let got = packets.receive(&mut out[..usize::from(arg)]);
                if let Some(expected) = records.get(next) {
                    let copied = expected.len().min(usize::from(arg));
                    assert_eq!(got, Some(copied));
                    assert_eq!(out[..copied], expected[..copied]);
                    assert!(out[copied..].iter().all(|&byte| byte == 0xa5));
                    next += 1;
                } else {
                    assert_eq!(got, None);
                    assert_eq!(out, [0xa5; 16]);
                }
            }
            2 => {
                let child = u32::from(arg % 4);
                owners.fork(pid, child);
                if expected_owners.contains(&pid) {
                    expected_owners.insert(child);
                }
            }
            _ => {
                assert_eq!(owners.close(pid), !expected_owners.is_empty());
                expected_owners.remove(&pid);
            }
        }
        assert_eq!(packets.len(), records.len() - next);
        if owners.is_live() {
            let actual = owners.as_slice();
            assert_eq!(actual.len(), expected_owners.len());
            assert_eq!(
                actual.iter().copied().collect::<BTreeSet<_>>(),
                expected_owners
            );
        } else {
            assert!(expected_owners.is_empty());
        }
    }
}

fn binder(input: &mut Input<'_>) {
    let data = input.boundary();
    let offsets = input.boundary();
    let ptr = input.boundary();
    let offsets_ptr = input.boundary();
    let object_offset = input.boundary();
    let write_size = input.boundary();
    let cursor = input.boundary();
    let parent_offset = input.boundary();
    let sg = input.byte() & 1 != 0;
    let index = u64::from(input.byte() % 64);

    let mut offset_bytes = [0; 23];
    offset_bytes[..8].copy_from_slice(&object_offset.to_le_bytes());
    offset_bytes[8..16].copy_from_slice(&parent_offset.to_le_bytes());
    let tail = usize::from(input.byte() % 8);
    for byte in &mut offset_bytes[16..16 + tail] {
        *byte = input.byte();
    }
    let mut decoded = binder_offsets(&offset_bytes[..16 + tail]);
    assert_eq!(decoded.next(), Some(object_offset));
    assert_eq!(decoded.next(), Some(parent_offset));
    assert_eq!(decoded.next(), None);

    let payload = binder_copy_len(data, ptr, BINDER_DATA_CAP);
    let copied_offsets = binder_copy_len(offsets, offsets_ptr, BINDER_OFFSETS_CAP);
    assert_eq!(payload, if ptr == 0 { 0 } else { data.clamp(0, 65536) });
    assert_eq!(
        copied_offsets,
        if offsets_ptr == 0 {
            0
        } else {
            offsets.clamp(0, 4096)
        }
    );
    let words = copied_offsets / BINDER_OFFSET_WIDTH;
    assert!(words <= 512 && copied_offsets - words * 8 < 8);
    if words != 0 {
        assert!(checked_window((words - 1) * 8, 8, copied_offsets).is_some());
    }
    assert!(checked_window(words * 8, 8, copied_offsets).is_none());

    for (off, size, limit) in [
        (cursor, BINDER_TXN_SIZE + if sg { 8 } else { 0 }, write_size),
        (object_offset, BINDER_HEADER_SIZE, payload),
        (object_offset, BINDER_FLAT_OBJECT_SIZE, payload),
        (object_offset, BINDER_BUFFER_OBJECT_SIZE, payload),
        (object_offset, BINDER_FD_ARRAY_OBJECT_SIZE, payload),
        (parent_offset, 8, payload),
        (parent_offset, index * 4 + 4, payload),
        (ptr, payload, u64::MAX),
        (offsets_ptr, copied_offsets, u64::MAX),
    ] {
        let end = u128::from(off) + u128::from(size);
        let expected = (end <= u128::from(limit)).then(|| off..end as u64);
        assert_eq!(checked_window(off, size, limit), expected);
    }
}

fn memory(input: &mut Input<'_>) {
    let addr = input.boundary();
    let len = input.boundary();
    let raw_offset = input.boundary() as i64;
    let offset = if input.byte() & 1 == 0 {
        raw_offset & !4095
    } else {
        raw_offset
    };
    let rounded = u128::from(len).div_ceil(4096) * 4096;
    assert_eq!(align_up(len), u64::try_from(rounded).ok());
    let bytes = addr.to_le_bytes();
    let mut untagged = bytes;
    if bytes[6] & 0x80 == 0 {
        untagged[7] = 0;
    }
    let start = u64::from_le_bytes(untagged);
    let end = u128::from(start) + rounded;
    let expected = if len == 0 || offset < 0 || offset % 4096 != 0 {
        Err(MapError::Invalid)
    } else if rounded > u128::from(u64::MAX) {
        Err(MapError::NoMemory)
    } else if start == 0 || start % 4096 != 0 {
        Err(MapError::Invalid)
    } else {
        u64::try_from(end)
            .map(|end| start..end)
            .map_err(|_| MapError::NoMemory)
    };
    assert_eq!(fixed_mmap(addr, len, offset), expected);

    assert_eq!(
        copy_range_fits(addr, len),
        u128::from(addr) + u128::from(len) <= 1u128 << 64
    );
    let small_len = len % (3 * PAGE_SIZE + 1);
    if copy_range_fits(addr, small_len) {
        let mut copied = 0;
        while let Some((va, chunk)) = copy_page_chunk(addr, copied, small_len) {
            assert_eq!(u128::from(va), u128::from(addr) + u128::from(copied));
            assert!(chunk > 0 && chunk <= small_len - copied);
            assert_eq!(va / PAGE_SIZE, (va + (chunk - 1)) / PAGE_SIZE);
            copied += chunk;
            if copied < small_len {
                assert_eq!((addr + copied) % PAGE_SIZE, 0);
            }
        }
        assert_eq!(copied, small_len);
    }
}

fn epoll(input: &mut Input<'_>) {
    let mut generation = input.boundary();
    let mut io_generation = input.boundary();
    let mut list = WatchList::default();
    let mut snapshot = Snapshot::new(generation, &list);
    let mut backoff = Backoff::new(io_generation);
    let mut expected = BTreeMap::new();
    let mut expected_generation = generation;
    let mut cached_generation = generation;
    let mut idle = 0usize;
    for step in 0..24 {
        let flags = input.byte();
        let fd = i32::from(input.byte() % 8);
        let op = i32::from(input.byte() % 5);
        let event = (flags & 1 != 0).then(|| (u32::from(input.byte()), input.word()));
        if flags & 2 != 0 {
            list.ctl(op, fd, event, &mut generation);
            expected_generation = expected_generation.wrapping_add(1);
            if op == 2 {
                expected.remove(&fd);
            } else if let Some((mask, data)) = event.filter(|_| op == 1 || op == 3) {
                expected.insert(fd, (step, mask, data));
            }
        }
        assert_eq!(generation, expected_generation);
        if flags & 4 != 0 {
            let changed = snapshot.refresh(generation, &list);
            assert_eq!(changed, cached_generation != expected_generation);
            cached_generation = expected_generation;
            let mut ordered: Vec<_> = expected.iter().collect();
            ordered.sort_by_key(|(_, (order, _, _))| *order);
            let watches: Vec<_> = ordered
                .into_iter()
                .map(|(&fd, &(_, mask, data))| (fd, mask, data))
                .collect();
            assert_eq!(snapshot.watches, watches);
        }
        let io = flags & 8 != 0;
        if io {
            io_generation = io_generation.wrapping_add(1);
        }
        let has_input = flags & 16 != 0;
        backoff.step(has_input, io_generation);
        idle = if has_input || io {
            0
        } else {
            (idle + 1).min(4)
        };
        assert_eq!(backoff.ticks, [1, 2, 4, 8, 10][idle]);
    }
    let timeout = input.boundary() as i32;
    let expected = match timeout {
        ..=-1 => u64::MAX,
        0..=1000 => timeout as u64 * 1000,
        _ => 1_000_000,
    };
    assert_eq!(epoll_timeout_us(timeout), expected);
}

/// Dispatch one case into the same four checkers used by the host tests.
pub fn check_input(data: &[u8]) {
    if let Some((&selector, rest)) = data.split_first() {
        [unix, binder, memory, epoll][usize::from(selector % 4)](&mut Input(rest));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CASES: usize = 20_000;

    fn run(selector: u8) {
        let mut state = 0x9e37_79b9_7f4a_7c15 ^ u64::from(selector);
        let mut input = [0; 512];
        for _ in 0..CASES {
            for byte in &mut input[1..] {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = state as u8;
            }
            input[0] = selector;
            check_input(&input);
        }
    }

    #[test]
    fn seqpacket_and_pid_ownership() {
        run(0);
    }

    #[test]
    fn binder_transaction_and_offset_bounds() {
        run(1);
    }

    #[test]
    fn mmap_and_copy_ranges() {
        run(2);
    }

    #[test]
    fn epoll_invalidation_and_backoff() {
        run(3);
    }
}
