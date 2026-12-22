use super::*;

#[kani::proof]
#[kani::unwind(6)]
fn seqpacket_truncation_preserves_next_record() {
    let first: [u8; 2] = kani::any();
    let second: [u8; 2] = kani::any();
    let capacity: usize = kani::any();
    kani::assume(capacity <= 2);
    let mut packets = Packets::default();
    packets.send(&first);
    packets.send(&second);
    let mut out = [0; 2];
    assert_eq!(packets.receive(&mut out[..capacity]), Some(capacity));
    assert_eq!(out[..capacity], first[..capacity]);
    assert_eq!(packets.receive(&mut out), Some(2));
    assert_eq!(out, second);
    assert_eq!(packets.receive(&mut out), None);
}

#[kani::proof]
#[kani::unwind(6)]
fn fork_adds_one_owner_and_last_close_removes_socket() {
    let parent: u32 = kani::any();
    let child: u32 = kani::any();
    kani::assume(parent != child);
    let mut owners = Owners::new(parent);
    owners.fork(parent, child);
    owners.fork(parent, child);
    assert_eq!(owners.0.as_deref(), Some(&[parent, child][..]));
    let (first, second) = if kani::any() {
        (parent, child)
    } else {
        (child, parent)
    };
    assert!(owners.close(first));
    assert_eq!(owners.0.as_deref(), Some(&[second][..]));
    assert!(owners.close(second));
    assert!(owners.0.is_none());
    assert!(!owners.close(second));
}

#[kani::proof]
fn binder_window_matches_widened_arithmetic() {
    let off: u64 = kani::any();
    let size: u64 = kani::any();
    let limit: u64 = kani::any();
    let end = u128::from(off) + u128::from(size);
    let result = checked_window(off, size, limit);
    assert_eq!(result.is_some(), end <= u128::from(limit));
    if let Some(window) = result {
        assert_eq!(window.start, off);
        assert_eq!(u128::from(window.end), end);
    }
    let copied = binder_copy_len(limit, off, BINDER_OFFSETS_CAP);
    assert!(copied / BINDER_OFFSET_WIDTH <= 512);
}

#[kani::proof]
fn fixed_mmap_alignment_and_range() {
    let addr: u64 = kani::any();
    let len: u64 = kani::any();
    let offset: i64 = kani::any();
    let rounded = (u128::from(len) + 4095) & !4095;
    assert_eq!(align_up(len), u64::try_from(rounded).ok());
    let start = untag(addr);
    let end = u128::from(start) + rounded;
    let result = fixed_mmap(addr, len, offset);
    assert_eq!(
        result.is_ok(),
        len != 0
            && offset >= 0
            && offset % 4096 == 0
            && start != 0
            && start % 4096 == 0
            && end <= u128::from(u64::MAX)
    );
    if let Ok(range) = result {
        assert_eq!(range.start, start);
        assert_eq!(u128::from(range.end), end);
        assert_eq!(range.end % PAGE_SIZE, 0);
    }
}

#[kani::proof]
fn copy_chunk_never_crosses_page_or_overflows() {
    let start: u64 = kani::any();
    let len: u64 = kani::any();
    let copied: u64 = kani::any();
    assert_eq!(
        copy_range_fits(start, len),
        u128::from(start) + u128::from(len) <= 1u128 << 64
    );
    kani::assume(copied < len && copy_range_fits(start, len));
    let (va, chunk) = copy_page_chunk(start, copied, len).unwrap();
    assert_eq!(va, start + copied);
    assert!(chunk > 0 && chunk <= len - copied);
    assert_eq!(va / PAGE_SIZE, (va + (chunk - 1)) / PAGE_SIZE);
    if copied + chunk < len {
        assert_eq!((va + chunk) % PAGE_SIZE, 0);
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn epoll_ctl_invalidates_snapshot_even_on_counter_wrap() {
    let mut generation: u64 = kani::any();
    let fd: i32 = kani::any();
    let mask: u32 = kani::any();
    let data: u64 = kani::any();
    let mut list = WatchList::default();
    let mut cache = Snapshot::new(generation, &list);
    assert!(!cache.refresh(generation, &list));
    list.ctl(1, fd, Some((mask, data)), &mut generation);
    assert!(cache.refresh(generation, &list));
    assert_eq!(cache.watches.as_slice(), &[(fd, mask, data)]);
    list.ctl(2, fd, None, &mut generation);
    assert!(cache.refresh(generation, &list));
    assert!(cache.watches.is_empty());
}

#[kani::proof]
fn epoll_backoff_stays_bounded_and_resets() {
    let ticks: u64 = kani::any();
    kani::assume((1..=10).contains(&ticks));
    let before: u64 = kani::any();
    let now: u64 = kani::any();
    let has_input: bool = kani::any();
    let mut backoff = Backoff {
        ticks,
        last_io_generation: before,
    };
    backoff.step(has_input, now);
    assert!((1..=10).contains(&backoff.ticks));
    if has_input || before != now {
        assert_eq!(backoff.ticks, 1);
        assert_eq!(backoff.last_io_generation, now);
    } else {
        assert_eq!(backoff.ticks, if ticks >= 5 { 10 } else { ticks * 2 });
    }
}
