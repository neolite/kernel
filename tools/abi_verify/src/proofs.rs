use super::*;

#[kani::proof]
#[kani::unwind(4)]
fn seqpacket_truncation_preserves_next_record() {
    let first: [u8; 2] = kani::any();
    let second: [u8; 2] = kani::any();
    let capacity: usize = kani::any();
    kani::assume(capacity <= 2);
    let mut packets = Packets::<2, 2>::new();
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
#[kani::unwind(10)]
fn fork_adds_one_owner_and_last_close_removes_socket() {
    let parent: u32 = kani::any();
    let child: u32 = kani::any();
    kani::assume(parent != child);
    let mut owners = Owners::<2>::new(parent);
    owners.fork(parent, child);
    owners.fork(parent, child);
    assert_eq!(owners.as_slice(), &[parent, child]);
    let (first, second) = if kani::any() {
        (parent, child)
    } else {
        (child, parent)
    };
    assert!(owners.close(first));
    assert_eq!(owners.as_slice(), &[second]);
    assert!(owners.close(second));
    assert!(!owners.is_live());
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

#[kani::proof]
fn ext4_cached_io_geometry_never_overflows() {
    let sector: u64 = kani::any();
    let count: u64 = kani::any();
    let block_idx: u64 = kani::any();
    let res = ext4_cached_block_window(sector, count, block_idx);
    let aligned = count > 0 && (sector & 7) == 0 && (count & 7) == 0;
    let num_blocks = count >> 3;
    let base_blk = u128::from(sector >> 3);
    let blk = base_blk + u128::from(block_idx);
    let dev_off = blk * u128::from(EXT4_BLOCK_CACHE_SIZE);
    let dev_end = dev_off + u128::from(EXT4_BLOCK_CACHE_SIZE);
    let buf_end = (u128::from(block_idx) + 1) * u128::from(EXT4_BLOCK_CACHE_SIZE);
    let valid = aligned
        && block_idx < num_blocks
        && dev_end <= u128::from(u64::MAX)
        && buf_end <= u128::from(u64::MAX);
    assert_eq!(res.is_some(), valid);
    if let Some((slot, dev_range, buf_range)) = res {
        assert!(slot < EXT4_BLOCK_CACHE_SLOTS);
        assert_eq!(u128::from(dev_range.start), dev_off);
        assert_eq!(u128::from(dev_range.end), dev_end);
        assert_eq!(dev_range.end - dev_range.start, EXT4_BLOCK_CACHE_SIZE);
        assert_eq!(buf_range.end - buf_range.start, EXT4_BLOCK_CACHE_SIZE);
    }
}

#[kani::proof]
fn jason_framebuffer_write_bounds_and_word_alignment() {
    let offset: u64 = kani::any();
    let input_len: usize = kani::any();
    let (off, n, fast_word) = jason_fb_write_span(offset, input_len);
    if offset >= JASON_FB_BYTE_LEN as u64 {
        assert_eq!(n, 0);
        assert!(!fast_word);
    } else {
        assert_eq!(off, offset as usize);
        assert_eq!(n, input_len.min(JASON_FB_BYTE_LEN - off));
        assert!(off + n <= JASON_FB_BYTE_LEN);
        if fast_word {
            assert_eq!(off % 4, 0);
            assert_eq!(n % 4, 0);
            let w: usize = kani::any();
            kani::assume(w < n / 4);
            assert!(off + w * 4 + 4 <= JASON_FB_BYTE_LEN);
        } else if n > 0 {
            let i: usize = kani::any();
            kani::assume(i < n);
            assert!(off + i < JASON_FB_BYTE_LEN);
        }
    }
}

#[kani::proof]
fn binder_fda_four_byte_window_matches_widened_arithmetic() {
    let parent_offset: u64 = kani::any();
    let num_fds: u64 = kani::any();
    let k: u64 = kani::any();
    let parent_len: u64 = kani::any();
    let nfds = num_fds.min(64);
    let start = u128::from(parent_offset) + u128::from(k) * 4;
    let end = start + 4;
    let res = binder_fda_slot_window(parent_offset, num_fds, k, parent_len);
    assert_eq!(res.is_some(), k < nfds && end <= u128::from(parent_len));
    if let Some(range) = res {
        assert_eq!(u128::from(range.start), start);
        assert_eq!(u128::from(range.end), end);
        assert_eq!(range.end - range.start, 4);
    }
}

#[kani::proof]
#[kani::unwind(18)]
fn gpt_bounds() {
    let header: gpt::Sector = kani::any();
    if let Some(table) = gpt::Table::parse(&header) {
        let index: u32 = kani::any();
        let sector: gpt::Sector = kani::any();
        if let Some((lba, offset)) = table.location(index) {
            assert!(index < table.count() && lba >= 2 && offset <= 384);
            let first = u64::from_le_bytes(header[40..48].try_into().unwrap());
            let entries = u64::from_le_bytes(header[72..80].try_into().unwrap());
            let stride = u32::from_le_bytes(header[84..88].try_into().unwrap());
            assert!(entries <= lba as u64 && (lba as u64) < first);
            assert!(offset + stride as usize <= 512);
            assert!((lba as u64 - entries) * 512 + offset as u64 == index as u64 * stride as u64);
            if let Some((start, blocks, name)) = table.entry(&sector, index) {
                assert!(start > lba as u64 && blocks > 0 && name.len() == 72);
                assert!(start + blocks <= u32::MAX as u64);
            }
        } else {
            assert!(index >= table.count());
        }
    }
}

#[kani::proof]
fn emmc_read_only() {
    let cmd: u8 = kani::any();
    if matches!(cmd, 24 | 25 | 27 | 28 | 29 | 35 | 36 | 38 | 42 | 56) {
        assert!(!gpt::allowed(cmd));
    }
    assert_eq!(gpt::allowed(cmd), matches!(cmd,0..=3|7|13|16..=18));
}

#[kani::proof]
#[kani::unwind(26)]
fn adb_header_roundtrip_and_bounds() {
    use adb_proto::*;
    let b: [u8; 24] = kani::any();
    let parsed = AdbHeader::parse(&b);
    let len = u32::from_le_bytes([b[12], b[13], b[14], b[15]]);
    let magic_ok = (0..4).all(|i| b[i] == !b[i + 20]);
    assert_eq!(parsed.is_some(), magic_ok && len <= 4096);
    if let Some(h) = parsed {
        assert_eq!(h.encode(), b);
        assert!(h.data_length as usize <= MAX_PAYLOAD);
    }
}

#[kani::proof]
#[kani::unwind(22)]
fn adb_service_routing_safe() {
    use adb_proto::{parse_service, AdbService::*};
    let b: [u8; 20] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= b.len());
    let s = &b[..n];
    let mut end = n;
    while end > 0 && matches!(b[end - 1], 0 | 9 | 10 | 12 | 13 | 32) {
        end -= 1;
    }
    let name = &b[..end];
    let route = parse_service(s);
    assert_eq!(
        route == RebootBootloader,
        name == b"reboot:bootloader" || name == b"reboot:fastboot"
    );
    assert_eq!(
        route == RebootNormal,
        name == b"reboot:" || name == b"reboot"
    );
    assert_eq!(route == ShellDmesg, name == b"shell:dmesg");
    if name == b"shell:log" || name == b"shell:emmc" {
        assert_eq!(route, ShellLog);
    }
    if s.starts_with(b"shell:") {
        assert!(matches!(
            route,
            ShellLog | ShellDmesg | ShellStatus | Framebuffer
        ));
    }
}

#[kani::proof]
fn emmc_partition_slice_bounds() {
    let slice = gpt::PartitionSlice {
        start: kani::any(),
        blocks: kani::any(),
    };
    let rel: u64 = kani::any();
    let count: u64 = kani::any();
    // Independent, widened specification also checks that valid requests succeed.
    let start = u128::from(slice.start);
    let end = u128::from(rel) + u128::from(count);
    let translated = slice.translate(rel, count);
    assert_eq!(
        translated.is_some(),
        count != 0 && end <= u128::from(slice.blocks) && start + end <= (1u128 << 32)
    );
    if let Some(first) = translated {
        assert_eq!(u128::from(first), start + u128::from(rel));
        let offset: u64 = kani::any();
        kani::assume(offset < count);
        let sector = first + u32::try_from(offset).unwrap();
        assert!(sector >= slice.start);
        assert!(u128::from(sector) < start + u128::from(slice.blocks));
    }
}

#[kani::proof]
fn emmc_read_only_policy() {
    assert!(!gpt::PartitionSlice::allow_write());
    let cmd: u8 = kani::any();
    // Reject every command outside identification, selection, status and single read.
    if gpt::allowed(cmd) {
        assert!(matches!(cmd, 0 | 1 | 2 | 3 | 7 | 13 | 16 | 17));
    }
}

#[kani::proof]
fn emmc_cache_write_strictly_bounded() {
    let cmd: u8 = kani::any();
    let lba: u32 = kani::any();
    let has_cache: bool = kani::any();
    let cache = if has_cache {
        Some(gpt::PartitionSlice {
            start: kani::any(),
            blocks: kani::any(),
        })
    } else {
        None
    };
    if gpt::allowed_write_lba(cmd, lba, cache) {
        assert_eq!(cmd, 24);
        let slice = cache.unwrap();
        let end = u128::from(slice.start) + u128::from(slice.blocks);
        assert!(end <= (1u128 << 32));
        assert!(u128::from(lba) >= u128::from(slice.start));
        assert!(u128::from(lba) < end);
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn wait4_reaps_once_and_preserves_status() {
    check_wait4(kani::any(), kani::any());
}
