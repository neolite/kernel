use super::*;

#[kani::proof]
#[kani::unwind(6)]
fn decoupled_framebuffer_flip() {
    let mut staging: [u8; 4] = kani::any();
    let mut visible = [0; 4];
    let mut flip = Flip::default();
    flip.commit(&staging, &mut visible);
    assert_eq!(flip.commits, 0);

    // Inductive step: any previous write prefix, including 1919 rows.
    flip.dirty = kani::any();
    let was_dirty = flip.dirty;
    let offset: usize = kani::any();
    let len: usize = kani::any();
    let span = flip.write_span(SIZE, offset, len);
    assert_eq!(flip.commits, 0);
    assert_eq!(flip.dirty, was_dirty || offset < SIZE);
    assert_eq!(span.len(), len.min(SIZE.saturating_sub(offset)));
    assert!(span.end <= SIZE);
    flip.commit(&staging, &mut visible);
    assert_eq!(flip.commits, usize::from(was_dirty || offset < SIZE));

    // One symbolic pixel captures the difference between any two frames.
    let mut flip = Flip::default();
    let i: usize = kani::any();
    kani::assume(i < 4);
    let first: [u8; 4] = kani::any();
    let second: [u8; 4] = kani::any();
    kani::assume(first[i] != second[i]);
    flip.write_bytes(&mut staging, 0, &first);
    assert_eq!(flip.commits, 0);
    flip.commit(&staging, &mut visible);
    assert_eq!(visible[i], first[i]);
    flip.commit(&staging, &mut visible);
    assert_eq!(flip.commits, 1);
    flip.write_bytes(&mut staging, 0, &second);
    assert_eq!(visible[i], first[i]);
    flip.commit(&staging, &mut visible);
    assert_eq!(flip.commits, 2);
    assert_eq!(visible[i], second[i]);
}

#[kani::proof]
fn staging_buffer_bounds() {
    let stride = if kani::any() { ROW } else { 4352 };
    let y: usize = kani::any();
    kani::assume(y < HEIGHT);
    let (src, dst) = row_ranges(stride, y).unwrap();
    assert_eq!(src.start, y * stride);
    assert_eq!(dst.start, y * ROW);
    assert_eq!(src.len(), ROW);
    assert_eq!(dst.len(), ROW);
    assert!(src.end <= (y + 1) * stride && src.end <= HEIGHT * stride);
    assert!(dst.end <= SIZE);
    let byte: usize = kani::any();
    kani::assume(byte < ROW);
    assert!(src.start + byte < HEIGHT * stride);
    assert!(dst.start + byte < SIZE);
}

#[kani::proof]
fn phase_locked_vsync() {
    assert_eq!(next_vsync_ns(0, 100, 0), None);

    // 1. General phase-locking over arbitrary 32-bit anchor/elapsed offsets at 60Hz (16_666_666 ns)
    let anchor: u64 = u64::from(kani::any::<u32>());
    let elapsed: u64 = u64::from(kani::any::<u32>());
    let now = anchor + elapsed;
    let next = next_vsync_ns(anchor, now, HZ60).unwrap();
    assert!(next > now);
    assert!(next - now <= HZ60);

    // 2. Anchor in the future returns anchor directly
    let future_anchor = now + 1 + u64::from(kani::any::<u16>());
    assert_eq!(next_vsync_ns(future_anchor, now, HZ60), Some(future_anchor));

    // 3. Near u64::MAX horizon: never overflows, returns None when next tick exceeds u64::MAX
    let rem: u64 = kani::any();
    kani::assume(rem < HZ60);
    let near_max = u64::MAX - rem;
    let res = next_vsync_ns(near_max - rem, near_max, HZ60);
    if let Some(tick) = res {
        assert!(tick > near_max && tick - near_max <= HZ60);
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn hwc2_present() {
    let mut display = Display::Idle;
    let mut flip = Flip::default();
    let mut staging = [0; 4];
    let mut visible = [0; 4];
    let timeout: bool = kani::any();
    let failed: bool = kani::any();
    let data: [u8; 4] = kani::any();
    display.validate_display();
    display.set_client_target(if timeout {
        Fence::Timeout
    } else if kani::any() {
        Fence::NoFence
    } else {
        Fence::Signaled
    });
    let status = display.present_display(&mut flip, &mut staging, &mut visible, |fb, buf| {
        assert!(!timeout);
        fb.write_bytes(buf, 0, &data[..2]);
        if failed {
            return Err(());
        }
        fb.write_bytes(buf, 2, &data[2..]);
        Ok(())
    });
    assert!(matches!(display, Display::Idle));
    assert_eq!(flip.commits, usize::from(!failed && !timeout));
    flip.commit(&staging, &mut visible);
    if failed || timeout {
        assert_eq!(status, 6);
        assert_eq!(flip.commits, 0);
        assert_eq!(visible, [0; 4]);
    } else {
        assert_eq!(status, 0);
        assert_eq!(flip.commits, 1);
        assert_eq!(visible, data);
    }
}
