use super::*;

#[test]
fn partial_writes_wait_for_pan() {
    let mut flip = Flip::default();
    let mut staging = [0; 8];
    let mut visible = [0; 8];
    assert_eq!(flip.write_bytes(&mut staging, usize::MAX, &[1]), 0);
    flip.commit(&staging, &mut visible);
    assert_eq!(flip.commits, 0);
    assert_eq!(flip.write_bytes(&mut staging, 1, &[1, 2, 3]), 3);
    assert_eq!(flip.write_bytes(&mut staging, 3, &[4, 5]), 2);
    assert_eq!(flip.write_bytes(&mut staging, 7, &[6, 7]), 1);
    assert_eq!(visible, [0; 8]);
    assert_eq!(flip.commits, 0);
    flip.commit(&staging, &mut visible);
    assert_eq!(visible, [0, 1, 2, 4, 5, 0, 0, 6]);
    flip.commit(&staging, &mut visible);
    assert_eq!(flip.commits, 1);
}

#[test]
fn two_full_frames_skip_padding_and_flip_once_each() {
    let mut flip = Flip::default();
    let mut staging = vec![0; SIZE];
    let mut visible = vec![0; SIZE];
    let mut display = Display::Idle;
    for (frame, stride) in [ROW, 4352].into_iter().enumerate() {
        let mut source = vec![0xff; stride * HEIGHT];
        let mut expected = vec![0; SIZE];
        for (y, (input, output)) in source
            .chunks_exact_mut(stride)
            .zip(expected.chunks_exact_mut(ROW))
            .enumerate()
        {
            let value = (y % 127 + 127 * frame) as u8;
            input[..ROW].fill(value);
            output.fill(value);
        }
        assert_ne!(visible, expected);
        display.validate_display();
        display.set_client_target(if frame == 0 {
            Fence::NoFence
        } else {
            Fence::Signaled
        });
        let status = display.present_display(&mut flip, &mut staging, &mut visible, |fb, buf| {
            for y in 0..HEIGHT {
                let (src, dst) = row_ranges(stride, y).unwrap();
                assert_eq!(fb.write_bytes(buf, dst.start, &source[src]), ROW);
                assert_eq!(fb.commits, frame);
            }
            Ok(())
        });
        assert_eq!(status, 0);
        assert_eq!(flip.commits, frame + 1);
        assert!(visible == expected);
        flip.commit(&staging, &mut visible);
        assert_eq!(flip.commits, frame + 1);
    }
}

#[test]
fn invalid_layouts_are_rejected() {
    for stride in [ROW - 4, ROW + 1, usize::MAX - 3] {
        assert!(row_ranges(stride, 0).is_none());
    }
    assert!(row_ranges(ROW, HEIGHT).is_none());
}

#[test]
fn missed_vsyncs_keep_the_original_phase() {
    let anchor = 123;
    let tick = anchor + 100_000 * HZ60;
    assert_eq!(next_vsync_ns(anchor, 0, HZ60), Some(anchor));
    for now in [tick, tick + 1, tick + HZ60 - 1] {
        assert_eq!(next_vsync_ns(anchor, now, HZ60), Some(tick + HZ60));
    }
    assert_eq!(next_vsync_ns(0, 1, 0), None);
    assert_eq!(next_vsync_ns(0, u64::MAX - 1, u64::MAX), Some(u64::MAX));
    assert_eq!(next_vsync_ns(0, u64::MAX, 1), None);
    assert_eq!(next_vsync_ns(0, u64::MAX - 1, 4), None);
}

#[test]
fn failed_present_preserves_scanout_and_consumes_target() {
    let mut display = Display::Idle;
    let mut flip = Flip::default();
    let mut staging = [7; 8];
    let mut visible = staging;
    for fence in [Fence::Timeout, Fence::Signaled] {
        display.validate_display();
        display.set_client_target(fence);
        let status = display.present_display(&mut flip, &mut staging, &mut visible, |fb, buf| {
            assert!(matches!(fence, Fence::Signaled));
            fb.write_bytes(buf, 0, &[1; 4]);
            Err(())
        });
        assert_eq!(status, 6);
        flip.commit(&staging, &mut visible);
        assert_eq!(flip.commits, 0);
        assert_eq!(visible, [7; 8]);
        assert_eq!(
            display.present_display(&mut flip, &mut staging, &mut visible, |_, _| panic!(
                "stale target"
            )),
            6
        );
    }
}
