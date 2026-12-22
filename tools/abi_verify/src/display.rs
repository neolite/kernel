//! Sequential host model of the Jason framebuffer and its HWC2 caller.
use std::ops::Range;

const ROW: usize = super::JASON_FB_WIDTH * super::JASON_FB_BPP;
const HEIGHT: usize = super::JASON_FB_HEIGHT;
const SIZE: usize = super::JASON_FB_BYTE_LEN;
const HZ60: u64 = 16_666_666;

// The visible buffer records what MDP saw at the last FBIOPAN_DISPLAY.
#[derive(Default)]
struct Flip {
    dirty: bool,
    commits: usize,
}

impl Flip {
    fn write_bytes(&mut self, staging: &mut [u8], offset: usize, data: &[u8]) -> usize {
        let span = self.write_span(staging.len(), offset, data.len());
        let n = span.len();
        staging[span].copy_from_slice(&data[..n]);
        n
    }

    fn write_span(&mut self, capacity: usize, offset: usize, len: usize) -> Range<usize> {
        if offset >= capacity {
            return capacity..capacity;
        }
        self.dirty = true;
        offset..offset + len.min(capacity - offset)
    }

    fn commit(&mut self, staging: &[u8], visible: &mut [u8]) {
        if self.dirty {
            visible.copy_from_slice(staging);
            self.commits += 1;
            self.dirty = false;
        }
    }
}

fn row_ranges(stride: usize, y: usize) -> Option<(Range<usize>, Range<usize>)> {
    if y >= HEIGHT || stride < ROW || stride % 4 != 0 {
        return None;
    }
    stride.checked_mul(HEIGHT)?;
    let src = y * stride;
    let dst = y * ROW;
    Some((src..src + ROW, dst..dst + ROW))
}

// Return the first tick on the anchor's phase strictly after now.
// At the u64 horizon there may be no representable future tick.
fn next_vsync_ns(anchor: u64, now: u64, period: u64) -> Option<u64> {
    if period == 0 {
        return None;
    }
    if anchor > now {
        return Some(anchor);
    }
    let elapsed = now - anchor;
    now.checked_add(period - elapsed % period)
}

const HWC2_ERROR_NONE: i32 = 0;
const HWC2_ERROR_NO_RESOURCES: i32 = 6;

#[derive(Clone, Copy)]
enum Fence {
    NoFence, // fd = -1
    Signaled,
    Timeout,
}

#[derive(Default)]
enum Display {
    #[default]
    Idle,
    Validated,
    Target(Fence),
}

impl Display {
    fn validate_display(&mut self) {
        *self = Self::Validated;
    }

    fn set_client_target(&mut self, fence: Fence) {
        if matches!(self, Self::Validated | Self::Target(_)) {
            *self = Self::Target(fence);
        }
    }

    fn present_display(
        &mut self,
        flip: &mut Flip,
        staging: &mut [u8],
        visible: &mut [u8],
        write: impl FnOnce(&mut Flip, &mut [u8]) -> Result<(), ()>,
    ) -> i32 {
        let target = std::mem::take(self);
        if !matches!(target, Self::Target(Fence::NoFence | Fence::Signaled))
            || write(flip, staging).is_err()
            || !flip.dirty
        {
            // Discard the pending presentation, even after earlier rows succeeded.
            flip.dirty = false;
            return HWC2_ERROR_NO_RESOURCES;
        }
        flip.commit(staging, visible);
        HWC2_ERROR_NONE
    }
}

#[cfg(kani)]
mod proofs;

#[cfg(all(test, not(kani)))]
mod tests;
