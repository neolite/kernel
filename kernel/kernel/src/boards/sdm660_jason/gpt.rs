//! Allocation-free eMMC probe policy shared verbatim with tools/abi_verify.
pub fn allowed(cmd: u8) -> bool {
    matches!(cmd, 0 | 1 | 2 | 3 | 7 | 13 | 16 | 17 | 18)
}

/// Write policy: CMD24 (single-block write) is ONLY allowed when `lba` falls strictly
/// inside the explicitly registered `cache` partition slice. All other partitions
/// (system, vendor/cust, userdata, boot, recovery, modem, persist, GPT) remain unwriteable.
pub fn allowed_write_lba(cmd: u8, lba: u32, cache: Option<PartitionSlice>) -> bool {
    if cmd != 24 {
        return false;
    }
    let Some(slice) = cache else {
        return false;
    };
    let Some(end) = u64::from(slice.start).checked_add(slice.blocks) else {
        return false;
    };
    let lba_u64 = u64::from(lba);
    lba_u64 >= u64::from(slice.start) && lba_u64 < end && end <= (1u64 << 32)
}

pub type Sector = [u8; 512];

fn word(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap())
}

fn long(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap())
}

pub struct Table {
    count: u32,
    start: u32,
    stride: u32,
    first: u64,
    last: u64,
}

impl Table {
    pub fn parse(h: &Sector) -> Option<Self> {
        if &h[..8] != b"EFI PART" || !(92..=512).contains(&word(h, 12)) || long(h, 24) != 1 {
            return None;
        }
        let first = long(h, 40);
        let last = long(h, 48);
        let start = u32::try_from(long(h, 72)).ok()?;
        let count = word(h, 80);
        let stride = word(h, 84);
        // Bound boot work and accept only entries fitting wholly in one sector.
        if start < 2
            || !(1..=256).contains(&count)
            || !matches!(stride, 128 | 256 | 512)
            || first > last
            || last >= long(h, 32)
            || long(h, 32) > u32::MAX as u64
        {
            return None;
        }
        let sectors = (count * stride + 511) / 512;
        if start as u64 + sectors as u64 > first {
            return None;
        }
        Some(Self {
            count,
            start,
            stride,
            first,
            last,
        })
    }

    pub fn count(&self) -> u32 {
        self.count
    }

    pub fn location(&self, index: u32) -> Option<(u32, usize)> {
        if index >= self.count {
            return None;
        }
        let byte = index * self.stride;
        Some((self.start + byte / 512, (byte % 512) as usize))
    }

    pub fn entry<'a>(&self, sector: &'a Sector, index: u32) -> Option<(u64, u64, &'a [u8])> {
        let (_, offset) = self.location(index)?;
        let e = &sector[offset..offset + self.stride as usize];
        if e[..16] == [0; 16] {
            return None;
        }
        let start = long(e, 32);
        let end = long(e, 40);
        if start < self.first || end > self.last || end < start {
            return None;
        }
        Some((start, end - start + 1, &e[56..128]))
    }
}

#[derive(Clone, Copy)]
pub struct PartitionSlice {
    pub start: u32,
    pub blocks: u64,
}

impl PartitionSlice {
    pub fn translate(&self, rel_block: u64, count: u64) -> Option<u32> {
        let end = rel_block.checked_add(count)?;
        if count == 0 || end > self.blocks {
            return None;
        }
        self.start.checked_add(u32::try_from(end - 1).ok()?)?;
        self.start.checked_add(u32::try_from(rel_block).ok()?)
    }

    pub const fn allow_write() -> bool {
        false
    }
}
