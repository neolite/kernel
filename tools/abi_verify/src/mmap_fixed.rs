//! Model and formal verification of `AddressSpace::replace_shared_pages`
//! (`MAP_SHARED | MAP_FIXED` for ART JIT dual RW+RX memfd code caches).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmaEntry {
    pub start: usize, // in pages
    pub end: usize,   // in pages, exclusive
    pub flags: u8,    // bit 0 = R, bit 1 = W, bit 2 = X
    pub shared: bool,
    pub backing_off: usize,
}

pub const PROT_R: u8 = 1;
pub const PROT_W: u8 = 2;
pub const PROT_X: u8 = 4;

/// Fixed-capacity sorted, disjoint VMA table (models `BTreeMap<usize, Vma>`).
#[derive(Clone, Copy, Debug)]
pub struct VmaTable<const N: usize> {
    pub slots: [Option<VmaEntry>; N],
    pub len: usize,
}

impl<const N: usize> VmaTable<N> {
    pub const fn new() -> Self {
        Self {
            slots: [None; N],
            len: 0,
        }
    }

    pub fn as_slice(&self) -> &[Option<VmaEntry>] {
        &self.slots[..self.len]
    }

    pub fn is_disjoint_and_sorted(&self) -> bool {
        let mut prev_end = 0usize;
        for i in 0..self.len {
            let Some(v) = self.slots[i] else {
                return false;
            };
            if v.start >= v.end || (i > 0 && v.start < prev_end) {
                return false;
            }
            prev_end = v.end;
        }
        true
    }

    pub fn lookup(&self, page: usize) -> Option<(VmaEntry, usize)> {
        for i in 0..self.len {
            if let Some(v) = self.slots[i] {
                if page >= v.start && page < v.end {
                    return Some((v, v.backing_off + (page - v.start)));
                }
            }
        }
        None
    }

    fn push_sorted(&mut self, entry: VmaEntry) -> bool {
        if self.len >= N || entry.start >= entry.end {
            return false;
        }
        let mut pos = self.len;
        while pos > 0 {
            if let Some(prev) = self.slots[pos - 1] {
                if prev.start > entry.start {
                    self.slots[pos] = self.slots[pos - 1];
                    pos -= 1;
                    continue;
                }
            }
            break;
        }
        self.slots[pos] = Some(entry);
        self.len += 1;
        true
    }

    /// Models `AddressSpace::replace_shared_pages(start, len, flags, backing_off)`.
    /// Returns `(ok, freed_shared_frames)` where `freed_shared_frames` MUST always be 0.
    pub fn replace_shared(
        &mut self,
        start: usize,
        len: usize,
        flags: u8,
        backing_off: usize,
    ) -> (bool, usize) {
        let Some(end) = start.checked_add(len) else {
            return (false, 0);
        };
        if len == 0 {
            return (false, 0);
        }
        let mut next = Self::new();
        let freed_shared = 0usize;

        for i in 0..self.len {
            let Some(old) = self.slots[i] else {
                return (false, 0);
            };
            if old.end <= start || old.start >= end {
                if !next.push_sorted(old) {
                    return (false, 0);
                }
            } else {
                // Prefix [old.start, start)
                if old.start < start {
                    let pre = VmaEntry {
                        start: old.start,
                        end: start,
                        flags: old.flags,
                        shared: old.shared,
                        backing_off: old.backing_off,
                    };
                    if !next.push_sorted(pre) {
                        return (false, 0);
                    }
                }
                // Suffix [end, old.end)
                if end < old.end {
                    let suf = VmaEntry {
                        start: end,
                        end: old.end,
                        flags: old.flags,
                        shared: old.shared,
                        backing_off: old.backing_off + (end - old.start),
                    };
                    if !next.push_sorted(suf) {
                        return (false, 0);
                    }
                }
            }
        }

        let inserted = VmaEntry {
            start,
            end,
            flags,
            shared: true,
            backing_off,
        };
        if !next.push_sorted(inserted) {
            return (false, 0);
        }
        *self = next;
        (true, freed_shared)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn art_jit_dual_rw_rx_split_tail() {
        // ART maps: RW code at [10..14) off=4, R data+code at [2..10) off=0,
        // then MAP_SHARED|MAP_FIXED RX at [6..10) off=4.
        let mut tbl: VmaTable<8> = VmaTable::new();
        assert!(tbl.replace_shared(10, 4, PROT_R | PROT_W, 4).0);
        assert!(tbl.replace_shared(2, 8, PROT_R, 0).0);
        let (ok, freed) = tbl.replace_shared(6, 4, PROT_R | PROT_X, 4);
        assert!(ok);
        assert_eq!(freed, 0);
        assert!(tbl.is_disjoint_and_sorted());

        // Data prefix [2..6) remains R with backing_off 0..4
        for p in 2..6 {
            let (v, bo) = tbl.lookup(p).unwrap();
            assert_eq!(v.flags, PROT_R);
            assert_eq!(bo, p - 2);
        }
        // Code RX [6..10) aliases exact same backing pages 4..8 as RW [10..14)
        for i in 0..4 {
            let (rx_v, rx_bo) = tbl.lookup(6 + i).unwrap();
            let (rw_v, rw_bo) = tbl.lookup(10 + i).unwrap();
            assert_eq!(rx_v.flags, PROT_R | PROT_X);
            assert_eq!(rw_v.flags, PROT_R | PROT_W);
            assert_eq!(rx_bo, rw_bo);
            // W^X holds on every JIT mapping
            assert_eq!(rx_v.flags & (PROT_W | PROT_X), PROT_X);
            assert_eq!(rw_v.flags & (PROT_W | PROT_X), PROT_W);
        }
    }

    #[test]
    fn interior_split_preserves_prefix_and_suffix_offsets() {
        let mut tbl: VmaTable<8> = VmaTable::new();
        assert!(tbl.replace_shared(1, 10, PROT_R, 100).0);
        let (ok, freed) = tbl.replace_shared(4, 3, PROT_R | PROT_X, 200);
        assert!(ok);
        assert_eq!(freed, 0);
        assert!(tbl.is_disjoint_and_sorted());
        assert_eq!(tbl.len, 3);
        assert_eq!(tbl.lookup(1).unwrap().1, 100);
        assert_eq!(tbl.lookup(3).unwrap().1, 102);
        assert_eq!(tbl.lookup(4).unwrap().1, 200);
        assert_eq!(tbl.lookup(6).unwrap().1, 202);
        assert_eq!(tbl.lookup(7).unwrap().1, 106);
        assert_eq!(tbl.lookup(10).unwrap().1, 109);
    }

    #[test]
    fn capacity_overflow_rolls_back_atomically() {
        let mut tbl: VmaTable<2> = VmaTable::new();
        assert!(tbl.replace_shared(1, 10, PROT_R, 0).0);
        let before = tbl;
        // Interior split needs 3 slots > capacity 2 -> must fail without mutating tbl
        let (ok, _) = tbl.replace_shared(4, 2, PROT_R | PROT_X, 0);
        assert!(!ok);
        assert_eq!(tbl.len, before.len);
        assert_eq!(tbl.slots[0], before.slots[0]);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(8)]
    fn replace_shared_preserves_disjointness_coverage_and_outside() {
        let old_start: usize = kani::any();
        let old_len: usize = kani::any();
        let new_start: usize = kani::any();
        let new_len: usize = kani::any();
        let old_off: usize = kani::any();
        let new_off: usize = kani::any();
        kani::assume(old_start <= 8 && old_len >= 1 && old_len <= 8);
        kani::assume(new_start <= 8 && new_len >= 1 && new_len <= 8);
        kani::assume(old_off <= 16 && new_off <= 16);

        let mut tbl: VmaTable<6> = VmaTable::new();
        assert!(tbl.replace_shared(old_start, old_len, PROT_R, old_off).0);
        let before = tbl;

        let (ok, freed) = tbl.replace_shared(new_start, new_len, PROT_R | PROT_X, new_off);
        assert!(ok);
        assert_eq!(freed, 0);
        assert!(tbl.is_disjoint_and_sorted());

        let probe: usize = kani::any();
        kani::assume(probe < 16);
        if probe >= new_start && probe < new_start + new_len {
            let (v, bo) = tbl.lookup(probe).unwrap();
            assert_eq!(v.flags, PROT_R | PROT_X);
            assert!(v.shared);
            assert_eq!(bo, new_off + (probe - new_start));
        } else {
            assert_eq!(
                tbl.lookup(probe).map(|(v, bo)| (v.flags, v.shared, bo)),
                before.lookup(probe).map(|(v, bo)| (v.flags, v.shared, bo)),
            );
        }
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn art_jit_dual_alias_wxorx_and_same_backing_frame() {
        let data_pages: usize = kani::any();
        let code_pages: usize = kani::any();
        kani::assume(data_pages >= 1 && data_pages <= 4);
        kani::assume(code_pages >= 1 && code_pages <= 4);

        let mut tbl: VmaTable<6> = VmaTable::new();
        let rw_base = 16usize;
        let rx_container = 2usize;
        assert!(tbl.replace_shared(rw_base, code_pages, PROT_R | PROT_W, data_pages).0);
        assert!(tbl.replace_shared(rx_container, data_pages + code_pages, PROT_R, 0).0);
        let (ok, freed) = tbl.replace_shared(
            rx_container + data_pages,
            code_pages,
            PROT_R | PROT_X,
            data_pages,
        );
        assert!(ok);
        assert_eq!(freed, 0);
        assert!(tbl.is_disjoint_and_sorted());

        let idx: usize = kani::any();
        kani::assume(idx < code_pages);
        let (rx_v, rx_bo) = tbl.lookup(rx_container + data_pages + idx).unwrap();
        let (rw_v, rw_bo) = tbl.lookup(rw_base + idx).unwrap();
        assert_eq!(rx_bo, rw_bo);
        assert!((rx_v.flags & PROT_W) == 0 && (rx_v.flags & PROT_X) != 0);
        assert!((rw_v.flags & PROT_X) == 0 && (rw_v.flags & PROT_W) != 0);
    }
}
