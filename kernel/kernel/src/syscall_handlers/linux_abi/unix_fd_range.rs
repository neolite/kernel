// AF_UNIX descriptors share the numeric namespace with the VFS. Android sizes
// its fdsan table from the exclusive upper bound, not the socket count.
pub const UNIX_FD_BASE: i32 = 2048;
pub const NOFILE: i32 = UNIX_FD_BASE + 32768;

pub(crate) fn allocate(next: &mut i32, min: i32, used: impl Fn(i32) -> bool) -> Option<i32> {
    let low = min.max(UNIX_FD_BASE);
    if low >= NOFILE {
        return None;
    }
    let start = (*next).max(low);
    let fd = (start..NOFILE).chain(low..start).find(|&fd| !used(fd))?;
    *next = if fd + 1 == NOFILE { UNIX_FD_BASE } else { fd + 1 };
    Some(fd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_socket_fds_fit_android_13_fdsan() {
        // Bionic FdTableImpl<128>, one size_t header, 8 bytes per tag.
        let entries = |limit: i32| (((limit - 128) * 8 + 8 + 4095) & !4095) / 8 - 1;
        assert_eq!(128 + entries(4096), 4223);
        let mut next = UNIX_FD_BASE;
        for expected in UNIX_FD_BASE..UNIX_FD_BASE + 32768 {
            let fd = allocate(&mut next, 0, |_| false).unwrap();
            assert_eq!(fd, expected);
            assert!(fd < NOFILE && fd - 128 < entries(NOFILE));
        }
        assert_eq!(next, UNIX_FD_BASE);
    }

    #[test]
    fn wrap_respects_minimum_and_occupied_slots() {
        let mut next = NOFILE - 1;
        assert_eq!(allocate(&mut next, 5000, |fd| fd != 5001), Some(5001));
        assert_eq!(allocate(&mut next, 5002, |fd| fd != 5001), None);
        assert_eq!(allocate(&mut next, NOFILE, |_| false), None);
        assert_eq!(allocate(&mut next, 0, |_| true), None);
    }
}
