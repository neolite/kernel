//! Shared by the kernel (growable slots) and the bounded host verifier.

#[derive(Clone, Copy)]
pub(super) struct Child {
    pid: i32,
    parent: i32,
    threads: usize,
    exited: Option<i32>,
}

impl Child {
    pub(super) fn new(parent: i32, pid: i32) -> Self {
        Self {
            pid,
            parent,
            threads: 1,
            exited: None,
        }
    }
}

pub(super) struct Wait4Table<S>(pub(super) S);

impl<S: AsMut<[Option<Child>]>> Wait4Table<S> {
    pub(super) fn insert(&mut self, child: Child) -> bool {
        for slot in self.0.as_mut() {
            if slot.is_none() {
                *slot = Some(child);
                return true;
            }
        }
        false
    }

    pub(super) fn add_thread(&mut self, pid: i32) {
        for child in self.0.as_mut().iter_mut().flatten() {
            if child.pid == pid && child.exited.is_none() {
                child.threads += 1;
                return;
            }
        }
    }

    pub(super) fn exit(&mut self, pid: i32, status: i32, group: bool) {
        for child in self.0.as_mut().iter_mut().flatten() {
            if child.pid == pid && child.exited.is_none() {
                child.threads -= 1;
                if group || child.threads == 0 {
                    child.exited = Some((status & 0xff) << 8);
                }
                return;
            }
        }
    }

    pub(super) fn exit_signal(&mut self, pid: i32, sig: i32) {
        for child in self.0.as_mut().iter_mut().flatten() {
            if child.pid == pid && child.exited.is_none() {
                child.threads = 0;
                child.exited = Some(sig & 0x7f);
                return;
            }
        }
    }

    // None requests a blocking retry. A zero result is reserved for WNOHANG.
    pub(super) fn wait(&mut self, parent: i32, pid: i32, nohang: bool) -> Option<(isize, i32)> {
        const LINUX_ECHILD: isize = -10;
        let mut result = Some((LINUX_ECHILD, 0));
        for slot in self.0.as_mut() {
            let Some(child) = slot else { continue };
            if child.parent != parent || !(pid == -1 || pid == 0 || pid == child.pid) {
                continue;
            }
            if let Some(status) = child.exited {
                let reaped = child.pid;
                *slot = None;
                return Some((reaped as isize, status));
            }
            result = nohang.then_some((0, 0));
        }
        result
    }
}
