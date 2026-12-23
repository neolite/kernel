// Copyright (c) 2025 vivo Mobile Communication Co., Ltd.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//       http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! vfs_fd.rs

use crate::{
    error::{code, Error},
    vfs::{
        file::{FileOps, OpenFlags},
        path,
    },
};
use alloc::{sync::Arc, vec, vec::Vec};
use core::ffi::c_int;
use log::warn;

#[cfg(not(enable_process))]
pub(super) static SHARED_FDS: spin::Once<crate::sync::SpinLock<FdManager>> = spin::Once::new();

/// Standard file descriptors
pub const STDIN_FILENO: c_int = 0;
pub const STDOUT_FILENO: c_int = 1;
pub const STDERR_FILENO: c_int = 2;
/// First available file descriptor
pub const FIRST_FD: usize = 3;

/// File descriptor manager
#[derive(Clone)]
pub struct FdManager {
    /// File descriptor table
    fds: Vec<Option<Arc<dyn FileOps>>>,
    /// Next available file descriptor
    next_fd: usize,
}

impl FdManager {
    /// Create new file descriptor manager
    pub fn new() -> Self {
        Self {
            fds: vec![None; FIRST_FD + 1],
            next_fd: FIRST_FD,
        }
    }

    pub fn init_stdio(&mut self) -> Result<(), Error> {
        let stdin = path::open_path("/dev/console", libc::O_RDONLY, 0o666)?;
        let stdout = path::open_path("/dev/console", libc::O_WRONLY, 0o666)?;
        let stderr = path::open_path("/dev/console", libc::O_WRONLY, 0o666)?;

        self.fds[STDIN_FILENO as usize] = Some(Arc::new(stdin));
        self.fds[STDOUT_FILENO as usize] = Some(Arc::new(stdout));
        self.fds[STDERR_FILENO as usize] = Some(Arc::new(stderr));

        Ok(())
    }

    fn slot_used(&self, fd: usize) -> bool {
        #[cfg(syscall_mode = "linux_abi")]
        if crate::syscall_handlers::linux_abi::sys_unix_sock::is_unix_fd(fd as i32) {
            return true;
        }
        self.is_valid_fd(fd as c_int)
    }

    /// Allocate new file descriptor
    pub fn alloc_fd(&mut self, file: Arc<dyn FileOps>) -> c_int {
        while self.slot_used(self.next_fd) {
            self.next_fd += 1;
            if self.next_fd == self.fds.len() {
                self.fds.push(None);
            }
        }
        let fd = self.next_fd;
        self.fds[fd] = Some(file);
        self.update_next_fd(fd);
        fd as c_int
    }

    /// Duplicate file descriptor
    pub fn dup_fd(&mut self, fd: c_int, minfd: c_int, close_on_exec: bool) -> Result<c_int, Error> {
        let Some(file) = self.get_file_ops(fd) else {
            return Err(code::EBADF);
        };

        let mut new_fd = minfd as usize;
        if new_fd < FIRST_FD {
            new_fd = FIRST_FD;
        }
        // find minfd
        let len = self.fds.len();
        while self.slot_used(new_fd) {
            new_fd += 1;
        }
        if new_fd >= len {
            // add capacity by std Vec, so we just +1
            self.fds.resize(new_fd + 1, None);
        }

        // do dup
        let file2 = file.dup(close_on_exec)?;
        self.fds[new_fd] = Some(file2);
        self.update_next_fd(new_fd);
        Ok(new_fd as c_int)
    }

    #[cfg(syscall_mode = "linux_abi")]
    pub fn dup3(
        &mut self,
        oldfd: c_int,
        newfd: c_int,
        cloexec: bool,
    ) -> Result<Option<Arc<dyn FileOps>>, Error> {
        use crate::syscall_handlers::linux_abi::sys_unix_sock;
        let slot = newfd as usize;
        // Prepare the duplicate before disturbing either kind of destination.
        let replacement = if sys_unix_sock::is_unix_fd(oldfd) {
            let result = sys_unix_sock::unix_dup3(oldfd, newfd, cloexec);
            if result < 0 {
                return Err(Error::from_errno(result as i32));
            }
            None
        } else {
            let file = self.get_file_ops(oldfd).ok_or(code::EBADF)?.dup(cloexec)?;
            if !cloexec && file.flags().contains(OpenFlags::O_CLOEXEC) {
                file.set_flags(file.flags() & !OpenFlags::O_CLOEXEC);
            }
            sys_unix_sock::unix_close(newfd);
            Some(file)
        };
        if slot >= self.fds.len() {
            self.fds.resize(slot + 1, None);
        }
        let previous = core::mem::replace(&mut self.fds[slot], replacement);
        if slot == self.next_fd {
            self.update_next_fd(slot);
        }
        Ok(previous)
    }

    /// Free file descriptor
    pub fn free_fd(&mut self, fd: c_int) -> Result<(), Error> {
        // close stdio is allowed
        if fd as usize >= self.fds.len() {
            warn!("[fd] free_fd: Invalid fd: {}", fd);
            return Err(code::EBADF);
        }

        if self.fds[fd as usize].is_none() {
            warn!("[fd] free_fd: Fd {} not in use", fd);
            return Err(code::EBADF);
        }

        self.fds[fd as usize] = None;
        if (fd as usize) >= FIRST_FD && (fd as usize) < self.next_fd {
            self.next_fd = fd as usize;
        }
        Ok(())
    }

    /// Get file operation
    pub fn get_file_ops(&self, fd: c_int) -> Option<Arc<dyn FileOps>> {
        if fd < 0 || fd as usize >= self.fds.len() {
            log::debug!("[fd] get_file_ops: Invalid fd: {}", fd);
            return None;
        }

        match self.fds[fd as usize].as_ref() {
            Some(file) => Some(file.clone()),
            None => {
                warn!("[fd] get_file_ops: Fd {} not found", fd);
                None
            }
        }
    }

    /// Check if file descriptor is valid
    pub fn is_valid_fd(&self, fd: c_int) -> bool {
        fd >= 0 && (fd as usize) < self.fds.len() && self.fds[fd as usize].is_some()
    }

    /// Get current number of allocated file descriptors
    pub fn count(&self) -> usize {
        self.fds.iter().filter(|fd| fd.is_some()).count()
    }

    /// Close every file descriptor marked `FD_CLOEXEC` (`O_CLOEXEC`).
    pub fn close_cloexec_fds(&mut self) {
        #[cfg(syscall_mode = "linux_abi")]
        crate::syscall_handlers::linux_abi::sys_unix_sock::unix_close_cloexec();
        for slot in self.fds.iter_mut() {
            if let Some(ops) = slot.as_ref()
                && ops
                    .flags()
                    .contains(OpenFlags::O_CLOEXEC)
                    .then(|| ops.close())
                    .is_some()
            {
                *slot = None;
            }
        }
        // `next_fd` may now point past freed slots; recompute to the lowest
        // free slot so subsequent `alloc_fd` reuses them.
        self.next_fd = self
            .fds
            .iter()
            .enumerate()
            .skip(FIRST_FD)
            .find(|(_, s)| s.is_none())
            .map(|(i, _)| i)
            .unwrap_or(self.fds.len());
        if self.next_fd >= self.fds.len() {
            self.fds.resize(self.next_fd + 1, None);
        }
    }

    fn update_next_fd(&mut self, new_fd: usize) {
        let fds_len = self.fds.len();
        // First try: find free fd from new_fd+1 to end
        let next_fd = (new_fd + 1..fds_len)
            .find(|&fd| self.fds[fd].is_none())
            .unwrap_or_else(|| {
                // Second try: find free fd from start to new_fd
                (FIRST_FD..new_fd)
                    .find(|&fd| self.fds[fd].is_none())
                    .unwrap_or(fds_len) // If still not found, use fds_len
            });

        // Extend array if needed
        if next_fd >= fds_len {
            self.fds.resize(next_fd + 1, None);
        }

        self.next_fd = next_fd;
    }
}
