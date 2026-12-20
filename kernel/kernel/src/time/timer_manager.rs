// Copyright (c) 2026 vivo Mobile Communication Co., Ltd.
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

use crate::{
    scheduler, thread,
    thread::ThreadNode,
    time::{
        timer::{
            compare_timer, compute_next_deadline, Comparator, Node, Timer, TimerCallback, TimerMode,
        },
        Tick,
    },
    types::{IntrusiveBinaryHeap, IouIntrusiveBinaryHeapNodeMut},
};

fn execute_callback(tm: &mut Timer) {
    match &mut tm.callback {
        TimerCallback::Nothing => {}
        TimerCallback::Resched(maybe_owner, timeout) => {
            let Some(owner) = maybe_owner.take() else {
                return;
            };
            *timeout = scheduler::queue_ready_thread(thread::SUSPENDED, owner).is_ok();
        }
        TimerCallback::Do(f) => f(),
        TimerCallback::Posix(f, arg) => f(*arg),
        TimerCallback::UnsafePosix(f, arg) => unsafe { f(*arg) },
    }
}

fn handle_expiration(tm: &mut Timer) {
    if tm.expired() {
        return;
    }
    execute_callback(tm);
    match &mut tm.mode {
        TimerMode::Repeat(r) => {
            r.elapsed_times += 1;
            if let Some(total) = r.total_times
                && r.elapsed_times >= total
            {
                tm.expire();
            }
        }
        _ => tm.expire(),
    }
}

const MAX_TIMERS: usize = 1024;

#[derive(Debug)]
pub struct TimerManager {
    // Fixed-size, heap-free pointer table: 100% IRQ-safe (never touches global
    // allocator inside timer interrupts) and eliminates intrusive heap pointer bugs.
    entries: [*mut Timer; MAX_TIMERS],
    len: usize,
    popped: [*mut Timer; MAX_TIMERS],
    popped_len: usize,
    empty_heap: IntrusiveBinaryHeap<Timer, Node, Comparator>,
}

unsafe impl Send for TimerManager {}

pub type Iou<'a> = IouIntrusiveBinaryHeapNodeMut<'a, Timer, Node>;

impl TimerManager {
    pub const fn new() -> Self {
        Self {
            entries: [core::ptr::null_mut(); MAX_TIMERS],
            len: 0,
            popped: [core::ptr::null_mut(); MAX_TIMERS],
            popped_len: 0,
            empty_heap: IntrusiveBinaryHeap::<Timer, Node, _>::new(compare_timer),
        }
    }

    /// Read-only access to the underlying heap; used by the alignment hook to
    /// scan anchor candidates without mutating the queue.
    pub fn timers(&self) -> &IntrusiveBinaryHeap<Timer, Node, Comparator> {
        &self.empty_heap
    }

    #[inline]
    fn contains(&self, ptr: *mut Timer) -> bool {
        let mut i = 0;
        while i < self.len {
            if self.entries[i] == ptr {
                return true;
            }
            i += 1;
        }
        false
    }

    pub fn add<'a>(&mut self, tm: &'a mut Timer) -> Option<Iou<'a>> {
        let ptr = tm as *mut Timer;
        if !self.contains(ptr) {
            if self.len >= MAX_TIMERS {
                return None;
            }
            self.entries[self.len] = ptr;
            self.len += 1;
        }
        Some(unsafe { Iou::from_mut(tm) })
    }

    pub fn remove<'a>(&mut self, iou: Iou<'_>) -> Option<Iou<'a>> {
        if let Some(tm) = IntrusiveBinaryHeap::<Timer, Node, Comparator>::iou_owner(&iou) {
            let ptr = tm as *const Timer as *mut Timer;
            let mut i = 0;
            while i < self.len {
                if self.entries[i] == ptr {
                    self.len -= 1;
                    self.entries[i] = self.entries[self.len];
                    self.entries[self.len] = core::ptr::null_mut();
                } else {
                    i += 1;
                }
            }
            let mut j = 0;
            while j < self.popped_len {
                if self.popped[j] == ptr {
                    self.popped_len -= 1;
                    self.popped[j] = self.popped[self.popped_len];
                    self.popped[self.popped_len] = core::ptr::null_mut();
                } else {
                    j += 1;
                }
            }
        }
        core::mem::forget(iou);
        Some(Iou::new())
    }

    pub fn is_active(&self, iou: &Iou<'_>) -> bool {
        let Some(tm) = IntrusiveBinaryHeap::<Timer, Node, Comparator>::iou_owner(iou) else {
            return false;
        };
        let ptr = tm as *const Timer as *mut Timer;
        self.contains(ptr)
    }

    pub fn post_expire(&mut self) {
        let count = self.popped_len;
        let mut local = [core::ptr::null_mut(); MAX_TIMERS];
        let mut i = 0;
        while i < count {
            local[i] = self.popped[i];
            self.popped[i] = core::ptr::null_mut();
            i += 1;
        }
        self.popped_len = 0;
        let mut k = 0;
        while k < count {
            let ptr = local[k];
            let tm = unsafe { &mut *ptr };
            handle_expiration(tm);
            if !tm.expired() && !self.contains(ptr) && self.len < MAX_TIMERS {
                self.entries[self.len] = ptr;
                self.len += 1;
            }
            k += 1;
        }
    }

    pub fn expire(&mut self, deadline: Tick) -> usize {
        let mut expired = 0;
        let mut i = 0;
        while i < self.len {
            let ptr = self.entries[i];
            let next_deadline = compute_next_deadline(unsafe { &*ptr });
            if next_deadline <= deadline {
                self.len -= 1;
                self.entries[i] = self.entries[self.len];
                self.entries[self.len] = core::ptr::null_mut();
                if self.popped_len < MAX_TIMERS {
                    self.popped[self.popped_len] = ptr;
                    self.popped_len += 1;
                }
                expired += 1;
            } else {
                i += 1;
            }
        }
        expired
    }

    pub fn next_deadline(&mut self) -> Option<Tick> {
        let mut best: Option<Tick> = None;
        let mut i = 0;
        while i < self.len {
            let d = compute_next_deadline(unsafe { &*self.entries[i] });
            best = Some(match best {
                Some(b) if b < d => b,
                _ => d,
            });
            i += 1;
        }
        best
    }

    pub fn size(&self) -> usize {
        self.len
    }
}
