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

#[derive(Debug)]
pub struct TimerManager {
    // Simple pointer list replaces the intrusive binary heap to eliminate SMP
    // raw-pointer corruption in `MinHeap::swap_nodes` under heavy multi-core churn.
    entries: alloc::vec::Vec<*mut Timer>,
    popped: alloc::vec::Vec<*mut Timer>,
    empty_heap: IntrusiveBinaryHeap<Timer, Node, Comparator>,
}

unsafe impl Send for TimerManager {}

pub type Iou<'a> = IouIntrusiveBinaryHeapNodeMut<'a, Timer, Node>;

impl TimerManager {
    pub const fn new() -> Self {
        Self {
            entries: alloc::vec::Vec::new(),
            popped: alloc::vec::Vec::new(),
            empty_heap: IntrusiveBinaryHeap::<Timer, Node, _>::new(compare_timer),
        }
    }

    /// Read-only access to the underlying heap; used by the alignment hook to
    /// scan anchor candidates without mutating the queue.
    pub fn timers(&self) -> &IntrusiveBinaryHeap<Timer, Node, Comparator> {
        &self.empty_heap
    }

    pub fn add<'a>(&mut self, tm: &'a mut Timer) -> Option<Iou<'a>> {
        let ptr = tm as *mut Timer;
        if !self.entries.contains(&ptr) {
            self.entries.push(ptr);
        }
        Some(unsafe { Iou::from_mut(tm) })
    }

    pub fn remove<'a>(&mut self, iou: Iou<'_>) -> Option<Iou<'a>> {
        if let Some(tm) = IntrusiveBinaryHeap::<Timer, Node, Comparator>::iou_owner(&iou) {
            let ptr = tm as *const Timer as *mut Timer;
            self.entries.retain(|&p| p != ptr);
            self.popped.retain(|&p| p != ptr);
        }
        core::mem::forget(iou);
        Some(Iou::new())
    }

    pub fn is_active(&self, iou: &Iou<'_>) -> bool {
        let Some(tm) = IntrusiveBinaryHeap::<Timer, Node, Comparator>::iou_owner(iou) else {
            return false;
        };
        let ptr = tm as *const Timer as *mut Timer;
        self.entries.contains(&ptr)
    }

    pub fn post_expire(&mut self) {
        let mut drained = alloc::vec::Vec::new();
        core::mem::swap(&mut self.popped, &mut drained);
        for ptr in drained {
            let tm = unsafe { &mut *ptr };
            handle_expiration(tm);
            if !tm.expired() && !self.entries.contains(&ptr) {
                self.entries.push(ptr);
            }
        }
    }

    pub fn expire(&mut self, deadline: Tick) -> usize {
        let mut expired = 0;
        let mut i = 0;
        while i < self.entries.len() {
            let ptr = self.entries[i];
            let next_deadline = compute_next_deadline(unsafe { &*ptr });
            if next_deadline <= deadline {
                self.entries.swap_remove(i);
                self.popped.push(ptr);
                expired += 1;
            } else {
                i += 1;
            }
        }
        expired
    }

    pub fn next_deadline(&mut self) -> Option<Tick> {
        self.entries
            .iter()
            .map(|&ptr| compute_next_deadline(unsafe { &*ptr }))
            .min()
    }

    pub fn size(&self) -> usize {
        self.entries.len()
    }
}
