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

use crate::{mm::MemFlags, scheduler, sync::SpinLock, syscall_handlers::Context};

const PAGE_SIZE: usize = 4096;
const HEAP_MAX_SIZE: usize = 16 * 1024 * 1024; // 16 MiB

struct BrkState {
    base: usize,
    cur: usize,
    limit: usize,
}

static BRK_STATE: SpinLock<BrkState> = SpinLock::new(BrkState {
    base: 0,
    cur: 0,
    limit: 0,
});

fn ensure_heap_initialized(state: &mut BrkState) -> bool {
    if state.base != 0 {
        return true;
    }
    #[cfg(paging)]
    {
        let thread = scheduler::current_thread();
        let Some(proc) = thread.process() else {
            return false;
        };
        let aspace = proc.address_space();
        let Some(start) = aspace.find_free_range(HEAP_MAX_SIZE, PAGE_SIZE) else {
            return false;
        };
        let end = start + HEAP_MAX_SIZE;
        let flags = MemFlags::USER | MemFlags::READ | MemFlags::WRITE;
        if aspace.reserve_anonymous(start, end, flags).is_err() {
            return false;
        }
        state.base = start;
        state.cur = start;
        state.limit = end;
        true
    }
    #[cfg(not(paging))]
    {
        false
    }
}

#[inline]
pub fn do_brk(heap_end: usize) -> isize {
    let mut state = BRK_STATE.irqsave_lock();
    if !ensure_heap_initialized(&mut state) {
        return -12; // -ENOMEM
    }
    if heap_end == 0 {
        return state.cur as isize;
    }
    if heap_end < state.base || heap_end > state.limit {
        return state.cur as isize;
    }
    state.cur = heap_end;
    state.cur as isize
}

#[inline]
pub fn handle_context(ctx: &Context) -> usize {
    map_args!(ctx.args, 0, val, usize);
    do_brk(val) as usize
}
