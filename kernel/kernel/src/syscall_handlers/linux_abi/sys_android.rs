// Phase 2 Android / Bionic Linux ABI syscalls.

use crate::{scheduler, syscall_handlers::Context, time};
use core::ffi::{c_char, CStr};
use core::sync::atomic::{AtomicU32, Ordering};

const LINUX_ENOENT: isize = -2;
const LINUX_EAGAIN: isize = -11;
const LINUX_ENOMEM: isize = -12;
const LINUX_EFAULT: isize = -14;
const LINUX_EINVAL: isize = -22;
const LINUX_ENOSYS: isize = -38;

#[repr(C)]
struct LinuxTimespec {
    tv_sec: i64,
    tv_nsec: i64,
}

const REALTIME_EPOCH_SECS: i64 = 1_767_225_600;

pub mod sys_futex {
    use super::*;
    use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
    use core::sync::atomic::{AtomicBool, AtomicUsize};
    use crate::sync::SpinLock;
    use crate::thread::{self, Thread, ThreadNode};

    const FUTEX_PRIVATE_FLAG: i32 = 128;
    const FUTEX_CLOCK_REALTIME: i32 = 256;
    const FUTEX_CMD_MASK: i32 = !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
    const FUTEX_BITSET_MATCH_ANY: u32 = 0xffff_ffff;

    struct FutexWaiter {
        thread: ThreadNode,
        bitset: u32,
        key_tag: AtomicUsize,
        key_addr: AtomicUsize,
        woken: AtomicBool,
    }

    // Dedicated futex wait table completely isolated from kernel SYNC_ENTRIES / SW_TIMER_WORKER.
    static FUTEX_TABLE: SpinLock<BTreeMap<(usize, usize), Vec<Arc<FutexWaiter>>>> =
        SpinLock::new(BTreeMap::new());
    static LAST_FUTEX_DUMP_TICKS: AtomicUsize = AtomicUsize::new(0);
    static LAST_SYSCALL_NR: [AtomicUsize; 512] = [const { AtomicUsize::new(0) }; 512];
    static LAST_SYSCALL_ARG0: [AtomicUsize; 512] = [const { AtomicUsize::new(0) }; 512];
    static LAST_SYSCALL_IN: [AtomicBool; 512] = [const { AtomicBool::new(false) }; 512];
    static LAST_SYSCALL_TH: [AtomicUsize; 512] = [const { AtomicUsize::new(0) }; 512];

    pub fn record_syscall_enter(nr: usize, arg0: usize) {
        let tid = super::super::sys_basic::current_linux_tid();
        if tid < 512 {
            let th_id = Thread::id(&*scheduler::current_thread_ref());
            LAST_SYSCALL_TH[tid].store(th_id, Ordering::Relaxed);
            LAST_SYSCALL_NR[tid].store(nr, Ordering::Relaxed);
            LAST_SYSCALL_ARG0[tid].store(arg0, Ordering::Relaxed);
            LAST_SYSCALL_IN[tid].store(true, Ordering::Release);
        }
    }

    pub fn record_syscall_exit() {
        let tid = super::super::sys_basic::current_linux_tid();
        if tid < 512 {
            LAST_SYSCALL_IN[tid].store(false, Ordering::Release);
        }
    }

    pub fn active_syscalls(out: &mut [(usize, usize, usize)]) -> usize {
        let mut count = 0usize;
        for tid in 1..512 {
            if count >= out.len() {
                break;
            }
            if LAST_SYSCALL_IN[tid].load(Ordering::Acquire) {
                out[count] = (
                    tid,
                    LAST_SYSCALL_NR[tid].load(Ordering::Relaxed),
                    LAST_SYSCALL_ARG0[tid].load(Ordering::Relaxed),
                );
                count += 1;
            }
        }
        count
    }

    fn maybe_dump_pid22_futex_waiters(key_tag: usize) {
        if key_tag != 22 {
            return;
        }
        let now = time::Tick::now().0;
        let tps = blueos_kconfig::CONFIG_TICKS_PER_SECOND as usize;
        if now < tps * 235 {
            return;
        }
        let prev = LAST_FUTEX_DUMP_TICKS.load(Ordering::Relaxed);
        if now.saturating_sub(prev) < tps * 20 {
            return;
        }
        if LAST_FUTEX_DUMP_TICKS
            .compare_exchange(prev, now, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let (snapshot, all_pid22): (Vec<(usize, Vec<usize>)>, Vec<(usize, Vec<usize>)>) = {
            let tbl = FUTEX_TABLE.irqsave_lock();
            let all: Vec<(usize, Vec<usize>)> = tbl
                .iter()
                .filter(|((tag, _), ws)| *tag == 22 && !ws.is_empty())
                .map(|((_, addr), ws)| (*addr, ws.iter().map(|w| Thread::id(&w.thread)).collect()))
                .collect();
            let hot: Vec<(usize, Vec<usize>)> = all
                .iter()
                .filter(|(_, ws)| ws.len() >= 4)
                .cloned()
                .collect();
            (hot, all)
        };
        if snapshot.is_empty() {
            return;
        }
        log::warn!(
            "futex_dump(pid=22, T={}s): {} hot / {} total keys",
            now / tps,
            snapshot.len(),
            all_pid22.len()
        );
        for &(addr, ref tids) in snapshot.iter().take(24) {
            let cur = unsafe { (*(addr as *const AtomicU32)).load(Ordering::Relaxed) };
            let next4 = if (addr & 0xfff) <= 0xff8 {
                unsafe { (*((addr + 4) as *const AtomicU32)).load(Ordering::Relaxed) }
            } else {
                0
            };
            let next8 = if (addr & 0xfff) <= 0xff4 {
                unsafe { (*((addr + 8) as *const AtomicU32)).load(Ordering::Relaxed) }
            } else {
                0
            };
            log::warn!(
                "  uaddr={:#x} cur={} next4={} next8={} waiters({})={:x?}",
                addr,
                cur,
                next4,
                next8,
                tids.len(),
                tids
            );
            let mut cur_owner = next4 as usize;
            let mut cur_val = cur;
            for hop in 0..5 {
                if (cur_val & 1) != 1 || cur_owner == 0 || cur_owner >= 512 {
                    break;
                }
                let th = LAST_SYSCALL_TH[cur_owner].load(Ordering::Relaxed);
                let in_sc = LAST_SYSCALL_IN[cur_owner].load(Ordering::Acquire);
                let nr = LAST_SYSCALL_NR[cur_owner].load(Ordering::Relaxed);
                let arg0 = LAST_SYSCALL_ARG0[cur_owner].load(Ordering::Relaxed);
                let live_key = all_pid22
                    .iter()
                    .find(|(_, ws)| ws.contains(&th))
                    .map(|(a, ws)| (*a, ws.len()));
                log::warn!(
                    "    [hop {}] OWNER tid={} th={:#x} in_sc={} nr={} arg0={:#x} live_futex={:x?}",
                    hop,
                    cur_owner,
                    th,
                    in_sc,
                    nr,
                    arg0,
                    live_key
                );
                if let Some((next_addr, _)) = live_key {
                    let nv = unsafe { (*(next_addr as *const AtomicU32)).load(Ordering::Relaxed) };
                    let n4 = if (next_addr & 0xfff) <= 0xff8 {
                        unsafe { (*((next_addr + 4) as *const AtomicU32)).load(Ordering::Relaxed) }
                    } else {
                        0
                    };
                    log::warn!(
                        "      -> waiting on {:#x}: cur={} next4={}",
                        next_addr,
                        nv,
                        n4
                    );
                    if n4 as usize == cur_owner {
                        break;
                    }
                    cur_val = nv;
                    cur_owner = n4 as usize;
                } else {
                    break;
                }
            }
        }
    }

    fn wake_futex_waiter(w: Arc<FutexWaiter>) -> bool {
        w.woken.store(true, Ordering::Release);
        match scheduler::queue_ready_thread(thread::SUSPENDED, w.thread.clone()) {
            Ok(()) => true,
            Err(state) => {
                let k = (
                    w.key_tag.load(Ordering::Relaxed),
                    w.key_addr.load(Ordering::Relaxed),
                );
                log::error!(
                    "FUTEX_WAKE_FAILED key=({},{:#x}) th={:#x} state={:#x}",
                    k.0,
                    k.1,
                    Thread::id(&w.thread),
                    state
                );
                if state == thread::SUSPENDED {
                    w.woken.store(false, Ordering::Release);
                    FUTEX_TABLE.irqsave_lock().entry(k).or_default().push(w);
                }
                false
            }
        }
    }

    pub fn wake_clear_tid(pid_tag: usize, addr: usize) {
        let _ = futex_wake_key((pid_tag, addr), 1, FUTEX_BITSET_MATCH_ANY);
        if pid_tag != 0 {
            let _ = futex_wake_key((0, addr), 1, FUTEX_BITSET_MATCH_ANY);
        }
        #[cfg(all(paging, enable_process))]
        {
            let raw_va = addr & 0x00ff_ffff_ffff_ffff;
            if let Some(pa) = crate::process::current_process()
                .and_then(|p| p.address_space().translate(raw_va))
            {
                let _ = futex_wake_key((0, pa.into_raw()), 1, FUTEX_BITSET_MATCH_ANY);
            }
        }
    }

    fn futex_wake_key(key: (usize, usize), max_wake: usize, bitset: u32) -> usize {
        if max_wake == 0 {
            return 0;
        }
        let mut woken = 0usize;
        while woken < max_wake {
            let next_waiter = {
                let mut tbl = FUTEX_TABLE.irqsave_lock();
                if let Some(waiters) = tbl.get_mut(&key) {
                    let pos = waiters.iter().position(|w| (w.bitset & bitset) != 0);
                    let w = pos.map(|i| waiters.remove(i));
                    if waiters.is_empty() {
                        tbl.remove(&key);
                    }
                    w
                } else {
                    None
                }
            };
            let Some(w) = next_waiter else {
                break;
            };
            if wake_futex_waiter(w) {
                woken += 1;
            }
        }
        woken
    }

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            uaddr,
            *const AtomicU32,
            op,
            i32,
            val,
            u32,
            timeout,
            *const LinuxTimespec
        );
        if uaddr.is_null() {
            return LINUX_EFAULT as usize;
        }
        if ((uaddr as usize) & 3) != 0 {
            return LINUX_EINVAL as usize;
        }
        let cmd = op & FUTEX_CMD_MASK;
        let is_private = (op & FUTEX_PRIVATE_FLAG) != 0;
        let is_realtime = (op & FUTEX_CLOCK_REALTIME) != 0;
        let key_tag = if is_private {
            #[cfg(enable_process)]
            {
                crate::process::current_process().map_or(0, |p| p.pid().0 as usize)
            }
            #[cfg(not(enable_process))]
            {
                0
            }
        } else {
            0
        };
        let translate_futex_addr = |addr: usize| -> usize {
            if is_private {
                addr
            } else {
                #[cfg(all(paging, enable_process))]
                {
                    let raw_va = addr & 0x00ff_ffff_ffff_ffff;
                    crate::process::current_process()
                        .and_then(|p| p.address_space().translate(raw_va))
                        .map_or(addr, |pa| pa.into_raw())
                }
                #[cfg(not(all(paging, enable_process)))]
                {
                    addr
                }
            }
        };
        let key_addr = translate_futex_addr(uaddr as usize);
        let key = (key_tag, key_addr);
        maybe_dump_pid22_futex_waiters(key_tag);
        match cmd {
            // FUTEX_WAIT (0) / FUTEX_WAIT_BITSET (9)
            0 | 9 => {
                let bitset = if cmd == 9 {
                    let mask = ctx.args[5] as u32;
                    if mask == 0 {
                        return LINUX_EINVAL as usize;
                    }
                    mask
                } else {
                    FUTEX_BITSET_MATCH_ANY
                };

                let mut expired_before_wait = false;
                let tick = if !timeout.is_null() {
                    let ts = unsafe { core::ptr::read(timeout) };
                    if ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
                        return LINUX_EINVAL as usize;
                    }
                    let tps = blueos_kconfig::CONFIG_TICKS_PER_SECOND as u64;
                    let ms = if cmd == 9 {
                        // FUTEX_WAIT_BITSET uses absolute timestamp.
                        let now_us = time::Tick::now().as_micros() as u64;
                        let now_ms = now_us / 1000;
                        let target_ms = if is_realtime || ts.tv_sec >= REALTIME_EPOCH_SECS {
                            let sec_since_boot = (ts.tv_sec - REALTIME_EPOCH_SECS).max(0) as u64;
                            sec_since_boot
                                .saturating_mul(1000)
                                .saturating_add((ts.tv_nsec as u64) / 1_000_000)
                        } else {
                            (ts.tv_sec as u64)
                                .saturating_mul(1000)
                                .saturating_add((ts.tv_nsec as u64) / 1_000_000)
                        };
                        if target_ms <= now_ms {
                            expired_before_wait = true;
                            0
                        } else {
                            target_ms - now_ms
                        }
                    } else {
                        (ts.tv_sec as u64)
                            .saturating_mul(1000)
                            .saturating_add((ts.tv_nsec as u64) / 1_000_000)
                    };
                    if expired_before_wait {
                        time::Tick(0)
                    } else {
                        let ticks = (ms.saturating_mul(tps) / 1000).max(1) as usize;
                        time::Tick(ticks)
                    }
                } else {
                    // Infinite wait: Tick::MAX avoids consuming hard-timer slots!
                    time::Tick::MAX
                };

                let me = scheduler::current_thread();
                let me_id = Thread::id(&me);
                let waiter = Arc::new(FutexWaiter {
                    thread: me,
                    bitset,
                    key_tag: AtomicUsize::new(key.0),
                    key_addr: AtomicUsize::new(key.1),
                    woken: AtomicBool::new(false),
                });
                let mut tbl = FUTEX_TABLE.irqsave_lock();
                let cur = unsafe { (*uaddr).load(Ordering::Acquire) };
                if cur != val {
                    drop(tbl);
                    return LINUX_EAGAIN as usize;
                }
                if expired_before_wait {
                    drop(tbl);
                    return (-110isize) as usize; // -ETIMEDOUT
                }
                tbl.entry(key).or_default().push(waiter.clone());
                let timed_out = scheduler::suspend_me_for(tick, Some(tbl));
                {
                    let mut tbl = FUTEX_TABLE.irqsave_lock();
                    let cur_key = (
                        waiter.key_tag.load(Ordering::Relaxed),
                        waiter.key_addr.load(Ordering::Relaxed),
                    );
                    if let Some(waiters) = tbl.get_mut(&cur_key) {
                        waiters.retain(|w| !Arc::ptr_eq(w, &waiter) && Thread::id(&w.thread) != me_id);
                        if waiters.is_empty() {
                            tbl.remove(&cur_key);
                        }
                    }
                }
                if timed_out && !waiter.woken.load(Ordering::Acquire) {
                    (-110isize) as usize // -ETIMEDOUT
                } else {
                    0
                }
            }
            // FUTEX_WAKE (1) / FUTEX_WAKE_BITSET (10)
            1 | 10 => {
                let bitset = if cmd == 10 {
                    let mask = ctx.args[5] as u32;
                    if mask == 0 {
                        return LINUX_EINVAL as usize;
                    }
                    mask
                } else {
                    FUTEX_BITSET_MATCH_ANY
                };
                let max_wake = (val as i32).max(0) as usize;
                futex_wake_key(key, max_wake, bitset)
            }
            // FUTEX_REQUEUE (3) / FUTEX_CMP_REQUEUE (4) — used by ART ConditionVariable::Signal/Broadcast!
            3 | 4 => {
                let nr_wake_i = val as i32;
                let nr_requeue_i = ctx.args[3] as i32;
                if nr_wake_i < 0 || nr_requeue_i < 0 {
                    return LINUX_EINVAL as usize;
                }
                let uaddr2 = ctx.args[4];
                if uaddr2 == 0 || (uaddr2 & 3) != 0 {
                    return LINUX_EINVAL as usize;
                }
                let nr_wake = nr_wake_i as usize;
                let nr_requeue = nr_requeue_i as usize;
                let key2 = (key_tag, translate_futex_addr(uaddr2));

                let (to_wake, requeued) = {
                    let mut tbl = FUTEX_TABLE.irqsave_lock();
                    if cmd == 4 {
                        let val3 = ctx.args[5] as u32;
                        let cur = unsafe { (*uaddr).load(Ordering::Acquire) };
                        if cur != val3 {
                            return LINUX_EAGAIN as usize;
                        }
                    }
                    let mut to_wake: Vec<Arc<FutexWaiter>> = Vec::new();
                    let mut to_move: Vec<Arc<FutexWaiter>> = Vec::new();
                    if let Some(src) = tbl.get_mut(&key) {
                        let wake_cnt = nr_wake.min(src.len());
                        for _ in 0..wake_cnt {
                            let w = src.remove(0);
                            w.woken.store(true, Ordering::Release);
                            to_wake.push(w);
                        }
                        if key2 != key {
                            let move_cnt = nr_requeue.min(src.len());
                            for _ in 0..move_cnt {
                                let w = src.remove(0);
                                w.key_tag.store(key2.0, Ordering::Relaxed);
                                w.key_addr.store(key2.1, Ordering::Relaxed);
                                to_move.push(w);
                            }
                        }
                        if src.is_empty() {
                            tbl.remove(&key);
                        }
                    }
                    let moved = to_move.len();
                    if moved > 0 {
                        tbl.entry(key2).or_default().extend(to_move);
                    }
                    (to_wake, moved)
                };

                let mut woken = 0usize;
                for w in to_wake {
                    if wake_futex_waiter(w) {
                        woken += 1;
                    }
                }
                woken + requeued
            }
            other => {
                log::warn!("sys_futex: unimplemented cmd={} op={:#x} uaddr={:#x}", other, op, uaddr as usize);
                LINUX_ENOSYS as usize
            }
        }
    }
}

pub mod sys_prctl {
    use super::*;

    const PR_CAPBSET_READ: i32 = 23;
    const PR_CAPBSET_DROP: i32 = 24;
    const CAP_LAST_CAP: usize = 40;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, option, i32, arg2, usize);
        match option {
            // AOSP Zygote::DropCapabilitiesBoundingSet loops i = 0.. until
            // prctl(PR_CAPBSET_READ, i) returns < 0 (-EINVAL).
            PR_CAPBSET_READ | PR_CAPBSET_DROP => {
                if arg2 > CAP_LAST_CAP {
                    return LINUX_EINVAL as usize;
                }
                0
            }
            // Bionic/ART calls PR_SET_VMA, PR_SET_NAME, PR_GET_DUMPABLE, etc.
            _ => 0,
        }
    }
}

pub mod sys_process_vm_readv {
    use super::*;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct IoVec {
        iov_base: usize,
        iov_len: usize,
    }

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            _pid,
            i32,
            local_iov,
            *const IoVec,
            liovcnt,
            usize,
            remote_iov,
            *const IoVec,
            riovcnt,
            usize
        );
        if local_iov.is_null() || remote_iov.is_null() || liovcnt == 0 || riovcnt == 0 {
            return LINUX_EINVAL as usize;
        }
        #[cfg(all(enable_process, paging))]
        {
            let Some(proc) = crate::process::current_process() else {
                return LINUX_EFAULT as usize;
            };
            let aspace = proc.address_space();
            let is_range_mapped = |raw_addr: usize, len: usize| -> bool {
                if len == 0 {
                    return true;
                }
                let addr = raw_addr & 0x00ff_ffff_ffff_ffff;
                if addr < 0x1000 {
                    return false;
                }
                let Some(end) = addr.checked_add(len) else {
                    return false;
                };
                let mut cur = addr;
                while cur < end {
                    if let Some(vma) = aspace.find_containing(cur) {
                        cur = vma.end();
                    } else {
                        return false;
                    }
                }
                true
            };

            let mut total = 0usize;
            let mut li = 0usize;
            let mut loff = 0usize;
            let mut ri = 0usize;
            let mut roff = 0usize;
            while li < liovcnt && ri < riovcnt {
                let lv = unsafe { core::ptr::read(local_iov.add(li)) };
                let rv = unsafe { core::ptr::read(remote_iov.add(ri)) };
                if loff >= lv.iov_len {
                    li += 1;
                    loff = 0;
                    continue;
                }
                if roff >= rv.iov_len {
                    ri += 1;
                    roff = 0;
                    continue;
                }
                let n = (lv.iov_len - loff).min(rv.iov_len - roff);
                let src = rv.iov_base.wrapping_add(roff);
                let dst = lv.iov_base.wrapping_add(loff);
                if !is_range_mapped(src, n) || !is_range_mapped(dst, n) {
                    return if total > 0 { total } else { LINUX_EFAULT as usize };
                }
                unsafe {
                    core::ptr::copy_nonoverlapping(src as *const u8, dst as *mut u8, n);
                }
                total += n;
                loff += n;
                roff += n;
            }
            return total;
        }
        #[allow(unreachable_code)]
        {
            LINUX_ENOSYS as usize
        }
    }
}

pub mod sys_msync {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, addr, usize, len, usize);
        if (addr & 0xfff) != 0 {
            return LINUX_EINVAL as usize;
        }
        if len == 0 {
            return 0;
        }
        #[cfg(all(enable_process, paging))]
        {
            let aligned_len = (len.saturating_add(0xfff)) & !0xfff;
            let end = addr.saturating_add(aligned_len);
            if let Some(proc) = crate::process::current_process() {
                let aspace = proc.address_space();
                let mut cur = addr;
                while cur < end {
                    if let Some(vma) = aspace.find_containing(cur) {
                        cur = vma.end();
                    } else {
                        return LINUX_ENOMEM as usize;
                    }
                }
            }
        }
        0
    }
}

pub mod sys_madvise {
    use super::*;

    const MADV_DONTNEED: i32 = 4;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, addr, usize, len, usize, advice, i32);
        #[cfg(all(enable_process, paging))]
        if advice == MADV_DONTNEED && addr != 0 && len > 0 && (addr & 0xfff) == 0 {
            let aligned_len = (len.saturating_add(0xfff)) & !0xfff;
            let end = addr.saturating_add(aligned_len);
            if let Some(proc) = crate::process::current_process() {
                let aspace = proc.address_space();
                let mut cur = addr;
                while cur < end {
                    if let Some(vma) = aspace.find_containing(cur) {
                        let chunk_end = end.min(vma.end());
                        let chunk_len = chunk_end - cur;
                        if aspace.is_anonymous_vma(cur) {
                            aspace.zero_anonymous_range(cur, chunk_len);
                        } else if !vma.is_shared()
                            && vma.flags().contains(crate::mm::MemFlags::WRITE)
                        {
                            let _ = aspace.zero_image(cur, chunk_len);
                        }
                        cur = chunk_end;
                    } else {
                        cur = cur.saturating_add(4096);
                    }
                }
            }
        }
        0
    }
}

pub mod sys_clock_getres {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, _clk_id, i32, res, *mut LinuxTimespec);
        if !res.is_null() {
            unsafe {
                core::ptr::write(
                    res,
                    LinuxTimespec {
                        tv_sec: 0,
                        tv_nsec: 1,
                    },
                );
            }
        }
        0
    }
}

static EXE_PATHS: crate::sync::SpinLock<alloc::collections::BTreeMap<u32, alloc::string::String>> =
    crate::sync::SpinLock::new(alloc::collections::BTreeMap::new());

fn current_android_pid() -> u32 {
    #[cfg(enable_process)]
    {
        crate::process::current_process()
            .map(|p| p.pid().0 as u32)
            .unwrap_or(1)
    }
    #[cfg(not(enable_process))]
    {
        1
    }
}

pub fn set_current_exe_path(path: &str) {
    EXE_PATHS
        .irqsave_lock()
        .insert(current_android_pid(), alloc::string::String::from(path));
}

pub fn get_current_exe_path() -> alloc::string::String {
    EXE_PATHS
        .irqsave_lock()
        .get(&current_android_pid())
        .cloned()
        .unwrap_or_else(|| alloc::string::String::from("/sbin/init"))
}

pub mod sys_readlinkat {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            _dirfd,
            i32,
            pathname,
            *const c_char,
            buf,
            *mut u8,
            bufsiz,
            usize
        );
        if pathname.is_null() || buf.is_null() {
            return LINUX_EFAULT as usize;
        }
        let path_str = match unsafe { CStr::from_ptr(pathname).to_str() } {
            Ok(s) => s,
            Err(_) => return LINUX_EINVAL as usize,
        };
        if path_str == "/proc/self/exe" || path_str == "/init" {
            let exe = get_current_exe_path();
            let target = exe.as_bytes();
            let n = target.len().min(bufsiz);
            unsafe {
                core::ptr::copy_nonoverlapping(target.as_ptr(), buf, n);
            }
            return n;
        }
        // Bionic realpath_fd() calls readlink("/proc/self/fd/<N>")!
        if let Some(fd_str) = path_str.strip_prefix("/proc/self/fd/") {
            if let Ok(fd) = fd_str.parse::<i32>() {
                if let Some(p) = super::super::sys_fs::lookup_fd_path(fd) {
                    let target = p.as_bytes();
                    let n = target.len().min(bufsiz);
                    unsafe {
                        core::ptr::copy_nonoverlapping(target.as_ptr(), buf, n);
                    }
                    return n;
                }
            }
        }
        // On Linux, readlinkat on an existing non-symlink (file OR directory) returns -EINVAL.
        // Bionic's realpath() relies on this when validating ld.config.txt dir.* paths!
        let mut bk_stat = unsafe { core::mem::zeroed::<crate::vfs::syscalls::Stat>() };
        if crate::vfs::syscalls::stat(pathname, &mut bk_stat) >= 0 {
            return LINUX_EINVAL as usize;
        }
        LINUX_ENOENT as usize
    }
}

pub mod sys_tgkill {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, tgid, i32, tid, i32, sig, i32);
        log::warn!("linux_abi: tgkill(tgid={}, tid={}, sig={})", tgid, tid, sig);
        if sig == 6 || sig == 9 || sig == 11 {
            scheduler::retire_me();
        }
        0
    }
}

pub mod sys_kill {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, pid, i32, sig, i32);
        #[cfg(user_mode)]
        let target_proc = if pid > 0 {
            let bk_pid = crate::process::Pid((pid + 1) as u32);
            let proc = crate::process::ProcessManager::get()
                .process_table()
                .get(bk_pid);
            let alive = proc
                .as_ref()
                .is_some_and(|p| p.state() == crate::process::ProcessState::Alive);
            if !alive {
                return (-3isize) as usize; // Linux -ESRCH
            }
            proc
        } else {
            None
        };
        if sig == 0 {
            return 0;
        }
        log::warn!("linux_abi: kill(pid={}, sig={})", pid, sig);
        if (sig == 9 || sig == 15) && pid > 1 {
            super::super::sys_basic::mark_process_killed(pid, sig);
            #[cfg(user_mode)]
            if let Some(proc) = target_proc {
                super::super::sys_unix_sock::unix_on_exit(proc.pid().0 as u32);
            }
            #[cfg(enable_process)]
            if crate::process::current_process()
                .is_some_and(|p| p.pid().0.saturating_sub(1) as i32 == pid)
            {
                scheduler::retire_me();
            }
        }
        0
    }
}

#[repr(C)]
struct LinuxSysInfo {
    uptime: i64,
    loads: [u64; 3],
    totalram: u64,
    freeram: u64,
    sharedram: u64,
    bufferram: u64,
    totalswap: u64,
    freeswap: u64,
    procs: u16,
    pad: u16,
    totalhigh: u64,
    freehigh: u64,
    mem_unit: u32,
}

pub mod sys_sysinfo {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, info, *mut LinuxSysInfo);
        if info.is_null() {
            return LINUX_EFAULT as usize;
        }
        #[cfg(paging)]
        let (totalram, freeram) = {
            if let Some(st) =
                crate::mm::paging::first_fit::FirstFitFrameAllocator::instance().frame_stats()
            {
                ((st.total as u64) * 4096, (st.free as u64) * 4096)
            } else {
                (
                    crate::boards::PHYS_DRAM_SIZE as u64,
                    (crate::boards::PHYS_DRAM_SIZE as u64) / 2,
                )
            }
        };
        #[cfg(not(paging))]
        let (totalram, freeram) = (
            crate::boards::PHYS_DRAM_SIZE as u64,
            (crate::boards::PHYS_DRAM_SIZE as u64) / 2,
        );
        let val = LinuxSysInfo {
            uptime: (time::Tick::now().as_micros() / 1_000_000) as i64,
            loads: [0; 3],
            totalram,
            freeram,
            sharedram: 0,
            bufferram: 0,
            totalswap: 0,
            freeswap: 0,
            procs: 4,
            pad: 0,
            totalhigh: 0,
            freehigh: 0,
            mem_unit: 1,
        };
        unsafe {
            core::ptr::write(info, val);
        }
        0
    }
}

pub mod sys_sched_getaffinity {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, _pid, i32, cpusetsize, usize, mask, *mut u8);
        if mask.is_null() || cpusetsize == 0 {
            return LINUX_EINVAL as usize;
        }
        unsafe {
            core::ptr::write_bytes(mask, 0, cpusetsize);
            *mask = 0xff; // 8 CPUs
        }
        cpusetsize.min(8)
    }
}

pub mod sys_sched_getscheduler {
    use super::*;

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        0 // SCHED_OTHER
    }
}

pub mod sys_sched_get_priority_max {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, policy, i32);
        match policy {
            1 | 2 => 99, // SCHED_FIFO | SCHED_RR
            _ => 0,
        }
    }
}

pub mod sys_sched_get_priority_min {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, policy, i32);
        match policy {
            1 | 2 => 1, // SCHED_FIFO | SCHED_RR
            _ => 0,
        }
    }
}

pub mod sys_sched_getparam {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, _pid, i32, param, *mut i32);
        if !param.is_null() {
            unsafe {
                core::ptr::write(param, 0);
            }
        }
        0
    }
}

pub mod sys_sigaltstack {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, _ss, *const u8, old_ss, *mut u8);
        if !old_ss.is_null() {
            unsafe {
                core::ptr::write_bytes(old_ss, 0, 24);
            }
        }
        0
    }
}

pub mod sys_fstatfs {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, _fd, i32, buf, *mut u64);
        if buf.is_null() {
            return LINUX_EFAULT as usize;
        }
        unsafe {
            // Zero 120-byte Linux AArch64 struct statfs and set ext4 magic + 4K block size
            core::ptr::write_bytes(buf as *mut u8, 0, 120);
            *buf.add(0) = 0xef53; // EXT4_SUPER_MAGIC
            *buf.add(1) = 4096; // f_bsize
            *buf.add(2) = 65536; // f_blocks
            *buf.add(3) = 32768; // f_bfree
            *buf.add(4) = 32768; // f_bavail
        }
        0
    }
}

pub mod sys_clock_gettime {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, clk_id, i32, tp, *mut LinuxTimespec);
        if tp.is_null() {
            return LINUX_EFAULT as usize;
        }
        let micros = time::Tick::now().as_micros() as u64;
        let secs = (micros / 1_000_000) as i64;
        let nsecs = ((micros % 1_000_000) * 1_000) as i64;
        // Linux CLOCK_REALTIME(0)/REALTIME_COARSE(5): add epoch offset (2026-01-01)
        let tv_sec = match clk_id {
            0 | 5 => REALTIME_EPOCH_SECS + secs,
            1 | 2 | 3 | 4 | 6 | 7 => secs,
            _ => return LINUX_EINVAL as usize,
        };
        unsafe {
            core::ptr::write(
                tp,
                LinuxTimespec {
                    tv_sec,
                    tv_nsec: nsecs,
                },
            );
        }
        0
    }
}

pub mod sys_rt_tgsigqueueinfo {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, tgid, i32, tid, i32, sig, i32);
        log::info!(
            "linux_abi: rt_tgsigqueueinfo(tgid={}, tid={}, sig={})",
            tgid,
            tid,
            sig
        );
        0
    }
}

pub mod sys_epoll_create1 {
    use super::*;

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        let path = b"/dev/null\0";
        let fd = crate::syscall_handlers::vfs_syscalls::open(
            path.as_ptr() as *const c_char,
            libc::O_RDWR,
            0,
        );
        if fd < 0 {
            return LINUX_EINVAL as usize;
        }
        fd as usize
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct LinuxEpollEvent {
    events: u32,
    _pad: u32,
    data: u64,
}

static EPOLL_WATCHES: crate::sync::SpinLock<
    alloc::collections::BTreeMap<(u32, i32), alloc::vec::Vec<(i32, u32, u64)>>,
> = crate::sync::SpinLock::new(alloc::collections::BTreeMap::new());

static EPOLL_CTL_GEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
static EPOLL_IO_GEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

#[inline]
pub fn notify_epoll_io() {
    EPOLL_IO_GEN.fetch_add(1, core::sync::atomic::Ordering::Release);
}

pub mod sys_epoll_ctl {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, epfd, i32, op, i32, fd, i32, event, *const LinuxEpollEvent);
        let pid = current_android_pid();
        let mut map = EPOLL_WATCHES.irqsave_lock();
        let list = map.entry((pid, epfd)).or_default();
        const EPOLL_CTL_ADD: i32 = 1;
        const EPOLL_CTL_DEL: i32 = 2;
        const EPOLL_CTL_MOD: i32 = 3;
        match op {
            EPOLL_CTL_ADD | EPOLL_CTL_MOD => {
                if !event.is_null() {
                    let ev = unsafe { core::ptr::read_unaligned(event) };
                    list.retain(|e| e.0 != fd);
                    list.push((fd, ev.events, ev.data));
                }
            }
            EPOLL_CTL_DEL => {
                list.retain(|e| e.0 != fd);
            }
            _ => {}
        }
        EPOLL_CTL_GEN.fetch_add(1, core::sync::atomic::Ordering::Release);
        0
    }
}

pub mod sys_epoll_pwait {
    use super::*;
    use core::sync::atomic::{AtomicU64, Ordering};

    enum WatchedKind {
        Unix(i32),
        EventFd(alloc::string::String),
        TimerFd(alloc::string::String),
        Input,
        Binder(alloc::string::String),
        Other,
    }

    fn resolve_watched(pid: u32, epfd: i32) -> (alloc::vec::Vec<(WatchedKind, u32, u64)>, bool) {
        let raw = EPOLL_WATCHES
            .irqsave_lock()
            .get(&(pid, epfd))
            .cloned()
            .unwrap_or_default();
        let mut out = alloc::vec::Vec::with_capacity(raw.len());
        let mut has_input = false;
        for (fd, ev_mask, data) in raw {
            let kind = if super::super::sys_unix_sock::is_unix_fd(fd) {
                WatchedKind::Unix(fd)
            } else if let Some(path) = super::super::sys_fs::lookup_fd_path(fd) {
                if path.starts_with("/tmp/.eventfd_") || path.starts_with("/dev/.eventfd_") {
                    WatchedKind::EventFd(path)
                } else if path.starts_with("/tmp/.timerfd_") || path.starts_with("/dev/.timerfd_") {
                    WatchedKind::TimerFd(path)
                } else if path.starts_with("/dev/input/event") {
                    has_input = true;
                    WatchedKind::Input
                } else {
                    WatchedKind::Binder(path)
                }
            } else {
                WatchedKind::Other
            };
            out.push((kind, ev_mask, data));
        }
        (out, has_input)
    }

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            epfd,
            i32,
            events,
            *mut LinuxEpollEvent,
            maxevents,
            i32,
            timeout_ms,
            i32
        );
        let pid = current_android_pid();
        let max_wait_ms = if timeout_ms < 0 {
            u64::MAX
        } else {
            timeout_ms as u64
        };
        let start_us = time::Tick::now().as_micros() as u64;
        let max_us = max_wait_ms.saturating_mul(1000);

        let mut ctl_gen = EPOLL_CTL_GEN.load(Ordering::Acquire);
        let (mut watched, mut has_input) = resolve_watched(pid, epfd);
        let mut last_io_gen = EPOLL_IO_GEN.load(Ordering::Acquire);
        let mut sleep_ticks: usize = 1;

        loop {
            let cur_ctl = EPOLL_CTL_GEN.load(Ordering::Acquire);
            if cur_ctl != ctl_gen {
                ctl_gen = cur_ctl;
                let (w, hi) = resolve_watched(pid, epfd);
                watched = w;
                has_input = hi;
            }
            let mut ready = 0usize;
            if !events.is_null() && maxevents > 0 {
                for (kind, ev_mask, data) in &watched {
                    if ready >= maxevents as usize {
                        break;
                    }
                    let revents: u32 = match kind {
                        WatchedKind::Unix(fd) => {
                            let ev = super::super::sys_unix_sock::unix_poll_events(*fd);
                            let wanted = if *ev_mask == 0 { 1 } else { *ev_mask };
                            ev & (wanted | 8 | 16)
                        }
                        WatchedKind::EventFd(path) => {
                            if ((*ev_mask & 1) != 0 || *ev_mask == 0)
                                && super::super::sys_eventfd2::is_ready(path)
                            { 1 } else { 0 }
                        }
                        WatchedKind::TimerFd(path) => {
                            if ((*ev_mask & 1) != 0 || *ev_mask == 0)
                                && super::super::sys_timerfd_create::is_ready(path)
                            { 1 } else { 0 }
                        }
                        WatchedKind::Input => {
                            if ((*ev_mask & 1) != 0 || *ev_mask == 0)
                                && crate::devices::input::has_pending_events()
                            { 1 } else { 0 }
                        }
                        WatchedKind::Binder(path) => {
                            if ((*ev_mask & 1) != 0 || *ev_mask == 0)
                                && crate::devices::binder::has_pending_for_pid_path(pid, path)
                            { 1 } else { 0 }
                        }
                        WatchedKind::Other => 0,
                    };
                    if revents != 0 {
                        unsafe {
                            core::ptr::write_unaligned(
                                events.add(ready),
                                LinuxEpollEvent {
                                    events: revents,
                                    _pad: 0,
                                    data: *data,
                                },
                            );
                        }
                        ready += 1;
                    }
                }
            }
            if ready > 0 || (time::Tick::now().as_micros() as u64).saturating_sub(start_us) >= max_us {
                return ready;
            }
            let cur_io = EPOLL_IO_GEN.load(Ordering::Acquire);
            if has_input || cur_io != last_io_gen {
                last_io_gen = cur_io;
                sleep_ticks = 1;
            } else {
                sleep_ticks = (sleep_ticks * 2).min(10);
            }
            let t_before = time::Tick::now().as_micros() as u64;
            scheduler::suspend_me_for::<()>(time::Tick(sleep_ticks), None);
            let dt_us = (time::Tick::now().as_micros() as u64).saturating_sub(t_before);
            {
                static SLEEP_CNT: AtomicU64 = AtomicU64::new(0);
                static SLEEP_SUM_US: AtomicU64 = AtomicU64::new(0);
                static SLEEP_MAX_US: AtomicU64 = AtomicU64::new(0);
                let cnt = SLEEP_CNT.fetch_add(1, Ordering::Relaxed) + 1;
                let sum = SLEEP_SUM_US.fetch_add(dt_us, Ordering::Relaxed) + dt_us;
                let _ = SLEEP_MAX_US.fetch_max(dt_us, Ordering::Relaxed);
                if cnt % 10000 == 0 {
                    let mx = SLEEP_MAX_US.swap(0, Ordering::Relaxed);
                    let avg = sum / cnt;
                    log::info!(
                        "[epoll-prof] tps={} n={} avg_sleep_us={} max_sleep_us={}",
                        blueos_kconfig::CONFIG_TICKS_PER_SECOND,
                        cnt,
                        avg,
                        mx
                    );
                }
            }
        }
    }
}

pub mod sys_eventfd2 {
    use super::*;
    use core::sync::atomic::AtomicUsize;

    static EVENTFD_SEQ: AtomicUsize = AtomicUsize::new(1);
    static EVENTFD_VALS: crate::sync::SpinLock<
        alloc::collections::BTreeMap<alloc::string::String, u64>,
    > = crate::sync::SpinLock::new(alloc::collections::BTreeMap::new());

    pub fn is_ready(path: &str) -> bool {
        EVENTFD_VALS.irqsave_lock().get(path).copied().unwrap_or(0) > 0
    }

    pub fn try_write(fd: i32, buf: *const u8, len: usize) -> Option<isize> {
        let path = super::super::sys_fs::lookup_fd_path(fd)?;
        if !path.starts_with("/tmp/.eventfd_") && !path.starts_with("/dev/.eventfd_") {
            return None;
        }
        if buf.is_null() || len < 8 {
            return Some(LINUX_EINVAL);
        }
        let val = unsafe { core::ptr::read_unaligned(buf as *const u64) };
        let mut map = EVENTFD_VALS.irqsave_lock();
        let entry = map.entry(path).or_insert(0);
        *entry = entry.saturating_add(val);
        Some(8)
    }

    pub fn try_read(fd: i32, buf: *mut u8, count: usize) -> Option<isize> {
        let path = super::super::sys_fs::lookup_fd_path(fd)?;
        if !path.starts_with("/tmp/.eventfd_") && !path.starts_with("/dev/.eventfd_") {
            return None;
        }
        if buf.is_null() || count < 8 {
            return Some(LINUX_EINVAL);
        }
        let mut map = EVENTFD_VALS.irqsave_lock();
        let entry = map.entry(path).or_insert(0);
        if *entry == 0 {
            return Some(-11); // -EAGAIN
        }
        let val = *entry;
        *entry = 0;
        unsafe { core::ptr::write_unaligned(buf as *mut u64, val) };
        Some(8)
    }

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, initval, u32);
        let path = b"/dev/null\0";
        let fd = crate::syscall_handlers::vfs_syscalls::open(
            path.as_ptr() as *const c_char,
            libc::O_RDWR,
            0,
        );
        if fd < 0 {
            return LINUX_EINVAL as usize;
        }
        let id = EVENTFD_SEQ.fetch_add(1, Ordering::Relaxed);
        let name = alloc::format!("/tmp/.eventfd_{}", id);
        super::super::sys_fs::record_fd_path(fd, &name);
        EVENTFD_VALS.irqsave_lock().insert(name, initval as u64);
        fd as usize
    }
}

pub mod sys_statfs {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, path, *const c_char, buf, *mut u64);
        if buf.is_null() {
            return LINUX_EFAULT as usize;
        }
        let mut magic: u64 = 0xef53; // EXT4_SUPER_MAGIC
        if !path.is_null() {
            if let Ok(s) = unsafe { core::ffi::CStr::from_ptr(path) }.to_str() {
                if s.starts_with("/sys/fs/selinux") {
                    magic = 0xf97c_ff8c; // SELINUX_MAGIC
                }
            }
        }
        unsafe {
            core::ptr::write_bytes(buf as *mut u8, 0, 120);
            *buf.add(0) = magic;
            *buf.add(1) = 4096; // f_bsize
            *buf.add(2) = 2_097_152; // f_blocks (8 GiB)
            *buf.add(3) = 1_500_000; // f_bfree (6 GiB)
            *buf.add(4) = 1_500_000; // f_bavail (6 GiB)
            *buf.add(5) = 65536; // f_files
            *buf.add(6) = 50000; // f_ffree
            *buf.add(8) = 255; // f_namelen
            *buf.add(9) = 4096; // f_frsize (required by Android StatFs / DropBoxManagerService)
        }
        0
    }
}

pub mod sys_ioctl_linux {
    use super::*;

    const ASHMEM_SET_NAME: usize = 0x4100_7701;
    const ASHMEM_GET_NAME: usize = 0x8100_7702;
    const ASHMEM_SET_SIZE: usize = 0x4008_7703;
    const ASHMEM_GET_SIZE: usize = 0x0000_7704;
    const ASHMEM_SET_PROT_MASK: usize = 0x4008_7705;
    const ASHMEM_GET_PROT_MASK: usize = 0x0000_7706;
    const ASHMEM_PIN: usize = 0x4008_7707;
    const ASHMEM_UNPIN: usize = 0x4008_7708;
    const ASHMEM_GET_PIN_STATUS: usize = 0x0000_7709;

    static ASHMEM_SIZES: crate::sync::SpinLock<
        alloc::collections::BTreeMap<alloc::string::String, usize>,
    > = crate::sync::SpinLock::new(alloc::collections::BTreeMap::new());

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, fd, i32, req, usize, arg, usize);
        if ((req >> 8) & 0xff) == 0x77 {
            let path = super::super::sys_fs::lookup_fd_path(fd);
            return match req {
                ASHMEM_SET_NAME | ASHMEM_GET_NAME | ASHMEM_SET_PROT_MASK | ASHMEM_PIN
                | ASHMEM_UNPIN => 0,
                ASHMEM_GET_PROT_MASK => 3, // PROT_READ | PROT_WRITE
                ASHMEM_GET_PIN_STATUS => 1,
                ASHMEM_SET_SIZE => {
                    if let Some(p) = path {
                        ASHMEM_SIZES.irqsave_lock().insert(p.clone(), arg);
                        super::sys_memfd_create::set_memfd_size(&p, arg as u64);
                    }
                    0
                }
                ASHMEM_GET_SIZE => {
                    if let Some(p) = path {
                        if let Some(&sz) = ASHMEM_SIZES.irqsave_lock().get(&p) {
                            return sz;
                        }
                    }
                    let mut st = unsafe { core::mem::zeroed::<crate::syscall_handlers::vfs_syscalls::Stat>() };
                    if crate::syscall_handlers::vfs_syscalls::fstat(fd, &mut st) == 0 {
                        st.st_size as usize
                    } else {
                        0
                    }
                }
                _ => 0,
            };
        }
        const FIONREAD: usize = 0x541B;
        if req == FIONREAD {
            if arg == 0 {
                return (-14isize) as usize; // EFAULT
            }
            if !super::super::sys_unix_sock::is_unix_fd(fd) {
                let mut st = unsafe {
                    core::mem::zeroed::<crate::syscall_handlers::vfs_syscalls::Stat>()
                };
                if crate::syscall_handlers::vfs_syscalls::fstat(fd, &mut st) == 0 {
                    let pos = crate::syscall_handlers::vfs_syscalls::lseek(fd, 0, libc::SEEK_CUR);
                    if pos >= 0 {
                        let avail = (st.st_size as i64 - pos as i64).clamp(0, i32::MAX as i64) as i32;
                        unsafe { core::ptr::write_unaligned(arg as *mut i32, avail) };
                        return 0;
                    }
                }
            }
            return (-25isize) as usize; // ENOTTY
        }
        let ret = crate::syscall_handlers::ioctl::handle_context(ctx);
        // BlueOS VFS unimplemented ioctl returns -code::EINVAL (-20), which collides with Linux ENOTDIR
        // and breaks Java FileInputStream.available0() / BufferedInputStream.read().
        if ret == (-20isize) as usize {
            (-25isize) as usize // ENOTTY
        } else {
            ret
        }
    }
}

pub mod sys_memfd_create {
    use super::*;
    use core::sync::atomic::AtomicUsize;

    static MEMFD_SEQ: AtomicUsize = AtomicUsize::new(1);

    #[cfg(paging)]
    static MEMFD_PAGES: crate::sync::SpinLock<
        alloc::collections::BTreeMap<alloc::string::String, alloc::vec::Vec<crate::mm::PhysicalAddress>>,
    > = crate::sync::SpinLock::new(alloc::collections::BTreeMap::new());

    static MEMFD_SIZES: crate::sync::SpinLock<
        alloc::collections::BTreeMap<alloc::string::String, u64>,
    > = crate::sync::SpinLock::new(alloc::collections::BTreeMap::new());

    pub fn set_memfd_size(path: &str, size: u64) {
        MEMFD_SIZES
            .irqsave_lock()
            .insert(alloc::string::String::from(path), size);
    }

    pub fn get_memfd_size(path: &str) -> Option<u64> {
        MEMFD_SIZES.irqsave_lock().get(path).copied()
    }

    /// Ensure `/dev/.memfd_*` has at least `page_offset + num_pages` shared physical frames
    /// and return the slice for `MAP_SHARED` zero-copy mapping across processes.
    #[cfg(paging)]
    pub fn get_or_alloc_pages(
        path: &str,
        page_offset: usize,
        num_pages: usize,
    ) -> Option<alloc::vec::Vec<crate::mm::PhysicalAddress>> {
        get_or_alloc_pages_backed(path, page_offset, num_pages, None)
    }

    #[cfg(paging)]
    pub fn get_or_alloc_pages_backed(
        path: &str,
        page_offset: usize,
        num_pages: usize,
        init_fd: Option<i32>,
    ) -> Option<alloc::vec::Vec<crate::mm::PhysicalAddress>> {
        let need = page_offset.checked_add(num_pages)?;
        let mut map = MEMFD_PAGES.irqsave_lock();
        let frames = map.entry(alloc::string::String::from(path)).or_default();
        let alloc = crate::mm::paging::first_fit::FirstFitFrameAllocator::instance();
        let old_len = frames.len();
        while frames.len() < need {
            let Some(pa) = alloc.alloc_frame() else {
                while frames.len() > old_len {
                    if let Some(p) = frames.pop() {
                        unsafe {
                            alloc.free_frame(p);
                        }
                    }
                }
                return None;
            };
            let kva = crate::mm::kernel_phys_to_virt(pa);
            unsafe {
                core::ptr::write_bytes(kva.into_raw() as *mut u8, 0, 4096);
            }
            frames.push(pa);
        }
        let result = frames[page_offset..need].to_vec();
        let should_init = old_len == 0 && init_fd.is_some();
        drop(map);
        if should_init {
            if let Some(fd) = init_fd {
                let _ = crate::syscall_handlers::vfs_syscalls::lseek(
                    fd,
                    (page_offset * 4096) as i64,
                    libc::SEEK_SET,
                );
                for &pa in &result {
                    let kva = crate::mm::kernel_phys_to_virt(pa);
                    let mut filled = 0usize;
                    while filled < 4096 {
                        let n = crate::syscall_handlers::vfs_syscalls::read(
                            fd,
                            unsafe { (kva.into_raw() as *mut u8).add(filled) },
                            4096 - filled,
                        );
                        if n <= 0 {
                            break;
                        }
                        filled += n as usize;
                    }
                    if filled < 4096 {
                        break;
                    }
                }
                let _ = crate::syscall_handlers::vfs_syscalls::lseek(fd, 0, libc::SEEK_SET);
            }
        }
        Some(result)
    }

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        let id = MEMFD_SEQ.fetch_add(1, Ordering::Relaxed);
        let name = alloc::format!("/tmp/.memfd_{}", id);
        let path = alloc::format!("{}\0", name);
        let fd = crate::syscall_handlers::vfs_syscalls::open(
            path.as_ptr() as *const c_char,
            libc::O_CREAT | libc::O_RDWR,
            0o666,
        );
        if fd < 0 {
            return LINUX_EINVAL as usize;
        }
        super::super::sys_fs::record_fd_path(fd, &name);
        fd as usize
    }
}

pub mod sys_fcntl_linux {
    use super::*;

    const F_GETLK: usize = 5;
    const F_SETLK: usize = 6;
    const F_SETLKW: usize = 7;
    const F_OFD_GETLK: usize = 36;
    const F_OFD_SETLK: usize = 37;
    const F_OFD_SETLKW: usize = 38;
    const F_UNLCK: i16 = 2;
    const F_DUPFD_CLOEXEC: usize = 1030;
    const F_ADD_SEALS: usize = 1033;
    const F_GET_SEALS: usize = 1034;

    static MEMFD_SEALS: crate::sync::SpinLock<
        alloc::collections::BTreeMap<alloc::string::String, usize>,
    > = crate::sync::SpinLock::new(alloc::collections::BTreeMap::new());

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, fd, i32, cmd, usize, arg, usize);
        if super::super::sys_unix_sock::is_unix_fd(fd) {
            if cmd == libc::F_GETFD as usize {
                return super::super::sys_unix_sock::unix_cloexec(fd) as usize;
            }
            if cmd == libc::F_GETFL as usize {
                return if super::super::sys_unix_sock::unix_get_nonblock(fd) {
                    0x800 // O_NONBLOCK
                } else {
                    0
                };
            }
            if cmd == libc::F_SETFL as usize {
                super::super::sys_unix_sock::unix_set_nonblock(fd, (arg & 0x800) != 0);
                return 0;
            }
            if cmd == (libc::F_DUPFD as usize) || cmd == F_DUPFD_CLOEXEC {
                return super::super::sys_unix_sock::unix_dup_from(fd, arg as i32) as usize;
            }
            return 0;
        }
        match cmd {
            F_DUPFD_CLOEXEC => {
                let r = crate::syscall_handlers::vfs_syscalls::fcntl(fd, libc::F_DUPFD, arg);
                if r < 0 {
                    return (-9isize) as usize; // -EBADF
                }
                if let Some(p) = super::super::sys_fs::lookup_fd_path(fd) {
                    super::super::sys_fs::record_fd_path(r, &p);
                }
                r as usize
            }
            F_GETLK | F_OFD_GETLK => {
                if arg != 0 {
                    unsafe {
                        core::ptr::write_unaligned(arg as *mut i16, F_UNLCK);
                    }
                }
                0
            }
            F_SETLK | F_SETLKW | F_OFD_SETLK | F_OFD_SETLKW => 0,
            F_ADD_SEALS => {
                if let Some(p) = super::super::sys_fs::lookup_fd_path(fd) {
                    let mut map = MEMFD_SEALS.irqsave_lock();
                    *map.entry(p).or_insert(0) |= arg;
                }
                0
            }
            F_GET_SEALS => {
                if let Some(p) = super::super::sys_fs::lookup_fd_path(fd) {
                    if let Some(&seals) = MEMFD_SEALS.irqsave_lock().get(&p) {
                        return seals;
                    }
                }
                0
            }
            _ => crate::syscall_handlers::fcntl::handle_context(ctx) as usize,
        }
    }
}

pub mod sys_ftruncate {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, fd, i32, length, i64);
        if length < 0 {
            return LINUX_EINVAL as usize;
        }
        // Avoid allocating a duplicate multi-MB tmpfs Vec<u8> in kernel heap for memfds!
        // Their backing storage lives exclusively in MEMFD_PAGES physical frames.
        if let Some(p) = super::super::sys_fs::lookup_fd_path(fd) {
            if p.starts_with("/dev/.memfd_") || p.starts_with("/tmp/.memfd_") || p.starts_with("/tmp/.ashmem_") {
                super::sys_memfd_create::set_memfd_size(&p, length as u64);
                return 0;
            }
        }
        let r = crate::syscall_handlers::vfs_syscalls::ftruncate(fd, length as libc::off_t);
        if r < 0 {
            return LINUX_EINVAL as usize;
        }
        0
    }
}

pub mod sys_dup {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, oldfd, i32);
        if oldfd < 0 {
            return (-9isize) as usize; // -EBADF
        }
        if super::super::sys_unix_sock::is_unix_fd(oldfd) {
            return super::super::sys_unix_sock::unix_dup(oldfd) as usize;
        }
        let r = crate::syscall_handlers::vfs_syscalls::fcntl(oldfd, libc::F_DUPFD, 0);
        if r < 0 {
            return (-9isize) as usize; // -EBADF
        }
        if let Some(p) = super::super::sys_fs::lookup_fd_path(oldfd) {
            super::super::sys_fs::record_fd_path(r, &p);
        }
        r as usize
    }
}

pub mod sys_dup3 {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        use super::super::{sys_fs, sys_unix_sock};
        map_args!(ctx.args, 0, oldfd, i32, newfd, i32, flags, i32);
        if oldfd == newfd || flags & !libc::O_CLOEXEC != 0 {
            return LINUX_EINVAL as usize;
        }
        if oldfd < 0 || !(0..sys_unix_sock::NOFILE).contains(&newfd) {
            return (-9isize) as usize;
        }
        #[cfg(enable_vfs)]
        {
            let previous = {
                crate::vfs::syscalls::current_fd!(mut files, err: (-9isize) as usize);
                match files.dup3(oldfd, newfd, flags != 0) {
                    Ok(previous) => previous,
                    Err(e) => return e.to_errno() as usize,
                }
            };
            if let Some(file) = previous {
                let _ = file.close();
            }
        }
        #[cfg(not(enable_vfs))]
        if sys_unix_sock::unix_dup3(oldfd, newfd, flags != 0) < 0 {
            return (-9isize) as usize;
        }
        sys_fs::remove_fd_path(newfd);
        if let Some(path) = sys_fs::lookup_fd_path(oldfd) {
            sys_fs::record_fd_path(newfd, &path);
        }
        newfd as usize
    }
}

pub mod sys_pipe2 {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, fds, *mut i32, flags, i32);
        if fds.is_null() {
            return LINUX_EFAULT as usize;
        }
        let nonblock = (flags & 0x800) != 0; // O_NONBLOCK
        match super::super::sys_unix_sock::unix_create_pipe(nonblock) {
            Ok((rfd, wfd)) => {
                unsafe {
                    *fds.add(0) = rfd;
                    *fds.add(1) = wfd;
                }
                0
            }
            Err(e) => e as usize,
        }
    }
}

pub mod sys_mkdirat {
    use super::*;

    const LINUX_EEXIST: isize = -17;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, dirfd, i32, pathname, *const c_char, mode, u32);
        let mut resolved_cstr = alloc::vec::Vec::new();
        let path_ptr = if !pathname.is_null() {
            if let Ok(s) = unsafe { core::ffi::CStr::from_ptr(pathname) }.to_str() {
                if let Some(resolved) = super::super::sys_fs::resolve_dirfd_path(dirfd, s) {
                    resolved_cstr.extend_from_slice(resolved.as_bytes());
                    resolved_cstr.push(0);
                    resolved_cstr.as_ptr() as *const c_char
                } else {
                    pathname
                }
            } else {
                pathname
            }
        } else {
            pathname
        };
        let r = crate::syscall_handlers::vfs_syscalls::mkdir(path_ptr, mode as libc::mode_t);
        if let Ok(s) = unsafe { core::ffi::CStr::from_ptr(path_ptr) }.to_str() {
            if s.contains("providers.settings") {
                log::info!("[trace-settings] mkdirat({}) -> {}", s, r);
            }
        }
        if r < 0 {
            let mut st = core::mem::MaybeUninit::<crate::syscall_handlers::Stat>::uninit();
            if crate::syscall_handlers::vfs_syscalls::stat(path_ptr, st.as_mut_ptr()) == 0 {
                return LINUX_EEXIST as usize;
            }
            return LINUX_ENOENT as usize;
        }
        0
    }
}

pub mod sys_unlinkat {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, dirfd, i32, pathname, *const c_char, flags, i32);
        let mut resolved_cstr = alloc::vec::Vec::new();
        let path_ptr = if !pathname.is_null() {
            if let Ok(s) = unsafe { core::ffi::CStr::from_ptr(pathname) }.to_str() {
                if let Some(resolved) = super::super::sys_fs::resolve_dirfd_path(dirfd, s) {
                    resolved_cstr.extend_from_slice(resolved.as_bytes());
                    resolved_cstr.push(0);
                    resolved_cstr.as_ptr() as *const c_char
                } else {
                    pathname
                }
            } else {
                pathname
            }
        } else {
            pathname
        };
        let r = if (flags & 0x200) != 0 {
            crate::syscall_handlers::vfs_syscalls::rmdir(path_ptr)
        } else {
            crate::syscall_handlers::vfs_syscalls::unlink(path_ptr)
        };
        if let Ok(s) = unsafe { core::ffi::CStr::from_ptr(path_ptr) }.to_str() {
            if s.contains("providers.settings") {
                log::info!("[trace-settings] unlinkat({}, flags=0x{:x}) -> {}", s, flags, r);
            }
        }
        if r < 0 {
            return (r as isize) as usize;
        }
        0
    }
}

pub mod sys_noop_zero {
    use super::*;

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        0
    }
}

pub mod sys_enodata {
    use super::*;

    const LINUX_ENODATA: isize = -61;

    fn accessible(addr: usize, len: usize, write: bool) -> bool {
        if addr < 4096 {
            return false;
        }
        #[cfg(all(enable_process, paging))]
        {
            use crate::mm::MemFlags;
            let Some(proc) = crate::process::current_process() else {
                return false;
            };
            let space = proc.address_space();
            let access = if write { MemFlags::WRITE } else { MemFlags::READ };
            let mut cur = addr & 0x00ff_ffff_ffff_ffff;
            let end = cur + len;
            if end > space.user_end() {
                return false;
            }
            while cur < end {
                let Some(vma) = space.find_containing(cur) else {
                    return false;
                };
                if !vma.flags().contains(MemFlags::USER | access) {
                    return false;
                }
                cur = vma.end();
            }
        }
        true
    }

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        const LABEL: &[u8] = b"u:object_r:app_data_file:s0\0";
        if ctx.nr == linux_syscalls::LinuxSysno::Fgetxattr as usize {
            return LINUX_ENODATA as usize;
        }
        map_args!(ctx.args, 0, path, *const u8, name, *const u8, value, *mut u8, size, usize);
        let matches = |ptr: *const u8, bytes: &[u8]| {
            accessible(ptr as usize, bytes.len(), false)
                && bytes.iter().enumerate().all(|(i, &b)| unsafe { *ptr.add(i) == b })
        };
        if path.is_null() || name.is_null() {
            return LINUX_EFAULT as usize;
        }
        if !matches(name, b"security.selinux\0") || !matches(path, b"/data/") {
            return LINUX_ENODATA as usize;
        }
        if size != 0 {
            if size < LABEL.len() {
                return (-34isize) as usize; // ERANGE
            }
            if !accessible(value as usize, LABEL.len(), true) {
                return LINUX_EFAULT as usize;
            }
            unsafe { core::ptr::copy_nonoverlapping(LABEL.as_ptr(), value, LABEL.len()) };
        }
        LABEL.len()
    }
}

pub mod sys_capget {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, hdrp, *mut u32, datap, *mut u32);
        if hdrp.is_null() {
            return LINUX_EFAULT as usize;
        }
        // _LINUX_CAPABILITY_VERSION_3 = 0x20080522 (2x __user_cap_data_struct = 6 u32s)
        let ver = unsafe { core::ptr::read_unaligned(hdrp) };
        if datap.is_null() {
            unsafe {
                core::ptr::write_unaligned(hdrp, 0x2008_0522);
            }
            return 0;
        }
        let words = if ver == 0x1998_0330 { 3usize } else { 6usize };
        unsafe {
            for i in 0..words {
                core::ptr::write_unaligned(datap.add(i), 0xffff_ffffu32);
            }
        }
        0
    }
}

pub mod sys_noop_one {
    use super::*;

    #[inline]
    pub fn handle_context(_ctx: &Context) -> usize {
        1
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct LinuxPollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

pub mod sys_ppoll {
    use super::*;

    const POLLIN: i16 = 0x0001;
    const POLLOUT: i16 = 0x0004;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            fds_ptr,
            *mut LinuxPollFd,
            nfds,
            usize,
            tmo_p,
            *const LinuxTimespec
        );
        let max_wait_us: u64 = if tmo_p.is_null() {
            u64::MAX
        } else {
            let ts = unsafe { core::ptr::read_unaligned(tmo_p) };
            let secs = ts.tv_sec.max(0) as u64;
            let nsecs = ts.tv_nsec.max(0) as u64;
            secs.saturating_mul(1_000_000)
                .saturating_add(nsecs / 1_000)
                .min(5_000_000)
        };
        let pid = current_android_pid();
        let start_us = time::Tick::now().as_micros() as u64;
        let count = nfds.min(256);
        loop {
            let mut ready = 0usize;
            if !fds_ptr.is_null() && count > 0 {
                for i in 0..count {
                    let mut pfd = unsafe { core::ptr::read_unaligned(fds_ptr.add(i)) };
                    pfd.revents = 0;
                    if pfd.fd >= 0 {
                        if (pfd.events & POLLIN) != 0 {
                            let readable = if super::super::sys_unix_sock::is_unix_fd(pfd.fd) {
                                super::super::sys_unix_sock::unix_has_data(pfd.fd)
                            } else if let Some(path) = super::super::sys_fs::lookup_fd_path(pfd.fd)
                            {
                                if path.starts_with("/tmp/.eventfd_") || path.starts_with("/dev/.eventfd_") {
                                    super::sys_eventfd2::is_ready(&path)
                                } else if path.starts_with("/tmp/.timerfd_") || path.starts_with("/dev/.timerfd_") {
                                    super::sys_timerfd_create::is_ready(&path)
                                } else {
                                    crate::devices::binder::has_pending_for_pid_path(pid, &path)
                                }
                            } else {
                                false
                            };
                            if readable {
                                pfd.revents |= POLLIN;
                            }
                        }
                        if (pfd.events & POLLOUT) != 0 {
                            pfd.revents |= POLLOUT;
                        }
                    }
                    if pfd.revents != 0 {
                        ready += 1;
                    }
                    unsafe { core::ptr::write_unaligned(fds_ptr.add(i), pfd) };
                }
            }
            if ready > 0
                || (time::Tick::now().as_micros() as u64).saturating_sub(start_us) >= max_wait_us
            {
                return ready;
            }
            let coarse =
                ((20u64 * (blueos_kconfig::CONFIG_TICKS_PER_SECOND as u64)) / 1000).max(1) as usize;
            scheduler::suspend_me_for::<()>(time::Tick(coarse), None);
        }
    }
}

pub mod sys_getrlimit {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, resource, u32, rlim, *mut u64);
        if rlim.is_null() {
            return LINUX_EFAULT as usize;
        }
        let (cur, max) = match resource {
            3 => (8 * 1024 * 1024u64, u64::MAX), // RLIMIT_STACK
            7 => { // RLIMIT_NOFILE
                let limit = super::super::sys_unix_sock::NOFILE as u64;
                (limit, limit)
            }
            _ => (u64::MAX, u64::MAX),
        };
        unsafe {
            *rlim.add(0) = cur;
            *rlim.add(1) = max;
        }
        0
    }
}

pub mod sys_timerfd_create {
    use super::*;
    use core::sync::atomic::AtomicUsize;

    #[derive(Clone, Copy)]
    pub(super) struct TimerFdState {
        pub(super) clockid: i32,
        pub(super) next_fire_ns: u64,
        pub(super) interval_ns: u64,
    }

    static TIMERFD_SEQ: AtomicUsize = AtomicUsize::new(1);
    pub(super) static TIMERFD_MAP: crate::sync::SpinLock<
        alloc::collections::BTreeMap<alloc::string::String, TimerFdState>,
    > = crate::sync::SpinLock::new(alloc::collections::BTreeMap::new());

    pub(super) fn now_ns_for_clock(clockid: i32) -> u64 {
        let mono = (time::Tick::now().as_micros() as u64).saturating_mul(1_000);
        if clockid == 0 || clockid == 5 {
            mono.saturating_add(1_767_225_600u64 * 1_000_000_000u64)
        } else {
            mono
        }
    }

    pub fn is_ready(path: &str) -> bool {
        let map = TIMERFD_MAP.irqsave_lock();
        if let Some(st) = map.get(path) {
            st.next_fire_ns != 0 && now_ns_for_clock(st.clockid) >= st.next_fire_ns
        } else {
            false
        }
    }

    pub fn try_read(fd: i32, buf: *mut u8, count: usize) -> Option<isize> {
        let path = super::super::sys_fs::lookup_fd_path(fd)?;
        if !path.starts_with("/tmp/.timerfd_") && !path.starts_with("/dev/.timerfd_") {
            return None;
        }
        if buf.is_null() || count < 8 {
            return Some(LINUX_EINVAL);
        }
        let mut map = TIMERFD_MAP.irqsave_lock();
        let st = match map.get_mut(&path) {
            Some(s) => s,
            None => return Some(-11), // -EAGAIN
        };
        let now = now_ns_for_clock(st.clockid);
        if st.next_fire_ns == 0 || now < st.next_fire_ns {
            return Some(-11); // -EAGAIN
        }
        let exp: u64 = if st.interval_ns > 0 {
            let elapsed = now.saturating_sub(st.next_fire_ns);
            let n = 1 + (elapsed / st.interval_ns);
            st.next_fire_ns = st.next_fire_ns.saturating_add(n.saturating_mul(st.interval_ns));
            n
        } else {
            st.next_fire_ns = 0;
            1
        };
        unsafe { core::ptr::write_unaligned(buf as *mut u64, exp) };
        Some(8)
    }

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, clockid, i32);
        let path = b"/dev/null\0";
        let fd = crate::syscall_handlers::vfs_syscalls::open(
            path.as_ptr() as *const c_char,
            libc::O_RDWR,
            0,
        );
        if fd < 0 {
            return LINUX_EINVAL as usize;
        }
        let id = TIMERFD_SEQ.fetch_add(1, Ordering::Relaxed);
        let name = alloc::format!("/tmp/.timerfd_{}", id);
        super::super::sys_fs::record_fd_path(fd, &name);
        TIMERFD_MAP.irqsave_lock().insert(
            name,
            TimerFdState {
                clockid,
                next_fire_ns: 0,
                interval_ns: 0,
            },
        );
        fd as usize
    }
}

pub mod sys_timerfd_settime {
    use super::*;

    fn ts_to_ns(sec: i64, nsec: i64) -> u64 {
        if sec <= 0 && nsec <= 0 {
            return 0;
        }
        (sec.max(0) as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(nsec.max(0) as u64)
    }

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, fd, i32, flags, i32, new_val, *const u8, old_val, *mut u8);
        if !old_val.is_null() {
            unsafe {
                core::ptr::write_bytes(old_val, 0, 32);
            }
        }
        if new_val.is_null() {
            return LINUX_EFAULT as usize;
        }
        let Some(path) = super::super::sys_fs::lookup_fd_path(fd) else {
            return 0;
        };
        if !path.starts_with("/tmp/.timerfd_") && !path.starts_with("/dev/.timerfd_") {
            return 0;
        }
        let int_sec = unsafe { core::ptr::read_unaligned(new_val as *const i64) };
        let int_nsec = unsafe { core::ptr::read_unaligned(new_val.add(8) as *const i64) };
        let val_sec = unsafe { core::ptr::read_unaligned(new_val.add(16) as *const i64) };
        let val_nsec = unsafe { core::ptr::read_unaligned(new_val.add(24) as *const i64) };
        let interval_ns = ts_to_ns(int_sec, int_nsec);
        let value_ns = ts_to_ns(val_sec, val_nsec);

        let mut map = sys_timerfd_create::TIMERFD_MAP.irqsave_lock();
        if let Some(st) = map.get_mut(&path) {
            st.interval_ns = interval_ns;
            if value_ns == 0 {
                st.next_fire_ns = 0;
            } else if (flags & 1) != 0 {
                // TFD_TIMER_ABSTIME
                st.next_fire_ns = value_ns.max(1);
            } else {
                let now = sys_timerfd_create::now_ns_for_clock(st.clockid);
                st.next_fire_ns = now.saturating_add(value_ns).max(1);
            }
        }
        0
    }
}

pub mod sys_timerfd_gettime {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, fd, i32, curr_val, *mut u8);
        if curr_val.is_null() {
            return LINUX_EFAULT as usize;
        }
        unsafe {
            core::ptr::write_bytes(curr_val, 0, 32);
        }
        if let Some(path) = super::super::sys_fs::lookup_fd_path(fd) {
            let map = sys_timerfd_create::TIMERFD_MAP.irqsave_lock();
            if let Some(st) = map.get(&path) {
                let now = sys_timerfd_create::now_ns_for_clock(st.clockid);
                let rem = st.next_fire_ns.saturating_sub(now);
                unsafe {
                    core::ptr::write_unaligned(curr_val as *mut i64, (st.interval_ns / 1_000_000_000) as i64);
                    core::ptr::write_unaligned(curr_val.add(8) as *mut i64, (st.interval_ns % 1_000_000_000) as i64);
                    core::ptr::write_unaligned(curr_val.add(16) as *mut i64, (rem / 1_000_000_000) as i64);
                    core::ptr::write_unaligned(curr_val.add(24) as *mut i64, (rem % 1_000_000_000) as i64);
                }
            }
        }
        0
    }
}

pub mod sys_gettimeofday {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, tv, *mut i64, tz, *mut i32);
        let micros = time::Tick::now().as_micros() as i64;
        if !tv.is_null() {
            unsafe {
                *tv.add(0) = 1_767_225_600i64 + (micros / 1_000_000);
                *tv.add(1) = micros % 1_000_000;
            }
        }
        if !tz.is_null() {
            unsafe {
                *tz.add(0) = 0;
                *tz.add(1) = 0;
            }
        }
        0
    }
}

pub mod sys_getrusage {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, _who, i32, usage, *mut u8);
        if usage.is_null() {
            return LINUX_EFAULT as usize;
        }
        unsafe {
            core::ptr::write_bytes(usage, 0, 144);
        }
        0
    }
}
