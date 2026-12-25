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

use super::{irq, page_fault, Context, NR_SWITCH};
use crate::{
    arch::aarch64::{disable_local_irq, enable_local_irq},
    scheduler::{self, ContextSwitchHookHolder},
    support::sideeffect,
    sync::local_context,
    syscalls::{dispatch_syscall, Context as ScContext},
};
use aarch64_cpu::registers::{ESR_EL1, FAR_EL1};
use core::{
    arch::{asm, naked_asm},
    mem::offset_of,
    sync::atomic::{compiler_fence, fence, Ordering},
};
use tock_registers::interfaces::Readable;

macro_rules! exception_handler {
    ($name:ident, $cont:path) => {
        #[unsafe(no_mangle)]
        #[unsafe(naked)]
        unsafe extern "C" fn $name() -> ! {
            naked_asm!(
                concat!(
                    crate::aarch64_save_context_prologue!(),
                    crate::aarch64_save_context!(),
                    "
                    mov x0, sp
                    bl {cont}
                    mov sp, x0
                    ",
                    crate::aarch64_restore_context!(),
                    crate::aarch64_restore_context_epilogue!(),
                    "
                    eret
                    ",
                ),
                lr = const offset_of!(self::Context, lr),
                stack_size = const core::mem::size_of::<self::Context>(),
                x0 = const offset_of!(Context, x0),
                x2 = const offset_of!(Context, x2),
                x4 = const offset_of!(Context, x4),
                x6 = const offset_of!(Context, x6),
                x8 = const offset_of!(Context, x8),
                x10 = const offset_of!(Context, x10),
                x12 = const offset_of!(Context, x12),
                x14 = const offset_of!(Context, x14),
                x16 = const offset_of!(Context, x16),
                x18 = const offset_of!(Context, x18),
                x20 = const offset_of!(Context, x20),
                x22 = const offset_of!(Context, x22),
                x24 = const offset_of!(Context, x24),
                x26 = const offset_of!(Context, x26),
                x28 = const offset_of!(Context, x28),
                spsr = const offset_of!(Context, spsr),
                elr = const offset_of!(Context, elr),
                sp_el0 = const offset_of!(Context, sp_el0),
                tpidr_el0 = const offset_of!(Context, tpidr_el0),
                v0 = const offset_of!(Context, v0),
                v2 = const offset_of!(Context, v2),
                v4 = const offset_of!(Context, v4),
                v6 = const offset_of!(Context, v6),
                v8 = const offset_of!(Context, v8),
                v10 = const offset_of!(Context, v10),
                v12 = const offset_of!(Context, v12),
                v14 = const offset_of!(Context, v14),
                v16 = const offset_of!(Context, v16),
                v18 = const offset_of!(Context, v18),
                v20 = const offset_of!(Context, v20),
                v22 = const offset_of!(Context, v22),
                v24 = const offset_of!(Context, v24),
                v26 = const offset_of!(Context, v26),
                v28 = const offset_of!(Context, v28),
                v30 = const offset_of!(Context, v30),
                fpcr = const offset_of!(Context, fpcr),
                fpsr = const offset_of!(Context, fpsr),
                cont = sym $cont,
            );
        }
    };
}

exception_handler!(el1_fiq, trap_fiq);

exception_handler!(el1_sync, trap_sync);

exception_handler!(el1_irq, trap_irq);

exception_handler!(el1_error, trap_exception);

macro_rules! unsupported_handler {
    ($name:ident, $msg:expr_2021) => {
        #[unsafe(no_mangle)]
        unsafe extern "C" fn $name() {
            unsafe {
                panic!($msg);
                asm!("b .");
            }
        }
    };
}

exception_handler!(el0_sync, trap_sync_from_el0);
exception_handler!(el0_irq, trap_irq);
exception_handler!(el0_fiq, trap_fiq);
exception_handler!(el0_error, trap_exception);

unsupported_handler!(
    current_el_sp0_not_supported,
    "exception at current EL with SP0 is not supported."
);

unsupported_handler!(
    lowerel_aarch32_not_supported,
    "lower EL using AArch32 is not supported."
);

#[unsafe(naked)]
unsafe extern "C" fn trap_sync() -> ! {
    naked_asm!(
        "
        mov x19, lr
        mov x20, x0
        bl {handle_svc}
        mov sp, x0
        mov x1, x20
        mov lr, x19
        b {might_switch}
        ",
        handle_svc = sym handle_sync,
        might_switch = sym might_switch,
    );
}

#[cfg_attr(compatible_old_toolchain, naked)]
#[cfg_attr(not(compatible_old_toolchain), unsafe(naked))]
unsafe extern "C" fn trap_sync_from_el0() -> ! {
    naked_asm!(
        "
        mov x19, lr
        bl {handle_svc}
        mov sp, x0
        mov lr, x19
        ret
        ",
        handle_svc = sym handle_sync,
    );
}

extern "C" fn might_switch(to: &mut Context, from: &mut Context) -> usize {
    let to_ptr = to as *mut _;
    let from_ptr = from as *mut _;
    debug_assert_eq!(to_ptr != from_ptr, from.x8 == NR_SWITCH);
    if to_ptr == from_ptr {
        return from_ptr as usize;
    }
    let hook_ptr = from.x0 as *mut scheduler::ContextSwitchHookHolder;
    let hook = unsafe { &mut *hook_ptr };
    scheduler::save_context_finish_hook(&mut *hook, from_ptr as usize)
}

fn prepare_for_context_switch(context: &Context) -> usize {
    let hook_ptr = context.x0 as *const ContextSwitchHookHolder;
    let hook = unsafe { &*hook_ptr };
    scheduler::spin_until_ready_to_run(unsafe { hook.next_thread() })
}

extern "C" fn handle_sync(context: &mut Context) -> usize {
    use ESR_EL1::EC::Value::*;
    let esr = ESR_EL1.get();
    match ESR_EL1::EC.read_as_enum(esr) {
        Some(ec) => match ec {
            SVC64 => {
                local_context::assert_can_switch();
                // Both EL0 and EL1 enter here. Only an EL1 SVC can supply
                // the kernel switch hook in x0. SPSR.M[3:0] is zero for EL0t.
                if context.x8 == NR_SWITCH && (context.spsr & 0xf) != 0 {
                    return prepare_for_context_switch(context);
                }
                compiler_fence(Ordering::SeqCst);
                let sc = ScContext {
                    nr: context.x8,
                    args: [
                        context.x0, context.x1, context.x2, context.x3, context.x4, context.x5,
                    ],
                };
                unsafe { enable_local_irq() };
                context.x0 = dispatch_syscall(&sc);
                disable_local_irq();
                local_context::assert_can_switch();
                compiler_fence(Ordering::SeqCst);
            }
            InstrAbortLowerEL | InstrAbortCurrentEL | DataAbortLowerEL | DataAbortCurrentEL => {
                if let Some(fault) = page_fault::decode(esr, || FAR_EL1.get()) {
                    #[cfg(all(paging, enable_process))]
                    if matches!(ec, InstrAbortLowerEL | DataAbortLowerEL) {
                        if let Some(proc) = crate::process::current_process() {
                            if proc.address_space().resolve_page_fault(&fault).is_ok() {
                                return context as *const _ as usize;
                            }
                            drop(proc);
                        }
                        #[cfg(syscall_mode = "linux_abi")]
                        {
                            let faddr = fault.fault_address.map_or(0, |a| a.into_raw());
                            let is_perm = matches!(
                                fault.kind,
                                Some(crate::mm::page_fault::PageFaultKind::Permission)
                            );
                            if crate::syscall_handlers::linux_abi::sys_basic::try_deliver_sigsegv(
                                context, faddr, is_perm,
                            ) {
                                return context as *const _ as usize;
                            }
                        }
                        crate::mm::page_fault::handle_user_page_fault(&fault, context.elr, context.lr, context.x0);
                        return context as *const _ as usize;
                    }
                    #[cfg(all(paging, enable_process))]
                    if matches!(ec, DataAbortCurrentEL) {
                        if let Some(raw) = fault.fault_address.map(|a| a.into_raw()) {
                            // TTBR0 user address (bit 55 == 0), stripping AArch64 TBI0 tag byte (e.g. Scudo 0xb4...)
                            if (raw & (1usize << 55)) == 0 {
                                let mut untagged = fault;
                                untagged.fault_address =
                                    Some(crate::mm::VirtualAddress::new(raw & 0x00ff_ffff_ffff_ffff));
                                if let Some(proc) = crate::process::current_process() {
                                    if proc.address_space().resolve_page_fault(&untagged).is_ok() {
                                        return context as *const _ as usize;
                                    }
                                }
                            }
                        }
                    }
                    panic!(
                        "{fault}, ELR_EL1={:#x}, LR={:#x}, ESR_EL1={esr:#x}",
                        context.elr, context.lr
                    );
                }
                show_exception(esr, context)
            }
            _ => {
                if ESR_EL1::EC.read(esr) == 0x18 && (context.spsr & 0xf) == 0 {
                    if try_emulate_el0_sys_insn(esr, context) {
                        return context as *const _ as usize;
                    }
                }
                show_exception(esr, context)
            }
        },
        _ => {
            if ESR_EL1::EC.read(esr) == 0x18 && (context.spsr & 0xf) == 0 {
                if try_emulate_el0_sys_insn(esr, context) {
                    return context as *const _ as usize;
                }
            }
            panic!(
                "Unhandled exception: ESR_EL1={:#x}\n======== error stack ======== \n{}",
                esr, context
            )
        }
    };
    context as *const _ as usize
}

/// Emulate EL0 trapped MRS/SYS instructions (EC=0x18) just like Linux `arch/arm64/kernel/traps.c`:
/// CPU ID/feature register reads (`MIDR_EL1`, `ID_AA64*`, `CTR_EL0`, `DCZID_EL0`) and
/// EL0 cache maintenance (`DC CVAU/CVAC/CIVAC`, `IC IVAU`) used by ART JIT `__builtin___clear_cache`.
fn try_emulate_el0_sys_insn(esr: u64, context: &mut Context) -> bool {
    let iss = esr & 0x01ff_ffff;
    let direction = iss & 1; // 1 = MRS (read), 0 = MSR/SYS (write / cache maint)
    let crm = (iss >> 1) & 0xf;
    let rt = ((iss >> 5) & 0x1f) as usize;
    let crn = (iss >> 10) & 0xf;
    let op1 = (iss >> 14) & 0x7;
    let op2 = (iss >> 17) & 0x7;
    let op0 = (iss >> 20) & 0x3;

    // Ensure UCI(26), UCT(15), DZE(14) are enabled on this core so future EL0 cache ops run natively.
    let sctlr_updated = unsafe {
        let mut sctlr: u64;
        core::arch::asm!("mrs {}, sctlr_el1", out(reg) sctlr, options(nomem, nostack));
        let want = sctlr | (1 << 26) | (1 << 15) | (1 << 14);
        if want != sctlr {
            core::arch::asm!("msr sctlr_el1, {}\nisb", in(reg) want, options(nomem, nostack));
            true
        } else {
            false
        }
    };

    // SYS cache maintenance instructions (op0 == 1, op1 == 3, crn == 7):
    // If we just enabled UCI/DZE on this core, safely retry the instruction at EL0
    // (avoids executing EL1 cache ops on an unchecked user VA).
    if direction == 0 && op0 == 1 && op1 == 3 && crn == 7 {
        let is_known_cache_op = matches!(
            (crm, op2),
            (4, 1) | (5, 1) | (10, 1) | (11, 1) | (14, 1)
        );
        if !is_known_cache_op {
            return false;
        }
        if sctlr_updated {
            return true; // Retry natively at EL0 without advancing ELR
        }
        let va: usize = if rt < 31 {
            unsafe { *(&context.x0 as *const usize).add(rt) }
        } else {
            0
        };
        if (va & (1usize << 55)) != 0 {
            return false;
        }
        match (crm, op2) {
            (4, 1) => unsafe {
                core::arch::asm!("dc zva, {}", in(reg) va, options(nostack));
            },
            (11, 1) => unsafe {
                core::arch::asm!("dc cvau, {}\ndsb ish", in(reg) va, options(nostack));
            },
            (10, 1) => unsafe {
                core::arch::asm!("dc cvac, {}\ndsb ish", in(reg) va, options(nostack));
            },
            (14, 1) => unsafe {
                core::arch::asm!("dc civac, {}\ndsb ish", in(reg) va, options(nostack));
            },
            (5, 1) => unsafe {
                core::arch::asm!("ic ivau, {}\ndsb ish\nisb", in(reg) va, options(nostack));
            },
            _ => return false,
        }
        context.elr = context.elr.wrapping_add(4);
        return true;
    }

    if direction == 1 {
        let val: u64 = match (op0, op1, crn, crm, op2) {
            (3, 3, 0, 0, 1) => {
                let v: u64;
                unsafe { core::arch::asm!("mrs {}, ctr_el0", out(reg) v, options(nomem, nostack)) };
                v
            }
            (3, 3, 0, 0, 7) => {
                let v: u64;
                unsafe { core::arch::asm!("mrs {}, dczid_el0", out(reg) v, options(nomem, nostack)) };
                v
            }
            (3, 0, 0, 0, 0) => {
                let v: u64;
                unsafe { core::arch::asm!("mrs {}, midr_el1", out(reg) v, options(nomem, nostack)) };
                v
            }
            (3, 0, 0, 4, 0) => {
                let v: u64;
                unsafe { core::arch::asm!("mrs {}, id_aa64pfr0_el1", out(reg) v, options(nomem, nostack)) };
                v
            }
            (3, 0, 0, 6, 0) => {
                let v: u64;
                unsafe { core::arch::asm!("mrs {}, id_aa64isar0_el1", out(reg) v, options(nomem, nostack)) };
                v
            }
            (3, 0, 0, 6, 1) => {
                let v: u64;
                unsafe { core::arch::asm!("mrs {}, id_aa64isar1_el1", out(reg) v, options(nomem, nostack)) };
                v
            }
            (3, 0, 0, 7, 0) => {
                let v: u64;
                unsafe { core::arch::asm!("mrs {}, id_aa64mmfr0_el1", out(reg) v, options(nomem, nostack)) };
                v
            }
            (3, 0, 0, _, _) => 0,
            _ => return false,
        };
        if rt < 31 {
            unsafe {
                let regs = &mut context.x0 as *mut usize;
                *regs.add(rt) = val as usize;
            }
        }
        context.elr = context.elr.wrapping_add(4);
        return true;
    }

    false
}

extern "C" fn trap_exception(context: &mut Context) -> usize {
    show_exception(ESR_EL1.get(), context)
}

extern "C" fn trap_irq(context: &mut Context) -> usize {
    let sp = context as *const _ as usize;
    let irq = irq::get_interrupt();
    let id = u32::from(irq);
    if id < 1020 {
        let _ = irq::trigger_irq(irq);
        irq::end_interrupt(irq);
    }
    local_context::assert_irqs_can_enable();
    sp
}

extern "C" fn trap_fiq(context: &mut Context) -> usize {
    let sp = context as *const _ as usize;
    let fiq = irq::get_interrupt();
    let id = u32::from(fiq);
    if id < 1020 {
        let _ = irq::trigger_irq(fiq);
        irq::end_interrupt(fiq);
    }
    local_context::assert_irqs_can_enable();
    sp
}

#[cold]
fn show_exception(esr: u64, context: &Context) -> ! {
    match ESR_EL1::EC.read(esr) {
        0x00 => panic!("Unknown reason Exceptions\n======== error stack ======== \n{}",context),
        0x01 => panic!("WFI or WFE instruction\n======== error stack ======== \n{}",context),
        0x03 => panic!("MCR or MRC access to CP15a that is not reported using EC 0x00\n======== error stack ======== \n{}",context),
        0x04 => panic!("MCRR or MRRC access to CP15a that is not reported using EC 0x00\n======== error stack ======== \n{}",context),
        0x05 => panic!("MCR or MRC access to CP14a\n======== error stack ======== \n{}",context),
        0x06 => panic!("LDC or STC access to CP14a\n======== error stack ======== \n{}",context),
        0x07 => panic!("Access to SIMD or floating-point registersa, excluding (HCR_EL2.TGE==1) traps\n======== error stack ======== \n{}",context),
        0x08 => panic!("MCR or MRC access to CP10 that is not reported using EC 0x07. This applies only to ID Group trapsd\n======== error stack ======== \n{}",context),
        0x0c => panic!("MRRC access to CP14a\n======== error stack ======== \n{}",context),
        0x0e => panic!("Illegal Execution State\n======== error stack ======== \n{}",context),
        0x11 => panic!("SVC call from Aarch32\n======== error stack ======== \n{}",context),
        0x12 => panic!("HVC instruction execution, when HVC is not disabled\n======== error stack ======== \n{}",context),
        0x13 => panic!("SMC instruction execution, when SMC is not disabled\n======== error stack ======== \n{}",context),
        0x15 => panic!("SVC call from AArch64 state\n======== error stack ======== \n{}",context),
        0x16 => panic!("HVC instruction execution, when HVC is not disabled\n======== error stack ======== \n{}",context),
        0x17 => panic!("SMC instruction execution, when SMC is not disabled\n======== error stack ======== \n{}",context),
        0x18 => panic!("MSR, MRS, or System instruction execution, that is not reported using EC 0x00, 0x01, or 0x07\n======== error stack ======== \n{}",context),
        0x20 => panic!("Instruction Abort from a lower Exception level\n======== error stack ======== \n{}",context),
        0x21 => panic!("Instruction Abort taken without a change in Exception level\n======== error stack ======== \n{}",context),
        0x22 => panic!("Misaligned PC exception\n======== error stack ======== \n{}",context),
        0x24 => panic!(" Data Abort from a lower Exception levelh\n======== error stack ======== \n{}",context),
        0x25 => panic!("Data Abort taken without a change in Exception level\n======== error stack ======== \n{}",context),
        0x26 => panic!("Stack Pointer Alignment exception\n======== error stack ======== \n{}",context),
        0x28 => panic!("Floating-point exception, if supported\n======== error stack ======== \n{}",context),
        0x2C => panic!("Floating-point exception, if supported\n======== error stack ======== \n{}",context),
        0x2F => panic!("SError interrupt\n======== error stack ======== \n{}",context),
        0x30 => panic!("Breakpoint exception from a lower Exception level\n======== error stack ======== \n{}",context),
        0x31 => panic!("Breakpoint exception taken without a change in Exception level\n======== error stack ======== \n{}",context),
        0x32 => panic!("Software Step exception from a lower Exception level\n======== error stack ======== \n{}",context),
        0x33 => panic!("Software Step exception taken without a change in Exception level\n======== error stack ======== \n{}",context),
        0x34 => panic!("Watchpoint exception from a lower Exception level\n======== error stack ======== \n{}",context),
        0x35 => panic!("Watchpoint exception taken without a change in Exception level\n======== error stack ======== \n{}",context),
        0x38 => panic!("BKPT instruction execution\n======== error stack ======== \n{}",context),
        0x3A => panic!("Vector catch exception from AArch32 state\n======== error stack ======== \n{}",context),
        0x3C => panic!("BRK instruction execution\n======== error stack ======== \n{}",context),
        _ => todo!(),
    }
}
