// Vivo BlueOS Rust Kernel board support for Xiaomi Mi Note 3 (Qualcomm SDM660, jason)

mod config;
mod fb_console;

use crate::{arch, arch::irq, scheduler, support::SmpStagedInit};
use alloc::boxed::Box;
use blueos_hal::isr::IsrDesc;
use blueos_kconfig::CONFIG_NUM_CORES;

pub(crate) use config::{CPU_AFFINITIES, MEMORY_BANKS};
pub use config::{PHYS_DRAM_BASE, PHYS_DRAM_SIZE, TEXT_OFFSET};
pub use fb_console::panic_write_line;
pub type ClockImpl = crate::devices::clock::gic_generic_timer::GenericClock;

static STAGING: SmpStagedInit = SmpStagedInit::new();

pub(crate) fn init() {
    STAGING.run(0, true, crate::boot::init_runtime);
    STAGING.run(1, true, || {
        #[cfg(paging)]
        {
            let regions = crate::mm::memory_bank::create_memory_region_from_memory_bank(
                crate::boards::MEMORY_BANKS,
            );
            crate::boot::init_frames(&regions);
            crate::mm::kernel_space::init_kernel_space(&regions)
                .expect("failed to initialize kernel address space");
            crate::allocator::init_paged_heap().expect("failed to initialize page heap");
        }
        #[cfg(not(paging))]
        crate::boot::init_heap();
    });
    STAGING.run(2, false, || {
        #[cfg(paging)]
        {
            use crate::mm::kernel_space::KernelAddressSpace;
            let space = KernelAddressSpace::get().expect("kernel address space not initialized");
            unsafe { arch::mmu::activate_kernel_table(space.root_address()) };
        }
        arch::vector::init();
    });
    {
        let (mpidr, midr, ttbr1, el): (u64, u64, u64, u64);
        unsafe {
            core::arch::asm!(
                "mrs {0}, mpidr_el1",
                "mrs {1}, midr_el1",
                "mrs {2}, ttbr1_el1",
                "mrs {3}, CurrentEL",
                out(reg) mpidr,
                out(reg) midr,
                out(reg) ttbr1,
                out(reg) el,
                options(nomem, nostack),
            );
        }
        let heap_probe = Box::new(0xB10E_0500_u64);
        let heap_ptr = &*heap_probe as *const u64 as usize;
        crate::kearly_println!("=== VIVO BLUEOS RUST KERNEL ===");
        crate::kearly_println!("BOARD: XIAOMI MI NOTE 3 (SDM660 / JASON)");
        crate::kearly_println!(
            "[1/4] MMU + KERNEL_SPACE + VBAR: OK (EL={})",
            (el >> 2) & 3
        );
        crate::kearly_println!("      MPIDR=0x{:x} MIDR=0x{:x}", mpidr, midr);
        crate::kearly_println!("      TTBR1=0x{:x} HEAP_BOX=0x{:x}", ttbr1, heap_ptr);
        crate::kearly_println!("[2/4] INIT GICV3 @ 0x17A00000 / 0x17B00000...");
    }
    STAGING.run(3, true, || unsafe {
        arch::irq::init(
            config::GICD as u64,
            config::GICR as u64,
            CONFIG_NUM_CORES as usize,
            false,
        )
    });
    STAGING.run(4, false, arch::irq::cpu_init);
    let _ = arch::irq::register_handler(config::GENERIC_TIMER_IRQNUM, Box::new(TimerIrq {}));
    STAGING.run(5, false, || {
        irq::set_trigger(
            config::GENERIC_TIMER_IRQNUM,
            arch::current_cpu_id(),
            irq::IrqTrigger::Level,
        );
        irq::enable_irq_with_priority(
            config::GENERIC_TIMER_IRQNUM,
            arch::current_cpu_id(),
            irq::Priority::Normal,
        );
    });
    // Ensure GICv3 Non-Secure Group 1 delivery is explicitly enabled for CPU0 under Qualcomm TZ.
    {
        let gicr_waker_ptr = (config::GICR + 0x0014) as *mut u32;
        let gicr_sgi_base = config::GICR + 0x1_0000;
        let gicd_ctlr_ptr = config::GICD as *mut u32;
        unsafe {
            // Wake redistributor: clear ProcessorSleep (bit 1), wait for ChildrenAsleep (bit 2) == 0
            let mut waker = core::ptr::read_volatile(gicr_waker_ptr);
            waker &= !(1 << 1);
            core::ptr::write_volatile(gicr_waker_ptr, waker);
            for _ in 0..100_000u32 {
                if (core::ptr::read_volatile(gicr_waker_ptr) & (1 << 2)) == 0 {
                    break;
                }
            }
            // Route all SGI/PPIs (0..31) to Non-Secure Group 1 (IGROUPR0=1, IGRPMODR0=0)
            core::ptr::write_volatile((gicr_sgi_base + 0x0080) as *mut u32, 0xFFFF_FFFF);
            core::ptr::write_volatile((gicr_sgi_base + 0x0D00) as *mut u32, 0x0000_0000);
            // Set PPI 18 priority = 0x80 (higher priority than PMR=0xFF)
            core::ptr::write_volatile((gicr_sgi_base + 0x0400 + 18) as *mut u8, 0x80);
            // Enable GICD Group 1 NS + ARE_NS if writable at NS-EL1
            let ctlr = core::ptr::read_volatile(gicd_ctlr_ptr);
            core::ptr::write_volatile(gicd_ctlr_ptr, ctlr | (1 << 4) | (1 << 1));
            // Configure CPU interface for Group 1 NS (SRE=1, PMR=0xFF, BPR1=0, EOImode=0, IGRPEN1=1)
            core::arch::asm!(
                "mrs x9, S3_0_C12_C12_5",  // ICC_SRE_EL1
                "orr x9, x9, #1",
                "msr S3_0_C12_C12_5, x9",
                "isb",
                "mov x9, #0xff",
                "msr S3_0_C4_C6_0, x9",    // ICC_PMR_EL1
                "msr S3_0_C12_C12_3, xzr", // ICC_BPR1_EL1 = 0
                "msr S3_0_C12_C12_4, xzr", // ICC_CTLR_EL1 = 0 (EOImode=0)
                "mov x9, #1",
                "msr S3_0_C12_C12_7, x9",  // ICC_IGRPEN1_EL1 = 1
                "isb",
                out("x9") _,
                options(nomem, nostack),
            );
        }

        let ispend_before =
            unsafe { core::ptr::read_volatile((gicr_sgi_base + 0x0200) as *const u32) };
        let (cntfrq, cnt0): (u64, u64);
        unsafe {
            core::arch::asm!(
                "mrs {0}, cntfrq_el0",
                "mrs {1}, cntpct_el0",
                out(reg) cntfrq,
                out(reg) cnt0,
                options(nomem, nostack),
            );
            let target = cnt0 + (cntfrq / 200).max(10_000);
            core::arch::asm!(
                "msr cntp_cval_el0, {0}",
                "mov x9, #1",
                "msr cntp_ctl_el0, x9",
                "isb",
                in(reg) target,
                out("x9") _,
                options(nomem, nostack),
            );
        }
        let mut ctl_after: u64 = 0;
        for _ in 0..2_000_000u32 {
            unsafe {
                core::arch::asm!("mrs {0}, cntp_ctl_el0", out(reg) ctl_after, options(nomem, nostack));
            }
            if (ctl_after & 4) != 0 {
                break;
            }
        }
        let ispend_after =
            unsafe { core::ptr::read_volatile((gicr_sgi_base + 0x0200) as *const u32) };
        let isenabler =
            unsafe { core::ptr::read_volatile((gicr_sgi_base + 0x0100) as *const u32) };
        let igroupr0 =
            unsafe { core::ptr::read_volatile((gicr_sgi_base + 0x0080) as *const u32) };
        let waker_val = unsafe { core::ptr::read_volatile(gicr_waker_ptr) };
        let (hppir1, grpen1, pmr, icc_ctlr): (u64, u64, u64, u64);
        unsafe {
            core::arch::asm!(
                "mrs {0}, S3_0_C12_C12_2", // ICC_HPPIR1_EL1
                "mrs {1}, S3_0_C12_C12_7", // ICC_IGRPEN1_EL1
                "mrs {2}, S3_0_C4_C6_0",   // ICC_PMR_EL1
                "mrs {3}, S3_0_C12_C12_4", // ICC_CTLR_EL1
                out(reg) hppir1,
                out(reg) grpen1,
                out(reg) pmr,
                out(reg) icc_ctlr,
                options(nomem, nostack),
            );
            // Disarm test timer cleanly before scheduler takes over.
            core::arch::asm!("msr cntp_ctl_el0, xzr", "isb", options(nomem, nostack));
        }
        crate::kearly_println!(
            "[3/4] GICV3 + TIMER IRQ {} (LEVEL) SELF-TEST:",
            u32::from(config::GENERIC_TIMER_IRQNUM)
        );
        crate::kearly_println!(
            "      CNTFRQ={} CTL=0x{:x} ISEN=0x{:08x}",
            cntfrq,
            ctl_after,
            isenabler
        );
        crate::kearly_println!(
            "      ISPENDR0: 0x{:08x} -> 0x{:08x}",
            ispend_before,
            ispend_after
        );
        crate::kearly_println!(
            "      IGRP0=0x{:08x} WAKER=0x{:x} HPPIR1={}",
            igroupr0,
            waker_val,
            hppir1
        );
        crate::kearly_println!(
            "      GRPEN1=0x{:x} PMR=0x{:x} ICC_CTLR=0x{:x}",
            grpen1,
            pmr,
            icc_ctlr
        );
    }
    #[cfg(smp)]
    STAGING.run(6, true, || arch::secondary_cpu_setup(config::PSCI_BASE));
    #[cfg(smp)]
    if arch::current_cpu_id() != 0 {
        scheduler::wait_and_then_start_schedule();
        unreachable!("Secondary cores should have jumped to the scheduler");
    }

    crate::kearly_println!("[4/4] TIMER HANDLER READY -> STARTING SCHEDULER...");
}

crate::define_peripheral! {
    (console_uart, fb_console::FbConsoleUart, fb_console::FbConsoleUart::new()),
}

crate::define_pin_states!(None);

static TIMER_IRQ_TICKS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub struct TimerIrq;
impl IsrDesc for TimerIrq {
    fn service_isr(&self) {
        let t = TIMER_IRQ_TICKS.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
        if t <= 5 || t % 20 == 0 {
            crate::kearly_println!("[IRQ 18] TIMER FIRED #{}", t);
        }
        crate::time::handle_clock_interrupt();
    }
}
