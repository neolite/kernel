// Vivo BlueOS Rust Kernel board support for Xiaomi Mi Note 3 (Qualcomm SDM660, jason)

mod adb_proto;
mod config;
mod fb_console;
pub mod framebuffer;
mod gpt;
pub mod payload;
pub mod sdhci;
pub mod touch;
pub mod usb_adb;
pub use config::{GCC_BASE, IMEM_RESTART_REASON_VIRT, SDHCI_VENDOR_BASE};

use crate::{arch, arch::irq, scheduler, support::SmpStagedInit};
use alloc::boxed::Box;
use blueos_hal::isr::IsrDesc;
use blueos_kconfig::CONFIG_NUM_CORES;

pub(crate) use config::{CPU_AFFINITIES, MEMORY_BANKS};
pub use config::{PHYS_DRAM_BASE, PHYS_DRAM_SIZE, TEXT_OFFSET};
pub use fb_console::panic_write_line;
pub type ClockImpl = crate::devices::clock::gic_generic_timer::GenericClock;

static STAGING: SmpStagedInit = SmpStagedInit::new();
static SMP_ONLINE_MASK: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

fn find_gicr_for_current_cpu() -> usize {
    let mpidr: u64;
    unsafe {
        core::arch::asm!("mrs {}, mpidr_el1", out(reg) mpidr, options(nomem, nostack));
    }
    let aff = (((mpidr >> 32) & 0xff) << 24) | (mpidr & 0x00ff_ffff);
    for i in 0..8usize {
        let base = config::GICR + i * 0x2_0000;
        let hi = unsafe { core::ptr::read_volatile((base + 0x0c) as *const u32) } as u64;
        if hi == aff {
            return base;
        }
    }
    config::GICR + arch::current_cpu_id() * 0x2_0000
}

fn enable_gicv3_group1_ns_current_cpu() -> usize {
    let gicr_base = find_gicr_for_current_cpu();
    let gicr_waker_ptr = (gicr_base + 0x0014) as *mut u32;
    let gicr_sgi_base = gicr_base + 0x1_0000;
    let gicd_ctlr_ptr = config::GICD as *mut u32;
    unsafe {
        // Wake this CPU's redistributor: clear ProcessorSleep (bit 1), wait for ChildrenAsleep == 0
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
        // Set SGI 1 (IPI) + PPI 18 (Timer) priority = 0x80 and enable both on this core
        core::ptr::write_volatile((gicr_sgi_base + 0x0400 + 1) as *mut u8, 0x80);
        core::ptr::write_volatile((gicr_sgi_base + 0x0400 + 18) as *mut u8, 0x80);
        core::ptr::write_volatile((gicr_sgi_base + 0x0100) as *mut u32, (1 << 1) | (1 << 18));
        if arch::current_cpu_id() == 0 {
            let ctlr = core::ptr::read_volatile(gicd_ctlr_ptr);
            core::ptr::write_volatile(gicd_ctlr_ptr, ctlr | (1 << 4) | (1 << 1));
        }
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
    gicr_base
}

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
    let cpu_id = arch::current_cpu_id();
    if cpu_id == 0 {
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
        crate::kearly_println!("=== VIVO BLUEOS RUST KERNEL (SMP 8-CORE) ===");
        crate::kearly_println!("BOARD: XIAOMI MI NOTE 3 (SDM660 / JASON)");
        crate::kearly_println!(
            "[1/4] MMU + KERNEL_SPACE + VBAR: OK (EL={})",
            (el >> 2) & 3
        );
        crate::kearly_println!("      MPIDR=0x{:x} MIDR=0x{:x}", mpidr, midr);
        crate::kearly_println!("      TTBR1=0x{:x} HEAP_BOX=0x{:x}", ttbr1, heap_ptr);
        crate::kearly_println!("[2/4] INIT GICV3 (8 CORES) @ 0x17A00000 / 0x17B00000...");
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
    if cpu_id == 0 {
        let _ = arch::irq::register_handler(config::GENERIC_TIMER_IRQNUM, Box::new(TimerIrq {}));
    }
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
    let _gicr_base = enable_gicv3_group1_ns_current_cpu();
    SMP_ONLINE_MASK.fetch_or(1u32 << cpu_id, core::sync::atomic::Ordering::Release);
    if cpu_id != 0 {
        let mpidr: u64;
        unsafe {
            core::arch::asm!("mrs {}, mpidr_el1", out(reg) mpidr, options(nomem, nostack));
        }
        crate::kearly_println!("[SMP] CPU{} ONLINE (MPIDR=0x{:x})", cpu_id, mpidr);
    } else {
        crate::kearly_println!("[3/4] GICV3 + IRQ 18 GROUP1-NS: OK -> WAKING 7 CORES...");
    }

    #[cfg(smp)]
    STAGING.run(6, true, || arch::secondary_cpu_setup(config::PSCI_BASE));
    #[cfg(smp)]
    if cpu_id != 0 {
        scheduler::wait_and_then_start_schedule();
        unreachable!("Secondary cores should have jumped to the scheduler");
    }

    #[cfg(smp)]
    {
        // Wait up to ~1s for all secondary Kryo 260 cores to check in.
        let target_mask = (1u32 << (CONFIG_NUM_CORES as u32)) - 1;
        for _ in 0..5_000_000u32 {
            if SMP_ONLINE_MASK.load(core::sync::atomic::Ordering::Acquire) == target_mask {
                break;
            }
            core::hint::spin_loop();
        }
        let mask = SMP_ONLINE_MASK.load(core::sync::atomic::Ordering::Acquire);
        crate::kearly_println!(
            "[4/4] SMP ONLINE: {}/{} CORES (MASK=0x{:02x}) -> SCHEDULER!",
            mask.count_ones(),
            CONFIG_NUM_CORES,
            mask
        );
    }
    #[cfg(not(smp))]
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
        if t == 1 {
            crate::kearly_println!("[IRQ 18] FIRST HARDWARE TIMER INTERRUPT FIRED!");
        }
        crate::time::handle_clock_interrupt();
    }
}
