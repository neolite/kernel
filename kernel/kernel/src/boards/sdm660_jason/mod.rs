// Vivo BlueOS Rust Kernel board support for Xiaomi Mi Note 3 (Qualcomm SDM660, jason)

mod config;
mod fb_console;

use crate::{arch, arch::irq, scheduler, support::SmpStagedInit};
use alloc::boxed::Box;
use blueos_hal::isr::IsrDesc;
use blueos_kconfig::CONFIG_NUM_CORES;

pub(crate) use config::{CPU_AFFINITIES, MEMORY_BANKS};
pub use config::{PHYS_DRAM_BASE, PHYS_DRAM_SIZE, TEXT_OFFSET};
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
        crate::kprintln!("=== VIVO BLUEOS RUST KERNEL ===");
        crate::kprintln!("BOARD: XIAOMI MI NOTE 3 (SDM660 / JASON)");
        crate::kprintln!(
            "[1/4] MMU + KERNEL_SPACE + VBAR: OK (EL={})",
            (el >> 2) & 3
        );
        crate::kprintln!(
            "      MPIDR=0x{:x} MIDR=0x{:x}",
            mpidr,
            midr
        );
        crate::kprintln!(
            "      TTBR1=0x{:x} HEAP_BOX=0x{:x}",
            ttbr1,
            heap_ptr
        );
        crate::kprintln!("[2/4] INIT GICV3 @ 0x17A00000 / 0x17B00000...");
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
    STAGING.run(5, false, || {
        irq::enable_irq_with_priority(
            config::GENERIC_TIMER_IRQNUM,
            arch::current_cpu_id(),
            irq::Priority::Normal,
        );
    });
    crate::kprintln!("[3/4] GICV3 + CPU_INIT + TIMER IRQ 30: OK!");
    #[cfg(smp)]
    STAGING.run(6, true, || arch::secondary_cpu_setup(config::PSCI_BASE));
    #[cfg(smp)]
    if arch::current_cpu_id() != 0 {
        scheduler::wait_and_then_start_schedule();
        unreachable!("Secondary cores should have jumped to the scheduler");
    }

    let _ = arch::irq::register_handler(config::GENERIC_TIMER_IRQNUM, Box::new(TimerIrq {}));
    crate::kprintln!("[4/4] TIMER HANDLER REGISTERED -> STARTING SCHEDULER...");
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
        if t == 1 || (t <= 1000 && t % 100 == 0) {
            crate::kprintln!("[IRQ 30] GENERIC TIMER TICK={} ({}s)", t, t / 100);
        }
        crate::time::handle_clock_interrupt();
    }
}
