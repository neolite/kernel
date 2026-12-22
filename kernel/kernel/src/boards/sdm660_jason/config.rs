// Board hardware map for Xiaomi Mi Note 3 (Qualcomm Snapdragon 660, codename: jason)
// Verified directly from live /proc/iomem and /sys/firmware/fdt on device 7279068.

use crate::{
    arch::irq::IrqNumber,
    mm::{kernel_phys_to_virt, memory_bank::MemoryBank, PhysicalAddress},
};

pub const GENERIC_TIMER_IRQNUM: IrqNumber = IrqNumber::new(30);
pub const HEAP_SIZE: u64 = 64 * 1024 * 1024;
pub const PSCI_BASE: u32 = 0x84000000;

// SDM660 MPIDR affinities (boot core first).
pub(crate) const CPU_AFFINITIES: [usize; blueos_kconfig::CONFIG_NUM_CORES as usize] = [0x000];

// Qualcomm SDM660 ARM GICv3 (/soc/interrupt-controller@17a00000)
pub const GICD: usize = kernel_phys_to_virt(PhysicalAddress::new(0x17a0_0000)).into_raw();
pub const GICR: usize = kernel_phys_to_virt(PhysicalAddress::new(0x17b0_0000)).into_raw();

// Qualcomm SDM660 MDSS MDP + LK cont_splash_mem (1080x1920 32bpp XRGB8888)
pub const FB_PHYS_ADDR: usize = 0x9d40_0000;
pub const FB_VIRT_ADDR: usize = kernel_phys_to_virt(PhysicalAddress::new(FB_PHYS_ADDR)).into_raw();
pub const FB_WIDTH: usize = 1080;
pub const FB_HEIGHT: usize = 1920;
pub const MDP_CTL0_FLUSH_VIRT: usize =
    kernel_phys_to_virt(PhysicalAddress::new(0x0c90_3018)).into_raw();
pub const MDP_CTL0_START_VIRT: usize =
    kernel_phys_to_virt(PhysicalAddress::new(0x0c90_301c)).into_raw();

// Qualcomm SDM660 eMMC 5.1 SDHCI (/soc/sdhci@c0c4000)
pub const SDHCI_BASE: usize = kernel_phys_to_virt(PhysicalAddress::new(0x0c0c_4000)).into_raw();

// Physical DRAM range for buddy allocator (low 86 MiB block containing kernel at 0x8008_0000)
pub const PHYS_DRAM_BASE: usize = 0x8000_0000;
pub const PHYS_DRAM_SIZE: usize = 0x0560_0000;

// Offset from the 2MiB-aligned base, published in the arm64 Image header (0x80000).
pub const TEXT_OFFSET: usize =
    blueos_kconfig::CONFIG_KERNEL_PHYS_BASE as usize % (2 * 1024 * 1024);

// Keep MMIO last so device attributes take precedence in shared bootstrap blocks.
// Note: cont_splash_mem (0x9d40_0000..0x9f80_0000) is mapped as MMIO so the buddy allocator
// never overwrites our active display framebuffer and pixel writes bypass D-cache staleness.
pub const MEMORY_BANKS: &[MemoryBank] = &[
    // Kernel RAM (86 MiB, contains kernel Image at 0x8008_0000)
    MemoryBank::RAM((
        PhysicalAddress::new(0x8000_0000),
        PhysicalAddress::new(0x8560_0000),
    )),
    // High RAM (512 MiB window starting at 0xb040_0000 for paged heap & future userspace)
    MemoryBank::RAM((
        PhysicalAddress::new(0xb040_0000),
        PhysicalAddress::new(0xd040_0000),
    )),
    // eMMC 5.1 SDHCI
    MemoryBank::MMIO((
        PhysicalAddress::new(0x0c0c_4000),
        PhysicalAddress::new(0x0c0c_6000),
    )),
    // MDSS MDP display controller
    MemoryBank::MMIO((
        PhysicalAddress::new(0x0c90_0000),
        PhysicalAddress::new(0x0c99_0000),
    )),
    // ARM GICv3 Distributor + Redistributor
    MemoryBank::MMIO((
        PhysicalAddress::new(0x17a0_0000),
        PhysicalAddress::new(0x17a1_0000),
    )),
    MemoryBank::MMIO((
        PhysicalAddress::new(0x17b0_0000),
        PhysicalAddress::new(0x17c0_0000),
    )),
    // LK cont_splash_mem framebuffer (36 MiB, 1080x1920 32bpp XRGB8888)
    MemoryBank::MMIO((
        PhysicalAddress::new(0x9d40_0000),
        PhysicalAddress::new(0x9f80_0000),
    )),
];
