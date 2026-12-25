// Board hardware map for Xiaomi Mi Note 3 (Qualcomm Snapdragon 660, codename: jason)
// Verified directly from live /proc/iomem and /sys/firmware/fdt on device 7279068.

use crate::{
    arch::irq::IrqNumber,
    mm::{kernel_phys_to_virt, memory_bank::MemoryBank, PhysicalAddress},
};

// Verified from live /soc/timer in jason.dtb: Non-Secure Physical Timer is PPI 2 -> INTID 18 (Level).
pub const GENERIC_TIMER_IRQNUM: IrqNumber = IrqNumber::new(18);
pub const HEAP_SIZE: u64 = 768 * 1024 * 1024;
// ARM64 PSCI 1.0 SMC64 base (CPU_ON = 0xC400_0003) on Qualcomm SDM660 TrustZone.
pub const PSCI_BASE: u32 = 0xC400_0000;

// SDM660 8-core Kryo 260 MPIDR affinities from live jason.dtb (/cpus/cpu@* reg).
pub(crate) const CPU_AFFINITIES: [usize; blueos_kconfig::CONFIG_NUM_CORES as usize] = [
    0x000, 0x001, 0x002, 0x003, 0x100, 0x101, 0x102, 0x103,
];

// Qualcomm SDM660 ARM GICv3 (/soc/interrupt-controller@17a00000)
pub const GICD: usize = kernel_phys_to_virt(PhysicalAddress::new(0x17a0_0000)).into_raw();
pub const GICR: usize = kernel_phys_to_virt(PhysicalAddress::new(0x17b0_0000)).into_raw();

// DWC3 high-speed gadget, using LK clocks and Jason PHY tuning.
pub const QUSB2_BASE: usize = kernel_phys_to_virt(PhysicalAddress::new(0x0c01_2000)).into_raw();
pub const TCSR_USB2_CLAMP_VIRT: usize =
    kernel_phys_to_virt(PhysicalAddress::new(0x01fc_b24c)).into_raw();
pub const DWC3_BASE: usize = kernel_phys_to_virt(PhysicalAddress::new(0x0a80_0000)).into_raw();
// Reserved within cont_splash_mem, beyond the scanout buffer.
pub const DWC3_DMA_PHYS: usize = 0x9e40_0000;
pub const DWC3_DMA_VIRT: usize = kernel_phys_to_virt(PhysicalAddress::new(DWC3_DMA_PHYS)).into_raw();
pub const DWC3_DMA_SIZE: usize = 0x20000;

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
// Dedicated uncached page in cont_splash_mem, beyond framebuffer and USB.
pub const SDHCI_DMA_PHYS: usize = 0x9e42_0000;
pub const SDHCI_DMA_VIRT: usize =
    kernel_phys_to_virt(PhysicalAddress::new(SDHCI_DMA_PHYS)).into_raw();
pub const SDHCI_DMA_SIZE: usize = 0x10000;
const _: () = assert!(
    SDHCI_DMA_PHYS >= DWC3_DMA_PHYS + DWC3_DMA_SIZE
        && SDHCI_DMA_PHYS + SDHCI_DMA_SIZE <= 0x9f80_0000
);
pub const SDHCI_BASE: usize = kernel_phys_to_virt(PhysicalAddress::new(0x0c0c_4000)).into_raw();

pub const SDHCI_VENDOR_BASE: usize = kernel_phys_to_virt(PhysicalAddress::new(0x0c0c_5000)).into_raw();
pub const QUP_I2C4_BASE: usize = kernel_phys_to_virt(PhysicalAddress::new(0x0c17_8000)).into_raw();
pub const TLMM_NORTH_BASE: usize = kernel_phys_to_virt(PhysicalAddress::new(0x0390_0000)).into_raw();
pub const GCC_BASE: usize = kernel_phys_to_virt(PhysicalAddress::new(0x0010_0000)).into_raw();
pub const IMEM_RESTART_REASON_VIRT: usize =
    kernel_phys_to_virt(PhysicalAddress::new(0x146b_f65c)).into_raw();

// Physical DRAM span for FirstFitFrameAllocator (0x8000_0000..0x1_b040_0000).
// Holes between RAM banks (0x8560_0000..0xb040_0000: TZ/modem/ADSP/cont_splash)
// stay FrameState::Reserved; 86 MiB low + 4 GiB high RAM become Free.
pub const PHYS_DRAM_BASE: usize = 0x8000_0000;
pub const PHYS_DRAM_SIZE: usize = 0x1_3040_0000;

// Offset from the 2MiB-aligned base, published in the arm64 Image header (0x80000).
pub const TEXT_OFFSET: usize =
    blueos_kconfig::CONFIG_KERNEL_PHYS_BASE as usize % (2 * 1024 * 1024);

// IMPORTANT: `init_boot_pgtable` maps each MemoryBank at 1 GiB L1 block granularity.
// `cont_splash_mem` (0x9d40_0000..0x9f80_0000) shares the 0x8000_0000..0xc000_0000 1 GiB
// block with the kernel image (0x8008_0000), so it MUST appear BEFORE the RAM banks in
// `MEMORY_BANKS` (otherwise the 1 GiB bootstrap block would be overwritten as Device/PXN=1
// and fault on the very first instruction after SCTLR_EL1.M=1!).
// Once `init_kernel_space` builds fine-grained 2 MiB / 4 KiB tables, all regions are disjoint,
// so `cont_splash_mem` gets exact Device attributes and is never handed to the buddy allocator.
pub const MEMORY_BANKS: &[MemoryBank] = &[
    // LK cont_splash_mem framebuffer (16 MiB @ 0x9d40_0000..0x9e40_0000): Normal Write-Back
    // with explicit `dc cvac` before MDP_CTL0_START for 60 FPS throughput. MUST precede RAM!
    MemoryBank::Reserved((
        PhysicalAddress::new(0x9d40_0000),
        PhysicalAddress::new(0x9e40_0000),
    )),
    // DWC3_DMA (0x9e40_0000) + SDHCI_DMA (0x9e42_0000) — MUST remain uncached Device MMIO!
    MemoryBank::MMIO((
        PhysicalAddress::new(0x9e40_0000),
        PhysicalAddress::new(0x9f80_0000),
    )),
    // Kernel RAM (86 MiB, contains kernel Image at 0x8008_0000)
    MemoryBank::RAM((
        PhysicalAddress::new(0x8000_0000),
        PhysicalAddress::new(0x8560_0000),
    )),
    // High RAM (4 GiB window starting at 0xb040_0000 for paged heap & future userspace)
    MemoryBank::RAM((
        PhysicalAddress::new(0xb040_0000),
        PhysicalAddress::new(0x1_b040_0000),
    )),
    // Low MMIO peripherals (0x0000_0000..0x4000_0000 1 GiB block — disjoint from RAM)
    MemoryBank::MMIO((
        PhysicalAddress::new(0x0010_0000),
        PhysicalAddress::new(0x0019_4000),
    )),
    MemoryBank::MMIO((
        PhysicalAddress::new(0x146b_f000),
        PhysicalAddress::new(0x146c_0000),
    )),
    MemoryBank::MMIO((
        PhysicalAddress::new(0x0a80_0000),
        PhysicalAddress::new(0x0a90_0000),
    )),
    // TCSR USB2 clamp and QUSB2 PHY
    MemoryBank::MMIO((
        PhysicalAddress::new(0x01fc_b000),
        PhysicalAddress::new(0x01fc_c000),
    )),
    MemoryBank::MMIO((
        PhysicalAddress::new(0x0c01_2000),
        PhysicalAddress::new(0x0c01_3000),
    )),
    // eMMC 5.1 SDHCI
    MemoryBank::MMIO((
        PhysicalAddress::new(0x0c0c_4000),
        PhysicalAddress::new(0x0c0c_6000),
    )),
    // BLSP1 QUP4 (touchscreen) + TLMM NORTH tile (GPIO 14/15 blsp_i2c4)
    MemoryBank::MMIO((
        PhysicalAddress::new(0x0390_0000),
        PhysicalAddress::new(0x0392_0000),
    )),
    MemoryBank::MMIO((
        PhysicalAddress::new(0x0c17_8000),
        PhysicalAddress::new(0x0c17_9000),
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
];
