<div align="center">
  <img src="./images/logo.png" width="280" />
</div>

\[ English | [简体中文](README_zh.md) \]

# BlueOS Kernel — Android 13 (ARM64) Linux ABI Port (`linux-abi-exp`)

[![Build & QEMU Android 13 Tests](https://github.com/neolite/kernel/actions/workflows/build-linux-abi.yml/badge.svg?branch=linux-abi-exp)](https://github.com/neolite/kernel/actions/workflows/build-linux-abi.yml)

Experimental fork of Vivo's Rust-based **BlueOS Kernel** extending `qemu_virt64_aarch64` (`linux_abi` mode) to boot real **Linux BusyBox** and **Android 13 (LineageOS 20 / Waydroid ARM64)** userspace binaries directly on BlueOS Kernel in QEMU.

<div align="center">
  <img src="./images/android13-launcher3-blueos.png" width="760" alt="Real Android 13 QuickstepLauncher + SystemUI rendered live on BlueOS Rust Kernel (QEMU VirtIO-GPU 1280x800)" />
  <p><em>Live QEMU <code>virtio-gpu</code> screendump (1280×800): unmodified Android 13 (LineageOS 20) <code>com.android.launcher3/.uioverrides.QuickstepLauncher</code> + <code>SystemUI</code> (Status Bar, 3-button Navigation Bar, teal wallpaper, Camera / Browser / Contacts dock icons) running on Vivo's Rust BlueOS Kernel via <code>Zygote</code> + <code>system_server</code> + <code>ANGLE</code> / <code>SwiftShader</code> + <code>SurfaceFlinger</code> + <code>hwcomposer.blueos.so</code> → <code>/dev/fb0</code>.</em></p>
</div>

## Porting Progress (Phases 1–5)

| Phase | Target | Status | Details |
|-------|--------|--------|---------|
| **Phase 1** | Linux BusyBox `/sbin/init` | **Done** | Boots `/sbin/init`, `fork()`/`clone()`, `execve()`, `wait4()`, ext4 rootfs, 8-core SMP (`-smp 8`) |
| **Phase 2** | Android 13 Bionic + `toybox` | **Done** | Real AOSP `linker64` + `libc.so` + Scudo (`TCR_EL1.TBI0` + `madvise(MADV_DONTNEED)`) + LLVM CFI (`mremap` + demand-zero `mmap`) → runs `/system/bin/toybox::main()` |
| **Phase 3** | Android 13 `/dev/binder` + `servicemanager` | **Done** | Per-domain `/dev/binder`, `/dev/hwbinder`, `/dev/vndbinder` with `BinderNode`/`BinderRef`, `BC_TRANSACTION_SG`, `BINDER_TYPE_PTR`/`FD`/`FDA`, `BR_SPAWN_LOOPER`, `BR_FAILED_REPLY`, full nested `caller_chain`, `wait_for_proc_work`, per-node `oneway` FIFO serialization, live-extent RX allocator |
| **Phase 3b** | Android 13 ART (`dalvikvm64` + `libart.so`) | **Done** | **`dalvikvm64` executes real `/data/hello.dex` Java bytecode on 6 SMP pthreads (`ART version 2.1.0 arm64`) and exits cleanly with status 0** |
| **Phase 4** | Real Android 13 Graphics Stack (`SurfaceFlinger` + `bootanimation`) | **Done** | 7 simultaneous unmodified Android 13 processes (`servicemanager`, `hwservicemanager`, `configstore@1.1`, `allocator@2.0`, `composer@2.1` + `hwcomposer.blueos.so`, `surfaceflinger` with ANGLE/SwiftShader, `/system/bin/bootanimation`) presenting live frames to `/dev/fb0` |
| **Phase 5** | **Full Android 13 `Zygote` + `system_server` + `SystemUI` + `Launcher3`** | **Done** | **`sys.boot_completed=1` (`Phase 1000` in 8.45s), `User-0` unlocked, live `SystemUI` Status Bar & 3-button Navigation Bar, and `com.android.launcher3/.uioverrides.QuickstepLauncher` rendered live on `/dev/fb0` (1280×800)!** |

## Verified QEMU Boot Output (Android 13 on BlueOS Kernel)

### Phase 2 — Android 13 `/system/bin/toybox`
```text
[INFO] BlueOS kernel booted
[INFO] init_user_app: opened /sbin/init, loading ELF...
[INFO] init_user_app: spawned user process /sbin/init at pc=0xd3e00 sp=0x7ffffffeb0
[INFO] init_user_app: starting ELF interpreter at pc=0xd3e00 base=0x7f000
toybox: Unknown command /sbin/init (see "toybox --help")
[INFO] linux_abi: pid=1 exited with status 127
```

### Phase 3 + 4 — Android 13 `/system/bin/servicemanager` + `virtio-gpu` (`/dev/fb0`)
```text
[virtio-gpu] initialized 1280x800 framebuffer (4096000 bytes) at /dev/fb0
[INFO] BlueOS kernel booted
[INFO] init_user_app: opened /sbin/init, loading ELF...
[INFO] init_user_app: spawned user process /sbin/init at pc=0x66e00 sp=0x7ffffffeb0
[INFO] init_user_app: starting ELF interpreter at pc=0x66e00 base=0x12000
[INFO] binder(binder): ioctl 0x40046205 ok   # BINDER_SET_MAX_THREADS
[INFO] binder(binder): ioctl 0x40046210 ok   # BINDER_ENABLE_ONEWAY_SPAM_DETECTION
[INFO] binder(binder): ioctl 0x40046205 ok   # BINDER_SET_MAX_THREADS
[INFO] binder(binder): ioctl 0x4018620d ok   # BINDER_SET_CONTEXT_MGR_EXT
# Running live in Looper::pollOnce() Binder event loop until QEMU timeout
```

### Phase 3b — Android 13 ART JVM (`dalvikvm64` + `libart.so`)
```text
[INFO] execve: replacing image with /system/apex/com.android.art/bin/dalvikvm64
[INFO] execve: new image at pc=0x58e00 sp=0x7ffffffc30
ART version 2.1.0 arm64
[INFO] linux_abi: pid=1 exited with status 0
```

### Phase 4 — Native EL0 `android_bootanim` rendering to `/dev/fb0` + `/dev/binder`
```text
[virtio-gpu] initialized 1280x800 framebuffer (4096000 bytes) at /dev/fb0
[INFO] BlueOS kernel booted
[INFO] init_user_app: spawned user process /sbin/init at pc=0x400230 sp=0x7ffffffdb0
[android-bootanim] EL0 userspace starting...
[android-bootanim] /dev/binder protocol v8 OK!
[android-bootanim] /dev/fb0 opened, rendering Android 13 boot screen from EL0!
[android-bootanim] Frame flushed to /dev/fb0 (1280x800)!
```

## Key Kernel Additions in `linux-abi-exp`
- **AArch64 Architecture**: Hardware `TCR_EL1.TBI0` (Top Byte Ignore) for Bionic Scudo `0xb4...` tagged pointers; `TPIDR_EL0` save/restore across EL0 traps & SMP migrations; 256 KiB EL0 user stacks; 512 MB RAM layout on `qemu_virt64_aarch64`.
- **Virtual Memory & ELF Loader**: Demand-zero anonymous VMAs (`>16 MiB` reservations for LLVM CFI shadow & Scudo arenas), `sys_mremap` (`MREMAP_FIXED`), XOM `PROT_EXEC` support, `/dev/binder` character-device `mmap`, relaxed `PT_GNU_RELRO` check for LLD ELFs, 32 KiB heap-backed ELF copy buffer.
- **Linux AArch64 Syscalls**: 55+ syscalls (`mmap`, `mprotect`, `mremap`, `munmap`, `brk`, `clone`, `wait4`, `execve`, `futex`, `epoll_create1`/`ctl`/`pwait`, `eventfd2`, `timerfd_*`, `memfd_create`, `ftruncate`, `pipe2`, `dup`/`dup3`, `openat`, `newfstatat`, `fstat`, `statfs`/`fstatfs`, `readlinkat`, `clock_gettime`, `prctl`, `prlimit64`, `getrlimit`, `getrandom`, `rt_sig*`, `tgkill`/`kill`, etc.).
- **Devices**: `/dev/binder`, `/dev/hwbinder`, `/dev/vndbinder`, `/dev/urandom`, `/dev/kmsg`, and `VirtIOGpu` → `/dev/fb0` (1280×800×32bpp).

## Building & Testing
All builds and QEMU tests run automatically in GitHub Actions (`.github/workflows/build-linux-abi.yml`) using `ghcr.io/vivoblueos/kernel:latest`, and upload the 1.6 MB release kernel artifact (`blueos-linux-abi-release-kernel`).

---

# BlueOS Kernel (Upstream)

[![Coverage](https://img.shields.io/badge/coverage-grcov%20local-lightgrey)](./build/scripts/gen_coverage_report.py)

BlueOS kernel is written in Rust, featuring security, lightweight, and generality. It is compatible with POSIX interfaces and supports Rust's standard library.

## Technical Architecture
For details, please visit the BlueOS official website [kernel](https://blueos.vivo.com/kernel) page.

## Board Support
BlueOS kernel currently supports ARM32, ARM64, RISCV32 and RISCV64 chip architectures.
- QEMU platforms are supported for corresponding chip architectures.
- Hardware boards support is currently in progress.

## Repository Overview

| Repository Link | Description |
|----------------|-------------|
| apps | [Shell](https://github.com/vivoblueos/apps_shell) and [examples](https://github.com/vivoblueos/apps_example) developed based on Rust std |
| [book](https://github.com/vivoblueos/book) | Kernel technical documentation and tutorials, including detailed kernel development guides |
| [build](https://github.com/vivoblueos/build) | Project compilation build templates and scripts |
| [kernel](https://github.com/vivoblueos/kernel) | Core kernel repository, including CPU architecture support, system scheduler，sync primitives, async executor, memory management subsystem,  file system, network subsystem, device subsystem, etc |
| [libc](https://github.com/vivoblueos/libc) | BlueOS kernel libc header files, forked from [rust-lang/libc](https://github.com/rust-lang/libc) |
| [librs](https://github.com/vivoblueos/librs) | BlueOS kernel libc implementation based on Rust programming language |

# Getting started with the kernel development
To build and work with the BlueOS kernel, please check following documentations.
- [Prepare basic build environment](https://github.com/vivoblueos/book/blob/main/src/getting-started.md)
- [Build customized Rust toolchain](https://github.com/vivoblueos/book/blob/main/src/build-rust-toolchain.md)
- [Work with the kernel](https://github.com/vivoblueos/book/blob/main/src/build-kernel.md)

# Technical Documentation
For more information about the BlueOS kernel, please refer to [the kernel book](https://vivoblueos.github.io/book/).
