# STATUS.md — Android 13 on Vivo BlueOS Rust Kernel

**Updated**: 2026-12-21  
**Branch**: `neolite/kernel@linux-abi-exp` (HEAD: `6fb7ea1`)  
**Goal**: Boot full **Android 13 (`app_process64` Zygote + `system_server` + `SystemUI` + `com.android.launcher3/.uioverrides.QuickstepLauncher`)** rendering live 1280×800 frames onto `/dev/fb0` (`virtio-gpu`) in QEMU on Vivo's Rust BlueOS Kernel — **ACHIEVED & VERIFIED!**

![Android 13 QuickstepLauncher rendered live on Vivo BlueOS Rust Kernel](./images/android13-launcher3-blueos.png)

---

## Verified Milestones (QEMU `virt64_aarch64`, 8 vCPU, Apple HVF / 10 GiB RAM)

| Phase / Stage | Status | Proof / Key Commits |
|---|---|---|
| **Phase 1: BusyBox Linux userspace** | Done | `/sbin/init`, `fork()`, `execve("/bin/sh")`, `wait4()`, 8-core SMP (`59439aa`) |
| **Phase 2: Android 13 Bionic + `toybox`** | Done | AArch64 `TBI0`, demand-zero `mmap`, `mremap`, `linker64`, `libc.so`, `toybox` |
| **Phase 3: Full Android 13 Binder IPC** | Done | Per-domain `/dev/binder`, `/dev/hwbinder`, `/dev/vndbinder`; `BinderNode`/`BinderRef`, `BC_TRANSACTION_SG`, `BINDER_TYPE_PTR`/`FD`/`FDA`, `BR_INCREFS`/`BR_ACQUIRE` (`1e07792`), `wait_for_proc_work` + `serving_sync` (`6181127`, `e2452c9`), full nested callback `caller_chain`, `BR_FAILED_REPLY`, `BR_SPAWN_LOOPER` (`71e0642`), per-node `oneway` FIFO serialization until `BC_FREE_BUFFER` (`d976af4`), and live-extent RX allocator (`d148591`) |
| **Phase 4: `virtio-gpu` `/dev/fb0` + `SurfaceFlinger` + `bootanimation`** | Done | 1280×800×32bpp framebuffer (`virtio-gpu`) + `ANGLE GLESv2` + `SwiftShader Vulkan 1.2.0` + `allocator@2.0` + `composer@2.1` (`hwcomposer.blueos.so`) → `/dev/fb0` (`images/android13-bootanimation-blueos.png`) |
| **Phase 5: Full Android 13 `Zygote` + `system_server` + `SystemUI` + `Launcher3`** | **DONE** | Fixed 5 `sys_futex` bugs (`CLOCK_REALTIME` epoch, atomic `FUTEX_REQUEUE`/`CMP_REQUEUE`, `FUTEX_WAIT_BITSET`/`WAKE_BITSET`, wake recovery — `17bed51`, `e2452c9`), `unix_dup3` (`f24ae5c`), 32768 `AF_UNIX` table (`846131f`), `memfd` zero-copy without `tmpfs` heap duplication (`d148591`), and 36-bit IPS 10 GiB DRAM (`051be75`, `6fb7ea1`) → `Phase 600` (`6s`) → `Phase 1000` (`8.45s`) → `sys.boot_completed=1` → `User-0` unlocked → live **SystemUI Status Bar (`12:10` + battery), 3-button Navigation Bar (`◀ ● ■`), LineageOS 20 teal wallpaper, and `QuickstepLauncher` hotseat icons (Camera, Browser, Contacts)** verified via QEMU `screendump` (`images/android13-launcher3-blueos.png`)! |

---

## Next Phase (Phase 6)
- Add reference-counted `SharedBacking` physical frame reclamation for `memfd` / `ashmem` + copy-on-write `fork()` to reduce physical RAM footprint from ~6 GiB down to <1.5 GiB.
- Boot **crDroid 15 (Android 15 ARM64 GSI)** on BlueOS Kernel.
