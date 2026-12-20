# STATUS.md — Android 13 on Vivo BlueOS Rust Kernel

**Updated**: 2026-12-20  
**Branch**: `neolite/kernel@linux-abi-exp` (HEAD: `6814336`)  
**Goal**: Run the real Android 13 graphics subsystem (`SurfaceFlinger` + `RenderEngine` + `IAllocator@2.0` + `IComposer@2.1` + `hwcomposer.blueos.so` + `/system/bin/bootanimation`) rendering live frames onto `/dev/fb0` (`virtio-gpu`) in QEMU on Vivo's Rust BlueOS Kernel — **ACHIEVED & VERIFIED!**

---

## Verified Milestones (QEMU `virt64_aarch64`, 8 vCPU, 2 GiB RAM)

| Phase / Stage | Status | Proof / Commit |
|---|---|---|
| **Phase 1: BusyBox Linux userspace** | Done | `/sbin/init`, `fork()`, `execve("/bin/sh")`, `wait4()`, 8-core SMP (`59439aa`) |
| **Phase 2: Android 13 Bionic + `toybox`** | Done | AArch64 `TBI0`, demand-zero `mmap`, `mremap`, `linker64`, `libc.so`, `toybox` |
| **Phase 3: Full Android 13 Binder IPC** | Done | Per-domain `/dev/binder`, `/dev/hwbinder`, `/dev/vndbinder`; `BinderNode`/`BinderRef` table, 12-byte death cmds, per-thread reply stacks, nested synchronous callbacks (`onHotplug`), `BC_TRANSACTION_SG`, `BINDER_TYPE_PTR`, `BINDER_TYPE_FD`/`BINDER_TYPE_FDA` (including `AF_UNIX` `BitTube` FDs), `BR_INCREFS`/`BR_ACQUIRE` (`07e29bb`, `8d12eba`, `97fab26`) |
| **Phase 4: `virtio-gpu` `/dev/fb0` + EL0 graphics** | Done | 1280×800×32bpp framebuffer + EL0 `android_bootanim` + QEMU PNG screenshot (`images/blueos-android13-qemu.png`) |
| **Stage 2: Real Android 13 ART Java/DEX** | Done | Unmodified `dalvikvm64` + `libart.so` + 6 SMP pthreads executing `/data/hello.dex` -> **`=== HELLO FROM ANDROID 13 ART JAVA ON BLUEOS KERNEL! ===`** (`status 0`) |
| **Stage 5a–c: 7 Simultaneous Android 13 Processes + Full Graphics HAL Stack** | Done | `servicemanager`, `hwservicemanager`, `configstore@1.1`, `allocator@2.0` (`memfd` zero-copy `MAP_SHARED`), `composer@2.1` (`hwcomposer.blueos.so` -> `/dev/fb0`), `surfaceflinger` (`GLESRenderEngine` / ANGLE / SwiftShader Vulkan 1.2.0), and real `/system/bin/bootanimation` running simultaneously with 0 kernel panics (`c7a0aea`, `a5a1f80`, `663d173`) |
| **Stage 5d: Real Android 13 `SurfaceFlinger` + `/system/bin/bootanimation` Live Frames on `/dev/fb0`** | **DONE** | Real `eventfd2` (`e81377e`), `AF_UNIX` `BitTube` `dup`/`fcntl`/`epoll`/`BINDER_TYPE_FD` (`bee70ce`, `97fab26`), real `timerfd` for VSync (`ff454df`), and `madvise(MADV_DONTNEED)` page zeroing for Scudo (`6814336`) -> `bootanimation` decodes `bootanimation.zip`, renders via OpenGL ES 3.1 (ANGLE/SwiftShader Vulkan), `SurfaceFlinger` composites via `GLESRenderEngine` and presents frames through `hwcomposer.blueos.so` -> `/dev/fb0` (`virtio-gpu`), verified by live QEMU `screendump` (`images/android13-bootanimation-blueos.png`) |

---

## Remaining Known Gaps (For Phase 5: Zygote / SystemServer / APK Launcher)
- `hwcomposer.blueos.so`: swap RGBA→BGRA channels when copying `SurfaceFlinger` client target to `virtio-gpu` `BGRX` `/dev/fb0` (so LineageOS teal renders in original hue instead of olive-gold).
- `sys_pipe2`: replace `/dev/null` stub with a real in-kernel ring buffer pipe.
- `sys_getsockopt` / `sys_sendmsg` / `sys_recvmsg`: support `SO_PEERCRED` and `SCM_RIGHTS` FD passing on `AF_UNIX` (needed by `property_service` / `InputChannel`).
- Userspace signal delivery (`SIGSEGV` / `SIGUSR1`) for ART GC safepoints and implicit null checks.
