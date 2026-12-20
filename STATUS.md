# STATUS.md — Android 13 on Vivo BlueOS Rust Kernel

**Updated**: 2026-12-20  
**Branch**: `neolite/kernel@linux-abi-exp` (HEAD: `b20cd9d`)  
**Active Goal**: Run the real Android 13 graphics subsystem (`SurfaceFlinger` + `RenderEngine` + `IAllocator` + `HWComposer` + `bootanimation`) rendering to `/dev/fb0` (`virtio-gpu`) in QEMU on Vivo's Rust BlueOS Kernel.

---

## Verified Milestones (CI Green)

| Phase / Stage | Status | Proof / Commit |
|---|---|---|
| **Phase 1: BusyBox Linux userspace** | Done | `/sbin/init`, `fork()`, `execve("/bin/sh")`, `wait4()`, 8-core SMP (`59439aa`) |
| **Phase 2: Android 13 Bionic + `toybox`** | Done | AArch64 `TBI0`, demand-zero `mmap`, `mremap`, `linker64`, `libc.so`, `toybox` |
| **Phase 3: Full Android 13 Binder IPC** | Done | Per-domain `/dev/binder`, `/dev/hwbinder`, `/dev/vndbinder`; `BinderNode`/`BinderRef` table, 12-byte death cmds, per-thread reply stacks, `BC_TRANSACTION_SG`, `BINDER_TYPE_PTR`, `BINDER_TYPE_FD`/`BINDER_TYPE_FDA`, `BR_INCREFS`/`BR_ACQUIRE` (`07e29bb`, `152896d`, `eaf7e8c`) |
| **Phase 4: `virtio-gpu` `/dev/fb0` + EL0 graphics** | Done | 1280×800×32bpp framebuffer + EL0 `android_bootanim` + QEMU PNG screenshot (`images/blueos-android13-qemu.png`) |
| **Stage 2: Real Android 13 ART Java/DEX** | Done | Unmodified `dalvikvm64` + `libart.so` + 6 SMP pthreads executing `/data/hello.dex` -> **`=== HELLO FROM ANDROID 13 ART JAVA ON BLUEOS KERNEL! ===`** (`status 0`) |
| **Stage 5a: 6 Simultaneous Android 13 Processes + Full HIDL HAL Stack** | Done | `servicemanager`, `hwservicemanager`, `configstore@1.1-service` (`ISurfaceFlingerConfigs/default`), `allocator@2.0-service` (`IAllocator/default`), `composer@2.1-service` (`IComposer/default`), and `surfaceflinger` all running simultaneously with 0 kernel panics (`8f3ccb8`) |
| **Stage 5b: `eglInitialize()` + SwiftShader CPU Vulkan 1.2.0 + `IAllocator@2.0` `GraphicBuffer`s** | Done | `SurfaceFlinger` initialized **`ANGLE (Vulkan 1.2.0 SwiftShader Device LLVM 10.0.0)`** and completed **8 consecutive `IAllocator@2.0::allocate()` `GraphicBuffer` allocations** with `memfd` FD passing over `BINDER_TYPE_FDA` (`a0146d7`, `8f3ccb8`) |
| **Stage 5c: Zero-Copy `MAP_SHARED` `memfd` + `hwcomposer.blueos.so` -> `/dev/fb0`** | Done | Kernel zero-copy shared physical pages for `/dev/.memfd_*` (`c7a0aea`); stock `android.hardware.graphics.composer@2.1-service` loaded our `-nostdlib` `hwcomposer.blueos.so`, opened `/dev/fb0 (1280x800)`, and registered `IComposer@2.1/default` (`8f3ccb8`) |

---

## Ready to Run (`6682f5c` / `b20cd9d`) — Blocked on GitHub Actions Disabled
- Switched `SurfaceFlinger` to lightweight single-threaded **`debug.renderengine.backend=gles`** (`bbd14bd`, verified reaching SwiftShader Vulkan + `IAllocator@2.0` in `475c743` without hitting the Skia shader-compiler fault).
- Replaced `yield_me()` with coarse 10–20ms `suspend_me_for()` in `binder.rs` and `sys_android.rs` (`6682f5c`) to avoid both the BlueOS AArch64 `yield_me()` SMP fault and TCG CPU starvation.
- **External Blocker**: GitHub Actions returned `HTTP 422: Actions has been disabled for this repository` on `neolite/kernel` at `2026-12-20T00:16:44Z`, so `b20cd9d` is waiting for Actions to be re-enabled (or run on an external Linux host / VPS) to verify `SurfaceFlinger` -> `hwcomposer.blueos.so` -> `/dev/fb0` frame presentation.

---

## Next Steps (Once CI / Linux Runner is Available)
1. Run `b20cd9d` in CI (or on a Linux host/VPS) to verify `GLESRenderEngine::create()` finishes, `SurfaceFlinger` connects to `IComposer@2.1/default`, receives `HWC2_CALLBACK_HOTPLUG(1280x800)`, and logs `[hwcomposer.blueos] PRESENTED REAL SURFACEFLINGER FRAME TO /dev/fb0!`.
2. Launch stock `/system/bin/bootanimation` alongside `SurfaceFlinger` and capture a live QEMU PNG screenshot from `/dev/fb0`.
3. Update `README.md` with the final verified screenshot and milestones.
