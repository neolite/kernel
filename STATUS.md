# STATUS.md — Android 13 on Vivo BlueOS Rust Kernel

**Updated**: 2026-12-19  
**Branch**: `neolite/kernel@linux-abi-exp`  
**Active Goal**: Run the real Android 13 graphics subsystem (`SurfaceFlinger` + `RenderEngine` + `HWComposer` + `bootanimation`) rendering to `/dev/fb0` (`virtio-gpu`) in QEMU on Vivo's Rust BlueOS Kernel.

---

## Verified Milestones (CI Green)

| Phase / Stage | Status | Proof / Commit |
|---|---|---|
| **Phase 1: BusyBox Linux userspace** | Done | `/sbin/init`, `fork()`, `execve("/bin/sh")`, `wait4()`, 8-core SMP (`59439aa`) |
| **Phase 2: Android 13 Bionic + `toybox`** | Done | AArch64 `TBI0`, demand-zero `mmap`, `mremap`, `linker64`, `libc.so`, `toybox` |
| **Phase 3: `/dev/binder` + `servicemanager`** | Done | Per-domain `/dev/binder`, `/dev/hwbinder`, `/dev/vndbinder`, `epoll_pwait` wakeup, `servicemanager` live as `context_mgr` |
| **Phase 4: `virtio-gpu` `/dev/fb0` + EL0 graphics** | Done | 1280×800×32bpp framebuffer + EL0 `android_bootanim` + QEMU PNG screenshot (`images/blueos-android13-qemu.png`) |
| **Stage 2: Real Android 13 ART Java/DEX** | Done | Unmodified `dalvikvm64` + `libart.so` + 6 SMP pthreads (`HeapTaskDaemon`, `SignalCatcher`, etc.) executing `/data/hello.dex` -> **`=== HELLO FROM ANDROID 13 ART JAVA ON BLUEOS KERNEL! ===`** (`status 0`, `dfff711`+) |
| **Stage 5a: Multi-process `servicemanager` + `hwservicemanager` + `surfaceflinger`** | Done | All 3 unmodified Android 13 processes boot simultaneously with 0 kernel panics, read binary `/dev/__properties__` (`hwservicemanager.ready=true`), and exchange live `BC_TRANSACTION_SG` / `BC_REPLY_SG` Binder IPC (`3847fa5`, `70ad9f9`) |
| **Stage 5b: `SurfaceFlinger::init()` -> `RenderEngine` (SkiaGL)** | Done | `SurfaceFlinger` prints `SurfaceFlinger is starting`, `SurfaceFlinger's main thread ready to run. Initializing graphics H/W...`, `RenderEngine with SkiaGL Backend`, spawns RenderEngine thread (`tid=101`), and probes `/vendor/lib64/egl/libEGL_swiftshader.so` (`70ad9f9`) |

---

## Currently In Progress (`f0c5bf2`)
- Injecting official **Waydroid ARM64 `vendor.img`** (147 MB, CI-only) into `/vendor` inside `system.img`:
  - `/vendor/lib64/egl/` (SwiftShader / Mesa EGL/GLESv2),
  - `/vendor/lib64/hw/` (Gralloc / HWC),
  - `/vendor/bin/hw/` (graphics HAL services),
  - `/vendor/manifest.xml`, `/vendor/etc/vintf/`, `/vendor/etc/task_profiles.json`.
- Added `sphal` and `vndk` namespaces + `/vendor/lib64:/vendor/lib64/egl:/vendor/lib64/hw` to `ld.config.txt`.
- Set `service.sf.prime_shader_cache=0` in `/dev/__properties__`.

---

## Next Steps
1. **Verify `RenderEngine::create()` (SkiaGL + EGL)** initializes cleanly using `/vendor/lib64/egl/` (`f0c5bf2`).
2. **Bring up Primary Display (`HWComposer` / `IComposer`)**:
   - Inspect Waydroid `vendor.img` HWC/Allocator HALs (`android.hardware.graphics.composer@*`, `android.hardware.graphics.allocator@*`) and connect them (or a minimal `/dev/fb0`-backed HWC service) via `/dev/hwbinder` so `SurfaceFlinger::init()` receives the 1280×800 primary display hotplug event.
3. **Register `SurfaceFlinger` with `servicemanager` & launch real Android 13 `/system/bin/bootanimation`**:
   - Capture live QEMU PNG screenshot rendered through the real Android 13 graphics stack onto `/dev/fb0`.
4. **Update `README.md`** with the verified Android 13 ART Java/DEX and `SurfaceFlinger` milestones.
