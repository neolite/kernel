# AGENTS.md — BlueOS Kernel (`linux-abi-exp`) Android 13 Port

## Workspace & Repository
- **Local path**: `/Users/rafkat/.gemini/antigravity/scratch/blueos-linux-abi`
- **Remote**: `https://github.com/neolite/kernel` (fork of `https://github.com/vivoblueos/kernel`)
- **Active branch**: `linux-abi-exp`
- **Target**: `qemu_virt64_aarch64.release.linux_abi` (8-core SMP AArch64, 512 MB RAM, `virtio-blk` + `virtio-gpu` `/dev/fb0`)

## Hard Constraints
1. **Do NOT download Android `system.img`, `vendor.img`, or Docker images onto the local Mac** (limited free disk space).
2. **All builds and QEMU tests MUST run in GitHub Actions** via `.github/workflows/build-linux-abi.yml` (inside `ghcr.io/vivoblueos/kernel:latest`, with Ninja `out/` cache).
3. **No blind trial-and-error**: before patching kernel/ABI code, inspect actual AOSP/LineageOS 20 source (`LineageOS/android_frameworks_native`, `aosp-mirror/platform_bionic`) and local kernel files, and batch related fixes together.

## Key Kernel Files (`linux_abi` & Android Subsystem)
- `kernel/kernel/src/config.rs` — 64-bit kernel thread stack sizes (`DEFAULT_STACK_SIZE = 64 KiB`, `SYSTEM_THREAD_STACK_SIZE = 32 KiB`).
- `kernel/kernel/src/syscall_handlers/mod.rs` — Linux AArch64 syscall dispatch table (`LinuxSysno`), `fork_with_stack`, `clone_thread`, `execve_impl`.
- `kernel/kernel/src/syscall_handlers/linux_abi/sys_android.rs` — `futex` (including `FUTEX_REQUEUE`), `epoll_create1`/`epoll_ctl`/`epoll_pwait` (Binder wakeup), `eventfd2`, `timerfd_*`, `sched_get_priority_min/max`, per-PID `EXE_PATHS`.
- `kernel/kernel/src/syscall_handlers/linux_abi/sys_mmap.rs` — `mmap` (`MAP_FIXED` across VMA boundaries, demand-zero >= 4 MiB, Binder `mmap` registration), `mprotect`, `mremap`.
- `kernel/kernel/src/syscall_handlers/linux_abi/sys_fs.rs` — `openat`, `faccessat`, `newfstatat`, `fstat`, per-PID `FD_PATHS`, `/dev/__properties__` -> `/system/etc/android_properties.bin` redirect.
- `kernel/kernel/src/syscall_handlers/linux_abi/sys_basic.rs` — `clone`, `exit`, `wait4`, `gettid` (per-thread TIDs), `rt_sigtimedwait`, `nanosleep`, `writev` (`[logcat]` capture).
- `kernel/kernel/src/mm/address_space/anonymous.rs` — demand-zero anonymous VMAs + `protect_anonymous_pages` (enables `PROT_EXEC` inside anonymous reservations).
- `kernel/kernel/src/devices/binder.rs` — per-domain `/dev/binder`, `/dev/hwbinder`, `/dev/vndbinder` IPC (`BC_TRANSACTION`, `BC_REPLY`, `BC_TRANSACTION_SG`, `BC_REPLY_SG`, HIDL `BINDER_TYPE_PTR` scatter-gather buffer copy + pointer patching into receiver `mmap`).
- `kernel/kernel/src/devices/virtio.rs` — `virtio-gpu` 1280×800×32bpp framebuffer exposed at `/dev/fb0`.
- `.github/workflows/build-linux-abi.yml` — full CI pipeline: BusyBox, Android 13 `servicemanager`, Android 13 ART (`Hello.dex`), Stage 5 multi-process graphics stack (`servicemanager` + `hwservicemanager` + `surfaceflinger` + Waydroid `vendor.img`), and `/dev/fb0` QEMU screendump.

## Useful Commands
```bash
# Check latest CI runs
gh run list -R neolite/kernel -b linux-abi-exp -L 5

# Inspect Stage 5 logs from a completed job
gh api repos/neolite/kernel/actions/jobs/<JOB_ID>/logs | sed -n '/\[gfx-init\] Starting/,/=== Phase 4:/p'
```
