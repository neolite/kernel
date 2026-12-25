# AGENTS.md — BlueOS Kernel (`linux-abi-exp`) on Xiaomi Mi Note 3 (`sdm660_jason`)

## Workspace & Repositories
- **Kernel repo (macOS)**: `/Users/rafkat/.gemini/antigravity/scratch/blueos-linux-abi` (remote `https://github.com/neolite/kernel`, branch `linux-abi-exp`)
- **Hardware workdir (NOT in git)**: `/Users/rafkat/.gemini/antigravity/scratch/blueos-jason` (`jason_init.zig`, `gen_props.py`, `hwcomposer_blueos.c`, `pack_boot.py`, `build_payload.py`, `appended.dtb`, `blueos_*_jason.img`, `dmesg_*.txt`)
- **Astra OS UI (macOS)**: `/Users/rafkat/.gemini/antigravity/scratch/astra-ui-zig` (`zig-out/astra_ui_arm64`)
- **Build host (`lb-1`)**: `ubuntu@100.119.76.113`, Docker container `blueos-dev`, workdir `/work/kernel`
  - **NEVER touch `/opt/lockbox` on `lb-1`.**
- **Build instructions**: see [`BUILD.md`](BUILD.md) for both profiles (`jason_astra_app` = 2.2 MB clean Astra OS core with `CONFIG_ANDROID_COMPAT=n`, and `jason_linux_app` = 22 MB Android 15 Compat with `CONFIG_ANDROID_COMPAT=y`).
- **Target hardware**: Xiaomi Mi Note 3 (`sdm660_jason`, Snapdragon 660, 8-core SMP AArch64, 6 GiB RAM, USB serial `7279068`, crDroid 15 + NikGapps on eMMC).

## Hard Constraints & Safety
1. **eMMC RW Safety**: ONLY the `cache` partition (256 MiB, LBA `1703936`) is approved for read-write access. **NEVER** write to `cust` (= `/vendor`), `system`, `vendor`, `userdata`, `boot`, `recovery`, `modem`, or `persist`.
2. **Keep Core Kernel Clean**: Never leak Android-specific code (`binder`, `apex`, `sys_bpf`, Android VFS blobs/props) outside `#[cfg(android_compat)]` / `CONFIG_ANDROID_COMPAT=y`. `jason_astra_app` must stay Android-free (`0` Android symbols).
3. **Host Verification**: Always run `cargo test --manifest-path tools/abi_verify/Cargo.toml` before committing/pushing.
4. **Proactive Astra Audits**: At every major step or hardware log capture, proactively run Astra (`codex exec -m gpt-6.3-astra -C /Users/rafkat/.gemini/antigravity/scratch/blueos-linux-abi -o <artifact>.md "<prompt>"`) to audit logs, spot upcoming blockers, and review kernel fixes.
5. **Commit & Push Regularly**: Keep `origin/linux-abi-exp` up to date after verified milestones/fixes.

## Anime Milestone Collector Cards
When reaching a major milestone (new boot stage, real hardware UI breakthrough, major subsystem bring-up, etc.), generate a collector-style **Anime Milestone Card** using `image-generator` (and visually verify it with `read_file` before showing it to the user):
- **Recurring 4-Character Squad (ALWAYS include all 4)**:
  1. **Engineer Boy** — hoodie, holding/operating the Xiaomi Mi Note 3 showing the actual milestone screen/result.
  2. **BlueOS Cyborg Girl** — sleek white-and-cyan cybernetic OS avatar representing the Vivo BlueOS Rust kernel.
  3. **Astra** — ethereal analyst/auditor character with golden geometric verification/proof polyhedra.
  4. **Ferris the Rust Crab** — cheerful orange Rust mascot, part of the team.
- **Card Format**: High-energy anime trading/collector card frame with a milestone number header (e.g. `MILESTONE 21`), short punchy title, 3–4 crisp technical achievement badges/stats (exact numbers from real hardware), and clean legible typography.
- **No typos or garbled text**: Always inspect the generated image with `read_file` before presenting it.

## Key Kernel Files (`sdm660_jason` & Linux ABI)
- `build/boards/sdm660_jason/BUILD.gn`, `astra.conf`, `linux_abi.conf` — two independent build profiles (`CONFIG_ANDROID_COMPAT=n/y`).
- `kernel/kernel/src/boards/sdm660_jason/` — `fb_console.rs` (MDP VSYNC + 60 Hz pacing), `framebuffer.rs`, `touch.rs` (TD4322 RMI4 I2C multitouch), `usb_adb.rs` (DWC3 USB gadget), `sdhci.rs`, `gpt.rs`, `payload.rs` (`BLUPAY01` zero-copy DRAM payload).
- `kernel/kernel/src/devices/input.rs` — `/dev/input/event0` evdev (`push_mt_frame`, `EVIOCGMTSLOTS`, `EVIOCGABS`, `EVIOCGKEY`, `has_pending_events` polling).
- `kernel/kernel/src/devices/binder.rs` — `/dev/binder`, `/dev/hwbinder`, `/dev/vndbinder` IPC (`#[cfg(android_compat)]`).
- `kernel/kernel/src/mm/paging/first_fit.rs`, `mm/address_space.rs`, `mm/paging/mapper.rs` — lock-free `.bss` `AtomicU16` CoW refcounts, full CoW for anonymous & private writable VMAs, per-page PTE flag preservation.
- `kernel/kernel/src/arch/aarch64/exception.rs` — EL0 `EC=0x18` emulation (`MRS`, `DC CVAU/CVAC/CIVAC/ZVA`, `IC IVAU` for ART JIT).
- `kernel/kernel/src/syscall_handlers/linux_abi/` — `sys_android.rs`, `sys_basic.rs`, `sys_fs.rs`, `sys_mmap.rs`, `sys_memfd.rs`, `sys_unix_sock.rs`, `sys_uring.rs`, `wait4.rs`.
- `tools/abi_verify/` — host unit tests + Kani formal verification harness.
