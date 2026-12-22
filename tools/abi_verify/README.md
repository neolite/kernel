# BlueOS Linux ABI verification

These standalone checks mirror selected paths at commit `a3322d6`.
The host crate has no external dependencies.

From the repository root:

```sh
(cd tools/abi_verify && cargo test --release)
zig test tools/abi_verify/uapi_check.zig
zig test tools/abi_verify/uapi_check.zig -target aarch64-linux -fno-emit-bin
```

The Rust tests run 20,000 deterministic cases per target (80,000 total).
Zig checks size, alignment and field offsets for seven AArch64 Linux UAPI
structures against the BlueOS declarations transcribed in the test. The
native test uses explicit LP64 field widths and the cross-target command
also asks Zig to compile the checks for AArch64 Linux.

With Kani or cargo-fuzz already installed, run from `tools/abi_verify`:

```sh
cargo kani
cargo +nightly fuzz run linux_abi
```

The separate fuzz manifest isolates the optional `libfuzzer-sys` dependency.
The first input byte selects UNIX sockets, Binder, memory or epoll. Both fuzz
runners use the same property checks. The 21 Kani harnesses include four display checks. Run `cargo test` for the
fake display tests, including two full 1080×1920 frames.

## Display coverage

- The flip proof checks the dirty flag for an arbitrary write after any
  prefix of writes. A symbolic pixel distinguishes consecutive frames.
  The fake display snapshots the staging bytes on each MDP kick.
- Packing checks every possible row and byte for 4320 and 4352 byte strides.
- VSYNC preserves phase for positive periods, including 16,666,666 ns.
  Zero periods and unrepresentable future ticks return `None`.
- The HWC2 model consumes validation and target state on present. A timeout
  or failed write cancels pending presentation (error 6). Cancellation is
  a presenter requirement, not a rollback provided by the board driver.
  The next full frame overwrites any partially staged bytes.

## Source correspondence

| Model | BlueOS source and scope |
| --- | --- |
| Packet queue and PID owners | `sys_unix_sock.rs` ordinary packet write/read paths, `unix_on_fork` and `unix_close`. Models record boundaries and owner lifetime. |
| Binder bounds | `devices/binder.rs` transaction header, capped copies, offset words, object windows and SG parent windows. Checked arithmetic specifies the required behavior where kernel additions are unchecked. |
| Mapping and user-memory copies | `sys_mmap.rs` generic `MAP_FIXED` arithmetic and `mm/address_space/anonymous.rs` page walking in `read_mapped_bytes`, as called by `mremap`. The copy-range predicate is the arithmetic safety requirement for the unchecked walk. |
| Epoll | `sys_android.rs` watch mutations, snapshot invalidation, timeout and backoff. Models sequential observations of the counters. |

These are host-side model checks. They do not execute syscalls, validate user
page mappings or model kernel concurrency. In particular, passing checked
arithmetic properties does not establish that the kernel applies those checks.
