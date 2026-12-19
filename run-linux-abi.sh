#!/bin/bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
ART_DIR="$DIR/dist/blueos-linux-abi-aarch64"
KERNEL="$ART_DIR/linux_app"
BLOCK_IMG="$ART_DIR/linux_app_rootfs-rootfs-2026_12_07_10_00.ext4"

exec qemu-system-aarch64 \
  -M virt,virtualization=on,gic-version=3 \
  -m 512M \
  -cpu cortex-a53 -smp 8 \
  -chardev stdio,id=con,mux=on -serial chardev:con \
  -global virtio-mmio.force-legacy=false \
  -device virtio-rng-device,bus=virtio-mmio-bus.1 \
  -mon chardev=con,mode=readline \
  -drive "file=${BLOCK_IMG},if=none,format=raw,snapshot=on,id=hd" \
  -device virtio-blk-device,bus=virtio-mmio-bus.3,drive=hd \
  -kernel "$KERNEL" \
  -nographic
