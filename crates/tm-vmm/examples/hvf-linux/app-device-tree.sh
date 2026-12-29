#!/usr/bin/env bash
# Diagnostic only: prepare the fixed one-vCPU tree for the bigger boot fixture.
set -euo pipefail
if [[ $# != 2 ]]; then
    echo "usage: bash $0 INITRAMFS OUTPUT_DTB" >&2
    exit 2
fi
fixture=$(cd -- "$(dirname -- "$0")" && pwd)
size=$(wc -c < "$1")
((size > 0 && size <= 24 * 1024 * 1024)) || { echo "initramfs outside diagnostic layout" >&2; exit 1; }
end=$(printf '0x%x' "$((0x40800000 + size))")
sed -e "s/@INITRD_END@/$end/" -e 's|@VIRTIO_BOOT_NODE@|virtio_mmio@a000000 { compatible = "virtio,mmio"; reg = <0 0x0a000000 0 0x200>; interrupts = <0 17 4>; dma-coherent; };|' \
    "$fixture/guest.dts" | dtc -I dts -O dtb -o "$2"
