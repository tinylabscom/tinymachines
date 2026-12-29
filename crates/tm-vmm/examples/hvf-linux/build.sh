#!/usr/bin/env bash
# This is a diagnostic initramfs, not the TinyMachines application initramfs.
set -euo pipefail

if [[ $# != 2 || $(uname -sm) != 'Darwin arm64' ]]; then
    echo "usage on macOS/arm64: bash $0 VERIFIED_LINUX_SOURCE_DIR NEW_OUTPUT_DIR" >&2
    exit 2
fi

fixture=$(cd -- "$(dirname -- "$0")" && pwd)
gen_init_cpio="$(cd -- "$1" && pwd)/usr/gen_init_cpio.c"
mkdir -- "$2"
cd -- "$2"
export ZIG_GLOBAL_CACHE_DIR="$PWD/zig-cache" ZIG_LOCAL_CACHE_DIR="$PWD/zig-local"
zig cc -target aarch64-linux-musl -nostdlib -static -Wl,-e,_start "$fixture/init.S" -o init
xcrun clang "$gen_init_cpio" -o gen_init_cpio
printf 'file /init init 0755 0 0\n' > initrd.list
./gen_init_cpio -t 1796515677 initrd.list > initrd
end=$(printf '0x%x' "$((0x40800000 + $(wc -c < initrd)))")
sed -e "s/@INITRD_END@/$end/" -e '/@VIRTIO_BOOT_NODE@/d' "$fixture/guest.dts" \
    | dtc -I dts -O dtb -o guest.dtb
