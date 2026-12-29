#!/usr/bin/env bash
# Build the unsigned ABI 2 boot probe beside a verified-source arm64 kernel.
set -euo pipefail
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796515677

if [[ ( $# != 2 && ( $# != 3 || ( ${3:-} != --nix-job && ${3:-} != --scratch-probe && ${3:-} != --bitbake-probe && ${3:-} != --bitbake-job ) ) ) || ( $(uname -sm) != 'Linux x86_64' && $(uname -sm) != 'Linux aarch64' ) ]]; then
    echo "usage on x86_64 or aarch64 Linux: bash $0 BUILDER_KERNEL_DIR NEW_OUTPUT_DIR [--nix-job|--scratch-probe|--bitbake-probe|--bitbake-job]" >&2
    exit 2
fi
src=$(cd -- "$(dirname -- "$0")" && pwd)
kernel=$(realpath -e -- "$1")
out=$(realpath -m -- "$2")
grep -qxF 'profile=builder' "$kernel/kernel.provenance"
for symbol in EXT4_FS DEVTMPFS VIRTIO_BLK VIRTIO_VSOCKETS; do
    grep -qxF "CONFIG_${symbol}=y" "$kernel/kernel.config"
done
flags=()
mode=boot-probe
if [[ ${3:-} == --nix-job ]]; then
    grep -qxF 'CONFIG_OVERLAY_FS=y' "$kernel/kernel.config"
    flags+=(-DTM_BUILDER_JOB)
    mode=nix-job
elif [[ ${3:-} == --scratch-probe ]]; then
    flags+=(-DTM_BUILDER_SCRATCH_PROBE)
    mode=scratch-probe
elif [[ ${3:-} == --bitbake-probe ]]; then
    flags+=(-DTM_BUILDER_BITBAKE_PROBE)
    mode=bitbake-probe
elif [[ ${3:-} == --bitbake-job ]]; then
    flags+=(-DTM_BITBAKE_JOB)
    mode=bitbake-job
fi
mkdir -- "$out"
cd -- "$out"
# x86_64 cross-compiles with Debian's pinned GCC 12; aarch64 builds natively.
if [[ $(uname -m) == x86_64 ]]; then cc_target=aarch64-linux-gnu-gcc-12; else cc_target=gcc; fi
"$cc_target" -Os -std=c17 -Wall -Wextra -Werror \
    -static -s -Wl,--build-id=none "${flags[@]}" "$src/init.c" -o init
"${HOSTCC:-cc}" -O2 "$kernel/source/usr/gen_init_cpio.c" -o gen_init_cpio
printf 'file /init init 0755 0 0\n' > initramfs.list
./gen_init_cpio -t "$SOURCE_DATE_EPOCH" initramfs.list > builder-probe.cpio
{
    printf 'builder_boot_abi=2\npayload=%s\n' "$mode"
    (cd -- "$src"; sha256sum init.c job-wire.h nix-job.h bitbake-job.h build-boot-probe.sh)
    (cd -- "$kernel"; sha256sum Image kernel.config kernel.provenance)
    sha256sum builder-probe.cpio
} > builder-probe.provenance
