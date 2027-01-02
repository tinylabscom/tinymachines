#!/usr/bin/env bash
# Build format.cpio: mke2fs, which only the launch that formats a new volume
# appends to its initramfs. Every other launch would pay for it for nothing.
set -euo pipefail
export LC_ALL=C TZ=UTC

host=$(uname -m)
[[ $# -eq 3 && $(uname -s) == Linux && ( $host == x86_64 || $host == aarch64 ) ]] || {
    echo "usage on x86_64 or aarch64 Linux: bash $0 VERIFIED_KERNEL_BUILD_DIR E2FSPROGS.tar.xz NEW_OUTPUT_DIR" >&2
    exit 2
}
inputs=$(cd -- "$(dirname -- "$0")" && pwd)
kernel=$(realpath -e -- "$1")
tarball=$(realpath -e -- "$2")
output=$(realpath -m -- "$3")
pins=$inputs/pins.txt # a build VM gets it beside this script
[[ -f $pins ]] || pins=$inputs/../pins.txt
read -r _ _ sha256 < <(grep '^e2fsprogs ' "$pins")
printf '%s  %s\n' "${sha256#sha256:}" "$tarball" | sha256sum -c -

# The guest architecture and compiler, chosen as build-initramfs.sh does.
cross=()
if grep -qxF 'CONFIG_ARM64=y' "$kernel/kernel.config"; then
    if [[ $host == x86_64 ]]; then
        cc=aarch64-linux-gnu-gcc-12 cross=(--host=aarch64-linux-gnu)
    else
        cc=gcc
    fi
elif grep -qxF 'CONFIG_X86_64=y' "$kernel/kernel.config" && [[ $host == x86_64 ]]; then
    cc=gcc-12
else
    echo "unsupported kernel architecture for this host" >&2
    exit 1
fi

mkdir -- "$output"
mkdir -- "$output/source" "$output/build"
tar -xJf "$tarball" --no-same-owner --no-same-permissions --strip-components=1 -C "$output/source"
export SOURCE_DATE_EPOCH=1796515677
(
    cd -- "$output/build"
    ../source/configure "${cross[@]}" CC="$cc" CFLAGS="-Os -ffile-prefix-map=$output=." \
        LDFLAGS='-static -s -Wl,--build-id=none' --disable-nls --disable-uuidd \
        --disable-defrag --disable-debugfs --disable-imager --disable-resizer \
        --disable-fsck --disable-e2initrd-helper --disable-tls > ../configure.log
    make -j "${JOBS:-$(nproc)}" libs > ../make.log
    make -C misc mke2fs.static >> ../make.log
)
cd -- "$output"
"${HOSTCC:-cc}" -O2 "$kernel/source/usr/gen_init_cpio.c" -o gen_init_cpio
printf 'file /mke2fs build/misc/mke2fs.static 0755 0 0\n' > format.list
./gen_init_cpio -t "$SOURCE_DATE_EPOCH" format.list > format.cpio
rm -rf source build gen_init_cpio format.list
sha256sum format.cpio
