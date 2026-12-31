#!/usr/bin/env bash
# Build the TinyMachines development PID 1 and a separate test application.
set -euo pipefail
export LC_ALL=C TZ=UTC

usage() {
    echo "usage on x86_64 or aarch64 Linux: bash $0 VERIFIED_KERNEL_BUILD_DIR NEW_OUTPUT_DIR" >&2
    exit 2
}
host=$(uname -m)
[[ $# -eq 2 && $(uname -s) == Linux &&
   ( $host == x86_64 || $host == aarch64 ) ]] || usage
inputs=$(cd -- "$(dirname -- "$0")" && pwd)
kernel=$(realpath -e -- "$1")
output=$(realpath -m -- "$2")
# The guest architecture follows the kernel it will be sealed with.
if grep -qxF 'CONFIG_ARM64=y' "$kernel/kernel.config"; then
    arch=arm64
elif grep -qxF 'CONFIG_X86_64=y' "$kernel/kernel.config"; then
    arch=x86_64
    if [[ $host != x86_64 ]]; then
        echo "the x86_64 guest builds only on an x86_64 host" >&2
        exit 1
    fi
else
    echo "unsupported kernel architecture" >&2
    exit 1
fi

for symbol in VIRTIO_VSOCKETS MEMFD_CREATE MULTIUSER CRYPTO_USER_API_HASH CRYPTO_SHA512; do
    grep -qxF "CONFIG_${symbol}=y" "$kernel/kernel.config" || {
        echo "guest init requires CONFIG_${symbol}=y" >&2
        exit 1
    }
done
# An x86_64 host uses Debian's pinned GCC 12, cross-compiling for arm64 against
# its arm64 zlib; an aarch64 host builds natively against the libc and static
# zlib installed there.
zlib_flags=()
if [[ $arch == x86_64 ]]; then
    cc_target=gcc-12
    libc=libc6-dev
    zlib_flags=(-lz)
    zlib_package=zlib1g-dev:amd64
elif [[ $host == x86_64 ]]; then
    cc_target=aarch64-linux-gnu-gcc-12
    libc=libc6-dev-arm64-cross
    zlib_flags=(-isystem /usr/include/aarch64-linux-gnu /usr/lib/aarch64-linux-gnu/libz.a)
    zlib_package=zlib1g-dev:arm64
else
    cc_target=gcc
    # The seed build's pinned static archive; Debian keeps it elsewhere.
    zlib_flags=(-lz)
    [[ ! -f /usr/lib/libz.a ]] || zlib_flags=(/usr/lib/libz.a)
fi
if [[ $host == x86_64 ]]; then
    zlib=$(dpkg-query -W -f='${Version}' "$zlib_package")
else
    zlib=$(sed -n 's/^#define ZLIB_VERSION "\(.*\)"/\1/p' /usr/include/zlib.h)
fi
sources=(guest-init.c mailbox-fixture-app.c mailbox-app.h)
mkdir -- "$output"
cd -- "$output"
export SOURCE_DATE_EPOCH=1796515677
compile=("$cc_target" -Os -std=c17 -Wall -Wextra -Werror -static -s '-Wl,--build-id=none')
"${compile[@]}" "$inputs/guest-init.c" "${zlib_flags[@]}" -o init
"${compile[@]}" "$inputs/${sources[1]}" -o fixture-app
"${HOSTCC:-cc}" -O2 "$kernel/source/usr/gen_init_cpio.c" -o gen_init_cpio
printf 'file /init init 0755 0 0\n' > initramfs.list
./gen_init_cpio -t "$SOURCE_DATE_EPOCH" initramfs.list > initramfs.cpio
{
    cat "$kernel/kernel.provenance"
    printf 'guest_transport=firecracker-host-connect-v1\n'
    if [[ $host == x86_64 ]]; then
        printf 'guest_libc=%s\n' "$(dpkg-query -W -f='${Version}' "$libc")"
    else
        printf 'guest_libc=%s\n' "$("$cc_target" -dumpmachine) $("$cc_target" -dumpfullversion)"
    fi
    printf 'guest_mode=mailbox\nguest_zlib=%s\n' "$zlib"
    (cd -- "$inputs"; sha256sum "${sources[@]}" build-kernel.sh build-initramfs.sh)
    sha256sum initramfs.cpio fixture-app
} > boot.provenance
printf 'Built PID 1 initramfs and separate %s application: %s\n' "$arch" "$output"
