#!/usr/bin/env bash
# The Linux counterpart of coverage-fixtures.sh: what `just bdd` and
# `just sandbox-vms` need to boot guests under Firecracker. That is the pinned
# VMM, our workload and image kernels, the initramfs built by the tools/boot-bundle
# scripts, an app that stays busy, and the archive that image-fixture.sh unpacks.
# The tests sign their own artifacts.
# A kernel is reused until its pin, build script or compiler changes.
#
# usage: linux-fixtures.sh OUTPUT_DIR (x86_64 or arm64 Linux with KVM, as an ordinary user)
set -euo pipefail
umask 077
# Each host builds with the compiler that the boot-bundle scripts use on it.
host=$(uname -m)
case "$#:$(uname -s):$host" in
    1:Linux:x86_64) cc=gcc-12 arch=x86_64 image=vmlinux ;;
    1:Linux:aarch64) cc=gcc arch=arm64 image=Image ;;
    *) sed -n '/^# usage/p' "$0" >&2; exit 2 ;;
esac
seed=$(cd "$(dirname "$0")" && pwd -P)
boot=$seed/../boot-bundle
pins=$seed/../pins.txt

for tool in bc bison curl flex $cc gpgv make sha256sum xz; do
    command -v "$tool" >/dev/null || { echo "Missing $tool. See tools/boot-bundle/README.md." >&2; exit 1; }
done
# TM_GUESTS_ONLY: the guest files are only being built, on a runner that boots none.
[[ -n ${TM_GUESTS_ONLY-} || ( -r /dev/kvm && -w /dev/kvm ) ]] || { echo "No read and write access to /dev/kvm" >&2; exit 1; }

mkdir -p "$1/downloads"
out=$(cd "$1" && pwd -P)
dl=$out/downloads

version_of() { awk -v n="$1" '$1 == n { print $2 }' "$pins"; }
digest() { awk -v n="$1" '$1 == n { sub(/^sha256:/, "", $3); print $3 }' "$pins"; }
# fetch PATH URL [SHA256]: without a digest, only for files checked where used.
fetch() {
    [[ -f $1 ]] && { [[ -z ${3-} ]] || echo "$3  $1" | sha256sum -c --status; } && return
    curl -fsSL --retry 3 -o "$1.part" "$2"
    [[ -z ${3-} ]] || echo "$3  $1.part" | sha256sum -c --quiet
    mv "$1.part" "$1"
}

version=$(version_of "firecracker/linux-$host")
fetch "$dl/firecracker-$version.tgz" \
    "https://github.com/firecracker-microvm/firecracker/releases/download/v$version/firecracker-v$version-$host.tgz" \
    "$(digest "firecracker/linux-$host")"

key=$( (grep '^linux ' "$pins"; cat "$boot/build-kernel.sh"; $cc --version; ld --version) | sha256sum | cut -c1-16)
# build_kernel NAME [PROFILE_FLAG]: $out/NAME-$key, replacing older ones.
build_kernel() {
    local kernel=$out/$1-$key version linux
    [[ ! -d $kernel ]] || return 0
    version=$(version_of linux)
    linux=https://cdn.kernel.org/pub/linux/kernel/v${version%%.*}.x/linux-$version.tar
    fetch "$dl/linux-$version.tar.xz" "$linux.xz" "$(digest linux)"
    # The kernel build checks this signature against the signer in tools/pins.txt.
    fetch "$dl/linux-$version.tar.sign" "$linux.sign"
    fetch "$dl/linux-release.gpg" \
        'https://www.kernel.org/.well-known/openpgpkey/hu/e3n9xnm94c5apezqnj1pmrfuaoyfm8cf?l=gregkh'
    rm -rf "$out/$1"-*
    bash "$boot/build-kernel.sh" "$dl/linux-$version.tar.xz" "$dl/linux-$version.tar.sign" \
        "$dl/linux-release.gpg" "$kernel.part" "${@:2}" --arch "$arch"
    rm -rf "${kernel:?}.part/kbuild"
    mv "$kernel.part" "$kernel"
}
build_kernel kernel
build_kernel image-kernel --image

version=$(version_of "alpine-minirootfs/$host")
fetch "$dl/alpine-minirootfs-$version-$host.tar.gz" \
    "https://dl-cdn.alpinelinux.org/alpine/v${version%.*}/releases/$host/alpine-minirootfs-$version-$host.tar.gz" \
    "$(digest "alpine-minirootfs/$host")"

rm -rf "$out/fixtures" "$out/unpacked"
mkdir "$out/fixtures" "$out/unpacked"
version=$(version_of "firecracker/linux-$host")
tar -xzf "$dl/firecracker-$version.tgz" -C "$out/unpacked"
mv "$out/unpacked/release-v$version-$host/firecracker-v$version-$host" "$out/fixtures/firecracker"
rm -rf "$out/unpacked"
bash "$boot/build-initramfs.sh" "$out/kernel-$key" "$out/fixtures/mailbox"
cp "$out/kernel-$key/$image" "$out/fixtures/mailbox/kernel"
bash "$boot/build-initramfs.sh" "$out/image-kernel-$key" "$out/fixtures/image"
cp "$out/image-kernel-$key/$image" "$out/fixtures/image/kernel"
# The formatter a new volume's first launch appends; one serves both guests.
version=$(version_of e2fsprogs)
fetch "$dl/e2fsprogs-$version.tar.xz" \
    "https://mirrors.edge.kernel.org/pub/linux/kernel/people/tytso/e2fsprogs/v$version/e2fsprogs-$version.tar.xz" \
    "$(digest e2fsprogs)"
bash "$boot/build-format.sh" "$out/kernel-$key" "$dl/e2fsprogs-$version.tar.xz" "$out/fixtures/format"
# The name the scenarios use on every host.
ln "$out/fixtures/mailbox/kernel" "$out/fixtures/mailbox/Image"
"$cc" -std=c17 -Os -Wall -Wextra -Werror -static -s \
    "$seed/../../tests/support/firecracker-busy-app.c" -o "$out/fixtures/busy-app"
echo "Linux fixtures ready in $out/fixtures"
