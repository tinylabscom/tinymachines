#!/bin/bash
# Maintainers only: rebuild the guest files committed in examples/signed-boot/guest from source.
# Nobody needs this to run the demo. Run it as root on a disposable x86_64
# Debian 12 machine (it installs packages), then commit the result.
# Usage: bash examples/signed-boot/build-guest.sh EMPTY_OUTPUT_DIR
set -euo pipefail
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
out=${1:?Supply an empty output directory}
repo=$(cd "$(dirname "$0")/../.." && pwd -P)
boot="$repo/tools/boot-bundle"
. /etc/os-release
[[ $(id -u) == 0 && $ID == debian && $VERSION_ID == 12 && $(uname -m) == x86_64 ]] || {
  echo "Run as root on a disposable x86_64 Debian 12 machine." >&2; exit 2; }

dpkg --add-architecture arm64
apt-get update -qq
apt-get install -qq -y --no-install-recommends \
  bc binutils-aarch64-linux-gnu bison ca-certificates curl flex gcc gcc-12-aarch64-linux-gnu \
  gpgv libc6-dev libc6-dev-arm64-cross make xz-utils zlib1g-dev:arm64 >/dev/null

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
read -r _ version _ < <(grep '^linux ' "$boot/../pins.txt")
url="https://cdn.kernel.org/pub/linux/kernel/v${version%%.*}.x/linux-$version.tar"
fetch() { curl -fsSL --retry 3 -o "$2" "$1"; }
echo "Downloading Linux $version"
fetch "$url.xz" "$work/linux.tar.xz"
fetch "$url.sign" "$work/linux.tar.sign"
# kernel.org's Web Key Directory entry for gregkh@kernel.org. This download is
# not trusted by itself: the build requires the fingerprint in tools/pins.txt.
fetch "https://www.kernel.org/.well-known/openpgpkey/hu/e3n9xnm94c5apezqnj1pmrfuaoyfm8cf?l=gregkh" "$work/linux.gpg"

bash "$boot/build-kernel.sh" "$work/linux.tar.xz" "$work/linux.tar.sign" "$work/linux.gpg" "$work/kernel"
bash "$boot/build-initramfs.sh" "$work/kernel" "$work/mailbox"
mkdir "$out/mailbox"
install -m 0644 "$work/kernel/Image" "$work/mailbox"/{initramfs.cpio,fixture-app,boot.provenance} "$work/kernel/kernel.config" "$out/mailbox/"
