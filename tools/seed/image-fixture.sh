#!/bin/bash
# Stage the Alpine image witness described in tools/boot-bundle/REFERENCE.md:
# root.ext4, Alpine's minirootfs for this host's architecture, and launch, the record of
# the command to run in it as root. DOWNLOAD_DIR holds the archive that tools/pins.txt pins.
#
# usage: image-fixture.sh DOWNLOAD_DIR NEW_OUT_DIR -- COMMAND...
set -euo pipefail
[[ $# -ge 4 && $# -le 259 && $3 == -- ]] || { sed -n '/^# usage/p' "$0" >&2; exit 2; }
# The files must belong to root on the disk: use root, or let fakeroot stand in for it.
if [[ $(id -u) != 0 ]]; then
  if command -v fakeroot >/dev/null; then exec fakeroot -- bash "$0" "$@"; fi
  echo "warning: without fakeroot, the files in the image belong to your user ID" >&2
fi
downloads=$1 dir=$2
shift 3
seed=$(cd "$(dirname "$0")" && pwd -P)

arch=$(uname -m)
[[ $arch != arm64 ]] || arch=aarch64
read -r _ version pin < <(grep "^alpine-minirootfs/$arch " "$seed/../pins.txt") || {
  echo "No alpine-minirootfs pin for $arch in tools/pins.txt" >&2; exit 1; }
archive=$downloads/alpine-minirootfs-$version-$arch.tar.gz
[[ sha256:$(shasum -a 256 "$archive" | cut -d' ' -f1) == "$pin" ]] || {
  echo "$archive does not match its pinned digest" >&2; exit 1; }

mkdir "$dir" "$dir/root"
# -p: the caller's umask must not decide what the guest may read.
tar -xzpf "$archive" -C "$dir/root"
mke2fs -q -F -t ext4 -b 4096 -m 0 -E root_owner=0:0 -d "$dir/root" "$dir/root.ext4" 16M
rm -rf "${dir:?}/root"
# uid 0, gid 0, argc, envc 1, cwd, argv, env: the format is in guest-init.c.
{
  printf 'TMIMAGE1\0\0\0\0\0\0\0\0'
  # shellcheck disable=SC2059 # the format is the two bytes of argc
  printf "$(printf '\\x%02x\\x%02x' $(($# >> 8)) $(($# & 255)))\0\1"
  printf '%s\0' / "$@" PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
} > "$dir/launch"
