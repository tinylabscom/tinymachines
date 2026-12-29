#!/bin/bash
# Stage the Claude Code startup witness described in tools/boot-bundle/REFERENCE.md.
# Claude Code may not be redistributed: every user downloads it from npm.
#
# For x86_64, which has no HVF witness, only the disk is made: pass - as
# BUILDER_IMAGE. Zig is needed for arm64 only.
# usage: claude-fixture.sh DOWNLOAD_DIR BUILDER_IMAGE|- NEW_SCRATCH_DIR NEW_DIR [x86_64] (Zig 0.16.0 on PATH)
set -euo pipefail
[[ $# == 4 || $# == 5 ]] || { sed -n '/^# usage/p' "$0" >&2; exit 2; }
dl=$1 image=$2 tmp=$3 dir=$4 arch=${5:-}
case $arch in
  '') cpu=arm64 deb_arch=arm64 triplet=aarch64-linux-gnu suffix= size=448M ;;
  # The x86_64 program is larger; 512 MiB is the largest software disk.
  x86_64) cpu=x64 deb_arch=amd64 triplet=x86_64-linux-gnu suffix=-x86_64 size=512M ;;
  *) echo "unknown architecture $arch" >&2; exit 2 ;;
esac
support=$(cd "$(dirname "$0")/../../tests/support" && pwd -P)
pins=$support/../../tools/pins.txt
read -r _ version sri < <(grep "^claude-code$suffix " "$pins")
sri=${sri#sha512:}
read -r _ libc _ < <(grep "^libc6$suffix/" "$pins")
npm=$dl/claude-code$suffix-$version.tgz deb=$dl/libc6_${libc}_$deb_arch.deb
[[ -s $npm ]] || { curl -fsSL --retry 3 -o "$npm.part" \
  https://registry.npmjs.org/@anthropic-ai/claude-code-linux-$cpu/-/"claude-code-linux-$cpu-$version.tgz"
  mv "$npm.part" "$npm"; }
[[ $(openssl dgst -sha512 -binary "$npm" | base64) == "$sri" ]] || {
  echo "$npm does not match its pinned digest; delete it and retry" >&2; exit 1; }
# The files taken from this package are each checked below.
[[ -s $deb ]] || { curl -fsSL --retry 3 -o "$deb.part" \
  "https://deb.debian.org/debian/pool/main/g/glibc/${deb##*/}"
  mv "$deb.part" "$deb"; }

mkdir "$tmp" "$tmp/zlib"
mkdir -p "$dir/root/lib"
tar -xzf "$npm" -C "$tmp" package/claude
mv "$tmp/package/claude" "$dir/root/claude"
tar -xOf "$deb" data.tar.xz | tar -xJf - -C "$tmp" "./lib/$triplet"
while read -r name _ digest; do
  name=${name#libc6$suffix/}
  cp "$tmp/lib/$triplet/$name" "$dir/root/lib/$name"
  printf '%s  lib/%s\n' "${digest#sha256:}" "$name"
done < <(grep "^libc6$suffix/" "$pins") > "$tmp/sums"
awk -v name="claude-bin$suffix" '$1 == name { sub("sha256:", "", $3); print $3 "  claude" }' "$pins" >> "$tmp/sums"
(cd "$dir/root" && shasum -a 256 -c "$tmp/sums" >/dev/null)
chmod 0755 "$dir/root" "$dir/root/lib" "$dir/root/claude" "$dir"/root/lib/*
mke2fs -q -F -t ext4 -b 4096 -m 0 -E root_owner=0:0 -d "$dir/root" "$dir/software.ext4" "$size"
[[ -z $arch ]] || exit 0

tar -xzf "$dl/zlib.tar.gz" -C "$tmp/zlib" --strip-components 1
# The system libtool writes an archive Zig cannot link; `zig ar` does not.
(cd "$tmp/zlib" && CC='zig cc -target aarch64-linux-musl' ./configure --static &&
  make libz.a && zig ar rcs libz-arm64.a ./*.o) > "$tmp/zlib.log" 2>&1 || {
  tail -20 "$tmp/zlib.log" >&2; exit 1; }
compile=(zig cc -target aarch64-linux-musl -static -Os -s -Wall -Wextra -Werror)
"${compile[@]}" -I "$tmp/zlib" "$support/../../tools/boot-bundle/guest-init.c" \
  "$tmp/zlib/libz-arm64.a" -o "$dir/mailbox-init"
cp "$image" "$dir/Image"
# The coverage gate rebuilds this fixture when any of these change.
(cd "$support/../.." && shasum -a 256 tools/seed/claude-fixture.sh \
  tools/boot-bundle/guest-init.c tools/boot-bundle/mailbox-app.h) > "$dir/sources"
