#!/bin/bash
# Stage the Python pack witness described in tools/boot-bundle/REFERENCE.md:
# Alpine's CPython on a software disk, booted by the Claude witness's kernel and init.
#
# For x86_64, which has no HVF witness, pass - as CLAUDE_FIXTURE_DIR.
# usage: python-fixture.sh PACKAGE_DIR CLAUDE_FIXTURE_DIR|- NEW_DIR [x86_64]
set -euo pipefail
[[ $# == 3 || $# == 4 ]] || { sed -n '/^# usage/p' "$0" >&2; exit 2; }
packages=$1 claude=$2 dir=$3 arch=${4:-}
seed=$(cd "$(dirname "$0")" && pwd -P)

mkdir -p "$dir/root"
while read -r name pin; do
  [[ $(shasum -a 256 "$packages/$name" | cut -d' ' -f1) == "$pin" ]] || {
    echo "$packages/$name does not match its pinned digest" >&2; exit 1; }
  # -p: the caller's umask must not decide what the guest may read.
  tar -xzpf "$packages/$name" -C "$dir/root" --exclude '.*'
done < <(bash "$seed/alpine.sh" python "$arch")
chmod 0755 "$dir/root"
mke2fs -q -F -t ext4 -b 4096 -m 0 -E root_owner=0:0 -d "$dir/root" "$dir/software.ext4" 64M
[[ $claude == - ]] || cp "$claude/Image" "$claude/mailbox-init" "$dir/"
(cd "$seed/../.." && shasum -a 256 tools/seed/python-fixture.sh \
  tools/pins.txt tools/boot-bundle/guest-init.c) > "$dir/sources"
