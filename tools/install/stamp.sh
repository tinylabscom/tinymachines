#!/bin/sh
# stamp.sh VERSION DIR: write the installer for the programs in DIR to stdout.
set -eu
[ $# = 2 ] || {
    echo "usage: stamp.sh VERSION DIR" >&2
    exit 2
}
edits="s/@VERSION@/$1/"
for pair in AARCH64_MACOS:aarch64-macos X86_64_LINUX:x86_64-linux AARCH64_LINUX:aarch64-linux \
    X86_64_LINUX_FIPS:x86_64-linux-fips AARCH64_LINUX_FIPS:aarch64-linux-fips; do
    file=$2/tinymachine-${pair#*:}
    [ -f "$file" ] || {
        echo "stamp: $file is missing" >&2
        exit 1
    }
    if command -v sha256sum >/dev/null; then
        sum=$(sha256sum "$file")
    else
        sum=$(shasum -a 256 "$file")
    fi
    edits="$edits;s/@SHA_${pair%:*}@/${sum%% *}/"
done
tools=$(dirname "$0")
sed -e "$edits" -e '/^@APPARMOR_PROFILE@$/{' -e "r $tools/../apparmor/tinymachine" -e d -e '}' \
    "$tools/install.sh"
