#!/usr/bin/env bash
# Pin a guest files release in this tree: pin-guest-files.sh TAG OUT SOURCE
# OUT holds the files to pin, under their release names; SOURCE the rest.
set -euo pipefail
tag=$1 out=$2 source=$3

pins=$(for file in "$out"/*; do
    printf 'guest/%s %s sha256:%s %s\n' "${file##*/}" "$tag" \
        "$(shasum -a 256 "$file" | cut -d' ' -f1)" "$(($(wc -c < "$file")))"
done)
# The new lines go where the old ones are.
PINS=$pins awk '/^guest\// { if (!done) print ENVIRON["PINS"]; done = 1; next } { print }
    END { if (!done) exit 1 }' tools/pins.txt > tools/pins.txt.new
mv tools/pins.txt.new tools/pins.txt
for arch in aarch64 x86_64; do
    cp "$out/boot.provenance-$arch" "tools/guest/$arch/boot.provenance"
    cp "$out/image-boot.provenance-$arch" "tools/guest/$arch/image-boot.provenance"
    cp "$source/firecracker.provenance-$arch" "tools/guest/$arch/firecracker.provenance"
done
# A source that changed after these files were built is still waiting.
grep -vxF -f "$out/boot.provenance-x86_64" tools/guest/unpublished \
    > tools/guest/unpublished.new || [ $? = 1 ]
mv tools/guest/unpublished.new tools/guest/unpublished
