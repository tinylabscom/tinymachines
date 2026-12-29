#!/usr/bin/env bash
# Keep our own copy of every pinned Alpine package (Alpine deletes superseded ones)
# and publish the source of the GPL, LGPL and MPL ones beside them.
# usage: publish-sources.sh FIXTURES_DIR, after coverage-fixtures.sh has filled it.
set -euo pipefail
seed=$(cd "$(dirname "$0")" && pwd -P)
dl=$(cd "$1/downloads" && pwd -P)
repo=tinylabscom/tinymachines
tag=fixture-sources
gh release view $tag -R $repo >/dev/null 2>&1 || gh release create $tag -R $repo --latest=false \
  --title "Pinned fixture sources" \
  --notes "Unmodified Alpine Linux aarch64 packages, named by SHA-256. They keep their own licenses, not Apache 2.0. source-*.tar holds the source of each GPL, LGPL and MPL one."
have=$(gh release view $tag -R $repo --json assets --jq '.assets[].name')
stage=$(mktemp -d)
trap 'rm -rf "${stage:?}"' EXIT
apks=()
while read -r name pin; do
  file=
  for f in "$dl/apk/$name" "$dl/python/$name"; do
    [[ -f $f && $(shasum -a 256 "$f" | cut -d' ' -f1) == "$pin" ]] && file=$f
  done
  [[ -n $file ]] || { echo "No local copy of $name with SHA-256 $pin" >&2; exit 1; }
  apks+=("$file")
  grep -qx "$pin" <<< "$have" || cp "$file" "$stage/$pin"
done < <(bash "$seed/alpine.sh")
python3 -B "$seed/apk-sources.py" "$stage" <(printf '%s\n' "$have") "${apks[@]}"
if [[ -n $(ls -A "$stage") ]]; then gh release upload $tag -R $repo "$stage"/*; fi
