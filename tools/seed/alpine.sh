#!/usr/bin/env bash
# List the pinned Alpine packages as "FILE SHA256".
# usage: alpine.sh [virt|seed|python [x86_64]]; only the python set is pinned for x86_64.
awk -v want="${1:-}" -v prefix="alpine${2:+-$2}/" 'index($1, prefix) == 1 && (want == "" || index("," $4 ",", "," want ",")) {
  sub(prefix, "", $1); sub("sha256:", "", $3); print $1 "-" $2 ".apk", $3 }' "$(dirname "$0")/../pins.txt"
