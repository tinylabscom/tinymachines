#!/usr/bin/env bash
# Compare one Lean declaration's reported dependencies with its reviewed boundary.
set -euo pipefail
if [ "$#" -ne 4 ]; then
  echo 'Usage: check-assumptions.sh DECLARATION LOG EXPECTED ACTUAL' >&2
  exit 1
fi
declaration=$1 log=$2 expected=$3 actual=$4
if ! awk -v prefix="'$declaration' depends on axioms: [" '
  !active && index($0, prefix) == 1 {
    active = 1
    $0 = substr($0, length(prefix) + 1)
  }
  active {
    closing = index($0, "]")
    if (closing) {
      print substr($0, 1, closing - 1)
      complete = 1
      exit
    }
    print
  }
  END { if (!complete) exit 1 }
' "$log" | tr ',' '\n' |
  sed 's/^[[:space:]]*//; s/[[:space:]]*$//; /^$/d' | LC_ALL=C sort >"$actual"; then
  echo "No assumptions reported for $declaration (missing or incomplete report)" >&2
  exit 1
fi
[ -s "$actual" ] || { echo "No assumptions reported for $declaration" >&2; exit 1; }
if grep -qx sorryAx "$actual"; then
  echo "Unproved Lean placeholder in $declaration" >&2
  exit 1
fi
diff -u "$expected" "$actual" ||
  { echo "Assumptions changed for $declaration; review before updating $expected" >&2; exit 1; }
