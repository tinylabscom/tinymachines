#!/bin/bash
# Build what's missing, then prepare a fixture for a manual session.
# --guided steps through the demo; --mailbox prepares the mailbox example.
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1  # macOS's python3 caches bytecode in ~/Library
mode=${1:-}
case "$#:$mode" in
  0:|1:--guided|1:--mailbox) ;;
  *) echo "usage: $0 [--guided|--mailbox]" >&2; exit 2 ;;
esac
talk=$(cd "$(dirname "$0")" && pwd -P)
work=$(cd "$talk/../.." && pwd -P)/.demo
for tool in jq python3 openssl shasum; do
  command -v "$tool" >/dev/null || { echo "Missing $tool on PATH" >&2; exit 1; }
done
# INPUTS optionally names a directory of existing guest inputs to use instead.
if [[ -n ${INPUTS:-} ]]; then
  INPUTS=$(cd "$INPUTS" && pwd -P)
fi
bash "$talk/build.sh"
inputs=${INPUTS:-"$talk/guest/mailbox"}
export PATH="$work/bin:$PATH"
stage=$(mktemp -d "${TMPDIR:-/tmp}/signed-boot.XXXXXX")
cd "$stage"
# Keep CLI state and shell history in this rehearsal, not the home directory.
export TINYMACHINES_HOME="$stage/.tinymachines"
export HISTFILE="$stage/.history"
printf 'Rehearsal directory: %s\n' "$stage"
if [[ $mode == --mailbox ]]; then
  bash "$talk/prepare-terminal.sh" "$inputs" --mailbox
else
  bash "$talk/prepare-terminal.sh" "$inputs"
fi
if [[ $mode == --guided ]]; then
  for step in manifest boot audit flip retry; do
    printf '\nPress Return for demo %s (Ctrl-C to stop): ' "$step"
    IFS= read -r _
    bash "$talk/terminal-demo.sh" "$step"
  done
  exit 0
fi
export TALK="$talk"
demo() { bash "$TALK/terminal-demo.sh" "$@"; }
export -f demo
if [[ $mode == --mailbox ]]; then
  printf '\nMailbox fixture ready. Follow the mailbox steps in examples/signed-boot/README.md, or "exit" to leave.\n'
else
  printf '\nFixture ready. Type "demo manifest" to begin, or "exit" to leave.\n'
fi
export PS1='demo $ '
exec bash --noprofile --norc -i
