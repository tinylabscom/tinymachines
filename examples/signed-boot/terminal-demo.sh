#!/bin/bash
# Presenter-paced. Run each subcommand in the directory prepared by prepare-terminal.sh.
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1  # macOS's python3 caches bytecode in ~/Library
case "${1:-}" in
  reset)
    cp signed.boot launch.boot
    echo "Restored launch.boot. Previous receipts are unchanged. Next: demo boot"
    ;;
  manifest)
    python3 - <<'PY'
from pathlib import Path
import json
import sys
data = Path("signed.boot").read_bytes()
assert data[:8] == b"TINYBOT\x02"
manifest = data[12:12 + int.from_bytes(data[8:12], "big")].decode()
paths = Path("source-paths.json")
sources = json.loads(paths.read_text()) if paths.exists() else {}
print("# Launch reads both members from:", Path("launch.boot").resolve())
for line in manifest.splitlines():
    member = line.strip("[]") if line.startswith("[") else None
    key, sep, value = line.partition(" = ")
    if sys.stdout.isatty() and line.startswith("["):
        line = f"\033[1;36m{line}\033[0m"
    elif sys.stdout.isatty() and sep:
        color = 32 if value.startswith('"') else 33
        line = f"\033[36m{key}\033[0m{sep}\033[{color}m{value}\033[0m"
    print(line)
    if member in ("kernel", "initramfs"):
        source = sources.get(member)
        print("# Build input (not signed):", json.dumps(source, ensure_ascii=False)
              if source else "path not recorded by this older fixture")
PY
    ;;
  boot)
    echo '$ tinymachine machine run hello.tinymachine --config run.toml --json'
    tinymachine machine run hello.tinymachine --config run.toml --json | tee boot.json | jq -C .
    ;;
  audit)
    receipt=$(jq -er '.execution_receipt' boot.json)
    echo "\$ tinymachine audit verify $receipt --trust-key evidence.public --show-log --json"
    tinymachine audit verify "$receipt" --trust-key evidence.public --show-log --json > verified.json
    jq -Cc '{status,outcome,record_count}, (.records[] | [.position,.event.kind])' verified.json
    ;;
  flip)
    python3 - <<'PY'
from pathlib import Path
p = Path("launch.boot")
data = p.read_bytes()
assert data == Path("signed.boot").read_bytes(), "already changed; use a fresh copy"
assert data[:8] == b"TINYBOT\x02"
# v2 layout: magic, manifest length, manifest, 4627-byte ML-DSA-87 signature, kernel, initramfs
i = 12 + int.from_bytes(data[8:12], "big") + 4627
with p.open("r+b") as f:
    f.seek(i)
    f.write(bytes([data[i] ^ 1]))
print(f"kernel[0] at bundle offset {i}:  0x{data[i]:02x} → 0x{data[i]^1:02x}")
PY
    shasum -a 384 signed.boot launch.boot
    ;;
  retry)
    echo '$ tinymachine machine run hello.tinymachine --config run.toml --json'
    if tinymachine machine run hello.tinymachine --config run.toml --json > retry.json; then
      jq -C . retry.json; echo "Unexpected launch; stop the demo." >&2; exit 1
    fi
    jq -C . retry.json
    jq -e '.status=="refused" and .reason=="boot_bundle_unverified"' retry.json >/dev/null
    receipt=$(jq -er '.execution_receipt' retry.json)
    tinymachine audit verify "$receipt" --trust-key evidence.public --show-log --json > refusal.json
    jq -e '.status=="verified" and .outcome.kind=="refused" and .outcome.reason=="boot_bundle_unverified"' refusal.json >/dev/null
    printf '\n===========================================\n  INVALID BOOT BUNDLE  |  VM NOT LAUNCHED\n===========================================\n'
    jq -Cc '{status,outcome}, (.records[] | [.position,.event.kind])' refusal.json
    ;;
  *) echo 'Usage: bash terminal-demo.sh manifest|boot|audit|flip|retry|reset' >&2; exit 2 ;;
esac
