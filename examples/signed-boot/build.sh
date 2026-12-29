#!/bin/bash
# Check the committed guest files and build the CLI from this checkout.
# Safe to rerun. All output stays in .demo/.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd -P)
work="$repo/.demo"
read -r _ rustup_version rustup_sha256 < <(grep '^rustup/macos-aarch64 ' "$repo/tools/pins.txt")
rustup_sha256=${rustup_sha256#sha256:}

die() { echo "$*" >&2; exit 1; }
[[ $(uname -sm) == "Darwin arm64" ]] || die "The demo boots a VM with Apple's Hypervisor.framework and needs an Apple Silicon Mac."
xcrun --find cc >/dev/null 2>&1 || die "Missing Apple's Command Line Tools. Run: xcode-select --install"
mkdir -p "$work"

# The guest files are committed. Check that they are intact and were built from
# this checkout's guest sources and kernel pin.
boot="$repo/tools/boot-bundle"
stale="does not match this checkout. Restore examples/signed-boot/guest, or rebuild it with examples/signed-boot/build-guest.sh."
read -r _ _ kernel_sha256 _ < <(grep '^linux ' "$repo/tools/pins.txt")
kernel_sha256=${kernel_sha256#sha256:}
for kind in mailbox; do
  dir="$repo/examples/signed-boot/guest/$kind"
  sums=$(grep -E '^[0-9a-f]{64}  ' "$dir/boot.provenance") || die "examples/signed-boot/guest/$kind $stale"
  members=$(grep -E '  (Image|initramfs\.cpio|fixture-app)$' <<< "$sums" || true)
  sources=$(grep -E '\.[ch]$' <<< "$sums" || true)
  [[ $(wc -l <<< "$members") -eq 3 ]] && grep -qxF "source_sha256=$kernel_sha256" "$dir/boot.provenance" &&
    (cd "$dir" && shasum -a 256 -c <<< "$members") >/dev/null 2>&1 &&
    (cd "$boot" && shasum -a 256 -c <<< "$sources") >/dev/null 2>&1 || die "examples/signed-boot/guest/$kind $stale"
done

# A private Rust toolchain, so the build never uses ~/.cargo or ~/.rustup.
export CARGO_HOME="$work/cargo" RUSTUP_HOME="$work/rustup" CARGO_TARGET_DIR="$work/target"
unset RUSTUP_TOOLCHAIN
export PATH="$CARGO_HOME/bin:$PATH"
if [[ ! -x $CARGO_HOME/bin/cargo ]]; then
  echo "Installing the pinned Rust toolchain in .demo/..."
  curl -fsSL --retry 3 -o "$work/rustup-init" \
    "https://static.rust-lang.org/rustup/archive/$rustup_version/aarch64-apple-darwin/rustup-init"
  printf '%s  %s\n' "$rustup_sha256" "$work/rustup-init" | shasum -a 256 -c - >/dev/null
  chmod +x "$work/rustup-init"
  RUSTUP_INIT_SKIP_PATH_CHECK=yes "$work/rustup-init" -y --quiet --no-modify-path \
    --profile minimal --default-toolchain none
  rm "$work/rustup-init"
fi
echo "Building tinymachine..."
(cd "$repo" && cargo build --locked --release --bin tinymachine)
mkdir -p "$work/bin"
install -m 0755 "$CARGO_TARGET_DIR/release/tinymachine" "$work/bin/tinymachine.new"
codesign --force --sign - --entitlements "$repo/crates/tm-vmm/examples/hvf.entitlements" "$work/bin/tinymachine.new"
mv "$work/bin/tinymachine.new" "$work/bin/tinymachine"
echo "Demo build ready."
