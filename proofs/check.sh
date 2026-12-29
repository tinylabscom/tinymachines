#!/usr/bin/env bash
# Translate launch verification from Rust to Lean and check the identity and caller proofs.
# Run with --bootstrap once to install the pinned proof tools.
set -euo pipefail

mode=${1:-check}
if [ "$#" -gt 1 ] || { [ "$mode" != check ] && [ "$mode" != --bootstrap ]; }; then
  echo 'Usage: proofs/check.sh [--bootstrap]' >&2
  exit 1
fi
rust=nightly-2026-11-25
mathlib=v4.36.0
case "$(uname -sm)" in
  'Linux x86_64') asset=linux-x86_64; triple=x86_64-unknown-linux-gnu ;;
  'Linux aarch64') asset=linux-aarch64; triple=aarch64-unknown-linux-gnu ;;
  'Darwin arm64') asset=macos-aarch64; triple=aarch64-apple-darwin ;;
  *) echo "No pinned Aeneas release for $(uname -sm)" >&2; exit 1 ;;
esac
for tool in rustup git curl tar; do
  command -v "$tool" >/dev/null || { echo "Missing required tool: $tool" >&2; exit 1; }
done

root=$(cd "$(dirname "$0")/.." && pwd -P)
work=$root/target/proofs
pins=$root/tools/pins.txt
read -r _ release sum < <(grep "^aeneas/$asset " "$pins")
sum=${sum#sha256:}
# Keep proof toolchains in the checkout unless the operator chooses shared homes.
export RUSTUP_HOME=${RUSTUP_HOME:-$work/rustup}
export ELAN_HOME=${ELAN_HOME:-$work/elan}
tools=${TM_PROOF_TOOLS:-$work/tools}
for home in "$RUSTUP_HOME" "$ELAN_HOME" "$tools"; do
  case "$home" in
    /*) ;;
    *) echo "Proof tool directories must be absolute: $home" >&2; exit 1 ;;
  esac
done
aeneas=$tools/$asset/$release
backend=$aeneas/backends/lean
export PATH="$ELAN_HOME/bin:$PATH"

worker=()
if [ "$asset" = macos-aarch64 ]; then
  worker=(
    --start-from tm_runtime::mailbox::worker::native::read_image
    --start-from tm_runtime::mailbox::worker::native::read_boot_images
    --start-from tm_runtime::mailbox::worker::native::boot_inputs
    --opaque tm_runtime::mailbox::worker::read_field
    --opaque tm_runtime::mailbox::worker::native::invalid_image
  )
fi

check_digest() {
  local archive=$1 expected=$2 actual
  if command -v sha256sum >/dev/null; then actual=$(sha256sum "$archive"); else actual=$(shasum -a 256 "$archive"); fi
  [ "${actual%% *}" = "$expected" ] || { echo "Archive digest mismatch: $archive" >&2; exit 1; }
}

if [ "$mode" = --bootstrap ]; then
  mkdir -p "$work"
  if [ ! -x "$ELAN_HOME/bin/elan" ]; then
    read -r _ version elan_sum < <(grep "^elan/$asset " "$pins")
    archive=$work/elan.tar.gz
    curl -fsSL -o "$archive" \
      "https://github.com/leanprover/elan/releases/download/v$version/elan-$triple.tar.gz"
    check_digest "$archive" "${elan_sum#sha256:}"
    installer=$(mktemp -d "$work/elan-init.XXXXXX")
    trap 'rm -rf "$installer"' EXIT
    tar -xzf "$archive" -C "$installer" elan-init
    "$installer/elan-init" -y --no-modify-path --default-toolchain none
    rm "$archive"
  fi

  if [ ! -x "$aeneas/aeneas" ]; then
    archive=$work/aeneas.tar.gz
    curl -fsSL -o "$archive" \
      "https://github.com/AeneasVerif/aeneas/releases/download/$release/aeneas-$asset.tar.gz"
    check_digest "$archive" "$sum"
    rm -rf "$aeneas.partial" && mkdir -p "$aeneas.partial"
    tar -xzf "$archive" -C "$aeneas.partial"
    mv "$aeneas.partial" "$aeneas"
    rm "$archive"
  fi
  for executable in aeneas charon; do
    [ -x "$aeneas/$executable" ] ||
      { echo "Incomplete proof tools at $aeneas: missing $executable" >&2; exit 1; }
  done

  rustup toolchain install "$rust" --profile minimal --no-self-update \
    -c rustc-dev -c llvm-tools -c rust-src
  elan toolchain install "$(cat "$backend/lean-toolchain")"
  # Fetch only the prebuilt Mathlib modules that Aeneas imports.
  if [ ! -f "$backend/.tm-ready" ]; then
    [ -d "$backend/.lake/packages/mathlib" ] || git clone -q --depth 1 --branch "$mathlib" \
      https://github.com/leanprover-community/mathlib4.git "$backend/.lake/packages/mathlib"
    modules=$(cd "$backend" && grep -rhoE '^(public )?(meta )?import +(all )?(Mathlib|Batteries)[A-Za-z0-9_.]*' \
      --include='*.lean' Aeneas AeneasMeta Aeneas.lean AeneasMeta.lean | awk '{print $NF}' | sort -u)
    # shellcheck disable=SC2086 # one argument per module
    (cd "$backend" && MATHLIB_NO_CACHE_ON_UPDATE=1 lake exe cache get $modules)
    touch "$backend/.tm-ready"
  fi
  echo 'Proof tools ready. Run just proofs.'
  exit 0
fi

if [ ! -x "$ELAN_HOME/bin/elan" ] || [ ! -x "$aeneas/aeneas" ] ||
   [ ! -x "$aeneas/charon" ] || [ ! -f "$backend/.tm-ready" ]; then
  echo 'Proof tools are not prepared. Run just bootstrap.' >&2
  exit 1
fi

echo 'Translating Rust to Lean'
gen=$work/lean
rm -rf "$gen" && mkdir -p "$gen/BootProof"
export CARGO_TARGET_DIR=$work/cargo RUSTUP_TOOLCHAIN=$rust
cd "$root/crates/tm-runtime"
# Charon writes nothing when Cargo considers the crate fresh.
cargo clean --quiet --locked -p tm-runtime
"$aeneas/charon" cargo --preset=aeneas --dest-file "$gen/boot_proof.llbc" \
  --start-from tm_runtime::boot::verify \
  --start-from tm_runtime::launch::cold::local::assemble_boot_inputs \
  --start-from 'tm_runtime::disk::_::vmm' \
  --start-from tm_runtime::boot::verify_head \
  --start-from tm_runtime::boot::_::with_images \
  --start-from tm_runtime::boot::_::kernel \
  --start-from tm_runtime::boot::_::initramfs \
  --start-from tm_runtime::launch::pins::check \
  --start-from tm_runtime::launch::verify_inputs \
  --start-from tm_runtime::launch::verify_for_launch \
  --start-from 'tm_audit::journal::_::finish' \
  --include tm_vmm::image --include tm_vmm::error::ProbeError \
  --include tm_vmm::BootInputs --include tm_vmm::BootProtocol \
  --include tm_vmm::SoftwareDisk --opaque tm_vmm::SoftwareDiskHash \
  --include tm_runtime::disk::VerifiedDisk --include tm_runtime::disk::Tree \
  --include 'tm_runtime::disk::_::vmm' \
  --opaque tm_runtime::disk::software_hash \
  "${worker[@]}" \
  --include tm_package --opaque tm_package::decode_hex \
  --opaque tm_package::archive::verify \
  --opaque 'tm_package::pack::_::validate_all' \
  --include tm_keys::SIGNATURE_LEN --opaque tm_keys::verify \
  --opaque aws_lc_rs --opaque toml --opaque tracing --opaque tracing_core \
  --opaque tm_audit --include tm_audit::error::Error \
  --include tm_audit::event::Scope --include tm_audit::event::Event \
  --include tm_audit::event::Reason \
  --opaque tm_runtime::launch::accepted --opaque tm_runtime::launch::load_trust \
  --opaque tm_runtime::launch::effects --opaque tm_runtime::launch::ahead \
  --opaque tm_runtime::launch::warm \
  --opaque tm_runtime::launch::evidence \
  --include tm_runtime::launch::evidence::Attempt \
  --include 'tm_runtime::launch::evidence::_::create' \
  --include 'tm_runtime::launch::evidence::_::open' \
  --include tm_runtime::launch::evidence::already_reserved \
  --include 'tm_runtime::launch::evidence::_::signer' \
  --include 'tm_runtime::launch::evidence::_::observe' \
  --include tm_audit::journal::AuditJournal \
  --include 'tm_audit::journal::_::create_certified' \
  --include tm_audit::journal::start_log --include tm_audit::journal::remove_log \
  --include 'tm_audit::journal::_::signer_fingerprint' \
  --include 'tm_audit::journal::_::observe' \
  --include 'tm_audit::journal::_::stage' \
  --include 'tm_audit::journal::_::commit' \
  --include 'tm_audit::journal::_::write_frame' \
  --include 'tm_audit::journal::_::append' \
  --include 'tm_audit::journal::_::finish' \
  --opaque tm_audit::journal::join_links --opaque tm_audit::journal::open_end \
  --include 'tm_audit::wire::Signer' \
  --include 'tm_audit::wire::_::load' \
  --include 'tm_audit::wire::_::fingerprint' \
  --opaque tm_telemetry \
  --opaque tm_runtime::machine --opaque tm_runtime::input \
  --opaque std::time --opaque std::fs --opaque std::io \
  --opaque '{impl serde_core::de::Deserialize for _}' \
  --opaque '{impl serde_core::ser::Serialize for _}' \
  -- --locked >"$gen/charon.log" 2>&1 || { cat "$gen/charon.log" >&2; exit 1; }
"$aeneas/aeneas" -abort-on-error -no-progress-bar -backend lean -use-lean-modules false -split-files \
  -dest "$gen/out" "$gen/boot_proof.llbc" >"$gen/aeneas.log" 2>&1 ||
  { cat "$gen/aeneas.log" >&2; exit 1; }
cp "$gen"/out/{Types,Funs}.lean "$gen/BootProof/"
# Aeneas emits an `impl_def` for std::fs::File's Write dictionary whose
# default write_all is opaque and therefore cannot be unfolded by Lean. Keep
# the whole std I/O dictionary uninterpreted, not a claim that writes succeed.
python3 - "$gen/BootProof/Funs.lean" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text()
old = '''@[reducible, rust_trait_impl "core::io::write::Write<std::fs::File>"]
impl_def std.fs.File.Insts.CoreIoWriteWrite : core.io.write.Write std.fs.File
  := {
  write := std.fs.File.Insts.CoreIoWriteWrite.write
  flush := std.fs.File.Insts.CoreIoWriteWrite.flush
  write_all := core.io.write.Write.write_all.default
    std.fs.File.Insts.CoreIoWriteWrite
}'''
if old in text:
    text = text.replace(old, '''axiom std.fs.File.Insts.CoreIoWriteWrite :
  core.io.write.Write std.fs.File''', 1)
    path.write_text(text)
elif "std.fs.File.Insts.CoreIoWriteWrite" in text:
    raise SystemExit("unrecognized generated File Write dictionary")
PY
for declaration in launch.verify_inputs launch.verify_for_fixture launch.verify_for_launch \
  launch.evidence.Attempt.create launch.evidence.Attempt.open \
  launch.evidence.Attempt.signer launch.evidence.Attempt.observe \
  tm_audit.journal.AuditJournal.create_certified \
  tm_audit.journal.AuditJournal.signer_fingerprint tm_audit.journal.AuditJournal.observe \
  tm_audit.journal.AuditJournal.stage tm_audit.journal.AuditJournal.commit \
  tm_audit.journal.AuditJournal.write_frame tm_audit.wire.Signer.load \
  launch.evidence.Attempt.Insts.Tm_runtimeLaunchInputObserver.observe \
  launch.cold.local.assemble_boot_inputs \
  boot.VerifiedBootBundle.impl.kernel boot.VerifiedBootBundle.impl.initramfs \
  disk.Tree.impl.leaves tm_package.PackageDigest.as_bytes disk.VerifiedDisk.vmm; do
  grep -Eq "^def ${declaration//./\\.}([[:space:]]|$)" "$gen/BootProof/Funs.lean" ||
    { echo "$declaration was not translated to a function body" >&2; exit 1; }
done
if [ "$asset" = macos-aarch64 ]; then
  for declaration in mailbox.worker.native.read_image mailbox.worker.native.read_boot_images \
    mailbox.worker.native.boot_inputs; do
    grep -Eq "^def ${declaration//./\\.}([[:space:]]|$)" "$gen/BootProof/Funs.lean" ||
      { echo "$declaration was not translated to a function body" >&2; exit 1; }
  done
fi
for part in Types Funs; do
  cp "$gen/out/${part}External_Template.lean" "$gen/BootProof/${part}External.lean"
done
cp "$root/proofs/LaunchIdentity.lean" "$gen/"
cp "$root/proofs/LaunchInputs.lean" "$gen/"
cp "$root/proofs/LaunchWrapper.lean" "$gen/"
cp "$root/proofs/LaunchJournal.lean" "$gen/"
cp "$root/proofs/LaunchSoftwareDisk.lean" "$gen/"
cp "$root/proofs/LaunchBootInputs.lean" "$gen/"
if [ "$asset" = macos-aarch64 ]; then cp "$root/proofs/LaunchWorker.lean" "$gen/"; fi

echo 'Checking the proof'
lean_path=$(cd "$backend" && lake env printenv LEAN_PATH | tr ':' '\n' |
  sed "s#^\./#$backend/#" | paste -sd: -)
# Fresh source-derived modules must win over anything exposed by the tool environment.
export LEAN_PATH=$gen:$lean_path
toolchain=$(cat "$backend/lean-toolchain")
cd "$gen"
for part in TypesExternal Types FunsExternal Funs; do
  elan run "$toolchain" lean -R . -o "BootProof/$part.olean" "BootProof/$part.lean"
done
elan run "$toolchain" lean -R . -o LaunchIdentity.olean LaunchIdentity.lean >proof.log 2>&1 ||
  { cat proof.log >&2; exit 1; }
elan run "$toolchain" lean -R . -o LaunchInputs.olean LaunchInputs.lean >caller.log 2>&1 ||
  { cat caller.log >&2; exit 1; }
elan run "$toolchain" lean -R . -o LaunchWrapper.olean LaunchWrapper.lean >wrapper.log 2>&1 ||
  { cat wrapper.log >&2; exit 1; }
elan run "$toolchain" lean -R . -o LaunchJournal.olean LaunchJournal.lean >journal.log 2>&1 ||
  { cat journal.log >&2; exit 1; }
elan run "$toolchain" lean -R . -o LaunchSoftwareDisk.olean LaunchSoftwareDisk.lean >software-disk.log 2>&1 ||
  { cat software-disk.log >&2; exit 1; }
elan run "$toolchain" lean -R . -o LaunchBootInputs.olean LaunchBootInputs.lean >boot-inputs.log 2>&1 ||
  { cat boot-inputs.log >&2; exit 1; }
logs=(proof.log caller.log wrapper.log journal.log software-disk.log boot-inputs.log)
if [ "$asset" = macos-aarch64 ]; then
  elan run "$toolchain" lean -R . -o LaunchWorker.olean LaunchWorker.lean >worker.log 2>&1 ||
    { cat worker.log >&2; exit 1; }
  logs+=(worker.log)
fi
if grep -q sorryAx "${logs[@]}"; then
  echo 'Unproved Lean placeholder in proof output' >&2
  exit 1
fi

# The caller-derived process type is platform-specific, not a new trusted gate.
reviewed_caller_assumptions() {
  local list=$1 expected="$root/proofs/$1-assumptions.txt"
  if [[ "$asset" != linux-* ]]; then
    printf '%s\n' "$expected"
    return
  fi
  if [ "$(grep -cx 'tm_vmm.backends.hvf.native_child.NativeChild' "$expected")" != 1 ]; then
    echo "Expected exactly one reviewed macOS process type in $expected" >&2
    return 1
  fi
  local linux="$gen/$list-linux-assumptions.txt"
  sed 's/^tm_vmm\.backends\.hvf\.native_child\.NativeChild$/std.process.Child/' \
    "$expected" >"$linux"
  LC_ALL=C sort -o "$linux" "$linux"
  printf '%s\n' "$linux"
}

bash "$root/proofs/check-assumptions.sh" launch_identity proof.log \
  "$root/proofs/assumptions.txt" assumptions.txt
for declaration in verify_inputs_checks verify_inputs_pins verify_inputs_app_mismatch; do
  bash "$root/proofs/check-assumptions.sh" "$declaration" caller.log \
    "$(reviewed_caller_assumptions caller)" "$declaration-assumptions.txt"
done
bash "$root/proofs/check-assumptions.sh" verify_inputs_images caller.log \
  "$(reviewed_caller_assumptions caller-image)" verify_inputs_images-assumptions.txt
bash "$root/proofs/check-assumptions.sh" journal_observer wrapper.log \
  "$root/proofs/journal-assumptions.txt" journal_observer-assumptions.txt
bash "$root/proofs/check-assumptions.sh" requested_observer wrapper.log \
  "$root/proofs/journal-assumptions.txt" requested_observer-assumptions.txt
bash "$root/proofs/check-assumptions.sh" verify_for_launch_checks wrapper.log \
  "$(reviewed_caller_assumptions wrapper)" verify_for_launch_checks-assumptions.txt
bash "$root/proofs/check-assumptions.sh" certified_journal_uses_key journal.log \
  "$root/proofs/journal-key-assumptions.txt" certified_journal_uses_key-assumptions.txt
bash "$root/proofs/check-assumptions.sh" observe_preserves_signer journal.log \
  "$root/proofs/journal-assumptions.txt" observe_preserves_signer-assumptions.txt
bash "$root/proofs/check-assumptions.sh" observe_preserves_fingerprint journal.log \
  "$root/proofs/journal-fingerprint-assumptions.txt" observe_preserves_fingerprint-assumptions.txt
for declaration in write_frame_syncs_before_clearing write_frame_waits_for_links; do
  bash "$root/proofs/check-assumptions.sh" "$declaration" journal.log \
    "$root/proofs/journal-commit-assumptions.txt" "$declaration-assumptions.txt"
done
for declaration in verify_for_fixture_expected_application verify_for_fixture_key_custody; do
  bash "$root/proofs/check-assumptions.sh" "$declaration" journal.log \
    "$(reviewed_caller_assumptions fixture)" "$declaration-assumptions.txt"
done
bash "$root/proofs/check-assumptions.sh" verified_disk_descriptor software-disk.log \
  "$root/proofs/software-disk-assumptions.txt" verified_disk_descriptor-assumptions.txt
bash "$root/proofs/check-assumptions.sh" assembled_boot_images boot-inputs.log \
  "$root/proofs/boot-inputs-assumptions.txt" assembled_boot_images-assumptions.txt
if [ "$asset" = macos-aarch64 ]; then
  for declaration in worker_image_rechecked worker_image_bytes worker_image_pair \
    worker_image_pair_bytes; do
    bash "$root/proofs/check-assumptions.sh" "$declaration" worker.log \
      "$root/proofs/worker-assumptions.txt" "$declaration-assumptions.txt"
  done
  bash "$root/proofs/check-assumptions.sh" worker_boot_inputs_from_pair worker.log \
    "$root/proofs/worker-boot-inputs-assumptions.txt" worker_boot_inputs_from_pair-assumptions.txt
fi
if [ "$asset" = linux-x86_64 ]; then
  # The validator and staging code belong to tm-vmm, not the runtime crate.
  cd "$root/crates/tm-vmm"
  cargo clean --quiet --locked -p tm-vmm
  "$aeneas/charon" cargo --preset=aeneas --dest-file "$gen/firecracker_proof.llbc" \
    --start-from tm_vmm::backends::firecracker::validate \
    --start-from '{impl tm_vmm::VmBackend for tm_vmm::backends::firecracker::Firecracker}::preflight' \
    --start-from 'tm_vmm::backends::firecracker::_::start_with' \
    --start-from 'tm_vmm::backends::firecracker::_::stage_boot' \
    --include tm_vmm::BootInputs \
    --include tm_vmm::backends::firecracker::PreparedFirecracker \
    --include tm_vmm::backends::firecracker::StateDir \
    --opaque tm_vmm::SoftwareDiskHash \
    --opaque tm_vmm::backends::firecracker::disk::prepare \
    --opaque tm_vmm::backends::firecracker::static_native_program \
    --opaque 'tm_vmm::backends::firecracker::_::probe' \
    --opaque tm_vmm::backends::firecracker::confine \
    --opaque tm_vmm::cores \
    --opaque 'tm_vmm::backends::firecracker::_::destroy' \
    --opaque std::fs --opaque std::io \
    -- --locked >"$gen/firecracker-charon.log" 2>&1 ||
    { cat "$gen/firecracker-charon.log" >&2; exit 1; }
  "$aeneas/aeneas" -abort-on-error -no-progress-bar -backend lean -use-lean-modules false -split-files \
    -dest "$gen/firecracker-out" "$gen/firecracker_proof.llbc" >"$gen/firecracker-aeneas.log" 2>&1 ||
    { cat "$gen/firecracker-aeneas.log" >&2; exit 1; }
  mkdir -p "$gen/FirecrackerProof"
  cp "$gen"/firecracker-out/{Types,Funs}.lean "$gen/FirecrackerProof/"
  for declaration in backends.firecracker.validate backends.firecracker.app_of \
    backends.firecracker.App.new backends.firecracker.native_kernel \
    backends.firecracker.Firecracker.Insts.Tm_vmmVmBackend.preflight \
    backends.firecracker.Firecracker.start_with \
    backends.firecracker.StateDir.for_boot backends.firecracker.StateDir.write \
    backends.firecracker.StateDir.stage_boot; do
    grep -Eq "^def ${declaration//./\\.}([[:space:]]|$)" "$gen/FirecrackerProof/Funs.lean" ||
      { echo "$declaration was not translated to a function body" >&2; exit 1; }
  done
  python3 "$root/proofs/normalize-file-impls.py" "$gen/FirecrackerProof/Funs.lean"
  for part in Types Funs; do
    cp "$gen/firecracker-out/${part}External_Template.lean" "$gen/FirecrackerProof/${part}External.lean"
  done
  for part in FirecrackerValidation FirecrackerStage FirecrackerStart; do
    cp "$root/proofs/$part.lean" "$gen/"
  done
  cd "$gen"
  for part in TypesExternal Types FunsExternal Funs; do
    elan run "$toolchain" lean -R . -o "FirecrackerProof/$part.olean" "FirecrackerProof/$part.lean"
  done
  for part in FirecrackerValidation FirecrackerStage FirecrackerStart; do
    elan run "$toolchain" lean -R . -o "$part.olean" "$part.lean" >"$part.log" 2>&1 ||
      { cat "$part.log" >&2; exit 1; }
  done
  if grep -q sorryAx FirecrackerValidation.log FirecrackerStage.log FirecrackerStart.log; then
    echo 'Unproved Lean placeholder in Firecracker proof output' >&2
    exit 1
  fi
  bash "$root/proofs/check-assumptions.sh" firecracker_validation_keeps_inputs \
    FirecrackerValidation.log "$root/proofs/firecracker-validation-assumptions.txt" firecracker-validation-assumptions.txt
  bash "$root/proofs/check-assumptions.sh" firecracker_preflight_keeps_inputs \
    FirecrackerValidation.log "$root/proofs/firecracker-preflight-assumptions.txt" firecracker-preflight-assumptions.txt
  bash "$root/proofs/check-assumptions.sh" firecracker_stage_boot_handoff \
    FirecrackerStage.log "$root/proofs/firecracker-stage-assumptions.txt" firecracker-stage-assumptions.txt
  bash "$root/proofs/check-assumptions.sh" firecracker_validated_start_boot_writes \
    FirecrackerStart.log "$root/proofs/firecracker-start-assumptions.txt" firecracker-start-assumptions.txt
  LC_ALL=C sort -u "$root/proofs/firecracker-start-assumptions.txt" \
    "$root/proofs/firecracker-preflight-assumptions.txt" >firecracker-preflight-start-reviewed.txt
  bash "$root/proofs/check-assumptions.sh" firecracker_preflight_start_boot_writes \
    FirecrackerStart.log firecracker-preflight-start-reviewed.txt firecracker-preflight-start-assumptions.txt
fi
echo "launch_identity holds, given the $(wc -l <assumptions.txt | tr -d ' ') entries in proofs/assumptions.txt"
echo "Caller success, pin and application-mismatch theorems hold under proofs/caller-assumptions.txt"
echo "The caller's images are those its signed base names, given proofs/caller-image-assumptions.txt and that only boot_image makes one"
echo "Public launch success uses the journal signer and all four scoped journal observations under proofs/wrapper-assumptions.txt"
echo "Warm and cold fixture success retains the operator application pin and supplied evidence key across Requested and staged verification under proofs/fixture-assumptions.txt"
echo "A successful journal frame commit waits for optional links, writes the exact frame, syncs data, then clears staged state under proofs/journal-commit-assumptions.txt"
echo "The verified disk descriptor and fresh boot-input constructor retain their supplied fields under their reviewed assumption lists"
if [ "$asset" = macos-aarch64 ]; then
  echo "The worker rechecks both received images in order; its preflight and run_session handoff remain open boundaries"
fi
if [ "$asset" = linux-x86_64 ]; then
  echo "Firecracker preflight retains validated descriptors; if start_with succeeds with that result, ordered writes use the VMM program, kernel and initramfs bytes; filesystem effects remain open"
fi
