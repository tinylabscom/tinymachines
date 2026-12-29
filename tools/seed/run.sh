#!/usr/bin/env bash
# Boot PROJECT in a VM from this checkout, first preparing whatever is missing.
# What it signs with are development keys for this machine, not release evidence.
# Only the program writes to stdout.
#
# usage: run.sh STORE_DIR PROJECT_DIR (Apple Silicon, or Linux with KVM)
set -euo pipefail
umask 077
[[ $# == 2 ]] || { sed -n '/^# usage/p' "$0" >&2; exit 2; }
seed=$(cd "$(dirname "$0")" && pwd -P)
repo=$(cd "$seed/../.." && pwd -P)
project=$(cd "$2" && pwd -P)
cli=${CARGO_TARGET_DIR:-$repo/target}/release/tinymachine
build() { (cd "$repo" && cargo build --quiet --release --locked --bin tinymachine) >&2; }

if [[ $(uname -sm) == "Darwin arm64" ]]; then
    home=${TINYMACHINES_HOME:-${XDG_CONFIG_HOME:-$HOME/.config}/tinymachines}
    if [[ ! -e $home/owner-build.toml ]]; then
        echo "Building the guest toolchain once. This takes about 25 minutes and several GiB." >&2
        bash "$seed/coverage-fixtures.sh" --builder "$home" "$1" < /dev/null >&2
    fi
    build
    codesign --force --sign - --entitlements "$repo/crates/tm-vmm/examples/hvf.entitlements" "$cli" 2>/dev/null
    exec "$cli" machine run "$project"
fi

# There is no builder on Linux yet, so the host's compiler makes the program. The
# keys stay in STORE_DIR/run; everything else there is made again on each run.
echo "Preparing the guest. The first run compiles two Linux kernels." >&2
bash "$seed/linux-fixtures.sh" "$1" < /dev/null >&2
build
store=$(cd "$1" && pwd -P)
export TINYMACHINES_HOME=$store/run
mkdir -p "$TINYMACHINES_HOME/base"
cd "$TINYMACHINES_HOME"
"$cli" init > /dev/null
"$cli" trust enroll > /dev/null
# A launch refuses one key for both roles, so the base has a signer of its own.
TINYMACHINES_HOME=$PWD/base "$cli" trust enroll > /dev/null
sed "s/^publisher = 'fixture'/publisher = 'boot-fixture'/" base/state/keys/app.trust > boot-trust.toml
rm -f mailbox.boot disk-packs.boot image.boot app app.tinymachine
# seal_base GUEST [--software-mount] OUTPUT: print the pin.
seal_base() {
    local guest=$store/fixtures/$1
    "$cli" base seal-fixture --arch "$(uname -m)" --kernel "$guest/kernel" \
        --initramfs "$guest/initramfs.cpio" --provenance "$guest/boot.provenance" \
        --key base/state/keys/app.pkcs8 "${@:2}" | sed 's/.*sha384://'
}
base=$(seal_base mailbox mailbox.boot)
# Only a base sealed to mount disks takes a pack that holds one.
disks=$(seal_base mailbox --software-mount disk-packs.boot)
# The same, on the kernel for programs that run on a container image.
image=$(seal_base image --software-mount image.boot)
vmm="program = \"$store/fixtures/firecracker\"
sha384 = \"$(sha384sum "$store/fixtures/firecracker" | cut -d' ' -f1)\""
trust='snapshot = "boot-trust.toml"
publisher = "boot-fixture"
minimum_generation = 1'
# Packs that `machine run --pack` adds are named here, so this is kept once made.
kept=$(sed -n '/^\[pack_sources\./,$p' owner-build.toml 2>/dev/null || true)
cat > owner-build.toml <<CONFIG
workload_base = "mailbox.boot"
workload_base_pin = "$base"
app_signing_key = "state/keys/app.pkcs8"
boot_signing_key = "base/state/keys/app.pkcs8"

[workload_base_trust]
$trust

[prepared_base_trust]
$trust

[custom_bases.disk-packs]
archive = "disk-packs.boot"
pin = "$disks"

[custom_bases.disk-packs.trust]
$trust

[custom_bases.image]
archive = "image.boot"
pin = "$image"

[custom_bases.image.trust]
$trust

[firecracker]
$vmm
$kept
CONFIG
cc -static -Os -o app "$project/app.c"
application=$("$cli" package seal --program app app.tinymachine | sed -n 's/^application: sha384://p')
{
    sed -e "s/<SHA-384 of the application.*>/$application/" -e 's|\.\./state/|state/|' \
        -e 's|"app-trust.toml"|"state/keys/app.trust"|' "$repo/examples/config/run.toml"
    printf '\n[firecracker]\n%s\n' "$vmm"
} > run.toml
exec "$cli" machine run app.tinymachine --config "$PWD/run.toml"
