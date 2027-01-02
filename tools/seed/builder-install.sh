#!/usr/bin/env bash
# Seal the seed-built Nix builder under this machine's own keys, have it compile
# the mailbox init, seal that as the boot base, and select both in
# HOME_DIR/owner-build.toml. Keys and trust are made
# once and kept: the host refuses a new key at a generation it already accepted.
# These are development keys, not release evidence.
#
# usage: builder-install.sh OUTPUTS_DIR HOME_DIR TINYMACHINE_CLI
set -euo pipefail
[[ $# == 3 ]] || { sed -n '/^# usage/p' "$0" >&2; exit 2; }
seed=$(cd "$(dirname "$0")" && pwd -P)
in=$(cd "$1" && pwd)
cli=$(cd "$(dirname "$3")" && pwd)/$(basename "$3")
# shellcheck source=tools/seed/seal-lib.sh
. "$seed/seal-lib.sh"
umask 077
mkdir -p "$2"
home=$(cd "$2" && pwd -P)
config=$home/owner-build.toml
marker='# Written by `just builder`. It is replaced on the next run.'
# A withdrawn trust is not enrolled again behind a configuration that relies on it.
[[ ! -e $config ]] || ! unedited_setup_config "$config" || setup_trust_kept "$config" || {
    echo "$home/builder/boot.der or boot-trust.toml is gone, which withdraws that trust;" \
        "move $config away to set up anew" >&2
    exit 1
}
# `tinymachine` sets a machine up on its first image run; this may replace that.
[[ ! -e $config ]] || [[ $(head -1 "$config") == "$marker" ]] ||
    unedited_setup_config "$config" || {
    echo "$config was not written by this script; move it away first" >&2; exit 1; }

mkdir -p "$home/builder"
work=$(mktemp -d "$home/builder/new.XXXXXX")
trap 'rm -rf "${work:?}"' EXIT
cd "$home/builder"
# KEY PUBLISHER: two separate signers, each made with its trust on first use. The
# CLI makes the third, which signs applications.
for pair in boot:boot-fixture builder:builder-fixture; do
    name=${pair%:*}
    [[ -f $name.der ]] || openssl genpkey -algorithm ML-DSA-87 -outform DER -out "$name.der"
    # No expiry: deleting the file withdraws the trust.
    [[ -f $name-trust.toml ]] ||
        trust "$name-trust.toml" "${pair#*:}" "$name.der" 0 9223372036854775807
done

cd "$work"
# The CLI records what it signs; that log belongs to this installation.
export TINYMACHINES_HOME=$home
seal_builder nix "$in" "$in/payload/builder-probe.cpio" "$in/base" "$home/builder/builder.der"
# This copy only serves the init build; the kept trust stays one level up.
cp "$home/builder/builder-trust.toml" .
builder_config nix "" > builder-config.toml
"$cli" base build-init --sources "$seed/../boot-bundle" --config builder-config.toml init
base_pin=$("$cli" base seal-fixture --kernel "$in/workload/Image" \
    --initramfs init/initramfs.cpio --provenance init/boot.provenance \
    --key "$home/builder/boot.der" fixture.boot | sed 's/.*sha384://')
# A base that mounts disk packs takes no program without a pack, so it is not the default.
disk_pin=$("$cli" base seal-fixture --software-mount --kernel "$in/image/Image" \
    --initramfs init/initramfs.cpio --provenance init/boot.provenance \
    --key "$home/builder/boot.der" disk-packs.boot | sed 's/.*sha384://')
# The `image` base is the same, for programs that run on a container image. Both use
# the kernel for ordinary programs.
image_pin=$("$cli" base seal-fixture --software-mount --kernel "$in/image/Image" \
    --initramfs init/initramfs.cpio --provenance init/boot.provenance \
    --key "$home/builder/boot.der" image.boot | sed 's/.*sha384://')
boot_trust='snapshot = "builder/boot-trust.toml"
publisher = "boot-fixture"
minimum_generation = 1'
{
    printf '%s\n# guest sources sha384:%s\nboot_signing_key = "builder/boot.der"\n' \
        "$marker" "$(guest_sources_digest "$seed/../..")"
    owner_config nix builder/ "$base_pin"
    printf '\n[prepared_base_trust]\n%s\n' "$boot_trust"
    printf '\n[custom_bases.disk-packs]\narchive = "builder/disk-packs.boot"\npin = "%s"\n' "$disk_pin"
    printf '\n[custom_bases.disk-packs.trust]\n%s\n' "$boot_trust"
    printf '\n[custom_bases.image]\narchive = "builder/image.boot"\npin = "%s"\n' "$image_pin"
    printf '\n[custom_bases.image.trust]\n%s\n' "$boot_trust"
    # `package install` adds packs at the end of the file.
    [[ ! -e $config ]] || sed -n '/^\[pack_sources\./,$p' "$config"
} > owner-build.toml
# The config goes last: until it is replaced, a half-updated set fails its pins.
mv Image builder-probe.cpio builder-rootfs.ext4 nix-inputs.lock builder.toml builder.sig \
    fixture.boot disk-packs.boot image.boot "$home/builder/"
mv owner-build.toml "$config"
echo "Nix builder installed. \`tinymachine build\` and \`run\` now use $config"
