# shellcheck shell=bash disable=SC2154
# Sealing steps shared by fixtures.sh and builder-install.sh. Sourced, never run.
# The caller sets `cli` to the tinymachine binary and works in the directory
# that receives the sealed builder.

# unedited_setup_config CONFIG: whether `tinymachine` wrote it and nothing but
# pack sections were added since, by the digest its first line holds.
unedited_setup_config() {
    local first body
    first=$(head -n 1 "$1")
    [[ $first == '# Written by tinymachine setup '* ]] || return 1
    body=$(tail -n +2 "$1" | sed '/^\[pack_sources\./,$d')
    [[ $first == *", contents sha384:$(printf %s "$body" | openssl dgst -sha384 -r | cut -d' ' -f1)." ]]
}

# setup_trust_kept CONFIG: whether the boot key and trust `tinymachine` made
# beside it are still there. Deleting either withdraws that trust.
setup_trust_kept() {
    local dir
    dir=$(dirname "$1")/builder
    [[ -e $dir/boot.der && -e $dir/boot-trust.toml ]]
}

# needs_builder CONFIG: whether building the builder may make or replace it.
needs_builder() { [[ ! -e $1 ]] || { unedited_setup_config "$1" && setup_trust_kept "$1"; }; }

# trust NAME PUBLISHER KEY VALID_FROM VALID_UNTIL: the raw public key is the tail
# of the DER encoding.
trust() {
    local public
    public=$(openssl pkey -in "$3" -inform DER -pubout -outform DER | tail -c 2592 | xxd -p -c 0)
    printf "version = 1\nsuite = 'tm-dev-mldsa87-sha384-v1'\ngeneration = 1\nvalid_from = %s\nvalid_until = %s\npublisher = '%s'\npublic_key = '%s'\nrevoked_keys = []\nrevoked_manifests = []\n" \
        "$4" "$5" "$2" "$public" > "$1"
}

pin() { openssl dgst -sha384 -r "$1" | cut -d' ' -f1; }

# guest_sources_digest REPO: of the sources a guest is built from, as
# `guest_sources` in crates/tm-client/src/setup computes it.
guest_sources_digest() {
    local boot=$1/tools/boot-bundle
    { cat "$boot/guest-init.c" "$boot/mailbox-app.h" "$boot/build-kernel.sh" \
        "$boot/build-initramfs.sh"
      grep '^linux ' "$1/tools/pins.txt"; } | openssl dgst -sha384 -r | cut -d' ' -f1
}

# seal_builder TOOLCHAIN OUTPUTS PAYLOAD BASE_DIR KEY: put the builder's parts in
# this directory and sign their manifest.
seal_builder() {
    # Clone: copying a sparse disk image can take macOS many minutes.
    /bin/cp -c "$2/builder/Image" "$4/builder-rootfs.ext4" "$4/$1-inputs.lock" .
    cp "$3" builder-probe.cpio
    chmod 600 Image builder-probe.cpio builder-rootfs.ext4 "$1-inputs.lock"
    "$cli" base seal-builder --toolchain "$1" --publisher builder-fixture --kernel Image \
        --payload builder-probe.cpio --base builder-rootfs.ext4 --lock "$1-inputs.lock" \
        --key "$5" sealed
    mv sealed/builder.toml sealed/builder.sig . && rmdir sealed
}

# builder_config TOOLCHAIN PREFIX: print the owner-build.toml tables selecting
# the builder under PREFIX, which is empty or ends in a slash.
builder_config() {
    cat <<CONFIG
[builder]
manifest = "$2builder.toml"
manifest_pin = "$(pin builder.toml)"
signature = "$2builder.sig"
kernel = "$2Image"
payload = "$2builder-probe.cpio"
base = "$2builder-rootfs.ext4"
lock = "$2$1-inputs.lock"

[builder.trust]
snapshot = "$2builder-trust.toml"
publisher = "builder-fixture"
minimum_generation = 1
CONFIG
}

# owner_config TOOLCHAIN PREFIX BASE_PIN: the same, and the workload base beside it.
# It names no app_signing_key, so builds are signed with the machine's own.
owner_config() {
    cat <<CONFIG
workload_base = "$2fixture.boot"
workload_base_pin = "$3"

[workload_base_trust]
snapshot = "$2boot-trust.toml"
publisher = "boot-fixture"
minimum_generation = 1

CONFIG
    builder_config "$1" "$2"
}
