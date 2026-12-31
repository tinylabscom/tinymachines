#!/usr/bin/env bash
# Assemble development fixtures from the seed outputs: a signed workload base,
# sealed Nix and BitBake builders and the owner-build.toml that selects each. All keys are
# new and disposable; none of this is release evidence.
#
# usage: fixtures.sh OUTPUTS_DIR NEW_FIXTURE_DIR TINYMACHINE_CLI KERNEL_SOURCE.tar.xz
# OUTPUTS_DIR holds workload/ and builder/ (jobs/kernel.sh), boot/
# (jobs/boot.sh), payload/ (jobs/payload.sh), and base/ and bitbake/
# (jobs/build-base.sh for each toolchain). Without bitbake/, that lane is left out.
# Writes NEW_FIXTURE_DIR/{build,bitbake,template,boot,mailbox,linux-probe} for the native
# tests (TM_NIX_BUILD_FIXTURE_DIR, TM_BITBAKE_BUILD_FIXTURE_DIR, template/ as TM_NIX_BASE_TEMPLATE_FIXTURE_DIR,
# TM_SLICE4_SIGNED_FIXTURE_DIR, TM_SLICE5_MAILBOX_PROBE_DIR,
# TM_HVF_LINUX_PROBE_DIR). macOS only; needs zig, dtc and OpenSSL 3.5 or newer
# for ML-DSA keys. The kernel source must be the pinned, verified tarball.
set -euo pipefail
[[ $# == 4 ]] || { sed -n '/^# usage/,/^set /p' "$0" >&2; exit 2; }
tools=$(cd -- "$(dirname -- "$0")/.." && pwd)
probe=$tools/../crates/tm-vmm/examples/hvf-linux
in=$(cd -- "$1" && pwd)
cli=$(cd -- "$(dirname -- "$3")" && pwd)/$(basename -- "$3")
source_tar=$(cd -- "$(dirname -- "$4")" && pwd)/$(basename -- "$4")
read -r _ version sha _ < <(grep '^linux ' "$tools/pins.txt")
sha=${sha#sha256:}
printf '%s  %s\n' "$sha" "$source_tar" | shasum -a 256 -c -
umask 077
mkdir -- "$2"
root=$(cd -- "$2" && pwd)
mkdir "$root/build" "$root/boot" "$root/mailbox"
cd -- "$root/build"
export TINYMACHINES_HOME=$PWD/home
mkdir home

for name in boot app builder; do
    openssl genpkey -algorithm ML-DSA-87 -outform DER -out "$name.der"
done
. "$tools/seed/seal-lib.sh"
now=$(date +%s)
trust boot-trust.toml boot-fixture boot.der "$((now - 1))" "$((now + 30 * 86400))"
trust builder-trust.toml builder-fixture builder.der "$((now - 1))" "$((now + 30 * 86400))"

base_pin=$("$cli" base seal-fixture --kernel "$in/workload/Image" \
    --initramfs "$in/boot/mailbox/initramfs.cpio" --provenance "$in/boot/mailbox/boot.provenance" \
    --key boot.der fixture.boot | sed 's/.*sha384://')
# seal TOOLCHAIN PAYLOAD BASE_DIR: seal a builder here and select it.
seal() {
    seal_builder "$1" "$in" "$2" "$3" "$root/build/builder.der"
    { printf 'app_signing_key = "app.der"\n'; owner_config "$1" "" "$base_pin"; } > owner-build.toml
}
seal nix "$in/payload/builder-probe.cpio" "$in/base"
if [[ -d $in/bitbake ]]; then
    mkdir "$root/bitbake"
    cp fixture.boot app.der boot-trust.toml builder-trust.toml "$root/bitbake/"
    (cd "$root/bitbake" && seal bitbake "$in/payload/bitbake-probe.cpio" "$in/bitbake")
fi
# Base templates need the boot signer named in the operator's file.
mkdir "$root/template"
/bin/cp -c fixture.boot boot.der app.der boot-trust.toml builder-trust.toml builder.toml builder.sig \
    Image builder-probe.cpio builder-rootfs.ext4 nix-inputs.lock "$root/template/"
{ printf 'boot_signing_key = "boot.der"\n'; cat owner-build.toml; } > "$root/template/owner-build.toml"

# The boot fixture: the same signed base with a signed application.
cp fixture.boot boot-trust.toml "$root/boot/"
cd -- "$root/boot"
cp "$in/workload/Image" "$in/boot/mailbox/initramfs.cpio" "$in/boot/mailbox/fixture-app" .
"$cli" package seal-fixture --app fixture-app --base-digest "$base_pin" \
    --key ../build/app.der fixture.tinymachine
pin fixture.tinymachine > expected-app.digest
pin fixture-app > fixture-app.sha384
trust app-trust.toml fixture ../build/app.der "$((now - 1))" "$((now + 30 * 86400))"
# A validly signed application the owner did not pin, and a profile the tests
# leave in the working directory to show it grants nothing there.
{ cat fixture-app; printf 'other'; } > other-app
"$cli" package seal-fixture --app other-app --base-digest "$base_pin" \
    --key ../build/app.der other.tinymachine
printf 'expected_application = "%s"\nmax_vcpus = 1\nmax_memory_mib = 128\n' \
    "$(pin other.tinymachine)" > run.example.toml

# The mailbox fixture is unsigned; the tests seal it under their own keys.
cp "$in/workload/Image" "$in/boot/mailbox/initramfs.cpio" "$in/boot/mailbox/fixture-app" \
    "$in/boot/mailbox/boot.provenance" "$root/mailbox/"

# The diagnostic Linux probe: a tiny assembly init on the same kernel.
mkdir "$root/linux-source"
tar -C "$root/linux-source" --strip-components=1 -xJf "$source_tar" "linux-$version/usr/gen_init_cpio.c"
bash "$probe/build.sh" "$root/linux-source" "$root/linux-probe"
cp "$in/workload/Image" "$root/linux-probe/Image"
echo "fixtures in $root"
