#!/usr/bin/env bash
# Boot guests in each Linux sandbox, and check that none sends the app to a
# VM process missing its own system call filter. `just bdd` covers the command
# scenarios in the default sandbox, so only the built-in sandbox repeats those here.
#
# --no-builtin is for a host without Landlock, which the built-in sandbox needs.
# The caller has to say so: a missing prerequisite never skips a sandbox.
#
# usage: vm-sandboxes.sh FIXTURES_DIR [--no-builtin] (FIXTURES_DIR is what tools/seed/linux-fixtures.sh built)
set -euo pipefail
usage() { sed -n '/^# usage/p' "$0" >&2; exit 2; }
[[ $# -ge 1 ]] || usage
builtin=1
for flag in "${@:2}"; do
    case $flag in
        --no-builtin) builtin= ;;
        *) usage ;;
    esac
done
fixtures=$(cd "$1" && pwd -P)

pin() { sha384sum "$1" | cut -d' ' -f1; }
export TM_FIRECRACKER=$fixtures/firecracker
export TM_FIRECRACKER_GUEST_DIR=$fixtures/mailbox
export TM_FIRECRACKER_BUSY_APP=$fixtures/busy-app
# Hashes of what this checkout's fixture script just built or verified.
TM_FIRECRACKER_SHA384=$(pin "$TM_FIRECRACKER")
TM_KERNEL_SHA384=$(pin "$TM_FIRECRACKER_GUEST_DIR/kernel")
TM_INITRAMFS_SHA384=$(pin "$TM_FIRECRACKER_GUEST_DIR/initramfs.cpio")
export TM_FIRECRACKER_SHA384 TM_KERNEL_SHA384 TM_INITRAMFS_SHA384

# run TARGET [FILTER]: one set of ignored tests. Every package is always named so
# that every run shares one build.
run() {
    local cargo=(cargo test --release --locked -p tinymachine -p tm-runtime -p tm-vmm)
    read -ra target <<<"$1"
    # libtest succeeds when a filter matches nothing, so require a match first.
    "${cargo[@]}" "${target[@]}" -- "${@:2}" --ignored --list | grep ': test$' ||
        { echo "No tests match: $*" >&2; exit 1; }
    "${cargo[@]}" "${target[@]}" -- "${@:2}" --ignored --nocapture --test-threads=1
}

# `just bdd` covers the command scenarios; here, one launch in each sandbox, cold
# and, where a VM can be saved, warm.
sandboxes=() commands=(--skip builtin) unfiltered=(--skip builtin)
if [[ $builtin ]]; then
    sandboxes+=(builtin) commands=(native_run native_builtin mailbox::) unfiltered=()
fi
sandboxes+=(namespaces)
cargo build --release --locked -p tm-vmm --example sandbox-setup
for sandbox in "${sandboxes[@]}"; do
    echo "== Guests in $sandbox"
    TM_TEST_SANDBOX=$sandbox run '--test native_firecracker'
    TM_TEST_SANDBOX=$sandbox run '--test firecracker_software'
done
if [[ $builtin ]]; then
    echo '== Verified cold-launch custody through the built-in sandbox'
    TM_REQUIRE_NATIVE=1 \
        run --lib native_firecracker_custody_runs_verified_bytes_after_source_replacement
fi
echo "== Commands (${commands[*]})"
# Choosing one test does not build the examples; these tests run this one.
cargo build --release --locked -p tinymachine --example mailbox_driver
run '--test firecracker_cli' "${commands[@]}"
echo "== Commands with an Alpine image as their root"
alpine=$fixtures/alpine
rm -rf "$alpine"
bash tools/seed/image-fixture.sh "$fixtures/../downloads" "$alpine" -- cat /etc/alpine-release
TM_REQUIRE_NATIVE=1 TM_FIRECRACKER_GUEST_DIR=$fixtures/image TM_ALPINE_FIXTURE_DIR=$alpine \
    run '--test firecracker_cli' native_alpine_runs_as_the_root_filesystem
echo '== What our sandbox holds'
# Without this variable these tests pass by skipping.
TM_REQUIRE_NAMESPACES=1 cargo test --release --locked -p tinymachine -p tm-runtime -p tm-vmm \
    --lib confine::namespace
echo '== An owner killed while its sandbox is set up'
# The launcher stops itself at "late"; the other points need no help from it.
binary=$(cargo test --release --locked -p tinymachine -p tm-runtime -p tm-vmm --lib --no-run 2>&1 |
    sed -n 's/.*Executable.*(\(.*\/tm_vmm-[0-9a-f]*\)).*/\1/p')
for point in control first-observed late; do
    python3 tools/firecracker/startup-kill.py "$binary" --readiness namespaces --point "$point"
done
echo '== A VM without its own filter'
run --lib negative_qualification:: "${unfiltered[@]}"
