#!/bin/sh
# Run exact native fixtures. None boots a guest or needs a Firecracker binary.
set -eu
case "$(uname -sm)" in
    "Linux x86_64"|"Linux aarch64") ;;
    *) echo "Linux fixtures require native x86_64 or aarch64 Linux" >&2; exit 1 ;;
esac
if [ "$(id -u)" = 0 ]; then
    echo "Run Linux fixtures as an ordinary user" >&2
    exit 1
fi
prefix=backends::firecracker::confine
echo "Running ${1-} Linux fixtures on $(uname -m)"
run() { cargo test --offline --locked --all-features -p tm-vmm --lib -- "$@"; }
qualify() {
    name="$prefix::$1"
    shift
    # libtest succeeds when an exact filter matches nothing.
    run --list --exact "$name" "$@" | grep -Fx "$name: test"
    run --exact "$name" "$@" --nocapture
}
case "${1-}" in
    landlock|builtin) qualify landlock::tests::synthetic_payload --ignored ;;
    seal) ;;
    *) echo "usage: $0 landlock|builtin|seal" >&2; exit 2 ;;
esac
[ "$1" != landlock ] || exit 0
if [ "$1" = builtin ]; then
    if ! [ -c /dev/kvm ] || ! [ -r /dev/kvm ] || ! [ -w /dev/kvm ]; then
        echo "Builtin readiness requires an accessible read/write /dev/kvm character device" >&2
        exit 1
    fi
    # The separate owner-death harness sets these to stop a process on purpose.
    unset TM_TEST_STOP_READINESS TM_TEST_CHILD_ARM_POINT
    qualify startup_tests::builtin --ignored
fi
qualify seccomp::tests::supervisor_routes_before_static_rules_and_never_notifies_connect --include-ignored
qualify notify::tests::only_exact_armed_thread_kick_is_mediated --include-ignored
qualify builtin::qualification::builtin_sealed_surface --ignored
