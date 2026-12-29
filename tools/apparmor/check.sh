#!/usr/bin/env bash
# Try the shipped profile on a host that restricts user namespaces, and measure
# what code injected into the profiled program gets from it. Changes the host:
# run it only on a machine that is thrown away.
#
# usage: check.sh BUILT_TINYMACHINE
set -euo pipefail
[[ $# == 1 ]] || { echo 'usage: check.sh BUILT_TINYMACHINE' >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd -P)
work=$(mktemp -d)
program=/usr/local/bin/tinymachine

sudo sysctl -qw kernel.apparmor_restrict_unprivileged_userns=1
sudo install -o root -g root -m 0755 "$1" "$program"

# A mount namespace needs a capability in the new user namespace.
cat > "$work/inject.c" <<'C'
#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <unistd.h>
__attribute__((constructor)) static void inject(void) {
    int usable = unshare(CLONE_NEWUSER) == 0 && unshare(CLONE_NEWNS) == 0;
    puts(usable ? "usable" : "refused");
    fflush(stdout);
    _exit(0);
}
C
cc -shared -fPIC -o "$work/inject.so" "$work/inject.c"
preload() { LD_PRELOAD=$work/inject.so "$1"; }
# The same library, loaded by a debugger into the running program.
debugger() {
    gdb --batch -nx -ex 'break main' -ex run -ex 'set language c' \
        -ex "print ((void *(*)(const char *, int))dlopen)(\"$work/inject.so\", 2)" \
        "$1" >"$work/gdb" 2>&1 || true
    grep -xE 'usable|refused' "$work/gdb" || cat "$work/gdb"
}
ready() { "$program" doctor --sandbox namespaces; }
failed=0
expect() {
    local got status=0
    got=$("${@:3}" 2>&1) || status=$?
    echo "$1: ${got:-no answer} (exit $status)"
    grep -qE "$2" <<<"$status $got" || { echo "  expected: $2" >&2; failed=1; }
}

echo '== Without the profile'
# Ubuntu's own profiles can be entered by anyone, so the restriction is already
# open here without ours. Its stricter setting closes this way in.
shipped() { aa-exec -p trinity -- env LD_PRELOAD="$work/inject.so" /bin/true; }
expect 'aa-exec into a profile Ubuntu ships' 'usable' shipped
sudo sysctl -qw kernel.apparmor_restrict_unprivileged_unconfined=1
expect 'the same, on a host set to refuse it' 'refused' shipped
# Everything below is measured on that stricter host.
expect 'our sandbox' '^[1-9]' ready
expect 'preload into tinymachine' 'refused' preload "$program"
expect 'debugger on tinymachine' 'refused' debugger "$program"

sudo install -m 0644 "$here/tinymachine" /etc/apparmor.d/tinymachine
sudo apparmor_parser -r /etc/apparmor.d/tinymachine

echo '== With the profile'
expect 'our sandbox' '^0 ' ready
expect 'preload into another program' 'refused' preload /bin/true
# What the profile gives away. See the operator guide.
expect 'preload into tinymachine' 'usable' preload "$program"
expect 'debugger on tinymachine' 'usable' debugger "$program"
exit "$failed"
