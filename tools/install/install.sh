#!/bin/sh
# Installs TinyMachines. See specs/plans/install.md. tools/install/stamp.sh fills
# in the version and the digests; everything runs from the call on the last line,
# so a cut-off download does nothing.
set -eu

fail() {
    echo "install: $*" >&2
    exit 1
}

# What lets TinyMachines create user namespaces where the host restricts them.
apparmor_profile() {
    cat <<'PROFILE'
@APPARMOR_PROFILE@
PROFILE
}

# After a refusal by `doctor`: offer the profile if that is what is missing.
offer_profile() {
    restricted=/proc/sys/kernel/apparmor_restrict_unprivileged_userns
    unconfined=/proc/sys/kernel/apparmor_restrict_unprivileged_unconfined
    profile=/etc/apparmor.d/tinymachine
    tty=/dev/tty

    [ "$(uname -s)" = Linux ] && [ "$(cat "$restricted" 2>/dev/null)" = 1 ] || return 1
    # The profile would open a way that this host has closed.
    [ "$(cat "$unconfined" 2>/dev/null)" != 1 ] || return 1
    [ ! -e "$profile" ] || return 1
    # It trusts whatever is at this path.
    if [ "$(id -u)" != 0 ] && [ -w "$bin_dir" ]; then
        echo "This host restricts user namespaces. No AppArmor profile is offered, because"
        echo "$bin_dir is writable without root."
        return 1
    fi
    sudo=
    [ "$(id -u)" = 0 ] || sudo=sudo

    echo
    echo "This host restricts user namespaces, which TinyMachines needs for its sandbox."
    echo "An AppArmor profile allows them for $bin. It also lets"
    echo "any local user create user namespaces through this program, by injecting code"
    echo "into it. It does not give root or weaken the sandbox around a VM."
    answer=
    # Stdin is this script, so the question goes to the terminal.
    if (: <"$tty") 2>/dev/null; then
        printf 'Install the profile with %s? [y/N] ' "${sudo:-root}"
        read -r answer <"$tty" || answer=
    fi
    case $answer in
    y | Y | yes)
        # `set -e` does not apply here, so each step is checked.
        apparmor_profile >"$tmp/profile" &&
            $sudo install -m 0644 "$tmp/profile" "$profile" || return 1
        $sudo apparmor_parser -r "$profile" || {
            # Left in place, it would not be offered again.
            $sudo rm -f "$profile"
            return 1
        }
        ;;
    *)
        echo "Nothing changed. To install it yourself:"
        echo "  curl -fsSLO https://raw.githubusercontent.com/tinylabscom/tinymachines/v$version/tools/apparmor/tinymachine"
        echo "  sudo install -m 0644 tinymachine $profile"
        echo "  sudo apparmor_parser -r $profile"
        return 1
        ;;
    esac
}

main() {
    # What sudo creates must stay usable by everyone.
    umask 022
    version='@VERSION@'
    bin_dir=/usr/local/bin
    bin=$bin_dir/tinymachine

    fips=
    for arg in "$@"; do
        case $arg in
        --fips) fips=-fips ;;
        *) fail "unknown argument $arg; the only one is --fips" ;;
        esac
    done
    host="$(uname -s) $(uname -m)"
    case $host in
    'Darwin arm64') target=aarch64-macos ;;
    'Linux x86_64') target=x86_64-linux ;;
    'Linux aarch64') target=aarch64-linux ;;
    *) fail "there is no build for $host" ;;
    esac
    case $target$fips in
    aarch64-macos) sum='@SHA_AARCH64_MACOS@' ;;
    x86_64-linux) sum='@SHA_X86_64_LINUX@' ;;
    aarch64-linux) sum='@SHA_AARCH64_LINUX@' ;;
    x86_64-linux-fips) sum='@SHA_X86_64_LINUX_FIPS@' ;;
    aarch64-linux-fips) sum='@SHA_AARCH64_LINUX_FIPS@' ;;
    *) fail "--fips is for Linux only" ;;
    esac
    # An upgrade must not leave FIPS by accident.
    if [ -z "$fips" ] && [ -x "$bin" ] && "$bin" --version 2>/dev/null | grep -q '(fips)$'; then
        fail "$bin is the FIPS build: add --fips, or remove it first"
    fi

    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    url=https://github.com/tinylabscom/tinymachines/releases/download/v$version/tinymachine-$target$fips
    echo "Downloading $url"
    curl -fsSL --proto '=https' --tlsv1.2 -o "$tmp/tinymachine" "$url" ||
        fail "cannot download $url"
    if command -v sha256sum >/dev/null; then
        got=$(sha256sum "$tmp/tinymachine")
    else
        got=$(shasum -a 256 "$tmp/tinymachine")
    fi
    [ "${got%% *}" = "$sum" ] || fail "the download is not the released file; nothing was installed"

    sudo=
    if ! mkdir -p "$bin_dir" 2>/dev/null || [ ! -w "$bin_dir" ]; then
        command -v sudo >/dev/null || fail "cannot write $bin_dir and there is no sudo"
        echo "Installing to $bin_dir needs sudo."
        sudo=sudo
    fi
    $sudo mkdir -p "$bin_dir"
    # Renamed into place: a running copy keeps its file.
    new=$bin_dir/.tinymachine.new
    $sudo cp "$tmp/tinymachine" "$new"
    $sudo chmod 755 "$new"
    $sudo mv -f "$new" "$bin"
    echo "Installed $bin"

    if ! "$bin" doctor; then
        offer_profile && "$bin" doctor || exit 1
    fi
    echo "Next: tinymachine machine run python:3.12-slim"
}

{ main "$@"; }
