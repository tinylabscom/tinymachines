#!/bin/sh
# Installs TinyMachines. See specs/plans/install.md. tools/install/stamp.sh fills
# in the version and the digests; everything runs from the call on the last line,
# so a cut-off download does nothing.
set -eu

fail() {
    echo "install: $*" >&2
    exit 1
}

main() {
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

    "$bin" doctor || exit 1
    echo "Next: tinymachine machine run python:3.12-slim"
}

main "$@"
