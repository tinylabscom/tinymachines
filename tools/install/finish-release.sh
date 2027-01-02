#!/bin/sh
# finish-release.sh vX.Y.Z: on the owner's Mac, at the commit the draft release
# was built from, sign and notarize the Mac program and add install.sh and
# SHA256SUMS to the draft. It does not publish. The Developer ID key never leaves
# this Mac. It needs TM_SIGN_IDENTITY (the codesign identity) and
# TM_NOTARY_PROFILE (a notarytool keychain profile).
set -eu

fail() {
    echo "finish-release: $*" >&2
    exit 1
}

[ $# = 1 ] || fail "usage: finish-release.sh vX.Y.Z"
tag=$1
: "${TM_SIGN_IDENTITY:?}" "${TM_NOTARY_PROFILE:?}"
repo=tinylabscom/tinymachines
tools=$(cd "$(dirname "$0")" && pwd)
root=$tools/../..

release=$(gh release view "$tag" -R "$repo" --json isDraft,targetCommitish \
    --jq '"\(.isDraft) \(.targetCommitish)"')
[ "${release% *}" = true ] || fail "$tag is not a draft release"
built=${release#* }
# The installer is written from this checkout.
if [ "$(git -C "$root" rev-parse HEAD)" != "$built" ] ||
    ! git -C "$root" diff --quiet HEAD -- tools crates/tm-vmm/examples/hvf.entitlements; then
    fail "check out $built, unchanged, first"
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
gh release download "$tag" -R "$repo" -D "$work" -p 'tinymachine-*'
programs=
for target in aarch64-macos x86_64-linux aarch64-linux x86_64-linux-fips aarch64-linux-fips; do
    programs="$programs tinymachine-$target"
done
for file in "$work"/*; do
    case "$programs " in
    *" ${file##*/} "*) ;;
    *) fail "the draft holds ${file##*/}, which the workflow does not make" ;;
    esac
done
for program in $programs; do
    sum=$(shasum -a 256 "$work/$program")
    # A Mac file signed by an earlier run fails here: delete the draft and build again.
    # The names are those the attestation gives this file's digest.
    names=$(gh attestation verify "$work/$program" --repo "$repo" \
        --signer-workflow "$repo/.github/workflows/release.yml" --source-ref refs/heads/main \
        --source-digest "$built" --format json \
        --jq ".[].verificationResult.statement.subject[] | select(.digest.sha256 == \"${sum%% *}\") | .name") ||
        fail "$program was not built by the release workflow from $built"
    # Whole lines: a -fips file's name starts with the plain one's.
    echo "$names" | grep -qx "$program" || fail "$program is attested as another file"
done

mac=$work/tinymachine-aarch64-macos
codesign --force --options runtime --timestamp \
    --entitlements "$root/crates/tm-vmm/examples/hvf.entitlements" \
    --sign "$TM_SIGN_IDENTITY" "$mac"
ditto -c -k "$mac" "$work/notarize.zip"
result=$(xcrun notarytool submit "$work/notarize.zip" \
    --keychain-profile "$TM_NOTARY_PROFILE" --wait)
echo "$result"
case $result in
*"status: Accepted"*) ;;
*) fail "Apple did not notarize the program" ;;
esac

sh "$tools/stamp.sh" "${tag#v}" "$work" >"$work/install.sh"
# shellcheck disable=SC2086 # the five names, and nothing else
(cd "$work" && shasum -a 256 $programs >SHA256SUMS)
gh release upload "$tag" -R "$repo" --clobber "$mac" "$work/install.sh" "$work/SHA256SUMS"
gh release edit "$tag" -R "$repo" --notes "curl -fsSL https://tinymachines.sh/install.sh | sh"
echo "Check the draft $tag, then publish it."
