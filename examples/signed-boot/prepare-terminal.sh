#!/bin/bash
# Offstage, from a fresh private demo directory: bash prepare-terminal.sh INPUT_DIRECTORY [--mailbox]
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1  # macOS's python3 caches bytecode in ~/Library
umask 077
src=${1:?Supply the trusted local fixture directory containing Image and fixture-app}
shift
case "$#:${1:-}" in
  0:|1:--mailbox) ;;
  *) echo "Expected INPUT_DIRECTORY [--mailbox]" >&2; exit 2 ;;
esac
test -z "$(ls -A .)" || { echo "Start in an empty demo directory." >&2; exit 1; }
for f in Image initramfs.cpio boot.provenance fixture-app; do test -s "$src/$f"; done
mkdir evidence
now=$(date +%s)
# macOS's openssl cannot make ML-DSA keys; the CLI can. A throwaway local root
# per role yields one signer and its trust file.
for role in app boot; do
  TINYMACHINES_HOME="$PWD/keys/$role" tinymachine trust enroll >/dev/null
  cp "keys/$role/state/keys/app.pkcs8" "$role.der"
  publisher=fixture
  [[ $role != boot ]] || publisher=boot-fixture
  sed -e "s/^valid_from = .*/valid_from = $now/" \
    -e "s/^valid_until = .*/valid_until = $((now + 86400))/" \
    -e "s/^publisher = .*/publisher = '$publisher'/" \
    "keys/$role/state/keys/app.trust" >"$role-trust.toml"
done
cp keys/app/state/keys/evidence.pkcs8 evidence.der
cp keys/app/state/keys/evidence.public evidence.public
rm -rf keys
base_digest=$(tinymachine base seal-fixture --kernel "$src/Image" --initramfs "$src/initramfs.cpio" \
  --provenance "$src/boot.provenance" --key boot.der signed.boot | sed 's/.*sha384://')
# Presenter metadata only; never used by admission or included in the signed manifest.
jq -n --arg dir "$(cd "$src" && pwd -P)" \
  '{kernel: ($dir + "/Image"), initramfs: ($dir + "/initramfs.cpio")}' > source-paths.json
digest() { shasum -a 384 "$1" | awk '{print $1}'; }
tinymachine package seal-fixture --app "$src/fixture-app" --base-digest "$base_digest" \
  --key app.der hello.tinymachine
cp signed.boot launch.boot
cat > run.toml <<EOF
expected_application = "$(digest hello.tinymachine)"
app_trust = "app-trust.toml"
app_publisher = "fixture"
app_minimum_generation = 1
boot_bundle = "launch.boot"
boot_trust = "boot-trust.toml"
boot_publisher = "boot-fixture"
boot_minimum_generation = 1
max_vcpus = 1
max_memory_mib = 128
evidence = "evidence"
evidence_key = "evidence.der"
EOF
if [[ ${1:-} == --mailbox ]]; then
  mkdir mailbox
  openssl rand -hex 32 > mailbox/token
  printf '\001' > mailbox/list-root.input
fi
echo "Ready. Fresh development trust lasts 24 hours. Keep the .der private keys off screen."
