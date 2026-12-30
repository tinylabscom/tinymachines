#!/bin/bash
# Build every native fixture `just coverage-check` needs, from pinned sources,
# inside TinyMachines' own VM: no Docker and no emulation. Finished stages are
# reused until their inputs change, and each stage's previous build is kept too. The
# signed fixtures are renewed every run.
#
# With --builder, build only what the Nix builder needs and install it, under this
# machine's own keys, in HOME_DIR.
#
# usage: coverage-fixtures.sh [--without-bitbake | --builder HOME_DIR] OUTPUT_DIR (Apple Silicon only)
set -euo pipefail
umask 077
bitbake=1 builder_home=""
if [[ ${1-} == --without-bitbake ]]; then bitbake=; shift; fi
if [[ ${1-} == --builder ]]; then bitbake="" builder_home=${2:?} && shift 2; fi
[[ $# == 1 && $(uname -sm) == "Darwin arm64" ]] || { sed -n '/^# usage/p' "$0" >&2; exit 2; }
seed=$(cd "$(dirname "$0")" && pwd -P)
repo=$(cd "$seed/../.." && pwd -P)
boot=$repo/tools/boot-bundle
builders=$repo/crates/tm-build/builders
export PYTHONDONTWRITEBYTECODE=1 COPYFILE_DISABLE=1

for keg in e2fsprogs/sbin openssl@3/bin; do
  [[ ! -d /opt/homebrew/opt/$keg ]] || PATH=/opt/homebrew/opt/$keg:$PATH
done
for tool in cargo dtc mke2fs python3; do
  command -v "$tool" >/dev/null || {
    echo "Missing $tool. Install the tools with: brew install dtc e2fsprogs openssl@3" >&2; exit 1; }
done
openssl list -signature-algorithms | grep -qi 'ML-DSA-87' || {
  echo "OpenSSL 3.5 or newer is required for ML-DSA keys: brew install openssl@3" >&2; exit 1; }

mkdir -p "$1"
out=$(cd "$1" && pwd -P)
dl=$out/downloads
mkdir -p "$dl/apk" "$dl/python" "$out/stage" "$out/log"
# mkdir is atomic: two runs must not share one output directory.
mkdir "$out/lock" 2>/dev/null || {
  echo "Another run is using $out. If none is, remove $out/lock." >&2; exit 1; }
work=$(mktemp -d "$out/work.XXXXXX")
trap 'rmdir "$out/lock"; rm -rf "${work:?}"' EXIT

# The token only reads our release of pinned sources; no child process needs it.
token=${GH_TOKEN:-$(gh auth token 2>/dev/null || true)}
unset GH_TOKEN
# mirrored SHA256 OUT: our copy of a pinned file, a release asset named by its hash.
mirrored() {
  local api=https://api.github.com/repos/tinylabscom/tinymachines/releases asset
  [[ -n $token ]] || return 1
  [[ -s $work/assets ]] || curl -fsSL --retry 3 -o "$work/assets" \
    -H @<(printf 'Authorization: Bearer %s\n' "$token") "$api/tags/fixture-sources" || return 1
  asset=$(python3 -c 'import json, sys
print(next(a["url"] for a in json.load(open(sys.argv[1]))["assets"] if a["name"] == sys.argv[2]))' \
    "$work/assets" "$1" 2>/dev/null) || return 1
  curl -fsSL --retry 3 -o "$2" -H @<(printf 'Authorization: Bearer %s\n' "$token") \
    -H 'Accept: application/octet-stream' "$asset"
}
sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
# fetch PATH SHA256 URL...: the first URL whose bytes match the pin wins, then our copy.
fetch() {
  local path=$1 pin=$2 url
  shift 2
  [[ ! -f $path || $(sha256 "$path") != "$pin" ]] || return 0
  for url in "$@"; do
    if curl -fsSL --retry 3 -o "$work/download" "$url" 2>/dev/null &&
      [[ -f $work/download && $(sha256 "$work/download") == "$pin" ]]; then
      mv "$work/download" "$path"
      return 0
    fi
  done
  if mirrored "$pin" "$work/download" && [[ $(sha256 "$work/download") == "$pin" ]]; then
    mv "$work/download" "$path"
    return 0
  fi
  echo "No source has ${path##*/} with SHA-256 $pin" >&2
  return 1
}
# fetch_unpinned PATH URL: only for files whose contents are checked where used.
fetch_unpinned() {
  [[ -s $1 ]] || { curl -fsSL --retry 3 -o "$work/download" "$2" && mv "$work/download" "$1"; }
}

echo "Fetching pinned sources"
pins=$repo/tools/pins.txt
# digest NAME: the digest pinned for NAME, without its algorithm.
digest() { awk -v n="$1" '$1 == n { sub(/^[a-z0-9]+:/, "", $3); print $3 }' "$pins"; }
version_of() { awk -v n="$1" '$1 == n { print $2 }' "$pins"; }
# Jobs are keyed on, and given, only the pins they read, so other bumps rebuild nothing.
grep '^linux ' "$pins" > "$work/pins.txt"
bash "$seed/alpine.sh" seed > "$work/seed-packages"
bash "$seed/alpine.sh" virt > "$work/virt-package"
version=$(version_of linux)
kernel_sha=$(digest linux)
linux=https://cdn.kernel.org/pub/linux/kernel/v${version%%.*}.x/linux-$version.tar
fetch "$dl/linux-$version.tar.xz" "$kernel_sha" "$linux.xz"
# The kernel build checks this signature against the signer in tools/pins.txt.
fetch_unpinned "$dl/linux-$version.tar.sign" "$linux.sign"
fetch_unpinned "$dl/linux-release.gpg" \
  'https://www.kernel.org/.well-known/openpgpkey/hu/e3n9xnm94c5apezqnj1pmrfuaoyfm8cf?l=gregkh'
alpine=https://dl-cdn.alpinelinux.org/alpine/latest-stable
read -r virt virt_sha < "$work/virt-package"
while read -r name pin; do
  fetch "$dl/apk/$name" "$pin" "$alpine/main/aarch64/$name" "$alpine/community/aarch64/$name"
done < <(cat "$work/virt-package" "$work/seed-packages")
[[ -n $builder_home ]] || while read -r name pin; do
  fetch "$dl/python/$name" "$pin" "$alpine/main/aarch64/$name"
done < <(bash "$seed/alpine.sh" python)
# The witness inits are pinned by digest, and Homebrew's Zig stamps other bytes.
fetch "$dl/zig.tar.xz" "$(digest zig)" \
  "https://ziglang.org/download/$(version_of zig)/zig-aarch64-macos-$(version_of zig).tar.xz"
fetch "$dl/zlib.tar.gz" "$(digest zlib)" "https://zlib.net/fossils/zlib-$(version_of zlib).tar.gz"
recipe=$builders/toolchains/bitbake/default.nix
poky=$(sed -n 's|.*/poky/tar.gz/\([0-9a-f]*\)";|\1|p' "$recipe")
[[ -z $bitbake ]] || fetch "$dl/$poky" "$(sed -n 's/^ *sha256 = "\(.*\)";/\1/p' "$recipe")" \
  "https://codeload.github.com/yoctoproject/poky/tar.gz/$poky"
# The seed checks nixpkgs against the narHash in flake.lock before using it.
revision=$(sed -n 's/.*"rev": "\(.*\)",/\1/p' "$builders/flake.lock" | head -1)
mkdir -p "$dl/$revision"
nixpkgs=$dl/$revision/nixpkgs.tar.gz
fetch_unpinned "$nixpkgs" "https://github.com/NixOS/nixpkgs/archive/$revision.tar.gz"

mkdir "$work/zig"
tar -xJf "$dl/zig.tar.xz" -C "$work/zig" --strip-components 1
export PATH=$work/zig:$PATH ZIG_GLOBAL_CACHE_DIR=$work/zig-global ZIG_LOCAL_CACHE_DIR=$work/zig-local

echo "Building the seed VM runner"
(cd "$repo" && cargo build --quiet --release --locked --bin tinymachine &&
  cargo build --quiet --release --locked -p tm-vmm --example hvf_seed_run)
target=${CARGO_TARGET_DIR:-$repo/target}/release
cp "$target/examples/hvf_seed_run" "$work/run"
codesign --force --sign - --entitlements "$repo/crates/tm-vmm/examples/hvf.entitlements" "$work/run" 2>/dev/null
python3 "$seed/mkseed.py" "$dl/apk/$virt" "$work/seed" >/dev/null

built() { [[ -f $1/.key && $(< "$1/.key") == "$2" ]]; } # DIR KEY
# fresh NAME KEY: succeed when the stage was already built from the same inputs. The
# build before it counts too, so branches with different inputs can take turns.
fresh() {
  local stage=$out/stage/${1:?}
  ! built "$stage" "$2" || return 0
  built "$stage.previous" "$2" || return 1
  rm -rf "$stage.swap"
  [[ ! -d $stage ]] || mv "$stage" "$stage.swap"
  mv "$stage.previous" "$stage"
  [[ ! -d $stage.swap ]] || mv "$stage.swap" "$stage.previous"
}
finish() { # NAME KEY DIR
  local stage=$out/stage/${1:?}
  printf '%s\n' "$2" > "$3/.key"
  if [[ -d $stage ]]; then
    rm -rf "$stage.previous"
    mv "$stage" "$stage.previous"
  fi
  mv "$3" "$stage"
}
# input_key SCRIPT FILE...: identifies a seed job by everything that goes into it.
input_key() {
  local script=$seed/jobs/$1
  shift
  shasum -a 256 "$script" "$seed"/{init.c,mkseed.py,mkroot.py,jobs/lib.sh,jobs/base-recipe.sh} "$work"/{seed-packages,virt-package} "$@" |
    sed 's| .*/| |' | shasum -a 256
}
# job NAME SCRIPT SCRATCH_GIB RAM_GIB FILE...: run one seed job and keep its result.
# A caller may set job_key when an input is not kept.
job() {
  local name=$1 script=$seed/jobs/$2 scratch=$(($3 << 30)) ram=$(($4 << 30)) key dir=$work/$1
  shift 4
  key=${job_key:-$(input_key "${script##*/}" "$@")}
  if fresh "$name" "$key"; then echo "  $name: up to date"; return 0; fi
  echo "  $name: building"
  mkdir "$dir" "$dir/out"
  if ! {
    python3 "$seed/mkroot.py" "$dl/apk" "$dir/root" "$script" "$@" &&
      "$work/run" "$work/seed/Image" "$work/seed/seed.cpio" "$dir/root/root.ext4" \
        "$dir/scratch" "$scratch" "$ram" "$dir/result.tar.gz"
  } > "$out/log/$name.log" 2>&1 || ! grep -q 'seed: job exited 0' "$out/log/$name.log"; then
    echo "$name failed. The end of $out/log/$name.log:" >&2
    sed 's/\\r\\n/\'$'\n''/g; s/\\n/\'$'\n''/g' "$out/log/$name.log" | tail -25 >&2
    return 1
  fi
  tar -xzf "$dir/result.tar.gz" -C "$dir/out"
  finish "$name" "$key" "$dir/out"
  rm -rf "${dir:?}"
  echo "  $name: done after ${SECONDS}s"
}
# pack TAR DIR MEMBER...: identical contents always give an identical archive.
pack() {
  python3 - "$@" <<'PY'
import os, sys, tarfile
out, root, *members = sys.argv[1:]
def plain(info):
    info.uid = info.gid = info.mtime = 0
    info.uname = info.gname = ""
    info.mode = 0o755 if info.isdir() or info.mode & 0o100 else 0o644
    return info
os.chdir(root)
with tarfile.open(out, "w") as tar:
    for member in sorted(members or os.listdir(".")):
        tar.add(member, filter=plain)
PY
}

# The seed VM has one CPU, so each kernel gets a VM of its own to build side by side.
kernel() { # workload, builder or image
  mkdir "$work/inputs-$1"
  printf '%s\n' "$1" > "$work/inputs-$1/profile"
  job "kernel-$1" kernel.sh 8 4 "$dl/linux-$version".tar.{xz,sign} "$dl/linux-release.gpg" \
    "$work/pins.txt" "$boot/build-kernel.sh" "$work/inputs-$1/profile"
}
builder_kernel() {
  kernel builder
  job payload payload.sh 2 2 "$out/stage/kernel-builder"/{Image,kernel.config,kernel.provenance} \
    "$dl/linux-$version.tar.xz" "$work/pins.txt" "$builders"/payload/*
}
workload_kernel() {
  kernel workload
  # `just builder` has the builder compile its own init instead.
  [[ -n $builder_home ]] || job boot boot.sh 2 2 "$out/stage/kernel-workload"/{Image,kernel.config,kernel.provenance} \
    "$dl/linux-$version.tar.xz" "$boot"/*.{c,h,sh} "$work/pins.txt"
}
base() { # nix or bitbake, SCRATCH_GIB, extra files
  local kind=$1 size=$2 dir=$work/inputs-$1 key job_key=
  shift 2
  mkdir "$dir"
  printf '%s\n' "$kind" > "$dir/toolchain"
  pack "$dir/builders.tar" "$builders" flake.lock image "toolchains/$kind"
  job "plan-$kind" plan-base.sh 8 4 "$nixpkgs" "$dir/builders.tar" "$dir/toolchain"
  key=$(cat "$seed/fetch-substitutes.py" "$out/stage/plan-$kind"/{base.drv-path,graph.json} | shasum -a 256)
  # The substitutes are large and only needed to build the base, so they are
  # deleted after it. The plan that selects them stands in for them in its key.
  printf '%s\n' "$key" > "$dir/substitutes.key"
  job_key=$(input_key build-base.sh "$nixpkgs" "$dir/builders.tar" "$dir/toolchain" "$dir/substitutes.key" "$@")
  if ! fresh "base-$kind" "$job_key" && ! fresh "cache-$kind" "$key"; then
    echo "  cache-$kind: downloading signed Nix substitutes"
    python3 "$seed/fetch-substitutes.py" "$out/stage/plan-$kind"/{base.drv-path,graph.json} "$dir/cache" \
      > "$out/log/cache-$kind.log"
    mkdir "$dir/packed"
    pack "$dir/packed/cache.tar" "$dir/cache"
    finish "cache-$kind" "$key" "$dir/packed"
  fi
  job "base-$kind" build-base.sh "$size" 4 "$nixpkgs" "$dir/builders.tar" \
    "$dir/toolchain" "$out/stage/cache-$kind/cache.tar" "$@"
  rm -rf "${out:?}/stage/cache-$kind"{,.previous}
}

# `set -e` is off inside `wait ... ||`, so each chain runs in its own strict shell.
echo "Running the seed jobs"
(set -e; builder_kernel) & pids=($!)
(set -e; workload_kernel) & pids+=($!)
(set -e; kernel image) & pids+=($!)
(set -e; base nix 8) & pids+=($!)
if [[ -n $bitbake ]]; then (set -e; base bitbake 16 "$dl/$poky") & pids+=($!); fi
failed=
for pid in "${pids[@]}"; do wait "$pid" || failed=1; done
[[ -z $failed ]] || exit 1

if [[ -z $builder_home ]]; then echo "Assembling and signing the fixtures"; fi
mkdir "$work/outputs"
for link in workload:kernel-workload builder:kernel-builder image:kernel-image boot:boot payload:payload \
  base:base-nix ${bitbake:+bitbake:base-bitbake}; do
  ln -s "$out/stage/${link#*:}" "$work/outputs/${link%%:*}"
done
if [[ -n $builder_home ]]; then
  # Installing runs a builder guest, which needs the HVF entitlement.
  cp "$target/tinymachine" "$work/tinymachine"
  codesign --force --sign - --entitlements "$repo/crates/tm-vmm/examples/hvf.entitlements" \
    "$work/tinymachine" 2>/dev/null
  bash "$seed/builder-install.sh" "$work/outputs" "$builder_home" "$work/tinymachine"
  exit
fi
# The software disks do not depend on the signed fixtures, so make both at once.
(
  set -e
  bash "$seed/claude-fixture.sh" "$dl" "$out/stage/kernel-builder/Image" "$work/claude" "$work/software/claude"
  bash "$seed/python-fixture.sh" "$dl/python" "$work/software/claude" "$work/software/python"
  echo "  software disks: done after ${SECONDS}s"
) & software=$!
failed=
if bash "$seed/fixtures.sh" "$work/outputs" "$work/fixtures" "$target/tinymachine" \
  "$dl/linux-$version.tar.xz" > "$out/log/fixtures.log"; then
  echo "  signed fixtures: done after ${SECONDS}s"
else
  failed=1
fi
wait "$software" || failed=1
[[ -z $failed ]] || exit 1
mv "$work/software"/{claude,python} "$work/fixtures/"
rm -rf "${out:?}/fixtures"
mv "$work/fixtures" "$out/fixtures"
[[ -n $bitbake ]] || echo "Left out the BitBake builder. Run \`just coverage-fixtures\` to add it."
echo "Coverage fixtures ready in $out/fixtures. Their development trust lasts 30 days."
