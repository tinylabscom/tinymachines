# Phase two of the builder base: build it offline from the substitutes that
# fetch-substitutes.py gathered. Files in /src: nixpkgs.tar.gz, builders.tar,
# toolchain and cache.tar, and for bitbake the pinned poky archive, named by revision. Nix checks every substitute against the cache.nixos.org key.
set -eu
. /src/lib.sh
scratch_at /nix/store
work=/nix/store/.work
. /src/base-recipe.sh
mkdir $work/cache
tar -C $work/cache -xf /src/cache.tar
# The one source cache.nixos.org does not have. Its recipe fixes the hash, so a
# different archive gets another store path and is never used.
poky=$(sed -n 's|.*/poky/tar.gz/\([0-9a-f]*\)";|\1|p' "$work/builders/toolchains/$kind/default.nix")
[ -z "$poky" ] || nix-store --add-fixed sha256 "/src/$poky"
out=$(nix-build --no-out-link $work/base.nix \
    --option substitute true --option substituters "file://$work/cache" --option require-sigs true)
sha256sum /src/packages.txt /src/nixpkgs.tar.gz /src/builders.tar > $work/seed.provenance
tar -S -czf $work/result.tar.gz -C "$out" builder-rootfs.ext4 $kind-inputs.lock -C $work seed.provenance
return_result $work/result.tar.gz
