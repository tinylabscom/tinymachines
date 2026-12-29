# Phase one of the builder base: evaluate the pinned recipes offline and list
# every derivation they need, so the host can fetch signed substitutes.
# Files in /src: nixpkgs.tar.gz (the flake.lock revision) and builders.tar
# (crates/tm-build/builders) and toolchain (nix or bitbake).
set -eu
. /src/lib.sh
scratch_at /nix/store
work=/nix/store/.work
. /src/base-recipe.sh
drv=$(nix-instantiate $work/base.nix)
echo "base derivation $drv"
printf '%s\n' "$drv" > $work/base.drv-path
nix derivation show -r "$drv" > $work/graph.json
tar -C $work -czf $work/result.tar.gz base.drv-path graph.json
return_result $work/result.tar.gz
