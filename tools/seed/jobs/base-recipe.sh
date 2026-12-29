# Unpack the pinned recipes and nixpkgs into $work and write $work/base.nix for
# the toolchain named in /src/toolchain (nix or bitbake).
kind=$(cat /src/toolchain)
mkdir -p $work/nixpkgs $work/builders
export TMPDIR=$work
tar -C $work/nixpkgs --strip-components=1 -xzf /src/nixpkgs.tar.gz
tar -C $work/builders -xf /src/builders.tar
# The source must be exactly the one flake.lock names.
want=$(sed -n 's/.*"narHash": "\(.*\)",/\1/p' $work/builders/flake.lock)
[ "$(nix hash path --sri $work/nixpkgs)" = "$want" ] || { echo "nixpkgs does not match flake.lock"; exit 1; }
cat > $work/base.nix <<NIX
let pkgs = import $work/nixpkgs { system = "aarch64-linux"; config = { }; overlays = [ ]; };
in import $work/builders/image {
  host = pkgs;
  guestSystem = "aarch64-linux";
  toolchain = import $work/builders/toolchains/$kind { host = pkgs; guest = pkgs; guestSystem = "aarch64-linux"; };
}
NIX
