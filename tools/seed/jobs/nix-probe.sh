# The seed's one job, run as root inside the read-only base (see init.c).
# Output goes to the console; the result goes to the start of the scratch disk
# as an 8-byte little-endian length and then the bytes.
set -eu
. /src/lib.sh
scratch_at /nix/store
nix --version
cat > /tmp/probe.nix <<'NIX'
derivation { name = "seed-probe"; system = "aarch64-linux"; builder = "/bin/sh"; args = [ "-c" "echo built offline > $out" ]; }
NIX
out=$(nix-build --no-out-link /tmp/probe.nix)
cat "$out" | tee /tmp/result
return_result /tmp/result
