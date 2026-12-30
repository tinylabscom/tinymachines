# Build one profile of our minimal arm64 kernel from the signed upstream source
# (see tools/boot-bundle). Files in /src: the source tarball, its signature, the
# pinned signer's keyring, pins.txt, build-kernel.sh and `profile`, which holds
# `workload`, `builder` or `image`.
set -eu
. /src/lib.sh
scratch_at /build
cd /src
profile=$(cat profile)
flag=; [ "$profile" = workload ] || flag=--$profile
bash build-kernel.sh linux-*.tar.xz linux-*.tar.sign linux-release.gpg /build/$profile $flag
# The toolchain is identified by its pinned package list, not by trust in the mirror.
sha256sum /src/packages.txt > /build/$profile/seed.provenance
rm -rf /build/$profile/source /build/$profile/kbuild /build/$profile/gpg
tar -C /build/$profile -czf /build/result.tar.gz .
return_result /build/result.tar.gz
