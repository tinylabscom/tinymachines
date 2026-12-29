# Build our minimal arm64 kernel from the signed upstream source (see
# tools/boot-bundle). Files in /src: the source tarball, its signature, the
# pinned signer's keyring, pins.txt and build-kernel.sh.
set -eu
. /src/lib.sh
scratch_at /build
cd /src
for profile in workload builder image; do
    flag=; [ "$profile" = workload ] || flag=--$profile
    bash build-kernel.sh linux-*.tar.xz linux-*.tar.sign linux-release.gpg /build/$profile $flag
    # The toolchain is identified by its pinned package list, not by trust in the mirror.
    sha256sum /src/packages.txt > /build/$profile/seed.provenance
    rm -rf /build/$profile/source /build/$profile/kbuild /build/$profile/gpg
done
tar -C /build -czf /build/result.tar.gz workload builder image
return_result /build/result.tar.gz
