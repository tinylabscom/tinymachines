# Build the ABI 2 Nix and BitBake job payloads beside our builder kernel. Files in /src:
# the builder kernel outputs (Image, kernel.config, kernel.provenance), the
# kernel source tarball, pins.txt and everything in crates/tm-build/builders/payload.
set -eu
. /src/lib.sh
scratch_at /build
mkdir -p /build/kernel
cp /src/Image /src/kernel.config /src/kernel.provenance /build/kernel/
# Nothing is compiled from, or bound to, bytes that do not match their pins:
# the source against the reviewed pin, the kernel against its own provenance.
read -r _ version sha signer < <(grep '^linux ' /src/pins.txt)
sha=${sha#sha256:}
printf '%s  %s\n' "$sha" "/src/linux-$version.tar.xz" | sha256sum -c -
(cd /src && grep -E '  (Image|kernel\.config)$' kernel.provenance | sha256sum -c -)
mkdir -p /build/kernel/source
cp /src/Image /src/kernel.config /src/kernel.provenance /build/kernel/
tar -C /build/kernel/source --strip-components=1 -xJf "/src/linux-$version.tar.xz" --wildcards '*/usr/gen_init_cpio.c'
bash /src/build-boot-probe.sh /build/kernel /build/out --nix-job
# The same init without a job: a smoke probe of kernel, payload and base.
bash /src/build-boot-probe.sh /build/kernel /build/probe
cp /build/probe/builder-probe.cpio /build/out/boot-probe.cpio
bash /src/build-boot-probe.sh /build/kernel /build/bitbake --bitbake-job
cp /build/bitbake/builder-probe.cpio /build/out/bitbake-probe.cpio
sha256sum /src/packages.txt /build/kernel/source/usr/gen_init_cpio.c > /build/out/seed.provenance
tar -C /build/out -czf /build/result.tar.gz builder-probe.cpio boot-probe.cpio bitbake-probe.cpio builder-probe.provenance seed.provenance
return_result /build/result.tar.gz
