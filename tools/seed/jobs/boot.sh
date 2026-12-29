# Build the workload PID 1 initramfs beside our workload
# kernel. Files in /src: the workload kernel outputs (Image, kernel.config,
# kernel.provenance), the kernel source tarball, pins.txt and everything
# in tools/boot-bundle.
set -eu
. /src/lib.sh
scratch_at /build
read -r _ version sha signer < <(grep '^linux ' /src/pins.txt)
sha=${sha#sha256:}
printf '%s  %s\n' "$sha" "/src/linux-$version.tar.xz" | sha256sum -c -
(cd /src && grep -E '  (Image|kernel\.config)$' kernel.provenance | sha256sum -c -)
mkdir -p /build/kernel/source /build/out
cp /src/Image /src/kernel.config /src/kernel.provenance /build/kernel/
tar -C /build/kernel/source --strip-components=1 -xJf "/src/linux-$version.tar.xz" --wildcards '*/usr/gen_init_cpio.c'
bash /src/build-initramfs.sh /build/kernel /build/out/mailbox
sha256sum /src/packages.txt > /build/out/seed.provenance
tar -C /build/out -czf /build/result.tar.gz \
    mailbox/initramfs.cpio mailbox/boot.provenance mailbox/fixture-app seed.provenance
return_result /build/result.tar.gz
