# Bootstrap seed

A one-time, throwaway Linux used to run Nix once so our own minimal kernel,
base and payload can be built. Nothing here is shipped or trusted.

Run `just coverage-fixtures` to do everything below and assemble the native test
fixtures. `coverage-fixtures.sh` reuses finished stages until their inputs
change, renews the signed fixtures every time, and builds the Nix and BitBake
lanes. It also keeps each stage's previous build, so switching between two
branches does not rebuild them. `--without-bitbake` leaves out that lane, as
`just coverage` does. Nix packages are deleted once their builder base is built, and downloaded again only
when it has to be rebuilt. Claude Code may not be redistributed, so each user downloads it from npm
(`claude-fixture.sh`). `python-fixture.sh` puts Alpine's CPython, pinned in
`../pins.txt`, on a second software disk. Alpine removes superseded packages from its mirror. If a
pinned one is gone from the mirror, the run takes our copy from this
repository's `fixture-sources` release, which needs `GH_TOKEN` or a signed-in
`gh` while the repository is private.

Every version pinned with a digest is in [`../pins.txt`](../pins.txt). To move an
Alpine pin, check the file the way `mkseed.py` and `mkroot.py` describe, edit its
line, run `just coverage-fixtures`, then `bash tools/seed/publish-sources.sh .fixtures`.

The steps by hand:

1. Download the pinned packages (`bash alpine.sh`; each file's SHA-256 is refused if
   it differs) into a temporary directory.
2. `mkseed.py LINUX_VIRT.apk NEW_DIR` writes the kernel `Image`, `seed.cpio`
   (init plus modules) and a placeholder disk.
3. `mkroot.py PACKAGE_DIR NEW_DIR JOB [FILE...]` writes `root.ext4`: Nix, a
   native toolchain and their libraries, with `jobs/JOB` as `/seed-run` and the
   FILEs in `/src`. `jobs/kernel.sh` builds the three kernel profiles from the signed
   source and recipe in `tools/boot-bundle`; `jobs/nix-probe.sh` builds an
   offline derivation.

Each builder base takes two runs: `jobs/plan-base.sh` (files: `nixpkgs.tar.gz`
at the `flake.lock` revision, `builders.tar` and `toolchain`, which holds `nix` or
`bitbake`), then on the host
`fetch-substitutes.py base.drv-path graph.json NEW_CACHE`, then
`jobs/build-base.sh` with `cache.tar` added. `jobs/payload.sh` builds the boot
payload from the kernel outputs.
4. `hvf_seed_run KERNEL seed.cpio root.ext4 NEW_SCRATCH SCRATCH_BYTES RAM_BYTES NEW_RESULT`
   (a `tm-vmm` example, signed with `hvf.entitlements`) boots it. The root is
   read-only; the scratch disk holds `/nix/store` and, at the end, the result.

Witnessed: a derivation built offline, and both kernels built from signed
source, the boot payload and the builder base inside the VM. The guest never
has a network: the host fetches signed substitutes and the guest verifies them.
