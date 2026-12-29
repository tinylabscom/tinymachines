# Licenses of the committed guest files

These files are built binaries. The repository's Apache 2.0 license does not
cover all of them.

- `mailbox/Image` is Linux 6.12.121, licensed GPL-2.0 with the Linux syscall
  note. `mailbox/kernel.config` is its configuration. Its source and build
  script are attached to this repository's `kernel-source-<hash>` release, named
  by the first 12 hex digits of the image's SHA-256. The Kernel source workflow
  creates that release when the image changes on `main`.
- `mailbox/initramfs.cpio` and `mailbox/fixture-app` are built from this
  repository's sources and statically linked with musl (MIT) and, for the init,
  zlib (zlib license).
