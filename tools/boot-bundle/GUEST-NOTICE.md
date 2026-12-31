# Licences of the guest files

These are built binaries. The repository's Apache 2.0 licence does not cover
all of them. Everything named here is attached to the same release.

- `kernel-*` and `image-kernel-*` are Linux, GPL-2.0 with the Linux syscall note
  (`GPL-2`). Their source (`linux-*.tar.xz`), configurations and
  `build-kernel.sh` are attached.
- `initramfs.cpio-*` and `image-initramfs.cpio-*` hold one program, built from
  `guest-init.c` and `mailbox-app.h` (Apache 2.0, `Apache-2.0`) and statically
  linked with:
  - glibc, LGPL-2.1 (`LGPL-2.1`, `glibc-copyright`). Its source as Ubuntu built
    it (`glibc_*`) is attached. To link the program against a changed glibc, run
    `build-initramfs.sh` with that glibc installed.
  - zlib, zlib licence (`zlib-copyright`).
- `firecracker-*` is Firecracker's published program, unchanged, Apache 2.0. Its
  `LICENSE`, `NOTICE` and `THIRD-PARTY` are attached as `firecracker-*-<arch>`.
