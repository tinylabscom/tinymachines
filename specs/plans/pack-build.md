# Design: build a pack from a recipe

## Why

A pack is one signed file, but making the official `python` pack took 23: scripts
around `mke2fs`, `debugfs` and `patchelf`, a Lima VM for Macs, 44 pins kept by hand
and a release pipeline. A second pack would have copied nearly all of them.

## Design

`tinymachine package build RECIPE [DIR]` makes a pack for both guest architectures,
on Mac or Linux, with no other tool. The author writes one TOML file; the command
writes the lock beside it. Fields and use: [Make a pack](../../docs/developers.md#make-a-pack).

1. **Choose packages.** With no lock, or with `--update`, Alpine's index gives the
   newest packages and all they need, less `exclude`. Where several provide the
   same, the recipe must name one. Otherwise the lock does.
2. **Fetch.** Each package must match its SHA-256 in the lock. One that Alpine has
   deleted comes from `mirror`, under the same rule.
3. **Merge.** `tm_oci::Tree` applies packages as image layers. Then `remove`, and
   the license texts are added.
4. **Relocate.** See below.
5. **Write** the disk with `tm_oci::ext4`, whose bytes depend only on the tree, and
   compare its SHA-256 with the lock.
6. **Sign** as `seal-pack` does.

The lock also records what the recipe asked for, so a changed package list cannot
silently build the old one.

## Starting from `/software/NAME`

Nothing is at `/lib` in the guest, and the kernel takes a program's loader from the
program itself. The new name is longer than the old, so it goes at the end of the
file in a loaded segment of its own, whose header replaces a note's. No other byte
moves. musl looks for `etc/ld-musl-ARCH.path` relative to its loader, so one file on
the disk names the library directories, and no library or RPATH is changed.

A program with no note after its loaded segments is refused.

## Limits

- Alpine's `main` repository only.
- Alpine's index is trusted as HTTPS serves it; its signature is not checked.
- Dependency versions are not compared, and install scripts do not run.

## To do

- [ ] Check Alpine's signature on the index against release keys built in, and each
  new package against the index's checksum, before a lock pins it. Builds from an
  existing lock already check every package against its SHA-256.

## Evidence

2027-01-02, x86_64 Linux. `python` 3.14.11 with the packages of the published `r3`:
each disk differs from the old recipe's only in `python3.14`, the added path file and
an empty `lost+found`, and passes `e2fsck`. In an otherwise empty root, a `#!` script
ran from each disk: x86_64 on the kernel, aarch64 under QEMU's user mode.

The same day at `03bd0f4`, a Raspberry Pi 5 built a `python` pack from a recipe and
booted it under Firecracker, by name and for a `#!` script that loads OpenSSL and
SQLite. `images.feature` keeps both. On Apple Silicon the offline scenario made the
same disk as Linux.

Not done: a boot of a recipe's pack on x86_64 or HVF.
