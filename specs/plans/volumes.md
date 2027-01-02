# Volumes: named encrypted state that outlives a machine

**Status: `volume create`, `ls` and `rm` are built. Nothing attaches a volume yet.** Part of [plan.md](../plan.md) slice 7.
Packs need it for persistent data ([slice 6b](../plan.md#6b-packs-declared-applications-and-boot-time-choice)).

## Use

```text
tinymachine volume create notes --size 2G
tinymachine machine run app.py --volume notes:/data
tinymachine volume ls
tinymachine volume checkpoint notes@before-upgrade
tinymachine volume create notes-old --from notes@before-upgrade
tinymachine volume rm notes@before-upgrade
tinymachine volume rm notes
```

The operator names a volume and its mount path. Neither the data, the key nor
the grant is ever in a `.tinymachine` or a pack. `--size` is required: there is
no default size and no cap of our own. With `--from` the size is the
checkpoint's, so `--size` is not given.

A checkpoint is written `<volume>@<checkpoint>` everywhere. `@` cannot appear in
a volume name.

## On disk

`TINYMACHINES_HOME/state/volumes/<name>/` holds three private files: `volume.toml`
(a random `VolumeId`, the size and the format version), `key` (64 random bytes,
mode 0600) and `disk` (a sparse file of that size).

## One writer

A `WriteLease` is an exclusive OS lock on `volume.toml`. The process that runs
the VM inherits the locked descriptor, so the system releases it only when that
process is gone, including after a crash of the CLI. A second writer refuses at
once and is told which run holds the volume. There is no stale lock to clean up
and no timeout. Read-only sharing is not offered.

## Encryption

The guest encrypts with dm-crypt (AES-256-XTS) and puts ext4 with a journal on
top. The host only ever sees ciphertext.

Why in the guest: Firecracker reads the disk file itself, so encrypting on the
host would need root or a second device process. In the guest it is the same on
every backend. The guest sees the plain data in either design.

- The key crosses vsock after the launch is admitted. It is never in the kernel
  command line, a snapshot, a receipt or a log, and the guest program erases its
  copy once the device is set up.
- The app cannot reach the key or the raw disk.
- Needs `DM_CRYPT` and XTS in the guest kernel, and a way to format a new volume
  (a static `mke2fs` in the guest base). Both mean new bases.

What this protects: a copy of `disk` without `key`, such as a backup or a
retired drive. It does **not** protect against the same user or root on the
host, or detect altered ciphertext (XTS has no integrity check).

## Attaching

- HVF: a writable virtio-blk device over `disk`, with flush passed to the host.
- Firecracker: a second drive with `cache_type` `Writeback`. Its default ignores
  the guest's flushes and would lose acknowledged writes.
- On stop the guest unmounts before it resets. After a crash the journal is
  replayed at the next attach.
- A run with a volume boots cold at first, and `--require-warm` refuses it: a
  warm VM was saved without the drive.
- The receipt records the `VolumeId`, name, mount path, attach and detach.

## Checkpoints

A checkpoint takes the lease, so only a detached volume is captured. It is a
copy-on-write clone of `disk` (`clonefile` on macOS, `FICLONE` on Linux). It is
refused on a file system without CoW; a full copy is a separate, explicit option
that says what it did. A checkpoint is read-only, uses the volume's key, and
lives in the volume's folder as `checkpoints/<checkpoint>`. `volume ls` lists it.

There is no restore command. `create --from` makes a **new** volume from a
checkpoint, by the same kind of clone. It
never writes over an existing volume, so there is nothing to confirm and nothing
to lose: the operator attaches the new one and removes the old one when done.
The new volume has its own `VolumeId`, records the volume and checkpoint it came
from, and keeps the same key, since the data is already encrypted with it. So
someone holding both disks can tell which sectors differ.

A volume that has checkpoints is not removed until they are. A checkpoint taken
after a crash holds an unplayed journal, which is replayed when the restored
volume is first attached.

Not in this design: compressed exports (ciphertext does not compress, so they
need their own format), VM state, and growing a volume.

## What slice 6b has to leave room for

- The signed boot request names each volume and its mount path.
- A pack's declared need is a name and a mount path, in a manifest field omitted
  when empty. An older host refuses a manifest that has it.

## Order of work

1. Host only: create, list, remove and the lease. Done. Checkpoints wait until
   there is a way to restore one, which this design does not yet describe.
2. Guest kernel and base: dm-crypt and formatting.
3. Attach on HVF and Firecracker.
4. Checkpoint and `create --from`.

Each command gets a passing and a refusing scenario. Refusals to witness: a
second writer, a missing volume, a missing or wrong key, a mount path that hides
a system directory, a base without dm-crypt, a checkpoint or `--from`
without CoW, `--from` onto a name in use, and removing a volume that has checkpoints. Steps
are done only when they pass on HVF and Firecracker (x86_64 and arm64).

## Decisions for the owner

1. **Key in a file.** Proposed for the first version. A passphrase or hardware
   wrapping (`lock`/`unlock`) would come later; `tm-keys` only signs today.
2. **No tamper detection.** Adding it (dm-integrity) costs space and write speed.
3. **Validated cryptography.** The guest kernel's AES is not a FIPS validated
   module. Check this against the release requirement in plan.md before release.
4. **Decided: a static `mke2fs` goes in the guest base**, rather than a journal
   in our own ext4 writer.
