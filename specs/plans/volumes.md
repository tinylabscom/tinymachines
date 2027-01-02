# Volumes: named encrypted state that outlives a machine

**Status: `volume create`, `ls` and `rm` are built. Nothing attaches a volume yet.** Part of [plan.md](../plan.md) slice 7.
Packs need it for persistent data ([slice 6b](../plan.md#6b-packs-declared-applications-and-boot-time-choice)).

## Use

```text
tinymachine volume create notes --size 2G
tinymachine machine run app.py --volume notes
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

A run never creates a volume, since a typo would hand the app an empty disk: it
refuses and prints the `volume create` command.

`volume ls` shows each volume's size, the space its disk uses on the host,
whether a run holds it and which, and its checkpoints.

`volume rm` deletes for good. Once a volume has been formatted it needs
`--force`, and the refusal says why.

## On disk

`TINYMACHINES_HOME/state/volumes/<name>/` holds three private files: `volume.toml`
(a random `VolumeId`, the size and the format version), `key` (64 random bytes,
mode 0600) and `disk` (a sparse file of that size).

## Mount paths

A volume carries whatever one run wrote into the next, so it may not sit where
Linux or our guest looks for programs, libraries or configuration. **Volumes
mount only under `/data`.** One allowed place cannot miss a path the way a list
of refused ones can.

`--volume notes` mounts at `/data/notes`; `--volume notes:/data/other` chooses
another path. An app that expects its state elsewhere has to be pointed there. A
pack declares its paths under the same rule.

The path is below `/data`, already normal (no `.`, `..`, `//` or trailing `/`),
one volume's path is not inside another's, and the guest refuses rather than
follow a symbolic link on the way there. The host checks the path before
admission and the guest checks it again before mounting.

A volume is mounted `nosuid,nodev`. Programs can still run from it, since an app
may install software there. A new volume's files belong to the user the app runs
as.

## Formatting

The host records in `volume.toml` that a volume has been formatted, and it is
formatted only while that record is absent. The guest never decides from what is
on the disk: with a wrong key a formatted volume looks blank. A volume that will
not open is refused, never formatted.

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
- Needs `DM_CRYPT` and XTS in the guest kernel, and a static `mke2fs` to format a
  new volume. `mke2fs` is a separate `format.cpio` that only the formatting
  launch appends to its initramfs, because carrying it in every launch added
  several milliseconds to a cold one. Both mean new bases.

Losing `key` loses the data: nothing else can open the disk.

What this protects: a copy of `disk` without `key`, such as a backup or a
retired drive. It does **not** protect against the same user or root on the
host, or detect altered ciphertext (XTS has no integrity check).

## Attaching

- HVF: a writable virtio-blk device over `disk`. A guest flush calls
  `sync_data`, which on macOS makes the drive write its cache.
- Firecracker: a second drive with `cache_type` `Writeback`. Its default ignores
  the guest's flushes and would lose acknowledged writes.
- On stop the guest unmounts before it resets. After a crash the journal is
  replayed at the next attach.
- A run with a volume boots cold at first, and `--require-warm` refuses it: a
  warm VM was saved without the drive.
- The disk is sparse and no space is reserved, so a full host disk gives the app
  write errors before its volume looks full.
- TRIM is not passed through: it would show which parts of a volume are in use.
  The cost is that `disk` never shrinks.
- The receipt records the `VolumeId`, name, mount path, attach and detach.
- The receipt also records, apart from the exit status, whether each volume was
  unmounted: `clean` only when the guest reported that the unmount succeeded,
  otherwise `unknown`. An app that exits 0 does not show its writes were saved.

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
need their own format), VM state, growing a volume, moving one to another
machine, and read-only attach. Read-only would have to be enforced by the host,
not only by a mount flag in the guest.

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
second writer, a missing volume, a missing or wrong key, a mount path outside
`/data`, removing a formatted volume without `--force`, a
volume that does not open (it is not formatted), a run whose unmount fails or is
never reported (its receipt says `unknown`), a base without dm-crypt, a checkpoint or `--from`
without CoW, `--from` onto a name in use, and removing a volume that has checkpoints. Steps
are done only when they pass on HVF and Firecracker (x86_64 and arm64).

## Decisions for the owner

1. **Key in a file.** Proposed for the first version. A passphrase or hardware
   wrapping (`lock`/`unlock`) would come later; `tm-keys` only signs today.
2. **No tamper detection.** Adding it (dm-integrity) costs space and write speed.
3. **Validated cryptography.** The guest kernel's AES is not a FIPS validated
   module. Check this against the release requirement in plan.md before release.
4. **Decided: a static `mke2fs` ships with the guest base**, loaded only when
   formatting, rather than a journal in our own ext4 writer.
