# Clone and checkpoint: copies of a running machine

**Status: agreed. Steps 1 to 3 are built; there is no command yet.** Part of [plan.md](../plan.md) slice 7.
[mailbox-messages.md](mailbox-messages.md#snapshots-and-clones) holds the rules
a clone follows. [warm-launch.md](warm-launch.md) is the save and restore this
reuses, and how it holds a saved VM. [volumes.md](volumes.md) owns disks, and
its checkpoints set the names and rules used here.

## Use

```text
tinymachine machine run --detach --name build ./app.tinymachine
tinymachine machine call build --input prepare.txt

tinymachine machine clone build --name try-a               # copy it now, keep nothing

tinymachine machine checkpoint build@ready                 # keep this moment
tinymachine machine run --detach --from build@ready --name try-b
tinymachine machine rm build@ready --force
```

`clone` and `checkpoint` take any background machine (`ps` lists them), with no
option given when it was started. A clone and
its original both run, each stopped on its own.

## Same rules as volumes

| | Volumes | Machines |
| --- | --- | --- |
| A kept moment is written | `notes@before-upgrade` | `build@ready` |
| Taken by | `volume checkpoint` | `machine checkpoint` |
| Going back | `create --from` makes a new volume | `run --from` makes a new machine |
| `restore` command | none; nothing is written over | none, for the same reason |
| Identity of the copy | new `VolumeId`, records its source | new run ID and log, records its source |
| Listed by | `volume ls`, with space used | `machine ps`, with space used |
| Removed by | `volume rm`, `--force` once it holds data | `machine rm`, `--force`: it always holds data |
| Record | operation log | operation log and both runs' logs |

Two things differ. A volume is captured only when detached; a machine is captured
while it runs, because a stopped machine has no memory. A volume with
checkpoints cannot be removed; a machine's checkpoints outlive it, because
machines end by themselves.

## What is copied

A clone is the machine's memory, processor and devices at one instant. Its run
ID, epoch, audit log and name are new.

A detached machine starts its app anew for each call. Between calls a clone
carries what earlier calls left behind: files in the guest, and any process the
app left running. The guest stops those processes before the save and continues
them only once the copy has new random state. A clone during a call also carries
the running program.

Writable disks do not exist yet. Software disks are read-only and both machines
read the same machine file.

## Approaches

| | Gives | Costs |
| --- | --- | --- |
| **A. `clone` first, then `checkpoint` and `run --from`** (recommended) | A copy early; kept moments later, named and handled like volume checkpoints | Two steps before going back to a moment works |
| B. Checkpoints first; a clone is a checkpoint thrown away | One path for both | Nothing ships until the encrypted format does, and every clone pays for it |
| C. Boot again and replay the calls | No new guest or backend work | Not a clone: anything random, timed or external differs |

These names replace the `snapshot`, `clone <snapshot>` and `restore` sketched in
mailbox-messages.md.

## How

The process that owns the original does the saving. A request joins its queue
like a call, so it happens between calls and loses no message.

1. Check that this machine can be copied (see [Refusals](#refusals)). Commit a
   record in the original's audit log.
2. Send the guest `hold`. It answers, and from then on treats a closed
   connection as a save, not as a lost host. A connection that closes without
   `hold` still ends the machine, as today.
3. Pause, save, resume. Firecracker resets vsock when it saves, on the original
   too, so there both guests connect again. HVF saves the open stream with the
   device, so both guests carry on using it.
4. The original's guest is told `back` and carries on.
5. The host admits the copy as a new run: it verifies the machine file again
   under current trust and operator settings, and takes nothing from the
   original's grants, senders or approvals. It starts a new owner, which
   restores the saved state.
6. The copy's guest gets new random state and the time, as a warm launch does
   today, before it reads any message.

`checkpoint` is steps 1 to 4. `run --from` is steps 5 and 6, as often as wanted.
`clone` is all six.

The copy's audit log names the original run and the digest of the saved state.
Its receipt reports a clone or a checkpoint, not a cold or warm launch.

If any step fails the original keeps running. If the original cannot be
resumed it is stopped and reported as failed. A failed restore never becomes a
cold boot.

## The saved state

It holds all guest memory, including anything the app read in.

**A clone keeps nothing.** As warm-launch.md does: an unlinked private file that
only the original's owner and the two VM workers can open, gone when they are.
Nothing persists, so there is no key or format. It is not synced, but the host
may still write it to its drive, and freed blocks can hold app memory until
they are reused. A warm snapshot never holds an app, so this is new.

**A checkpoint is kept, so it is encrypted and authenticated**, as slice 7 and
mailbox-messages.md require.
`TINYMACHINES_HOME/checkpoints/<machine>@<checkpoint>/` holds private files, as
a volume's folder does: a description (source run, machine file, backend,
architecture, memory size), `key` (random, mode 0600, its own per checkpoint)
and the saved state, compressed and then encrypted with AES-256-GCM on the host.
`run --from` decrypts it into an unlinked file as above. As with volumes, this
protects a copy made without `key`, not against the same user or root.

A checkpoint restores only with the same backend, architecture, processor
features, machine file and format. Anything else is refused.

## During a call

The second step. It adds three things:

- The running program is stopped and continued like any other process, so the app
  never runs on the original's randomness.
- The call in progress stays with the original, which finishes it and replies.
  In the clone it has no caller: the program runs on, its output goes to the
  clone's log, and its reply is dropped.
- An open question or model request is handled as mailbox-messages.md says:
  raised again under a new ID, or failed.

An app that already holds a random value or a secret keeps it in both copies.
That is what a clone is.

## Refusals

- The machine is not running, or `--from` names no checkpoint.
- The guest was built before `hold` existed.
- The backend or sandbox cannot save a VM (the built-in sandbox).
- The machine has a volume. A volume has one writer. Later, a clone can
  checkpoint it during the pause and attach a new volume made from it.
- The machine file or trust no longer admits a launch.
- The machine holds a grant that cannot be admitted again.
- `--name` or the checkpoint name is already in use.
- A changed checkpoint, or a missing or wrong key.
- `machine rm` of a checkpoint without `--force`.

## Order of work

1. Firecracker: pause, save and resume a machine that already runs, then restore
   it. Measure the pause. No command yet.
2. Guest: `hold`, `back` and reconnecting. Needs new guest files.
3. HVF: the same.
4. `machine clone` for a machine between calls.
5. During a call.
6. `machine checkpoint`, `run --from` and `machine rm`.

Each command gets a passing and a refusing scenario and a README entry. Refusals
to witness: each line above. Witness too that a write in either machine is not
seen by the other, that the two draw different random numbers, that stopping one
leaves the other, and that no app memory can be read from a checkpoint's files
without its key. A step is done only when it passes on HVF and Firecracker
(x86_64 and arm64).

For scale: saving 4096 MiB took 10 s on an x86_64 NVMe host and 86 s on a
Raspberry Pi 5's SD card, both synced to the drive. The original is paused for
the save. Step 1 measures it without the sync.

## Decided by the owner

1. **A clone between calls ships first**, then a clone during a call.
2. **A clone's memory may reach the drive unencrypted**, as with a warm snapshot,
   although a clone's holds app data. Encrypting every clone would pay for the
   format on each one.
3. **A checkpoint's key is a file**, as volumes proposes. It protects only a copy
   made without the key, and a backup of the whole state folder holds both. Both
   would move to a passphrase or hardware wrapping together.
