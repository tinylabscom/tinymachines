# Clone: a copy of a machine that is running

**Status: proposed. Nothing is built.** Part of [plan.md](../plan.md) slice 7.
[mailbox-messages.md](mailbox-messages.md#snapshots-and-clones) holds the rules
a clone follows. [warm-launch.md](warm-launch.md) is the save and restore this
reuses. [volumes.md](volumes.md) owns disks.

## Use

```text
tinymachine machine run --detach --name build ./app.tinymachine
tinymachine machine call build --input prepare.txt
tinymachine machine clone build --name try-a
tinymachine machine call try-a --input change.txt   # build does not see this
```

`clone` takes a background machine (`ps` lists them) and prints the new
machine's name. Both then run, each stopped on its own.

## What is copied

A clone is the machine's memory, processor and devices at one instant. Its run
ID, epoch, audit log and name are new.

A detached machine starts its app anew for each call. **Between calls there is
no app process**, so a clone then carries what earlier calls left behind: files
in the guest and nothing else of the app. A clone during a call also carries the
running program.

Writable disks do not exist yet. Software disks are read-only and both machines
read the same machine file.

## Approaches

| | Gives | Costs |
| --- | --- | --- |
| **A. `clone` a machine directly; idle first, then during a call** (recommended) | A copy in one command. Nothing kept on disk to encrypt, expire or delete | No way to come back to a moment later |
| B. `snapshot`, `restore` and `clone` of saved files, as mailbox-messages.md sketches | Rewind, and many clones of one moment | Needs an encrypted format, key custody, retention and removal first |
| C. Boot again and replay the calls | No new guest or backend work | Not a clone: anything random, timed or external differs |

B can be built on A: it is A with the saved state kept. This design is A, so it
renames `clone <snapshot>` in mailbox-messages.md to `clone <machine>`.

## How

The process that owns the original does the saving. A clone request joins its
queue like a call, so it happens between calls and loses no message.

1. Check that this machine can be cloned (see [Refusals](#refusals)). Commit a
   record in the original's audit log.
2. Send the guest `hold`. It answers, and from then on treats a closed
   connection as a save, not as a lost host. A connection that closes without
   `hold` still ends the machine, as today.
3. Pause, save, resume. Firecracker resets vsock when it saves, on the original
   too, so on every backend both guests connect again.
4. The original's guest is told `back` and carries on.
5. The host admits the clone as a new run: it verifies the machine file again
   under current trust and operator settings, and takes nothing from the
   original's grants, senders or approvals. It starts a new owner, which
   restores the saved state.
6. The clone's guest gets new random state and the time, as a warm launch does
   today, before it reads any message.
7. The saved state is destroyed.

The clone's audit log names the original run and the digest of the saved state.
Its receipt reports a clone, not a cold or warm launch.

If any step fails the original keeps running. If the original cannot be
resumed it is stopped and reported as failed. A failed restore never becomes a
cold boot.

## The saved state

It holds all guest memory, including anything the app read in.
mailbox-messages.md says it is encrypted at rest. Firecracker writes and maps a
plain memory file, so this design **never stores it**: it lives only in memory
and is destroyed once the clone has mapped it.

- Linux: Firecracker saves into a private tmpfs.
- macOS: the HVF worker saves into shared memory. Whether that can be mapped
  copy-on-write there has to be proven first; if not, the choice goes back to
  the owner rather than to a plain file.

The host needs free memory for the copy and for the clone, and refuses if it
cannot have it. Swap is the host's own protection.

## During a call

The second step. It adds three things:

- The guest stops the app's processes before it answers `hold`, and starts them
  in the clone only after the new random state is in. The app never runs on the
  original's randomness.
- The call in progress stays with the original, which finishes it and replies.
  In the clone it has no caller: the program runs on, its output goes to the
  clone's log, and its reply is dropped.
- An open question or model request is handled as mailbox-messages.md says:
  raised again under a new ID, or failed.

An app that already holds a random value or a secret keeps it in both copies.
That is what a clone is.

## Refusals

- The machine is not running.
- The guest was built before `hold` existed.
- The backend or sandbox cannot save a VM (the built-in sandbox).
- The machine has a volume. A volume has one writer. Later, a clone can
  checkpoint it during the pause and attach a new volume made from it.
- The machine file or trust no longer admits a launch.
- The machine holds a grant that cannot be admitted again.

## Order of work

1. Firecracker: pause, save to tmpfs and resume a machine that already runs, then
   restore it. Measure the pause. No command yet.
2. Guest: `hold`, `back` and reconnecting. Needs new guest files.
3. HVF: the same, after proving the memory mapping.
4. `machine clone` for a machine between calls.
5. During a call.

The command gets a passing and a refusing scenario and a README entry. Refusals
to witness: each line above, plus a changed saved state. Witness too that a
write in either machine is not seen by the other, that the two draw different
random numbers, and that stopping one leaves the other. A step is done only when
it passes on HVF and Firecracker (x86_64 and arm64).

For scale: saving 4096 MiB to a disk took 10 s on an x86_64 NVMe host and 86 s
on a Raspberry Pi 5's SD card. The original is paused for the save. Saving to
memory should be much shorter; step 1 measures it.

## Decisions for the owner

1. **Is a clone between calls worth shipping first?** It copies files, not a
   running program. If the running program is the point, steps 4 and 5 ship
   together.
2. **Never storing the saved state** (proposed), or an encrypted format now,
   which is what `snapshot` and `restore` will need anyway.
3. **No `snapshot` or `restore` yet.**
