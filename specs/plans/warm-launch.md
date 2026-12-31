# Warm launch: restoring a clean VM in under 50 ms

**Status: works on Apple Silicon and on Firecracker, x86_64 and arm64. The 50 ms
target is missed on every host measured from the start of the process after a short
rest,** as a real launch would find it: 69 ms (median) on an M1 Max, 51 ms on an Intel
host with an NVMe drive, 92 ms on an AMD host with a hard disk, about 140 ms on a
Raspberry Pi 5 and 273 ms on a Raspberry Pi 4. Launches with no rest between them take
about 28 ms on the M1 Max. An M4 Max met the target without a rest and has not been
measured with one while idle. See
[A rested host](#a-rested-host-and-arm64). These times are from before every run went
through the mailbox; for the latest ones see
[Restoring on a Mac](#restoring-on-a-mac-before-the-launch-asks) and
[Larger apps](#larger-apps). The owner accepts 50 to 60 ms, which every host now meets
(median) with an app of 67 KB. With one of 600 KB the Pi 4 still takes 66 to 67 ms.
This plan details the "clean warm claim" and 50 ms items of [plan.md](../plan.md) slice 7.

A warm launch starts a new run from a snapshot of a VM that has booted but has
never held an app. It is a new launch: it gets its own attempt, admission and
receipt. It saves work, not checks.

This is not the `snapshot`, `clone` and `restore` of a running machine in
[mailbox-messages.md](mailbox-messages.md). Those copy an app's memory. This
snapshot is taken before there is one. Both need the same backend support, so
this is the smaller first step.

## The target

- **Under 50 ms for 95% of qualifying launches on a quiet host,** from the start of the
  command to committed readiness. The benchmark counts from the start of the process;
  `ready_us` starts slightly later, in `main`.
- The VM must come from a snapshot. A launch that boots a VM is cold, however
  fast it is, and is reported as cold.
- Making the snapshot is preparation, reported separately and never hidden.

## Where the time goes today

A repeat launch of the small signed guest on an M4 Max takes about 68 ms
(median), with the changes in review on 2026-12-24. The parts were measured
separately, so they do not add up exactly:

| Part | About | Can a warm launch avoid it? |
| --- | --- | --- |
| Certificate from the Secure Enclave | 17 ms | Yes, if a running process already holds one |
| Two full disk flushes: admission, then readiness | 10 ms | No. They are the evidence |
| Verify the app and boot image | 10 ms | Mostly: the bytes can be verified once and held |
| Send the kernel to the VM worker and recheck it | 8 ms | Yes: the worker already has the snapshot |
| Guest boot to ready | 9 ms | Mostly |
| Start and confine the worker | 13 ms, 9 of them behind admission | Yes, if one is already waiting |

**Restoring a snapshot is not enough.** For this guest it saves the boot and the
kernel transfer, about 17 ms, which leaves a launch at the limit with no
margin. The rest of the saving needs a host process that is already running.
Larger guests boot more slowly, so for them the snapshot matters more.

## Design

### 1. A warm host, started on purpose

```text
tinymachine machine warm ./app.tinymachine      # prepare, then stay ready
tinymachine machine run ./app.tinymachine       # uses it when it matches
tinymachine machine run ./app.tinymachine --require-warm
```

- `warm` runs as the operator, for one machine file, until it is stopped. It is
  not installed, starts nothing by itself, and is not `tinymachinesd`.
- It holds one snapshot, one waiting VM worker, and the name, empty audit log and
  certified key of the next attempt. It prepares the next set once a claimed VM is ready or gone.
- **It lends; it does not launch.** `run` connects to the host's private socket,
  and each side checks that the other is the same user. The host passes over the
  worker's own socket, and that name and key, and nothing else. `run` then does
  everything a cold launch does: it verifies, admits, sends the app and records.
  The app never reaches the host.
- `run` uses the VM only if its boot bundle and kind match what `run` itself has
  just verified, and it was made under the same run configuration, which fixes the
  VM program and sandbox. Otherwise it drops that VM and launches cold.
- `run` reports the actual source, `warm` or `cold`. With `--require-warm` it
  refuses instead of launching cold.
- A run that already has its VM continues if the host is stopped. The waiting VM
  and the host's files go, even if the host is killed. So does the empty audit log that
  waited with the VM.

### 2. The snapshot is taken before the app arrives

After boot, guest PID 1 connects to the host and waits. The host answers with
the app. **The snapshot is taken when that connection is requested and not yet
answered.** At that point the guest holds:

- the kernel and initramfs, which are public and signed;
- no app, message, credential, grant or run ID;
- no open connection, so none has to be repaired.

A snapshot matches one exact boot bundle, which fixes its software disks and
resources. It never outlives the host process that took it, so the backend and
system build cannot differ.

### 3. Every claim is admitted again

| Reused | Done again for every launch |
| --- | --- |
| Snapshot and waiting worker | Verify the signed head of the base, the app, the software disks and the trust files |
| Kernel and initramfs, already in that VM | |
| Certified key for this attempt ID | Check expiry, revocation, rollback, clock and pins |
| | Commit `Admitted` before the app is sent |

A warm launch does not read the kernel and initramfs again: its VM booted before
the run started, and the warm host checked them first. The receipt says so with
`boot_manifest_verified`. Every other check is repeated.

- The certificate names one attempt ID and is used once. It is destroyed when
  the host stops. It cannot admit anything alone: it only signs evidence.
- The receipt gains the source of the VM and the digest of its snapshot.
- If trust changes so that the base is no longer accepted, `run` refuses. The
  host verifies again after each claim, then ends and discards the snapshot.
- One claim gets one restore. A VM that has received an app is never returned.

### 4. The restored guest must not repeat itself

Every restore starts from the same memory, including the kernel's random
state. Before the app is sent, the guest must:

1. receive 48 fresh random bytes and the time from the host;
2. reseed the kernel's generator and set its clock with them;
3. confirm it. Without the confirmation the host never sends the app, and
   destroys the VM.

This is one extra message before the usual boot message, so a guest that knows
it still boots cold as before, and one that does not refuses it at once. A
separate generation ID was dropped: nothing would read it, because no app runs
before the reseed. The app starts after it, so its own memory layout and random
values are fresh. **The kernel's memory layout is not:**
it is the same in every VM restored from one snapshot. Snapshots are remade
whenever the warm host starts, which limits how long one layout lives.

### 5. The snapshot stays in memory at first

The first version keeps the snapshot in an unlinked private file that only the
warm host and its worker can open. It is gone when the host stops.

- Nothing persists, so there is no key, format or migration to design yet.
- Guest memory is mapped copy-on-write, so the snapshot itself never changes and
  only pages the guest touches cost memory or time.
- The worker gets the file read-only, and checks the snapshot digest once while
  it waits, before any claim.

Saving snapshots across restarts comes later. They must then be encrypted and
authenticated, as slice 7 already requires.

### 6. Backends

`snapshot` and `restore` join `VmBackend`; admission, evidence and stopping do
not change.

- **HVF:** we save the registers, timer, interrupt controller and virtio state
  ourselves. The interrupt controller can be saved and restored since macOS 15.
  The system may refuse state saved before a system update, which is one more
  reason not to persist it yet.
- **Firecracker:** its own snapshot support, inside the same bubblewrap
  confinement. A worker process owns each restored VM, so that the host can lend
  it as on HVF. The API socket and the extra system calls exist only for VMs that
  are saved or restored. The built-in sandbox refuses both.

## Budget

These are estimates to test, not results:

| Step | Estimate |
| --- | --- |
| Start the command and reach the warm host | 8 ms |
| Read trust again and check pins and policy | 3 ms |
| Commit admission | 6 ms |
| Restore the VM and reseed the guest | 5 ms |
| Send the app, start it and see it ready | 4 ms |
| Commit readiness | 6 ms |
| **Total** | **32 ms** |

That leaves about 18 ms for slow launches. The flushes are the least predictable
part: at the 95th percentile one took 7 ms on a busy machine.

## Steps

Each step has to pass before the next one starts.

1. **Prove restore on HVF.** Outside the product path: snapshot the small guest
   at the waiting point, then restore it 100 times and reach ready each time.
   Stop and rethink if a restore takes more than 10 ms, or if copy-on-write
   memory cannot be mapped into a VM.
   **Passed on 2026-12-24.** All 200 restores on an M4 Max reached ready, in
   2 to 4 ms (median) plus 1 ms to ready; the slowest restore took 5.5 ms. All
   200 on an M1 Max did too, in 3 to 4 ms, but that machine was overloaded and
   at least one took 47 ms.
2. **Reseed.** Add the new boot message. Show that two restores of one snapshot
   produce different random bytes, and that a guest that does not confirm is
   destroyed before it gets an app.
   **Done on 2026-12-24,** still outside the product path. Different bytes alone
   prove little, because the kernel also mixes in timing: a control with the same
   seed each time gave different bytes too. The test therefore also requires the
   app to get its bytes within a second. Without an accepted seed this guest
   needs two seconds or more.
3. **Backend trait and evidence.** Add `snapshot` and `restore`, and the source
   and digest in the receipt. **Done on HVF on 2026-12-24.**
4. **The warm host.** Add `warm`, claims, and `--require-warm`.
   **Done on HVF on 2026-12-24.**
5. **Measure.** Fill in the warm row of `just bench-launch`, on the M1 runner as
   well as faster machines.
   **M4 Max, 2026-12-24,** 100 launches per row while the machine was in use:

   | M4 Max | Median | 95th | Slowest | Over target |
   | --- | --- | --- | --- | --- |
   | Warm | 32.1 ms | 35.3 ms | 40.7 ms | 0 of 100 |
   | Cold, repeat | 69.3 ms | | 88.6 ms | 0 of 100 |
   | Cold, fresh state | 133.0 ms | | 210.3 ms | 0 of 100 |

   **M1 Max, the CI runner,** the same day, 100 launches per row with no CI job
   running, and [no rest between them](#a-rested-host-and-arm64):

   | M1 Max | Median | 95th | Slowest | Over target |
   | --- | --- | --- | --- | --- |
   | Warm | 35.3 ms | 40.4 ms | 42.7 ms | 0 of 100 |
   | Cold, repeat | 66.1 ms | 83.6 ms | 90.6 ms | 0 of 100 |
   | Cold, fresh state | 144.2 ms | 231.5 ms | 263.1 ms | 0 of 100 |

   Preparing the first VM took 383 ms on the M4 Max and 362 ms on the M1 Max, and
   each later one 157 and 147 ms (median). A second launch within that time
   misses.
6. **Firecracker,** on x86_64 and arm64.
   **Works on x86_64 since 2026-12-24; the target is missed.** An Intel i5-13500
   that was also running CI, Firecracker 1.19, 25 launches three times over:

   | Launch | Medians | 95th | Slowest | Over target |
   | --- | --- | --- | --- | --- |
   | Warm | 74 to 78 ms | 85 to 610 ms | 638.3 ms | 75 of 75 |
   | Cold, repeat | 105 to 109 ms | 113 to 189 ms | 496.3 ms | 1 of 75 |

   Hashing the base on two threads made warm launches about 10 ms faster, but the
   [launch proof](../../proofs/README.md) covers that code and cannot model
   threads, so it was taken out.

   The VM is not what is slow. 25 warm launches traced on the same host, with one
   CI job running, took 75.0 ms (median) and 80.8 ms (slowest):

   | Part | Median | Slowest |
   | --- | --- | --- |
   | Open evidence; the FIPS module gathers its first entropy here | 16.1 ms | 23.6 ms |
   | Verify the app and its signature | 3.8 ms | 4.0 ms |
   | Read and verify the 14 MB base | 40.5 ms | 44.6 ms |
   | Commit admission | 0.7 ms | 1.1 ms |
   | Hand the app to the VM, until it is ready | 9.0 ms | 12.6 ms |

   The base step is gone since then, see [below](#the-base-digest-covers-the-signed-head).

   An unconfined probe restored 100 of 100 times on each of three hosts. Time
   from resuming to ready: Intel 7.1 ms (median) and 9.5 ms (slowest), an AMD
   Ryzen 3600 running a CI job 7.7 and 27.4 ms, a Raspberry Pi 4 running one 43.7
   and 68.6 ms.

   On arm64, save and restore work unconfined on the Raspberry Pi 4, and the
   system calls allowed there come from that trace. The product runs there too,
   once that Pi has firmware that passes the CPU-mitigation check, and on a
   [Raspberry Pi 5](#a-rested-host-and-arm64).

Tests that must exist before this is called done:

- A revoked or expired base is refused on a warm claim, and its snapshot is gone.
- Two warm runs share no app bytes, run ID, random values or writes.
- `--require-warm` refuses a miss without starting a VM.
- A damaged snapshot is refused before the app is sent.
- Killing the warm host leaves no VM, worker or file behind.
- Each new command has a passing and a refusing scenario.

## Decisions, accepted by the owner on 2026-12-24

1. **The warm host is started on purpose.** An automatic one would hold memory
   and a certificate without being asked.
2. **One VM waits,** and the next is prepared after a claim. A second launch
   straight after the first may miss and be cold. More would cost memory and one
   Enclave certificate each.
3. **VMs restored from one snapshot may share a kernel memory layout.** The
   snapshot is remade with each warm host and one operator owns them all. The
   alternative, booting each waiting VM separately, is not a snapshot.

## Caller authority at handoff

`warm` prepares capacity. Fresh and restored runs use the same command and
admission policy. A waiting VM does not let a caller use the host's evidence
key or model credential. Loss of a reply after application delivery is not
permission to retry.

Two no-VM tests pin the existing boundary. `waiting_peer_cannot_supply_the_callers_missing_evidence_key`
checks the actual CLI with an open key descriptor on the peer side and no
key at the caller's configured path. `run` claims the waiting VM before it loads
its configuration, so such a run uses that VM up, but it sends the peer nothing,
is refused, and records nothing. `losing_the_readiness_reply_does_not_repeat_an_admitted_launch`
uses a scripted VM to check one application delivery and the signed receipt
when the readiness observer loses its connection. These test VM lending and
the current admission path, **not** an executor protocol or its retry behavior.

The restored-worker handoff keeps launch signing, current trust checks, and
model credentials with `run`. The host prepares the worker with the digest of
the verified entrypoint, not the application bytes. After admission `run` sends
the bytes, and the worker checks them against that digest before guest start.
Both native backends use this rule. A worker that disconnects after receiving
the app but before acknowledging start yields `Unknown(StartUnconfirmed)`,
not a second boot. This is a correctness boundary, not a latency optimization.

## The base digest covers the signed head

**Approved by the owner and built on 2026-12-24.** Earlier versions of this plan
recommended a launcher that is already running. The trace above pointed to a
smaller change.

### What the 40 ms bought

`boot::verify` hashed the base twice: the kernel and initramfs against the signed
boot manifest, then the whole archive again, because the app and the owner pinned
the digest of the whole archive. This CPU has no SHA-512 instructions and hashes about
1 GB/s, so each pass cost about 14 ms. Reading and copying were most of the rest.

A cold launch needs one of those passes. **A warm launch uses none of these
bytes:** its VM booted before `run` started. Hashing the file again says nothing
about that VM. What ties the VM to the base is the digest the warm host gives,
now and after this change.

### The change: pin the signed head, and read images only to boot them

1. **The base digest covers the signed head only:** the boot manifest and its
   signature. The manifest already names the length and SHA-384 digest of the
   kernel and initramfs, so the digest still fixes every byte of them.
2. **`boot::verify` becomes two steps.** The first checks the head: signature,
   publisher, expiry, revocation, target and digest. The second checks each image
   against the head, once, and is the only way to get a bootable image.
3. **A warm launch does the first step, and the second only if it has to boot.**
   If the lent VM matches the verified base, app kind and run policy, the images
   are not read. If not, `run` reads and checks them and launches cold, or refuses
   under `--require-warm`.
4. **A cold launch reads and hashes the images on a second thread** while the evidence
   key loads, and since then also [while the drive is
   busy](#working-while-the-drive-is-busy). A `run` claims its waiting VM before that, and then does not start it.

| | Before | After |
| --- | --- | --- |
| Signature, publisher, expiry, revocation, rollback, clock, pins | Every launch | Every launch |
| App bytes | Every launch | Every launch |
| Software disks: signed hash tree | Every launch | Every launch |
| Kernel and initramfs, cold | Hashed twice | Hashed once |
| Kernel and initramfs, warm | Hashed twice by `run`, not used | Checked by the warm host before it boots them, and again before each VM waits |

**What gets weaker:** if the boot images in the file are damaged while a VM waits,
or replaced by others of the same total length, a warm `run` no longer notices. It launches from the copy that was verified before
the damage. The warm host finds it when it prepares the next VM, and ends. The
receipt says that the images were not read, so that "verified" does not claim
more than was done.

**What it costs:**

- Every base digest changes. Existing `.tinymachine` files must be rebuilt and
  owner pins renewed. The boot format has a new version, so an old file is refused
  by name and never misread.
- The [launch proof](../../proofs/README.md) was redone for the two steps, with no
  new assumption for `launch_identity`. It still shows that an image handed out has
  the digest in a signed manifest, and that the pinned digest covers that manifest.
  It also shows that images are missing only when the warm host lent a VM for
  exactly the verified head.

### Result

Counted from the start of the process, on 2026-12-24, 100 launches per row, with the
change in place. On the Intel i5-13500 no CI job ran at the start or the end:

| Intel, Firecracker | Median | 95th | Slowest | Over target |
| --- | --- | --- | --- | --- |
| Warm | 49.9 ms | 61.3 ms | 64.8 ms | 49 of 100 |
| Cold, repeat | 126.8 ms | 136.3 ms | 147.2 ms | 0 of 100 |
| Cold, fresh state | 121.6 ms | 135.8 ms | 144.4 ms | 0 of 100 |

The M4 Max was busy with other programs, so its slow launches say little:

| M4 Max, HVF | Median | 95th | Slowest | Over target |
| --- | --- | --- | --- | --- |
| Warm | 28.7 ms | 50.4 ms | 82.9 ms | 6 of 100 |
| Cold, repeat | 81.1 ms | 117.9 ms | 130.3 ms | 0 of 100 |
| Cold, fresh state | 128.4 ms | 186.0 ms | 332.2 ms | 1 of 100 |

**The target is still missed on Linux.** The entropy that the FIPS module gathers in
each process looked like the next step. The cores mattered more.

### Fast and slow cores

The i5-13500 has six fast cores and eight slow ones. Linux put launches on either, and
a paused VM resumes where it was last seen. `run` and the process that holds a waiting
VM now choose the fast cores. A VM may use every core once its app is ready. No check
changes, and a processor with one kind of core runs as before.

Measured on 2026-12-24 in alternating batches of 50. The benchmark now rests the host
for 200 ms before each launch: preparing a VM had left the processor running fast,
which flattered the next launch. Each range covers the medians of the batches:

| Intel, Firecracker | Median | Slowest | Over target |
| --- | --- | --- | --- |
| Warm, before | 53.7 to 56.4 ms | 72.9 ms | 180 of 200 |
| Warm, fast cores | 43.5 to 44.0 ms | 58.2 ms | 6 of 150 |
| Cold, repeat, before | 117.4 to 120.2 ms | 148.6 ms | 0 of 200 |
| Cold, repeat, fast cores | 97.0 to 99.0 ms | 112.4 ms | 0 of 150 |

One batch of the change was lost when a CI job paused the benchmark. Several VMs
competing for the fast cores were not measured. **These times left out the drive:**
`/tmp` on that host is in memory. See the next section.

Two ways to hide the entropy were tried and dropped:

- **Gather it on another thread.** The module's first ML-DSA operation, even a
  verification, runs a self-test that needs the entropy, so there is almost nothing to
  do meanwhile. Gathering takes 12.8 ms on a fast core and 22.7 ms on a slow one,
  where a second thread often ran: warm launches got about 14 ms slower.
- **Keep a started `run` process.** On fast cores and after a rest, it took the median
  from 42 to 40 ms and made the slowest launch slower. That does not pay for a process
  that waits to act for another with the evidence key.

### Waiting for the drive

A launch commits its audit records before it acts on them. The Intel times above never
included that, because the benchmark kept its files in `/tmp`, which is in memory there.
It now uses `/var/tmp` on Linux unless `TMPDIR` names another place.

A warm launch flushes seven times before it reports ready, or nine when the clock's
second has changed since the last launch. The first two only make the attempt's new
folders durable. They now run on a thread while the evidence key loads, and the first
commit waits for them, so a VM still starts only after its admission and the folders
that lead to it are durable. The attempt's name now comes from the system's generator,
because the FIPS module's takes longer to start than the flushes take.

Measured on 2026-12-25, leaving out batches that a CI job paused. Each range covers the
medians of the batches:

| Warm, files on a drive | Before | Now |
| --- | --- | --- |
| Intel i5-13500, NVMe | 57.6 to 58.7 ms | 50.3 to 51.6 ms |
| AMD Ryzen 5 3600, hard disk | 101.0 to 103.4 ms | 91.3 to 92.5 ms |

On the hard disk a few cold launches still reach 300 ms.

Starting the update of the held time early as well made no difference that could be
measured, so it was left out. (Loading the key hid it then. Without the FIPS module it
does: see [The Raspberry Pi 4](#the-raspberry-pi-4).) With no drive to wait for, the AMD host still takes 67 to
69 ms: most steps take longer on it, above all the entropy and waking the VM.

**Doing other work while the key loads** was tried once more on 2026-12-25 and dropped.
In a new process, loading the key and signing takes 14.1 ms on the Intel host and
28.2 ms on the AMD one. Two signature checks after that take 0.2 and 0.4 ms, so there is
nothing to gain from overlapping them. Reading and hashing the machine meanwhile, as
cold launches do, left warm launches as they were.

### A rested host, and arm64

Measured on 2026-12-25 with no CI job running. The benchmark rests the host for 200 ms
before each launch. On the M1 Max that decides the result. Medians of three batches of
30, taken in turn:

| M1 Max | No rest | After 200 ms |
| --- | --- | --- |
| Warm | 28 to 30 ms | 67 to 71 ms |
| Cold, repeat | 52 to 65 ms | 103 to 121 ms |
| Cold, fresh state | 141 to 142 ms | 184 to 191 ms |

The 35 ms given for it below had no rest, so this is not a regression. After a rest both
the time before `main` and the launch itself get slower:
[slow cores](#leftover-folders-and-a-rested-m1-max). In 100 launches per row after a
rest, all 100 warm ones missed (slowest 80 ms), as did 3 of 100 with fresh state
(slowest 406 ms).

Two Raspberry Pis, Firecracker 1.19, 30 launches per row in each batch, two batches on
the SD card and one in memory:

| Median | SD card | In memory | Slowest, SD card |
| --- | --- | --- | --- |
| Pi 5, warm | 137 and 147 ms | 108 ms | 3.7 s |
| Pi 5, cold, repeat | 209 and 228 ms | 199 ms | 254 ms |
| Pi 5, cold, fresh state | 240 and 272 ms | 201 ms | 330 ms |
| Pi 4, warm | 273 and 274 ms | 237 ms | 3.8 s |
| Pi 4, cold, repeat | 431 and 428 ms | 390 ms | 844 ms |
| Pi 4, cold, fresh state | 474 and 474 ms | 395 ms | 6.2 s |

Every launch succeeded. The Pi 5 had just finished a CI job and was slowing itself down
at 85 °C, so a cool one should do better. It went over its 300 ms cold limit in 2 of 120
launches on the card. The Pi 4 went over its 500 ms limit there too. Launches that took
seconds happened only on the cards; they were not traced.

### One file for the audit records

Every run now sends its input through the mailbox, which has audit records of its own.
A warm launch waited for the drive 16 to 18 times before the program's first output,
because each commit flushed a new file and then its folder.

An attempt's records now go at the end of one file, `audit/journal.audit`, with one
flush for each commit. Each commit carries its length and digest, so one that a power
cut stopped is never read as a record, and that attempt is never replayed. The records
are the same, and each is still on the drive before anything acts on it. The benchmark
now shows the time to a ready VM, which has the target, and to the first output.

Measured on 2026-12-25 with both versions taken in turn, 20 launches per row in each
batch. Ranges cover the medians of the batches that no CI job interrupted: four each on
Intel, four and three on AMD, three and two on the M1 Max:

| Median | Until | Before | Now |
| --- | --- | --- | --- |
| Intel, NVMe, warm | ready | 63 to 68 ms | 59 to 62 ms |
| | first output | 77 to 79 ms | 67 to 72 ms |
| Intel, NVMe, cold, repeat | ready | 110 to 114 ms | 105 to 112 ms |
| | first output | 125 to 128 ms | 114 to 124 ms |
| AMD, hard disk, warm | ready | 97 to 105 ms | 86 to 88 ms |
| | first output | 152 to 163 ms | 132 to 149 ms |
| AMD, hard disk, cold, repeat | ready | 194 to 200 ms | 173 to 174 ms |
| | first output | 253 to 257 ms | 218 to 219 ms |
| M1 Max, warm | ready | 79 to 81 ms | 76 to 77 ms |
| | first output | 168 to 186 ms | 164 to 175 ms |
| M1 Max, cold, repeat | ready | 113 to 121 ms | 110 to 117 ms |
| | first output | 203 to 217 ms | 190 to 203 ms |

The first outputs on the M1 Max are too high: see the next section, which also traces
why "ready" had been 50 to 52 ms on the Intel host before every run went through the
mailbox.

### Waiting between ready and the first output

A trace of warm launches put both delays on the host, not in the guest, which runs the
program in about 1 ms.

- **On a Mac, each message waited for the Secure Enclave,** which certifies a key for the
  message's own audit attempt: about 20 ms on an M4 Max and 30 to 43 ms on an M1 Max. A
  launch now starts that once its own attempt is open, while its VM starts. Only the
  first message of a run gains. If the key is not usable, the message makes its own.
- **The guest ran for one slice, 5 ms on a Mac, before the socket opened.** That slice
  hands over the readiness credit and finds a guest that has gone. It now runs while the
  first message is recorded. A guest that has gone still ends the run, and a message
  recorded meanwhile closes as failed and is never sent. A detached run may now print
  its ID before that check ends.
- **On Linux, `run` made its credentials on one thread and launched on a new one.** The
  first thread had just gathered the FIPS module's entropy, so its processor ran fast;
  the launch then started on one that did not. The launch now stays on the first thread
  and the caller's side of the mailbox gets the new one.

Measured on 2026-12-25 with both versions taken in turn, three batches each of 15
launches per row on Linux and 12 on the M1 Max. Ranges cover the medians:

| Median | Until | Before | Now |
| --- | --- | --- | --- |
| Intel, NVMe, warm | ready | 62 to 70 ms | 48 to 51 ms |
| | first output | 75 to 84 ms | 55 to 58 ms |
| Intel, NVMe, cold, repeat | ready | 107 to 109 ms | 102 to 105 ms |
| AMD, hard disk, warm | ready | 84 to 88 ms | 81 to 84 ms |
| | first output | 129 to 160 ms | 136 to 137 ms |
| AMD, hard disk, cold, repeat | ready | 168 to 173 ms | 170 to 178 ms |
| M1 Max, warm | ready | 77 to 79 ms | 75 to 78 ms |
| | first output | 131 to 141 ms | 108 to 117 ms |
| M1 Max, cold, repeat | ready | 112 to 119 ms | 115 to 129 ms |
| | first output | 154 to 175 ms | 135 to 153 ms |

On the Intel host the median is now at the target, so about half of the warm launches
still miss it.

Earlier first outputs on the M1 Max were taken over a remote login that macOS runs at
background priority, where a 5 ms wait took 36 ms. These were taken at the priority of a
program that a user starts. Its times until ready are about the same either way.

### Leftover folders, and a rested M1 Max

A trace of warm launches on the M1 Max on 2026-12-26, 200 ms after the last one, 24
launches. The steps are the same without the rest, but take 33 ms in all:

| Step, median | After 200 ms | No rest |
| --- | --- | --- |
| Start the program, up to `main` | 25 ms | 4 ms |
| Look at leftover socket folders | 17 ms | 6 ms |
| Commit admission, then readiness | 13 ms | 13 ms |
| Restore the VM and wait for its guest | 9 ms | 4 ms |

- **The rest puts a launch on slow cores.** It executes as many instructions either way.
  Without a rest it stays on performance cores at 3.2 GHz. After one it starts on
  efficiency cores at 1.3 GHz, and reaches a performance core about 26 ms in, which then
  runs at 1.1 to 1.9 GHz. Asking for a higher priority changed nothing, so what helps is
  a launch with less to do.
- **Every launch looked at the folders that killed launches left in `/tmp`, and could not
  remove them,** because each still held a dead socket. They piled up: 116 on that host,
  257 on an M4 Max. Now a run looks after it has finished, not before it starts, and
  removes a dead owner's socket too. A folder goes only if no owner holds its lock and
  nothing else is in it.
- **About half of the time before `main` is Apple's frameworks.** A program that does
  nothing takes 10 ms to run there, and 21 to 22 ms if it links the ones that `run` does.

Medians on the M1 Max, two batches of 12 launches per row for each version. The first run
to finish with the change left 1 of the 117 folders there:

| Until ready | Before | Now |
| --- | --- | --- |
| Warm | 76 and 77 ms | 63 and 65 ms |
| Cold, repeat | 114 and 122 ms | 100 and 103 ms |
| Cold, fresh state | 202 and 202 ms | 191 and 194 ms |

Every warm launch there still misses 50 ms; the slowest took 71 ms. An M4 Max with 257
folders took 34 ms with the look before a launch and 23 without it (8 launches each).

### Restoring on a Mac before the launch asks

Nearly all of the restore on HVF was one call, `hv_gic_set_state`: 6.8 of 8 ms on the
M1 Max after a rest, and 2 ms on an M4 Max. Apple saves the interrupt controller as a
property list of 126 KB, and parses it again for every VM.

The waiting worker now creates its VM as soon as the snapshot matches its digest, and
loads the memory, processor and interrupt controller then, as Firecracker already did.
It also makes its own copy of the pages that hold data, about 10 MB for the small guest,
which the guest would otherwise wait for at its first write to each. No guest code runs.
The timer, the devices, the random seed, the time and the app still follow the admission.

Medians on the M1 Max on 2026-12-26, four batches of 12 launches per row for each
version, taken in balanced order:

| Warm, until | Before | Now |
| --- | --- | --- |
| ready | 63 to 65 ms | 54 to 59 ms |
| first output | 89 to 102 ms | 90 to 98 ms |

The slowest launch took 79 ms before and 65 ms now. Preparing the next VM takes about
20 ms longer, outside any launch. The first output does not gain measurably.

### The FIPS module on Linux

Linux builds used the FIPS module, which tests itself and gathers its own entropy in
every process, so every launch paid for it again. The normal build now uses the plain
library and the operating system's randomness, as on a Mac. The module is an option:
see [the FIPS build](../../docs/operators.md#the-fips-build).

Medians until ready on 2026-12-26 and 27, two batches per row for each build on each
host's own drive. The AMD and Intel rows are this change; the Pi rows are a trial of it:

| Warm launch | FIPS module | Plain library |
| --- | --- | --- |
| Intel, NVMe drive | 48 to 50 ms | 47 to 48 ms |
| AMD, hard disk | 86 to 87 ms | 52 to 54 ms |
| Raspberry Pi 5, SD card | 149 to 150 ms | 56 to 59 ms |
| Raspberry Pi 4, SD card | 261 to 262 ms | 89 to 90 ms |

Single launches still go over: up to 57 ms on Intel, 86 on AMD, 68 on the Pi 5 and 141
on the Pi 4. With the files in memory the plain build takes 35 ms on Intel, 28 on AMD, 35
on the Pi 5 and 60 on the Pi 4, so the rest is mostly waiting for the drive. The Pi 5
was slowing itself down from heat.

### The Raspberry Pi 4

A trace of its 90 ms found two waits that every host pays for:

- **The held time.** Each launch rewrote `accepted-trust.toml` with the current second
  and waited for the drive, 15 ms on the SD card, before it read the app. It is now
  written while the launch verifies. The launch still waits for it before it admits or
  refuses anything, and a failed write still refuses the launch. Reading the record to
  find that no trust is new no longer takes its lock: the file is only replaced whole.
- **The check of the VMM's threads** before the app is sent, 7 ms. The threads'
  descriptors are now read at the same time, which takes 4 ms.

The third cost was the test app. Built on the Pi it links glibc and is 598 KB; the one
the Macs use links musl and is 67 KB. Verifying the larger one takes 10 ms longer, and
sending it to the guest and checking it there about 12 ms.

Medians until ready on 2026-12-26, from traced builds with files on the SD card, 10 to 20
launches per row:

| Raspberry Pi 4, warm | Before | Now | Slowest now |
| --- | --- | --- | --- |
| 67 KB app | 66 ms | 56 ms | 60 ms |
| 598 KB app | 90 to 91 ms | 73 ms | 76 ms |

With its files in memory and the small app it takes 33 ms. The two commits that a launch
must wait for, its admission and its readiness, take about 6 and 8 ms of the rest.

### Larger apps

An app's size was paid for twice: on the host, which unpacked and hashed it, and in the
guest, which received and hashed it 4 KB at a time. On the Pi 4 the 600 KB app cost about
10 ms more than the small one on the host and 12 ms more in the guest. Three changes:

- **Apps are stored uncompressed in a package.** Unpacking took 5.8 ms of the Pi 4's 12.
  The signed manifest then gives one digest for the stored and the unpacked bytes, so
  hashing them once is enough. Packages grow, here from 272 to 600 KB. Compressed ones
  sealed earlier still verify and run.
- **The guest receives straight into the app's memory file** and hashes what has arrived
  from there. The file is still sealed, and its digest checked, before the app runs.
- **The guest kernel has SHA-384 code for its CPU.** It had only the generic C, built for
  size. This adds 2 KB to the arm64 kernel and 6 KB to the x86_64 one.

On the Intel host this first made launches slower, from 37 to 43 ms. With less to do, the
launch more often stopped to wait for another thread, and then continued on a fast core
that had been idle. That host's cores idle at 800 MHz and run at up to 4,800, so each step
took about four times as long until the core sped up. A launch, and the process that
holds a waiting VM, now each stay on the one fast core they start on. As before, the VM
gets every core once its app is ready, and only a processor with two kinds of core is
affected. The Pis got slower on fewer cores, and the AMD host showed no clear difference.

Medians until ready on 2026-12-27, two batches of 12 per row, app of 600 KB (722 KB on
x86_64), files on each host's drive unless noted:

| Warm | Before | Now |
| --- | --- | --- |
| Intel, NVMe drive | 38 to 43 ms | 32 to 36 ms |
| AMD, hard disk | 45 to 53 ms | 49 to 51 ms |
| AMD, in memory, one batch | 25 ms | 22 ms |
| Raspberry Pi 5, SD card | 41 to 43 ms | 41 to 43 ms |
| Raspberry Pi 4, SD card | 70 to 71 ms | 66 to 67 ms |

- **The Pis gain less than the work saved,** 7 ms on the Pi 4's host side alone, because
  the launch then waits for the SD card to save the held time. Drives are what is left.
- **With other programs busy,** staying on one core costs the Intel host about 4 ms when
  they use 6 of its 20 CPUs (26 to 30 ms), and nothing measurable when they use all 20.
- **On both Pis a few launches take seconds,** before and after this change. Traces show
  them waiting for the SD card to confirm a write. Found since: see
  [Storing no zeros](#storing-no-zeros).
- **Hashing the archive on a second thread** saved the Pi 4 no time that could be seen, so
  it was left out.

### The first launch on a new install

Every message is signed, so the first launch makes a sender key, stores it and records
its creation. It did all of that before anything else began, though only the input needs
the key. The thread that waits for the VM now does it while the VM boots:

- **The key is still recorded before it signs anything,** and the VM accepts no sender
  until the key exists.
- **A key that cannot be made** ends the run. The VM may already have started; it is
  stopped, gets no input and leaves a receipt.
- **A key that already exists** is loaded before the launch, as before, so a broken one is
  still refused before anything starts.

Medians until ready on 2026-12-27, old and new alternated, 12 to 20 launches a batch, at
least two batches each, files on each host's drive:

| Cold, no saved state | Before | Now |
| --- | --- | --- |
| Intel, NVMe drive | 113 ms | 100 ms |
| M4 Max | 170 to 182 ms | 150 to 177 ms |
| M1 Max | 244 to 252 ms | 226 to 235 ms |
| Raspberry Pi 5, SD card | 192 to 195 ms | 187 to 189 ms |
| Raspberry Pi 4, SD card | 319 to 320 ms | 297 to 306 ms |
| AMD, hard disk | 236 to 260 ms | 243 to 266 ms |

First output improves by about as much where ready does. Later launches, cold and warm, are unchanged.

- **What is left is the drive.** Earlier, the key added about 13 ms on Intel, 32 on AMD,
  45 on the Pi 4 and 40 to 60 on the Pi 5. Intel has all of it back. On the others the
  key's writes and the launch's own seem to wait for the same slow drive.
- **Fewer syncs did not help.** Leaving out three of the key's eight gave no clear gain on
  AMD or either Pi, so they stay.

### Overwriting the held time

What a durable write costs depends on its kind. Medians on 2026-12-27, one write after a
200 ms rest:

| Write | Pi 4 | Pi 5 | AMD, hard disk | Intel, NVMe |
| --- | --- | --- | --- | --- |
| Replace a small file and sync its folder | 10.4 ms | 9.9 ms | 5.6 ms | 6.4 ms |
| Append to a file | 5.5 ms | 5.2 ms | 2.5 ms | 4.6 ms |
| Overwrite bytes a file already has | 1.2 ms | 1.0 ms | 0.7 ms | 4.5 ms |

Each launch replaced the whole `accepted-trust.toml` to move the held time on. It now
writes the ten digits over the old ones and syncs the file. They are inside the file's first
sector and nothing else changes, so a power cut leaves the old time or the new one. The
launch still waits for that sync before it admits or refuses anything. A time is read
under the record's lock, so another launch never sees one half written. Everything else in
the record is still replaced whole, as is a record with no time of the same length.

Warm medians until ready, old and new alternated, 12 to 20 launches a batch, two or three
batches each:

| Warm | Before | Now |
| --- | --- | --- |
| AMD, hard disk | 52 to 55 ms | 45 to 46 ms |
| Raspberry Pi 4, SD card | 68 to 69 ms | 64 to 67 ms |
| Raspberry Pi 5, SD card, hot and slowed | 54 to 63 ms | 44 to 45 ms |
| Intel, NVMe drive | 33 to 35 ms | 31 to 39 ms |

What is left on the Pi 4 is mostly the two audit commits before ready, which append to the
log: about 7 and 9 ms.

### Reserving space in the audit log

Those commits now overwrite as well. `audit/journal.audit` starts as 64 KiB of zeros,
which are synced on the thread that already syncs the folders. Each commit writes its
frame over the zeros and syncs. A log that needs more grows as before, and closing the
attempt cuts off the zeros left over, so a closed log is the size it was.

- **The end of the log** is where only zeros follow. A commit that a power cut stopped
  before any of it reached the drive leaves zeros too. It was never reported and nothing
  acted on it, so it reads as a commit that never began. Any other partial frame still
  makes the attempt incomplete, which is never replayed or closed.
- **A second writer** is still refused: each commit first checks that the log reaches its
  last frame and has only zeros after it. It compared the file's length before.
- **Earlier versions** read a closed log as before. They call an open one incomplete.
- **One case fails closed:** if the four length bytes of a frame lie across two blocks and
  a power cut keeps only the later block, the log is reported as damaged, not incomplete.

Medians on 2026-12-28, before and after alternated, two batches each of 12 to 20 launches:

| Warm | Ready, before | Ready, now | First output, before | First output, now |
| --- | --- | --- | --- | --- |
| Raspberry Pi 4, SD card | 65 to 66 ms | 55 to 56 ms | 102 to 103 ms | 87 to 91 ms |
| Raspberry Pi 5, SD card, hot and slowed | 39 to 45 ms | 33 to 34 ms | 68 to 76 ms | 56 to 58 ms |
| AMD, hard disk | 42 to 46 ms | 39 to 43 ms | 89 to 93 ms | 94 to 98 ms |
| Intel, NVMe drive | 36 to 41 ms | 31 to 32 ms | 45 to 49 ms | 37 to 38 ms |
| M1 Max | 54 to 55 ms | 54 to 55 ms | 107 to 111 ms | 113 to 120 ms |
| M4 Max | 29 ms | 29 ms | 72 to 73 ms | 64 to 77 ms |

First outputs on the AMD host and the Macs vary more than they differ. The median is now
under 60 ms on every host, and over the 50 ms target on the Pi 4 and the M1 Max. Single
launches on the Pi 4's card still took up to 576 ms, before and after.

### Working while the drive is busy

A first cold launch on the Raspberry Pi 4 took 300 to 305 ms (median), just over the
300 ms target. Traced on 2026-12-28, 12 launches, on its SD card:

| Step, before | Fresh state | Repeat |
| --- | --- | --- |
| Start, open the attempt and the operation log | 11 ms | 8 ms |
| Check the app and boot trust, and record what was accepted | 91 ms | 11 ms |
| Read and hash the boot images | 31 ms | 31 ms |
| Read and hash Firecracker for its pin | 21 ms | 21 ms |
| Probe the sandbox with a trusted no-op | 20 ms | 20 ms |
| Commit the admission | 6 ms | 5 ms |
| Stage the files and start the VM | 27 ms | 27 ms |
| Boot the guest until it answers | 84 ms | 84 ms |
| Check the VMM, send the app, commit READY | 14 ms | 14 ms |

Recording the accepted trust is nearly all waiting for the card, with the processor idle.
Hashing the images, hashing Firecracker and probing the sandbox now run meanwhile: the
first on one thread, the other two in turn on another. The launch asks for each result
where it did that work before.

- **The checks and their order stay.** The images still count only against a verified head,
  a wrong pin or a failed probe is the same recorded refusal, and nothing is staged or
  started before admission is durable.
- **The probe now runs earlier,** also for a launch that is then refused for its trust. It
  runs only the host's own no-op, and never before the pin matched. The launch waits for it
  to end, so it leaves no files.
- **A warm launch starts none of it,** nor does one with `--require-warm`.
- `run --detach` and the hosts that keep a VM warm do not probe ahead.

Median until ready on 2026-12-28, before and after alternated, 12 to 30 launches in each
of two to seven batches:

| Cold | Fresh state, before | Fresh state, now | Repeat, before | Repeat, now |
| --- | --- | --- | --- | --- |
| Raspberry Pi 4, SD card | 300 to 305 ms | 238 to 242 ms | 220 to 225 ms | 177 to 178 ms |
| Raspberry Pi 5, SD card, hot and slowed | 167 to 177 ms | 134 to 137 ms | 110 to 119 ms | 84 to 87 ms |
| AMD, hard disk | 252 to 272 ms | 202 to 221 ms | 119 to 123 ms | 95 to 101 ms |
| Intel, NVMe drive | 101 to 104 ms | 62 to 64 ms | 73 to 75 ms | 62 to 63 ms |
| M1 Max | 235 ms | 213 to 243 ms | 100 to 106 ms | 103 to 104 ms |
| M4 Max | 165 to 170 ms | 155 to 163 ms | 79 to 90 ms | 75 to 76 ms |

The Macs only gained the later wait for the images, and their differences are within what
batches vary. Warm launches did not change on any host. Single launches with fresh state
still went over 300 ms: 1 of 24 on the Pi 4 (19 of 24 before), 2 of 60 on the AMD host,
and a few on each Mac, before and after.
### Storing no zeros

One warm launch in each batch on the Raspberry Pi 4 took about 3 s. Traced on 2026-12-28,
it always came about 30 s after the machine was made warm. That is when Linux starts to
store what has waited in memory for 30 s, and by then about 250 MB waited: the saved VM's
128 MiB of memory, and another copy for the VM that waits. The launch's own small syncs
queued behind it. With those files in memory instead, that launch took 0.6 to 1.4 s, and
the rest came from files that the test itself had just copied.

Only 12 MiB of the 131,077 KiB saved is in 16 KiB blocks that hold anything but zeros. Both
files now leave the other blocks out, and the saved one is synced before the machine counts
as warm. What a guest reads, and the digest checked before each restore, are the same.

Warm launches until ready, in batches of 40 with the namespaces sandbox. Each range covers
the batches; the drives are an SD card in each Pi, NVMe (Intel) and a hard disk (AMD):

| Host | Batches, before and after | Median before | Median after | Slowest before | Slowest after |
| --- | --- | --- | --- | --- | --- |
| Pi 4 | 2, 4 | 55.5 ms | 55.6–57.0 ms | 3.0–3.5 s | 118–126 ms |
| Pi 5 | 2, 4 | 31.7–34.0 ms | 27.3–29.8 ms | 1.8–2.0 s | 48–235 ms |
| Intel | 3, 3 | 32.4–35.4 ms | 32.3–35.2 ms | 46–48 ms | 48–59 ms |
| AMD | 15, 15 | 39.7–47.8 ms | 43.8–50.7 ms | 53–163 ms | 62–213 ms |

Restoring the next VM went from about 1.0 s to 0.9 s on the Pi 4.

- **The AMD host pays about 3 ms** for this. Its medians average 44.6 ms before and 47.6 ms
  after, and 253 of 600 launches took over 50 ms, against 160 of 600. The cause is not
  known. Leaving zeros out of only one of the two files cost about the same, and setting
  the file's length last did not help.
- **Reading the file back** first, so that the guest finds its zeros in memory, did not
  help the AMD host. It made restoring the next VM 0.2 s slower on the Pi 4, so it was
  left out.
- **The Macs** are not affected by this change.

### Reserving the audit log before a launch asks

Warm launches on the AMD host's hard disk were often over 50 ms. A kernel trace on
2026-12-28 showed nearly all of the disk time in one flush of the drive's cache: 15–20 ms
as a rule, and 70–170 ms in slow launches. Each launch created the folders and the file
for its own audit log, and storing those needs a journal commit. Later writes into the
same file took about 0.6 ms.

The warm host now names the next launch's attempt and stores its empty audit log while it
prepares the VM. The launch opens that log and refuses it if it holds anything but zeros.
On Linux the held time is now synced without its file times, because a changed file time
needs a journal commit too. On its own, that second change gained nothing.

Warm launches until ready, with the namespaces sandbox. Each range covers the batches, of
40 launches on Linux, 20 on the M4 Max and 15 on the M1 Max:

| Host | Batches, each way | Median before | Median after | Slowest before | Slowest after |
| --- | --- | --- | --- | --- | --- |
| AMD | 4 | 44.4–50.9 ms | 23.1–24.9 ms | 132–296 ms | 32–164 ms |
| Intel | 3 | 32.8–35.1 ms | 26.7–33.6 ms | 47–69 ms | 47–48 ms |
| Pi 4 | 2 | 55.7 ms | 54.6–54.9 ms | 93–115 ms | 88–113 ms |
| Pi 5 | 2 | 27.4–30.7 ms | 25.9–28.5 ms | 53–100 ms | 37–67 ms |

- **On the AMD host** 7 of 160 launches took over 50 ms, against 68 of 160. The first
  output came after 81–86 ms, against 101–109 ms. The slow launches that remain come from
  Linux storing the whole disk's metadata now and then, which a launch cannot avoid.
- **On the Macs** the medians average 24.0 ms against 24.2 ms (M4 Max, 8 batches each way)
  and 52.5 ms against 54.3 ms (M1 Max, 6 each way). Their first output varies too much
  between batches to show a difference: 66 ms against 62 ms, and 116 ms against 114 ms.
- **Cold launches** do not use a reserved log, and their times did not change.
- **A warm host that ends leaves no empty log.** Before it reserves one it names the
  attempt to its cleanup process, and it withdraws the name before it lends the attempt. A
  log is removed only if its attempt was never lent and it holds nothing. One can still
  stay behind if a launch fails between asking for the VM and using the log.
- **A launch now asks for the VM** with one byte. Until then, a second `machine warm` that
  only looked whether the machine was already warm used up the waiting VM.
- **The held time's rename.** On Linux a launch also syncs the folder that holds the
  record, in case another launch was killed after it replaced the record.

### Reserving the first message's files too

After the VM was ready, the AMD host's hard disk took about 50 ms more to get a message to
the program. The message has an attempt of its own, and storing its new input file and
audit log took nearly all of that.

The warm host now makes both ahead, with the launch's log, and lends the two attempts
together. The launch writes the message over the reserved input and cuts off what is left,
so a stored message reads as it did before. It refuses an input or a log that holds
anything. The message is still stored, and its acceptance recorded, before the program
gets it.

Warm launches with the namespaces sandbox, 160 each way in batches of 40 (Pi 4: 240;
Macs: 150, in batches of 25, without that sandbox):

| Host | First output before | First output after | Ready before | Ready after |
| --- | --- | --- | --- | --- |
| AMD, hard disk | 78 ms | 56 ms | 24 ms | 24 ms |
| Intel, NVMe | 38 ms | 38 ms | 29 ms | 28 ms |
| Pi 4 | 90 ms | 86 ms | 55.5 ms | 55.5 ms |
| M4 Max | 72 ms | 72 ms | 27 ms | 30 ms |
| M1 Max | 113 ms | 113 ms | 51 ms | 52 ms |

- **Macs gain nothing.** On the M4 Max one slow batch of six held most of the 7 launches that
  took over 50 ms to be ready, against none before; its cause is unknown. The M1 Max's
  batches all agreed within 2 ms.
- **Preparing a machine** takes about 20 to 35 ms longer on the AMD host and the Macs.
- **Three warm machines at once** on the hard disk, 240 launches each way: the first output
  came after 109 ms instead of 132 ms, but the VM was ready after 60 ms instead of 52 ms,
  and 168 launches took over 50 ms to be ready instead of 126. On NVMe nothing changed.
- **Unused files are removed** by a launch that ends without a message, and by the warm
  host's cleanup process if no launch was lent them. A launch that is killed can leave them.
- **Later messages** of the same run still make their own files.

### What was expected

Subtracting the base step from each of the 25 traced launches:

| Intel, one CI job running | Median | 95th | Slowest |
| --- | --- | --- | --- |
| Warm, now | 75.0 ms | 80.0 ms | 80.8 ms |
| Warm, without the base step | 34.5 ms | 38.4 ms | 40.3 ms |

This is arithmetic on a trace, not a run of the change. Checking the head puts
back a signature check, which for the app is part of its 3.8 ms. Cold launches
should lose one pass, about 14 ms here.

**These times leave something out.** `ready_us` starts in `main`. On Linux the
FIPS module tests itself before `main`, and starting the command takes about 10 ms
in all. Counted from the start of the process, that came to about 44 ms (median) and
50 ms (slowest). The benchmark now counts from there, so that the target means what
a user waits for.

### Steps

1. Count launch time from the start of the process. **Done.**
2. Split `boot::verify`, change the digest and version, and redo the proof. **Done,**
   with no new assumption for `launch_identity`.
3. Skip the images for a matching lent VM, and record it. **Done,** with tests that a
   mismatch reads and checks the images, that damaged images are refused on a cold
   launch, and that a revoked, wrongly pinned or altered head is refused on a warm one.
4. Measure on every backend, then go on to the entropy. **Measured** on x86_64
   Firecracker and an M4 Max, then on an
   [M1 Max and arm64 Firecracker](#a-rested-host-and-arm64). The entropy stays.

### Alternatives

- **A launcher that is already running.** The warm host keeps a started `run`
  process, which has its entropy and a verified base, and hands it one request. It
  would do every check itself. It could save the entropy as well, about 17 ms
  (median) plus the 10 ms to start the command that calls it, which it cannot
  avoid. But another process then admits the launch, and the request, input,
  output, signals and exit code all have to pass through it. Measured since, and
  not worth it: see [Fast and slow cores](#fast-and-slow-cores).
- **Take the host's word for the base** and keep the format. `run` then cannot tie
  the signed manifest to the digest that the app pins.
- **Accept a higher target on Linux** until `tinymachinesd` exists.
