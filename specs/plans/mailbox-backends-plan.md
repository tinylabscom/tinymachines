# Mailbox on every backend: what is left after the Linux port

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task: a fresh agent per task, reviewed before the next. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** the mailbox is part of every backend, proven by the same scenarios on each, and is the only guest mode.

**Architecture:** [PR #60](https://github.com/tinylabscom/tinymachines/pull/60) (`linux-mailboxes`) ports the guest, transport, broker and commands to Firecracker. This plan builds on it and does not redo it: the transport moves into `tm_vmm::RunningVm`, the command scenarios run on Linux KVM, and cold mode goes.

**Tech Stack:** the workspace language, the C guest init in `tools/boot-bundle`, Firecracker, bubblewrap. No new dependencies beyond those in #60.

**Spec:** [mailbox-messages.md](mailbox-messages.md), "Every backend". This is step 0 of its order of work.

## Current status

The first readiness change, `8d9f60d`, was based on `main` at `c0f05e1`.
The branch now includes `main` at `41b1f91` as merge `eccd179`, including
#91, #95, #96, #97 and #99;
the native observations below still name their actual tested revision.
The task checklist is the implementation sequence, not a completion record:

For publication, the measurement-only branch also integrates `main` at
`9859afe`, including the real warm-launch support from #100. Its BDD
background-command helpers retain the readiness timestamps without dropping
the existing warm scenarios. Historical measurements below keep their actual
source revisions; they are not new qualification of warm acquisition.

- Task 1's required mailbox methods on `RunningVm` landed in #69.
- Task 2's killed-broker regression witness landed in #80. The guardian
  cleanup landed in #99; retain its stop-path coverage when removing the
  cold-only protocol.
- Task 3's shared command scenarios and required `Linux KVM scenarios` job
  landed. At `529d688`, that job ran 35 scenarios and named five skips; its
  three whole-command launch samples were 175, 177 and 159 ms. Those are
  historical results, not qualification of a later harness or guest change.
- Task 4 now has direct native witnesses at `a39f931` (including `b68e0a9`) on
  both Pis, using bubblewrap and effective CPU mitigations. The Pi 5 passed
  300 ms. The Pi 4 passed readiness at 500 ms but missed its separate whole-run
  gate at 503.6 ms. The whole-run rule passed later, at `b62722a` (below).
  No built-in-provider qualification is claimed.

The shared mailbox scenarios now measure command-start to the admitted mailbox
socket becoming visible. This is a conservative outer bound on committed guest
readiness, including socket setup and polling; it is not a client-connect
acknowledgement or a replacement for the separate whole-command, reply and
confirmed-stop checks. Enforce the configured bound without rounding a failing
duration down. `TM_BDD_LAUNCH_BUDGET_MS` defaults to `300`; select `500`
explicitly only for the owner-approved Pi 4 profile. Pi 5, HVF and x86_64 retain
`300`. Do not infer a budget from the CPU or host name. The same selection owns
both readiness and whole-run checks; this is test qualification, not a new
production limit or timeout. Fixture-free harness tests check the strict
boundaries, budget selection, spawn-time origin and missing owner/socket; they
do not qualify a native backend.

**Mac measurement evidence at `8d9f60d`.** On an Apple M4 Max, macOS 27.3, `just check`
passed, then release-build `just bdd` ran all 40 scenarios with no skips using
read-only shared fixtures whose mailbox source and artifact hashes matched.
The two shared mailbox scenarios measured socket visibility at 102.759 and
104.083 ms. Both retained submission/refusal checks and required the owner's
`confirmed_stop`. The separate three whole-command samples were 174.573,
138.128 and 146.949 ms; every sample was below 300 ms. These are two readiness
observations, not a percentile study, ordinary-filter parity, or a paired
cold-ABI/mailbox-ABI benchmark.

**Mac budget change at `a39f931`.** With `b68e0a9` merged and the explicit
budget selector, `just check` passed again, then
`TM_BDD_LAUNCH_BUDGET_MS=300 just bdd` passed using the same read-only,
source-matched Mac fixtures: 40 scenarios ran, none skipped, and all eight
harness regressions passed. Readiness was 110.355 and 118.186 ms; the separate
whole-run samples were 170.730, 150.140 and 156.346 ms. All five native samples
were enforced below 300 ms.

**Arm64 observations at `8d9f60d`.** The delegated native witness ran the
release test executables directly, not `just bdd`, with guest images built
from that candidate on both boards. Both passed four native Firecracker tests and
the untimed shared BDD run: 35 scenarios ran, with four Apple Silicon builder
scenarios and one macOS scenario skipped by name. Those skips are not passes,
and the Linux harness seals applications without exercising `build`.

| Host and effective mitigation | Host pages | Mailbox socket visibility | Whole run through confirmed stop | Matched `< 300 ms` check |
| --- | ---: | --- | --- | --- |
| Pi 5, Debian 13.8, Linux 6.18.65, force-disabled via `prctl` | 16 KiB | 191.370, 201.440 ms | 211.590, 204.632, 214.528 ms | Passed |
| Pi 4, Linux 6.18.50, one-time TF-A 2.16 tryboot, not affected | 4 KiB | 424.2, 444.9 ms | 484.1 ms before the timing step failed | Failed |

Task 4 originally asked for arm64 observations without a fixed budget. The
witness also deliberately enabled `TM_BDD_TIMING=1` for the 300 ms check
above: the Pi 4 failed both mailbox scenarios at readiness and the whole-run
timing scenario. The owner subsequently set Pi 4 to `< 500 ms` and retained
Pi 5 at `< 300 ms`, with no other relaxation. The old Pi 4 observations fit
500 ms, but they are not a newly enforced 500 ms pass. The subsequent enforced
rerun at `a39f931` used `TM_BDD_TIMING=1`, with
`TM_BDD_LAUNCH_BUDGET_MS=500` on Pi 4 and `300` on Pi 5.

The CLI witness passed ten applicable tests on each board with `umask 022`.
On the Pi 5's default `umask 002`, two failed: the signed mailbox lifecycle
reported a group-writable installed profile, and the killed-broker test timed
out waiting for a sandbox. This candidate predates the umask and empty-socket
directory fixes in #91 and #95; do not substitute the `022` rerun for a pass
under the default environment or claim a current-main qualification. Four
built-in-provider tests and the bubblewrap busy-stop and running-broker-death
tests were filtered out, not run. The Pi 5 has no Landlock. The Pi 4's passing
killed-broker test separately printed a leftover bubblewrap helper with no KVM
descriptor; that is not evidence that every process was cleaned up.

Raw logs and exact commands remain under `/var/tmp/tm-arm5-8d9f60d` on each
board (`logs/`, `witness.sh`, and the Pi 5's `rerun.sh`). These observations are
not ordinary-filter parity or a paired cold-ABI/mailbox-ABI benchmark.

**Enforced arm64 rerun at `a39f931`.** The native-witness owner ran each board
once, without retries, using direct release executables, bubblewrap,
`umask 0002` and `TM_BDD_TIMING=1`. Pi 4 explicitly selected `500`; Pi 5
selected `300`. Both passed all four native Firecracker tests and all twelve
applicable CLI tests, now including busy-stop and running-broker-death.
The earlier default-umask failures are gone. Four built-in-provider tests
remained filtered out because Landlock is unavailable; they did not pass.

| Host | Enforced budget | Mailbox socket visibility | Whole run through confirmed stop | BDD result |
| --- | ---: | --- | --- | --- |
| Pi 5 | `< 300 ms` | 191.427, 191.460 ms | 210.341, 215.413, 205.935 ms | Passed; 35 scenarios ran, five named platform skips |
| Pi 4 | `< 500 ms` | 434.378, 434.366 ms | First sample 503.617 ms; remaining samples not run | Failed the whole-run timing scenario |

Pi 4 readiness passed; the failure was the separate end-to-end check after
invocation and confirmed stop. The harness stopped that scenario at its first
failed sample (503.616767 ms), so there are no later samples to fill in.
Harness-regression lines reporting `0ns` are not native samples. Logs remain
at `/var/tmp/tm-arm5-a39f931/logs` on each board; the exact command/environment
record is `witness.sh` beside them, run as `nice bash witness.sh 500` on Pi 4
and `nice bash witness.sh 300` on Pi 5. The Pi 4 still used the same
one-time TF-A tryboot. Its later diagnostic reported `throttled=0x80000`
(historical soft-temperature-limit occurrence, not active when checked) and
the `ondemand` governor. Neither setting was changed, and that observation
does not establish the cause of the timing miss.

**Deletion is stopped on the enforced Pi 4 whole-run miss.** Do not round it
down, relax the 500 ms target, or rerun merely to replace the failure with
green. The x86_64 KVM CI measurement, unmodified-filter parity gate in `specs/plan.md`,
and paired cold-ABI/mailbox-ABI measurement also remain open. No cold-only
protocol code has been removed; cold boot remains supported.

**Guardian-current preparation at `eccd179`.** #99 changed bubblewrap process
ownership and #96 changed the shipped guest and kernel configuration. The
earlier Pi results do not qualify those changes. The refreshed kernel
(`Image` SHA256 `7f6f2d76d0329b47786b2ba9f4c2c7d629bddbbdc12b92c87b60b8d8b7841203`)
includes the required device-mapper, verity and ext4 options. Its provenance
and the refreshed Mac mailbox source/artifact hashes were verified before
read-only reuse. On the M4 Max, `just check` and exact release `just bdd`
passed again: 40 scenarios ran, none skipped, eight harness regressions passed.
Readiness was 95.973375 and 171.555875 ms; whole runs were 182.299042,
149.949042 and 179.074875 ms, all enforced below 300 ms.

The exact Linux release executables and current Firecracker guest images are
prepared and checked against that candidate's C sources. The new mailbox
initramfs SHA256 is
`2498e4f861ca5eddd25586652b394cd56d42e52c6cc70507c76960098aad4c42`;
its provenance is
`a6b81bf1fb4e8315ff4956e363b0b700b15fae1f4b1bb54ff9ded1bb809a1636`.
The CLI SHA256 is
`7df192e0dfb77c7c2653e4f36f75d5460b90072708e4f69c9804f3fc883f49f8`.
Old initramfs are not a substitute. A Pi 5 rehearsal exercised the disposable
method and verified ten receipts; it is not counted as the approved Pi 4
measurement or as a standard BDD qualification. The parent has made no
randomness/verification-overlap runtime changes.

**The one approved controlled Pi 4 measurement failed at `eccd179`.**
The owner approved ten full launches, all strictly below 500 ms, with no
discarded values or reruns. The pre-agreed start conditions were idle (no
runner or other session's work), at most 60°C, no active throttling bits,
and the host vulnerability file reporting `Not affected`, without rebooting
or changing host settings. The owner reconfirmed the run after seeing the
separate diagnostic below.

The agreed disposable feature uses the existing harness to collect ten
`--json run owner/app.tinymachine --input input` durations, then independently
verifies every saved receipt's outcome and attempt ID. JSON is a disclosed
difference from the ordinary timing scenario. Timing enforcement is unset
only to collect every value before applying the pre-agreed all-ten rule;
this is not a standard BDD gate pass. The feature and capture-directory
contract are frozen before data, without a socket-hold trick or mtime-based
receipt association. An early launch or verification failure is a failure,
not permission to rerun missing samples.

The native-witness owner ran exactly one batch. Temperature was 58.4°C before
and 59.9°C after. Both throttling readings were `0x80000` (history only, no
active bits at either check), no `Runner.Worker` was present before or after,
the vulnerability file said `Not affected`, and payload hashes were unchanged.
These readings do not establish a cause for the latency.

| Launch, in order | Full command duration | Strict `< 500 ms` result |
| ---: | ---: | --- |
| 1 | 544.869571 ms | Failed |
| 2 | 501.259822 ms | Failed |
| 3 | 501.515155 ms | Failed |
| 4 | 496.552346 ms | Within budget |
| 5 | 498.879785 ms | Within budget |
| 6 | 493.511089 ms | Within budget |
| 7 | 514.798998 ms | Failed |
| 8 | 507.545748 ms | Failed |
| 9 | 488.247925 ms | Within budget |
| 10 | 495.682098 ms | Within budget |

All ten invocations reported `confirmed_stop`, and all ten receipts verified
offline with the original attempt IDs bound inside the run. Functional
completion and teardown therefore passed while the timing rule failed:
five of ten were not below 500 ms. No sample was discarded or retried.
The single measurement approval is used. The log, frozen method and captured
receipts remain on Pi 4 at `/var/tmp/tm-pi4-ten-approved`.

The parent also verified the captured receipts offline with the Mac CLI:
ten distinct attempt IDs, ten verified `confirmed_stop` outcomes, nine audit
records each, unchanged `hi` input, and the agreed feature hash. This launched
no VM and collected no new timings. The evidence-only archive SHA256 is
`6dcf80dfb2039db08e4f9b7c295f458370697eb99fc962fc206147fbfb5c70ea`.
Its embedded `SHA256SUMS` describes the 427-file build payload, not the captured
evidence subset; no full build-manifest pass is claimed from that archive.
The whole-archive checksum, feature hash and portable receipt verification
were checked separately.

**Decision: keep cold-only protocol removal stopped.** Retain one mailbox
launch design, cold boot, fresh admission, evidence and confirmed teardown.
Do not call this a timing-parity pass, change the target, or start another
qualification batch under the same approval. The remaining x86_64,
ordinary-filter and paired-ABI checks are not waived by functional success.

A separate warm-board diagnostic on the older `a39f931` recorded 21 values,
not the approved ten, at 69–72°C with `throttled=0x80000`:

```
486.6 478.6 502.3 502.7 511.2 481.1 526.9
471.5 483.7 487.2 477.9 472.3 495.9 481.7
478.8 505.0 474.5 473.5 485.1 475.8 485.2 ms
```

Five were at or above 500 ms. These are diagnostic observations on older
code and setup, not a gate pass or a reason to discard the earlier failure.

**A second approved Pi 4 measurement passed at `b62722a`.** #113 changed `run`
to read and hash the machine while the evidence key loads. The owner then
approved one new batch of ten, with the same all-ten rule below 500 ms.

The feature, driver and start conditions were those of the `eccd179` batch;
only paths, hashes, the file mode mask and a switch used for a Pi 5 rehearsal
changed. The switch was off on the Pi 4. As before, `--json` was used and
timing enforcement was unset to collect every value, so this is the agreed
all-ten rule and not a standard BDD gate pass.

| Launch, in order | Full command duration |
| ---: | ---: |
| 1 | 434.869717 ms |
| 2 | 424.324346 ms |
| 3 | 420.784259 ms |
| 4 | 423.788402 ms |
| 5 | 443.059793 ms |
| 6 | 412.174996 ms |
| 7 | 423.806567 ms |
| 8 | 422.780809 ms |
| 9 | 415.755082 ms |
| 10 | 419.051094 ms |

It was one batch; no sample was discarded or retried. The board was at 59.9°C
before and 61.8°C after. Both throttling readings were `0xe0000` (history only),
no `Runner.Worker` was present before or after, the vulnerability file said
`Not affected`, and payload hashes were unchanged. All ten receipts verified as
`confirmed_stop` with ten distinct attempt IDs, inside the run and again offline
on a Mac.

The CLI SHA256 is
`8890054609976dd951651d1ca23758c67e9d6e6f3b22f794ea28c1ad9a614faa`. It was
compiled in an arm64 Linux VM from a tree that differs from `b62722a` only in a
comment in `proofs/LaunchInputs.lean`. The log and receipts are on Pi 4 at
`/var/tmp/tm-pi4-ten-b62722a`.

**This lifts only the Pi 4 whole-run objection to removing the cold-only
protocol.** The remaining x86_64 and ordinary-filter checks still
stand, and the Pi 4 has not had a new enforced `just bdd` run.

**The x86_64 KVM CI measurement listed open above has run once.** #110's required
job at `63ccded` passed the enforced 300 ms scenarios, with readiness 141.7 and
141.4 ms and full commands 196.1, 213.6 and 207.9 ms (40 scenarios ran, 5 named
platform skips). It is not a check of `b62722a` or later, so the current native
check is still required.

**The plain filter runs on all four hosts (2026-12-24).** `run --input` now
gives an unmodified program its input (#128). `tests/features/run.feature` runs
it with nonempty, empty and piped input, checks stdout, stderr and a nonzero
status, and refuses a program written for calls. Those scenarios passed with
timing enforced:

| Host | Tree | Scenarios | Full runs | Socket visible |
| --- | --- | --- | --- | --- |
| Mac, HVF | `5c91226` | 52 ran, 0 skipped | 156–212 ms | under 300 ms |
| x86_64, KVM CI | `5c91226` | 47 ran, 5 skipped | 149–159 ms | 111, 121 ms |
| Pi 5, KVM | `e3e7113` | 46 ran, 5 skipped | 177–187 ms | 171, 182 ms |
| Pi 4, KVM (500 ms) | `5c91226` | 47 ran, 5 skipped | 414–435 ms | 404, 414 ms |

The five skips need macOS or the Apple Silicon builder. CI's arm64 job does not
run these scenarios, so both Pi runs were made by hand, with the guest fixtures
built on the Pi 5; the Pi 4 lacks tools to build its kernel. The Pi 4 run is its
new enforced scenario run, started at 50 °C. Its throttle flags already showed
earlier events. One earlier Mac run of the same tree missed the whole-run limit
once, at 325 ms with a load average near 47; the next run is the one above.

**A reader that stops partway (2026-12-24).** A scenario reads six bytes from a
program that is still writing, then closes the pipe. It passed on all four hosts:
the Mac exits 141; x86_64, Pi 5 and Pi 4 exit 1 and report `StopFailed`, because
ending a program that is still running is not recorded as a clean stop. The owner
kept that result. On the Pis only this scenario was rerun.

With these, the filter witnesses in `specs/plan.md` are complete and nothing in
that item or the timing gate blocks removing the cold-only protocol (Task 5).

## Global Constraints

- Every feature works on every backend. It is not done until the same scenarios pass on each.
- Keep the message guarantees: order from one sender, at-most-once, whole message, `cast` does not wait.
- No new limits or timeouts.
- A guest ending that cannot be confirmed clean is never reported as `GuestPoweredOff`.
- Never start a backend without durable admission; never choose a backend the operator did not name.
- `just check` boots no VM. A change to code HVF runs also needs `just bdd` on an Apple Silicon Mac, including the boot-time checks.
- AMD and Intel are also CI runners. Tell the Linux mailbox thread before using them, wait for `Runner.Worker` to be idle, and never reboot them or change packages or runner services.

## Rules from the Linux port

- A partial or empty write is backpressure, not delivery.
- The guest's separate finish channel stays private to the backend. It is never
  shown to an app or treated as messages or audit records.
- "Idle" means a finished invocation. An app with a long-lived `stdin` has none,
  so draining and clean shutdown need their own rules in the relay.
- Checking the local peer's credentials protects the socket. It does not say who
  signed a message.
- After a restore, both the data and the finish channel are bound to the new
  epoch.

## Not in this plan

These keep the requirement unmet until each has its own plan:

- software disks on Firecracker, which software packs need;
- the headless builder (`build`, `base build-init`) on Linux;
- Windows;
- the message features in the spec, including per-message audit records, the transcript, lifting the 32-record cap, and snapshots and clones.

## Review Focus

1. The broker is killed during Firecracker startup: the next launch still works (Task 2).
2. A backend added without the mailbox: it does not compile (Task 1).
3. An artifact sealed for cold mode after cold is removed: refused with a message saying to rebuild it (Task 5).
4. `run` with no `--input` on a mailbox machine: runs once with empty input, as a project run does today (Task 5).
5. A scenario that cannot run on a backend: listed as skipped by name, never silently passed (Task 3).

---

### Task 1: The backend trait requires the mailbox

**Files:**
- Modify: `crates/tm-vmm/src/lib.rs` (`RunningVm`)
- Modify: `crates/tm-vmm/src/backends/hvf/linux_probe.rs`, `mod.rs`, `unsupported_hvf.rs`, `firecracker.rs`
- Modify: `crates/tm-runtime/src/mailbox/native.rs`, `worker.rs`, `crates/tm-runtime/src/launch/cold.rs`
- Test: `crates/tm-vmm/tests/backend_contract.rs`

**Interfaces — produces:**

```rust
// tm_vmm
pub enum MailboxProgress { Running, PeerClosed, GuestPoweredOff }

pub trait RunningVm {
    // wait_ready and stop unchanged
    fn begin_mailbox(&mut self) -> Result<(), ProbeError>;
    fn queue_mailbox_tx(&mut self, bytes: &[u8]) -> Result<usize, ProbeError>;
    fn read_mailbox_rx(&mut self, out: &mut [u8]) -> Result<usize, ProbeError>;
    fn run_mailbox_slice(&mut self) -> Result<MailboxProgress, ProbeError>;
    /// Guest timer offset for tracing; a backend without one returns None.
    fn vtimer_offset(&mut self) -> Result<Option<u64>, ProbeError> { Ok(None) }
}
```

`tm-runtime` keeps `MailboxTransport` (its tests use a scripted one) with one blanket implementation, `impl<T: RunningVm + ?Sized> MailboxTransport for T`, replacing the HVF, Firecracker and worker ones.

- [ ] **Step 1:** In `backend_contract.rs`, add the four required methods to its `Running` and a test `a_backend_carries_mailbox_bytes`: after `wait_ready`, `begin_mailbox()`, `queue_mailbox_tx(b"hi") == Ok(2)`, `run_mailbox_slice() == Ok(MailboxProgress::Running)`, and `read_mailbox_rx` returns `hi`.
- [ ] **Step 2:** `cargo test -p tm-vmm --test backend_contract`. Expected: fails to compile, the methods are not trait members.
- [ ] **Step 3:** Move the enum and methods into the trait; the worker's bodies move into its `RunningVm` implementation in `cold.rs`.
- [ ] **Step 4:** `just check` and `just bdd` on a Mac, `cargo test --workspace` on x86_64 Linux. Expected: PASS.
- [ ] **Step 5:** Commit: `Require the mailbox transport of every backend`.

### Task 2: A killed broker does not block the next run

**Files:**
- Test: `tests/firecracker_cli.rs`, `tests/support/firecracker_mailbox.rs`
- Modify: `crates/tm-vmm/src/backends/firecracker.rs` only if the test fails

#60 records that a host killed very early in startup can leave a staging directory, and on Intel once a bubblewrap helper with no VM. Its `tools/firecracker/startup-kill.py` reproduces the timing.

- [ ] **Step 1:** Add `a_killed_broker_does_not_block_the_next_run`, `#[ignore]`d like the other real-VM tests: SIGKILL the broker during startup and again with the VM serving; each time the next `run --detach` and `call` succeed and no Firecracker process from the killed run remains.
- [ ] **Step 2:** Run it with `--ignored` on x86_64. Record whether it passes; fix only what fails it.
- [ ] **Step 3:** Commit: `Test that a killed broker does not block the next run`.

### Task 3: The same scenarios on both backends

**Files:**
- Modify: `tests/bdd.rs` (write the `[firecracker]` table into the generated `run.toml` when `TM_FIRECRACKER` is set)
- Create: `tools/seed/linux-fixtures.sh` (the Linux counterpart of `coverage-fixtures.sh`)
- Modify: `Justfile` (`bdd` picks the host's fixtures)
- Create: `.github/workflows/kvm.yml` (job `Linux KVM scenarios`)
- Modify: `specs/plans/assurance.md`, `specs/plan.md`

- [ ] **Step 1:** `just bdd` on x86_64 KVM. Expected: FAIL, no Linux fixtures.
- [ ] **Step 2:** Add the fixtures script and runner wiring. Tag scenarios that need the HVF builder so the Linux run lists them as skipped by name.
- [ ] **Step 3:** `just bdd` on x86_64. Expected: every mailbox and detached `@vm` scenario passes.
- [ ] **Step 4:** Add the workflow, following the self-hosted runner rules from #54.
- [ ] **Step 5:** Ask the owner to make `Linux KVM scenarios` a required check; this changes the repository ruleset.
- [ ] **Step 6:** Commit: `Run the command scenarios on Linux KVM`.

### Task 4: arm64 Linux

**Files:**
- Modify: whatever the runs show; `specs/plans/assurance.md`

Both Pis have now booted; see the revision-scoped evidence above. Coordinate
with the arm64 native-witness owner before using either CI runner.

- [ ] **Step 1:** Build the arm64 kernel and `build-initramfs.sh <kernel> <out> --mailbox --firecracker`.
- [ ] **Step 2:** Run the ignored real-VM tests in `tests/firecracker_cli.rs` with `--ignored`. Expected: PASS.
- [ ] **Step 3:** `just bdd` on each Pi, or explicitly report a direct test-executable run as such. Enforce the owner's selected target with `TM_BDD_TIMING=1`: `TM_BDD_LAUNCH_BUDGET_MS=500` on Pi 4, `300` on Pi 5. Record samples and named skips; none of the other targets change.
- [ ] **Step 4:** Record the OS, hardware and results in the assurance register and commit.

### Task 5: Remove the cold-only guest protocol

**Files:**
- Modify: `src/commands/base.rs`, `package.rs` (remove `--mailbox`), `crates/tm-build/src/project.rs` (remove `boot_abi` and `PackBootAbi`)
- Modify: `crates/tm-package` (`FixtureAbi::Cold`), `crates/tm-runtime/src/boot.rs`, `launch/mod.rs`, `launch/cold.rs` (`run_cold`), `crates/tm-client/src/lib.rs`
- Modify: `crates/tm-vmm` (`BootProtocol::Cold`, both backends), `tools/boot-bundle/guest-init.c`, `build-initramfs.sh`
- Modify: `tools/seed/fixtures.sh`, `examples/`, `docs/`, `tests/`, `proofs/` if it names a removed item

**Behavior:** the mailbox is the only guest mode, with no flag or setting. A cold artifact is refused with `rebuild this machine: cold mode was removed`.

Fresh boot remains the supported acquisition mechanism. `Client::run()` uses
the common admitted launch path, not a separate `launch::run_cold` entry point.
Input presence must not select acquisition. Do not add placeholder warm or
restore APIs while removing the guest protocol. Preserve the supported warm
acquisition already on `main`; it is not the cold-only guest protocol.

**Step 1 at `453f923`: no launch reached its limit, in either mode.** Each pair is
one cold and one mailbox `run`, and pairs alternate which goes first. The guests
are the signed fixtures with 1 vCPU and 128 MiB, launched from the installed
profile, and every launch ended in `confirmed_stop`.

| Host | Pairs | Limit | Cold ready, median / max | Mailbox ready, median / max |
| --- | ---: | ---: | ---: | ---: |
| Mac M4 Max, HVF | 50 | 300 ms | 57.9 / 71.8 ms | 66.2 / 111.7 ms |
| Intel i5-13500, KVM | 50 | 300 ms | 120.3 / 155.3 ms | 118.4 / 156.5 ms |
| Pi 5, KVM | 50 | 300 ms | 152.5 / 176.6 ms | 153.9 / 170.9 ms |
| Pi 4, KVM | 30 | 500 ms | 366.3 / 400.8 ms | 368.7 / 409.5 ms |

Ready runs from just before the process starts to the durable readiness commit,
which both modes share. The build added one line that prints that moment; neither
it nor the paired harness is in the repository. The whole command took a median
9.7 ms (Intel) to 69.9 ms (Mac) longer for mailbox, which also exchanges a message
and stops differently; its slowest run was 467.2 ms on the Pi 4 and 221.8 ms
elsewhere.

The Linux hosts had no CI job for 90 seconds before or at any time during their
runs. The Mac was busy with other work (load 28 to 32). The same comparison at
`7d11d2e`, before #117, also stayed within every limit; an Intel run there that
overlapped a CI job had two launches per mode at or over 300 ms and was replaced
under that no-CI rule. This is start time only. It does not cover the ordinary
filter, and nothing has been removed.

- [x] **Step 1:** Before removing the protocol, measure cold and mailbox boot-to-ready on the required native backends. HVF, x86_64 and Pi 5 must stay below 300 ms; the owner-approved Pi 4 target is below 500 ms. Stop and report a miss or an unavailable required backend; do not delete code to obtain a pass.
- [x] **Step 2:** Add tests: a sealed cold base and a cold application are each refused with that message; `run` of a machine with no `--input` prints the app's output.
- [ ] **Step 3:** Run them. Expected: FAIL.
- [x] **Step 4:** Remove cold mode, keeping the launch path's admission, evidence and stop handling.
- [x] **Step 5:** `just check`, `just coverage-check`, `just bdd` on a Mac and x86_64 Linux; `proofs/check.sh`. Expected: PASS.
- [x] **Step 6:** Commit: `Make the mailbox the only guest mode`.
