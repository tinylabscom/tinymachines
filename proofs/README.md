# Launch verification proofs

Lean 4 checks conditional properties of production Rust translated by Charon
and Aeneas; it is not a second implementation of launch verification. The
[project verification commands](../README.md#verify) link here, and the
[launch plan](../specs/plan.md#4-one-real-cold-launch) records the remaining
end-to-end custody gap.

`LaunchIdentity.lean` proves a property of the Rust in this repository, not of a
separate model. [Aeneas](https://github.com/AeneasVerif/aeneas) translates
`boot::verify`, `boot::verify_head`, `BootImage::check` and `launch::pins::check`
to Lean 4.
`LaunchInputs.lean` proves that the production `verify_inputs` caller can
return success only with objects accepted by those checks.
`LaunchWrapper.lean` connects the public launch wrapper's journal signer and
observation adapter to that core.
The journal writer stages observations in memory. Its next `append` or `finish`
passes the optional thread join for the directory links and reserved space (if
present), opens `audit/journal.audit` where its last frame ended, writes one
length/payload/SHA-384 frame, calls `sync_data`, and only then advances `length` and clears `staged`.
`finish` also publishes a terminal receipt and calls `sync_directory`.
`write_frame_syncs_before_clearing` proves from the translated production
`write_frame` body that success has a `write_all` of the supplied frame followed
by a successful `sync_data` on the returned file, and `staged = 0`. The opener,
`open_end`, is opaque: tests, not the proof, show that it refuses a log another
writer has changed.
`write_frame_waits_for_links` proves that when the optional links handle is
present, success also requires the fallible join to return success. The
translated `commit` constructs the frame and calls that writer; these theorems
do not make `observe` durable or prove host filesystem persistence.
`LaunchSoftwareDisk.lean` checks the verified disk descriptor;
`LaunchBootInputs.lean` checks the constructor used after the fresh `Base::Boot`
branch and workload selection. On macOS, `LaunchWorker.lean` checks ordered
second image checks and their retention in worker boot inputs. On Linux x86-64,
`FirecrackerValidation.lean`, `FirecrackerStage.lean` and
`FirecrackerStart.lean` check successful concrete `VmBackend::preflight` and
validation, plus conditional start and staging. Preflight success retains the
exact validated kernel, initramfs, application and software-disk descriptors;
if `start_with` succeeds with that prepared value, its ordered writes use the
VMM program, kernel and initramfs bytes. This does not prove the caller passes
that value to `start_with` or that the application and disks are staged by
those writes.

```sh
just bootstrap
just proofs
```

Developer bootstrap needs `rustup`, `just`, `bash`, `git`, `curl`, `tar` and a
SHA-256 utility, plus the [native build tools](../README.md#verify).
It supports Apple Silicon macOS and x86-64/aarch64 Linux. The first bootstrap
fetches locked Cargo dependencies with the repository-pinned Rust toolchain,
then downloads several GiB of pinned proof tools: elan, Lean, Aeneas, Mathlib
and the proof's Rust toolchain into `target/proofs`.
It does not edit shell profiles or change default toolchains. Bootstrap can
be repeated; `just proofs` checks the source without installing these tools.
Set `RUSTUP_HOME` and `ELAN_HOME` to reuse shared Rust and Lean installations,
and `TM_PROOF_TOOLS` to keep Aeneas and Mathlib elsewhere; use the same
settings for both commands. Overrides must be absolute paths. Aeneas and
Mathlib are cached separately for each platform and pinned release.
Run bootstrap serially for each set of tool directories; concurrent bootstrap
of a shared installation is not supported.
Later checks take about a minute. The generated Lean is not committed.

Bootstrap and assumption-gate checks need no downloads:

```sh
python3 -B -m unittest discover -s proofs -p 'test_*.py'
```

## Build time versus runtime

- **Normal build/test:** `cargo build`, `cargo test`, `just build` and
  `just check` do not invoke Lean, Charon or Aeneas and do not need
  `target/proofs`.
- **Developer bootstrap:** `just bootstrap` fetches locked Cargo dependencies
  and installs pinned proof tools in `target/proofs`. It prepares the checker;
  it does not prove a theorem or add Lean code to a binary.
- **Proof check:** `just proofs` (or `bash proofs/check.sh`) extracts selected
  Rust, generates Lean and checks the theorems and reviewed assumptions. This
  **separate check** fails on translation, proof or assumption drift. It does
  not generate Rust for the application.
- **CI:** The `Launch identity proof` job bootstraps and checks on PRs, merge
  groups and pushes to `main`. It can gate merging if required by the active
  ruleset; the workflow does not impose a local build requirement.
- **Runtime:** `tinymachine run` uses compiled Rust for signature, digest, pin,
  policy, audit and backend operations. Lean and its toolchain are not loaded
  on the host or in the guest. Proof results are not embedded in the
  executable and are not runtime guards.

A passing proof check is evidence about the translated Rust **at the source
revision checked**, not a runtime attestation of a particular VM. Rust changes
still require rechecking the proof, subject to the
[assumptions](#what-it-assumes) and
[uncovered behavior](#what-it-does-not-cover) below.

## How the check works

1. `proofs/check.sh` uses the pinned nightly Rust toolchain and Charon to extract
   selected production functions into `boot_proof.llbc`. The selection and
   opaque calls are explicit in the script.
2. Aeneas generates Lean definitions under `target/proofs/lean/`. On Linux
   x86-64, the script separately extracts the concrete Firecracker backend.
   It rejects a translation in which required production functions became
   opaque instead of bodies. Generated Lean is not committed.
3. Lean checks the repository's `proofs/*.lean` theorems against those
   generated definitions. The theorems constrain successful results; they
   do not assert that verification always succeeds.
4. The assumption gate compares Lean's reported axioms with reviewed lists
   and rejects `sorryAx`. Passing means the kernel accepted the theorems
   **given those axioms**, not that translators or opaque calls are correct.

The source of truth for behavior is Rust. Changing a translated function can
break a theorem; changing an opaque adapter can change real behavior without
breaking one. To extend the proof, identify the exact Rust boundary, prove a
claim about its emitted body, review each new axiom, and run `just proofs`.
Use Rust tests and native fixtures for effects and backend behavior left
opaque.

## What it says

`launch_identity`: if `boot::verify` accepts an archive and `pins::check` accepts
the result for an application, then

- the archive is a head, then exactly the bytes that `kernel()` returns, then
  exactly those that `initramfs()` returns;
- the manifest was parsed from the signed prefix of that head, and its signed
  statement passed `verify_statement`;
- the two images have the digests that manifest names; and
- the digest of the head is the base digest in the application manifest, and the
  digest the owner pinned if there is one.

So the pinned digest fixes the manifest, and the manifest fixes the images.

`head_identity` shows the second point for `verify_head` alone, which is all a warm
launch runs: it does not read the images. `pins_identity` also shows that the
application, boot and evidence signers are pairwise distinct.

`verify_inputs_checks`: if the caller returns successful artifacts, then

- its application digest equals the operator's exact pin;
- the application verifier and `verify_head` accepted those same returned objects,
  using the configured publishers, target and minimum generations;
- both trust loads used the same accepted time and the respective configured
  sources, and both verifier calls used that time;
- the verifier inputs were the application bytes and the base's head that the read
  adapters returned for this request;
- `choose_base`, given that head, returned the base handed on and the event recorded;
- all four observation callbacks returned `Ok`, in their actual observer-state
  chain, with the application/base digests stamped into the supplied scope; and
- the pin check accepted the returned objects using the supplied evidence-signer
  argument.

`choose_base_checks`: the warm host was asked about exactly the verified head's digest.
If it did not lend a VM, the returned images passed `with_images` and the event is
`BootBundleVerified`. If it did, no images are returned and the event is
`BootManifestVerified`.

`verify_inputs_pins` composes those results with `pins_identity`: caller success
enforces the signed base pin, the optional owner pin and pairwise distinct signer
roles, with or without a lent VM. `verify_inputs_images` shows that any image caller
success returns has the digest the verified manifest names, if every image
`effects::images` returns came from `boot::boot_image`. That is a hypothesis because
a launch may read and hash the images on another thread, which Aeneas cannot model.
Rust's privacy supports it: a `BootImage` is made only by hashing its bytes, and only
`effects.rs` can hold the images read ahead. That the hash is SHA-384 rests on
`boot_image` and the lint that refuses other callers of `BootImage::check`. `verify_inputs_app_mismatch` rules out a successful return containing
an application with a different digest.

The core is shared by launch verification and warm-VM preparation. Its observer
is statically dispatched: preparation deliberately supplies a no-op, while the
launch wrapper supplies its `Attempt`.

`verify_for_fixture_core` witnesses the actual call to `verify_inputs`, with the
configured target and the fingerprint obtained from the attempt's journal. It also
witnesses creation with the supplied root, key, operator application pin and
the result of `warm.and_then(...take_certified())` (which may be `None`),
followed by a successful `Requested` observation. It does not prove that a
certificate, when supplied, is valid.
`journal_observer` proves that the production adapter stamps each supplied scope
and forwards the event to that same attempt's journal. `verify_for_fixture_checks`
and `verify_for_launch_checks` compose these with the core proof: successful
launch verification enforces the application/base pins and signer separation,
all four journal observations returned `Ok` in order with the specified field
updates from the scope entering `verify_inputs`, and the returned attempt
retains the final journal state and stamped scope.
They also carry over `choose_base_checks`: the warm host, if there is one, was asked for
exactly the pinned application and the verified head's digest, and the VM handed on is
the one it gave. The public
cold entry point has no warm host, so it hands on no VM and always the images.

`verify_for_fixture_key_custody` additionally follows the journal's root signer
loaded from the supplied evidence key through `Requested` and all four staged
verification observations to the returned attempt. It proves
that the operator's `expected_application` scope field survives that chain on
both warm and cold paths, and composes `verify_inputs_pins` to show that this
same root-public-key fingerprint differs from the verified application's and
head's publisher keys. A certified attempt may adopt a delegated signing key;
this proof does not compare that key with the publishers. `open_retains_scope`,
`create_retains_scope` and
`observe_preserves_signer` establish the local transitions without interpreting
key loading, certification, signatures or fingerprinting.

## What it assumes

- SHA-384 (`aws-lc-rs`), signature verification (`tm_keys::verify`), UTF-8 and TOML/serde parsing, and
  `decode_hex` are uninterpreted. "Same digest" means "same bytes" only if SHA-384
  is collision resistant.
- `PackDisk::validate_all` is uninterpreted: `verify` stops if it refuses, but the
  theorem does not say which disk lists it refuses, or anything about the disks
  in the manifest.
- The disk descriptor retains the verified file, range, leaves and root. Its
  hasher remains an opaque caller-supplied function (SHA-384 in production);
  disk I/O and backend presentation are outside this proof.
- Firecracker's static-executable predicate and sandbox probe are fallible
  opaque host checks. Their success is required before preflight returns a
  prepared value; the proof does not interpret their OS behavior. The probe may
  have passed earlier: preflight then trusts the `probed` field, which only
  `Firecracker::probed` sets, and that is reviewed, not proved. The unrelated
  Linux CPU-affinity module is opaque to keep its unsupported loop out of the
  extraction.
- `split_at_checked` partitions its input, and `u32` is four bytes. These are
  hypotheses of the theorem.
- `concat` is uninterpreted, so the theorem does not show that the signed statement
  is the domain followed by the signed prefix.
- Charon, Aeneas, Lean and `rustc` are correct.
- `join_links` is the only opaque thread-join adapter: Rust's
  `JoinHandle::join` carries a dynamic panic payload that Aeneas cannot
  translate. Its result is fallible, not assumed successful. The thread orders
  parent-directory, attempt-directory and audit-directory entries. A successful
  join is assumed to mean those calls completed in that order; it is not a
  filesystem durability axiom.
- An attempt whose folder already exists has no such thread: it takes the log that a warm
  host reserved for it. That the host ordered those entries first is reviewed, not
  proved. `open_end`, also opaque, refuses a log that holds anything.
- File creation/open, EOF/metadata, `write_all`, `sync_data`, directory sync
  and crash-recovery behavior retain their host filesystem semantics. The
  generated Lean uses an opaque `std::fs::File` `Write` dictionary because
  Aeneas cannot construct it from an opaque default `write_all`; neither
  the dictionary nor `write_all` is assumed to return success. The
  proof concerns successful return and the ordering of calls, not persistence
  after a power cut. Recovery treats a torn or mismatched frame as incomplete
  or invalid and requires a matching terminal receipt for closure; concurrent
  writers or adversarial modification are not made safe by the length check.

`assumptions.txt` lists every axiom Lean reports for `launch_identity`.
`caller-assumptions.txt` separately records the caller theorems' unproved
dependencies, except those of `verify_inputs_images`, which are in
`caller-image-assumptions.txt`. `just proofs` checks the caller theorems against
their reviewed lists and fails if any list changes, or if any report
contains `sorryAx`, even when it was added to a baseline.
`wrapper-assumptions.txt` records the cold wrapper separately;
`fixture-assumptions.txt` records the warm-capable pin and key-custody theorems.
`journal-assumptions.txt`, `journal-fingerprint-assumptions.txt` and
`journal-key-assumptions.txt` record the smaller observation, fingerprint and
journal-construction results. `journal-commit-assumptions.txt` records the two
frame-write results, including opaque host I/O and the thread join. The check
also rejects `sorryAx` anywhere in
the printed proof reports.
The audit refusal reason enum is translated rather than assumed opaque.
Backend-local gates have separate reviewed `software-disk`, `boot-inputs`,
`worker`, `worker-boot-inputs`, `firecracker-preflight*` and other
`firecracker-*` assumption lists. The preflight-to-start composition uses the
sorted union of the reviewed preflight and start lists; it introduces no
separate trusted assumption list. Adding preflight to the Linux extraction
changes which opaque File-read dictionary methods Aeneas emits; the
file-implementation normalizer checks the new exact generated shape.
All checked proof logs reject `sorryAx`, not just individual declarations.
The caller-derived lists (`caller`, `caller-image`, `wrapper`, `fixture`) are
reviewed on macOS with `tm_vmm.backends.hvf.native_child.NativeChild`. On
Linux, `check.sh` substitutes exactly that one listed axiom with
`std.process.Child` before comparing the complete sorted list; every other
entry and every theorem gate is identical across hosts.

## What it does not cover

- That the application manifest is authentic. `tm_package::verify` checks that.
- Key provisioning, certificate validity or fingerprint calculation. The
  constructor proof witnesses the key supplied to the opaque loader and the
  signer retained by the journal; it does not prove which public key that
  loader returns.
- Termination or that every input succeeds. The caller theorems constrain successful returns.
- Host-clock provenance or accuracy. The theorem links the accepted-time call to
  the shared values used for trust loading and verification, not to trusted wall time.
- The real filesystem's power-loss guarantees or backend execution. A
  successful observation is not itself a durable commit; admission calls
  `record`, whose error prevents `PreparedLaunch::commit` returning `Admitted`.
- The complete launch-to-backend chain: the fresh branch constructs boot
  inputs with its verified bundle, but workload selection, disk-slot assembly
  and the generic runtime's backend dispatch are not composed into one
  theorem. Concrete Linux preflight is checked separately; its start/staging
  composition assumes the preflight result is supplied to `start_with`. Warm
  success may have no images; no theorem assumes otherwise. The
  `backend_custody.rs` fixture witnesses the actual cold caller passing the
  retained bytes to a recording preflight after source replacement (and on
  Linux runs Firecracker's input validator), but does not start the real backend.
  `firecracker_custody.rs` separately boots a real built-in-sandbox VM from
  those verified objects after replacing their source path; it is a native
  witness in `just sandbox-vms`, not a Lean theorem or a namespace-sandbox
  witness.
- Socket framing, parent-to-worker transport, the `run_session` handoff and
  subsequent HVF preflight. The worker theorem explicitly premises the pair
  reader's result reaching the constructor.
- Firecracker staging calls do not establish filesystem effects, crash
  persistence, process launch or what the hypervisor executes.
- That a VM lent to a warm launch booted the base with this digest. The warm host
  says so, and `run` compares the digests.

The [open proof target](../specs/plan.md#4-one-real-cold-launch) remains open
for the unproved boundaries between these backend-local custody statements.

## Caller translation boundary

`verify_inputs` is emitted as a function body, not an axiom. Lean checks the
caller theorems against that body on the proof host. Application authentication is an opaque operation;
the call, exact application-pin comparison, translated `verify_head`,
`choose_base`, `with_images` and `pins::check`, fallible observation callbacks and returned
artifacts remain in the caller. `choose_base` is its own function because Aeneas repeats
whatever follows a branch, which took more memory than the proof host has. This is the same Rust control flow used in production, with no
proof-only `cfg` path.

The public wrappers, `Attempt::create`, `Attempt::open`, `Attempt::signer`,
`Attempt::observe`, the audit journal constructor, staging transition and signer
loader, and the concrete `InputObserver` implementation must also be emitted as
function bodies. Tracing macros live in the opaque effects module, outside the
translated control flow. Timing, certification, key loading, signature and
fingerprint primitives, and operation-log methods remain opaque; no adapter is
assumed to succeed.

Trust loading, clock access, tracing, reading ahead, file framing/EOF, pack
verification (including its resource and contract checks), reading,
hashing or skipping the base's images, choosing which refusal to report, and
disk-list/length library adapters are opaque. The adapters in
`crates/tm-runtime/src/launch/effects.rs` retain their real implementations;
their behavior is tested, not proved here. The theorem exports witnesses for
the reads, trust/verifier/pin calls and callback chain listed above, not for pack
verification or EOF handling. Those checks remain in the concrete
caller and still propagate errors; their semantics remain an opaque boundary.

The proof inverts every emitted branch, including error returns, without a
handwritten model of the caller or an axiom asserting its correctness.

## CI cost

The proof workflow is separate from normal workspace checks and builds. It runs
on every pull request and merge group, after pushes to `main`, or by manual
dispatch, and cancels superseded pull-request runs. There is no path filter or
conditional success: documentation-only PRs also run the proofs. It boots no VMs.
A fresh runner still downloads several GiB of tools and builds extraction
dependencies; a prepared local checkout avoids that setup. Checked proof results
are regenerated, not restored from a CI cache.

## Required merge check

The stable GitHub check name is `Launch identity proof`. After this workflow is
landed and that check passes on the updated branch, add it to the active
`Protect main` ruleset's required status checks, bound to the GitHub Actions app.
Retain the existing required checks, pull-request rule and empty bypass list.
The workflow change alone does not activate this repository setting.

Do not require the old path-filtered workflow: GitHub leaves required checks
pending when the workflow is skipped by path filters, and merge queues need the
`merge_group` trigger. Activating the requirement before the new workflow lands
can block unrelated pull requests.
