# TinyMachines: rewrite and review plan

TinyMachines is a Rust runtime for running declared workloads in isolated VMs.
The first product milestone is **one command that boots a real admitted VM
from a signed application and its pinned bootable base**. Slice 6 packages
both into one self-contained `.tinymachine`. The next runtime milestone is
submitting work to its declared entrypoint and getting a reply over a vsock
mailbox. Do not add a
general-purpose `exec`, SSH, guest NIC, or alternate guest egress path.

See [TinyMachines design decisions](adrs/decisions.md) for the rules that govern
the project and the [feature inventory](plans/feature-inventory.md) for historical
context. No legacy readers, aliases, compatibility paths, or automatic
migration. Later slices are review points, not permission to implement every
proposal or to start the next slice.

The [host-interface contract](plans/host-interface.md) defines local and fleet
operation semantics and the offline-verifiable receipt and audit log. See the
[mailbox message spec](plans/mailbox-messages.md) and
[mailbox backend plan](plans/mailbox-backends-plan.md) for mailbox follow-ups,
the [assurance register](plans/assurance.md) for evidence and gaps, and the
[dependency register](plans/dependencies.md) for direct dependency rationale.

The security baseline is a compromised workload on a trusted host. Neither a
signed log nor encrypted state protects running guest memory from a compromised
host. Advertise only witnessed guarantees; hardware assurance matters where a
policy requires it, and a stopped VM is not evidence of physical erasure.

## Release requirements: FIPS and post-quantum encryption

**Both are mandatory.** Ship a documented configuration that satisfies both
requirements together. Use FIPS 140-3 validated cryptographic modules in their
approved modes and covered operating environments for the cryptographic
services in scope. Protect captured ciphertext against future quantum
decryption; a classical-only path is not a fallback for required
post-quantum protection. A development boot may precede this work but is not
qualification for either claim.

- [ ] **Before committing the cryptographic formats:** inventory signing,
  verification, hashing, key derivation, randomness, transport, storage and
  wrapping operations. Record which are in the FIPS boundary, the module
  certificate and security policy, exact build and operating environment, and
  approved services used. An approved algorithm or passing vectors is not a
  validated implementation. Do not claim an application-level certification
  from the module certificate.

- [ ] **Before signing the first format (slices 3–4):** define versioned suite
  identifiers and document the protection of each data class: mailbox bodies
  and message keys, cross-host traffic, encrypted volumes/checkpoints, and
  retained evidence. Identify the key holder, rotation/recovery rules, and
  what happens when a required suite is unavailable. Don't conflate at-rest
  symmetric encryption with post-quantum key agreement or wrapping.
- [ ] **Before releasing encrypted messaging (slice 5):** qualify a specified
  post-quantum key establishment scheme using FIPS 203 ML-KEM, authenticated
  encryption and authenticated endpoint identities. X25519 + ML-KEM-768 is a
  research candidate, not an approved-mode decision. A hybrid suite must be
  supported by the chosen validated module's approved services and documented
  construction; otherwise select a qualifying construction or block release.
  Bind suite, identities, context and epoch to the exchange;
  refuse unknown suites, downgrade, failed authentication and stale epochs.
  Keep cryptography behind a narrow boundary, select no more than the needed
  features, and don't write a custom combiner, KEM, or cipher.
- [ ] **Before releasing protected cross-host delivery (slice 10):** qualify
  the endpoint and transport protection independently. A connection cipher
  does not make a routing or storage service blind to plaintext; relays must
  not get endpoint keys. No alternate guest egress path.
- [ ] **Qualification:** use published known-answer vectors, independently
  reproduced wire vectors, corruption/downgrade/replay refusals and fuzzing
  of the bounded decoder. Review key custody and recovery and measure latency,
  envelope bytes and memory on intended targets. Unsupported targets refuse
  when protection is required. No claim of protection against a compromised
  active host on ordinary hardware.
- [ ] **Verify both on the installed release:** read back the active module,
  approved mode and operating environment, and prove post-quantum message-key
  protection through the real admitted message path in that configuration.
  Refuse missing, disabled or failed required cryptographic services. Targets
  without a qualifying module are not supported for this release profile.

Post-quantum **signatures** are a separate authenticity track. Evaluate an
ML-DSA hybrid for long-lived release, package, audit and evidence artifacts
without delaying mailbox confidentiality. Do not imply that ML-KEM upgrades
signatures, or that every message needs a post-quantum signature. Any
signature used in the required configuration must still meet its applicable
FIPS requirements.

The Slice 6 Claude pack and its first model turn are development witnesses,
not cryptographic release evidence. Inventory the host-held API credential,
guest-to-host request and streamed response, host-to-Anthropic TLS, and any
retained data as separate boundaries. Neither an ordinary TLS connection
nor the development pack signature proves post-quantum protection.

## Package layout: a small workspace, not today's workspace

Keep portable protocol and verification types usable without an async runtime
or VMM, including by Wasm consumers. Keep host cryptography profiles and
runtime policy out of the default contract build. Generate SDKs and check for
drift without pulling compiler or source-analysis code into the base SDK.

- [x] At the first shared contract slice, put portable DTOs, canonical wire
  rules and cross-target vectors in `tm-contract`. Keep it free of
  VMM, transport, executor, filesystem, telemetry exporters, and codegen
  dependencies in its default build. Move the reviewed frame codec there only
  as part of that slice; don't keep two implementations. Require `no_std`
  only for a named consumer and verify its allocation budget separately.
- [ ] Keep `tinymachine` a thin CLI and expose its supported operations through
  `tm_client::Client`, the product-wide Rust library interface. `tm-runtime`
  owns host authority, `tm-vmm` owns native backend mechanics, and `tm-audit`
  owns durable evidence and receipts. Move the cold-launch path without
  widening its authority; witness the same result and refusal through the
  library and CLI. Do not scaffold unfinished operations.
- [ ] Add a separate guest package when there is code that actually ships to a
  different target. Keep the builder guest separate only if its runtime or
  build inputs differ. A host-only edit must not rebuild guest artifacts.
- [ ] Generate SDK bindings, schemas and method metadata from versioned Rust
  contracts and one operation registry. Keep the generator and language
  toolchains out of the runtime closure. Use a development-only tool when a
  generator actually exists; don't add an empty tooling crate now.
- [ ] Keep the default local check scoped. Record host, guest and contract
  dependency closures, clean and one-file rebuild times, scoped test time,
  release turnaround and artifact sizes. Pin edit-to-test and release-time
  budgets after measuring a representative baseline. Split further only for
  a real target, dependency, privilege or distribution boundary, or a measured
  build bottleneck. Keep pinned Cargo checks authoritative. Compare optional build
  accelerators against the same edit-to-test workload and outputs. Preview
  developer cache cleanup separately from release artifact compression.
- [ ] Before adding a runtime path, identify what it replaces. Measure
  shipped host and guest code, authoring and preview code, and verification
  code separately. Remove obsolete paths and consolidate equivalent fixture
  setup without removing distinct acceptance, refusal or cleanup witnesses.
  Record the default dependency closure, artifact size and one-file rebuild
  before and after. Do not add a service or a second authority to shrink a
  source count.
- [ ] Provide a locked root `flake.nix` contributor shell. On NixOS, a checkout
  should reach the normal build and verification commands through `nix develop`
  without installing Rust separately. Read the exact version from
  `rust-toolchain.toml`; do not repeat it in Nix. Keep packaging and workload
  builders out of the default shell unless the inner loop requires them.
- [ ] Maintain a root `deny.toml` for the actual workspace closure. Check
  advisories, yanked crates, licenses, sources and dependency bans in the
  verification workflow. Do not import another workspace's waivers. Review
  and explain any exception; do not lower a gate to make a new dependency pass.

## Slices in review order

Names below are candidates, not APIs to scaffold in advance. Keep types and
functions concrete until real implementations need variation. At each stop,
show the behavior being implemented, the request-to-enforcement path, the
types and dependencies added, what is not supported, and the evidence.

### 0. Binary frame and content identity

- [x] Implement and locally check bounded versioned zlib framing, with positive
  and refusal vectors and UOR-compatible addressing for the one deterministic
  CBOR byte-string profile. The research checkout passed five integration
  tests, strict Clippy, rustdoc, dependency checks, and Wasm/WASI compilation.
- [x] Remove the general UOR dependency closure from this codec. Use
  `miniz_oxide` and `sha2`; retain the upstream-matched label vector.
- [x] Review the imported slice in the rewrite checkout. Do not infer a
  production wire contract or mailbox guarantee from codec tests. Keep
  content address, exact artifact digest, task identity and authority
  distinct. No UOR, object reconstruction, or compression framework without
  a demonstrated need and pinned conformance vectors.

### 1. Workload definition and composable policy

- [x] Establish one `tinymachine.toml`, one parser, and a readable
  `WorkloadSpec`. Author one file by default; include reusable fragments only
  when needed. Resolve paths relative to the declaring file and reject unknown
  keys, include cycles, and conflicting source declarations.
- [x] Keep `PolicyRequest` and `EffectivePolicy` distinct. One resolver
  intersects requests with owner grants and every applicable ceiling, then
  subtracts denies. Network blocks stay blocked; resource minima win; pack
  requests never grant secrets, writes, or egress. Ordinary defaults may
  override. Show which file or authority decided a value.
- [x] Witness a minimal definition, a composed example, and an attempted
  widening that fails. Do not add a configuration-provider abstraction.
- [x] Split requested `[resources]` from `[permissions]` and host ceilings.
  Resolve defaults per value: project, team, organization, then pack. All
  restrictions still apply. Witness inherited and limited requests separately.
- [x] Compose declarative `packages` and ordered native `build_files` inputs
  from local fragments. Keep producer execution and pack retrieval out of this
  slice. Verify path resolution, deduplication and file origins.
- [x] Accept package names without versions and exact version requests.
  An exact pin narrows an unversioned request; refuse conflicting pins and
  report both origins. Configuration does not fetch or resolve versions.

### 2. Opt-in tracing and performance measurement

- [x] Witness the local host path without a collector. The executable
  initializes the subscriber; config and policy spans correlate phases with
  a process-local operation ID and record bounded success/refusal outcomes
  without input values. Local summaries and debug phases are opt-in and have
  separate benchmark modes. `config check` validates the definition
  without pretending to admit or launch it.
- [x] Instrument host operations with the Rust `tracing` crate, with a small
  `tm-telemetry` crate owning subscriber initialization, field
  conventions, and OpenTelemetry export. Local tracing must work without a
  remote collector. Keep subscriber/exporter dependencies out of portable
  contracts and guest libraries. Install the subscriber at the executable
  boundary, not from a library. Do not install a subscriber by default.
  Enable local traces through `RUST_LOG` and remote export independently via
  `OTEL_EXPORTER_OTLP_ENDPOINT`. An unavailable collector does not affect the
  command result. Check export behavior separately from local formatting.
  Measure the full default, opt-in, and lockfile closures before accepting an
  exporter. Optional dependencies still count; keep the smallest reviewed
  transport that meets the wire and security requirements.
- [x] Instrument every operation end to end, starting with config load and
  policy resolution. Give trust decisions, refusals, I/O, waits, and expensive
  phases named spans with stable correlation and bounded fields. Show which
  operations and phases have no witness yet. Add a captured-trace test for
  successful and refused operations; keep credentials and payloads out.
- [x] Make execution measurable at function and line granularity: use nested
  spans for meaningful timing boundaries, scoped benchmarks for hot functions,
  and opt-in profiling and source coverage for individual functions and lines.
  Do not emit an event per source line on every production run: measure the
  cost of enabled and disabled export and benchmark with the normal release
  instrumentation. Traces and coverage are not interchangeable with audit
  evidence or latency gates.
  Current witness: opt-in OTLP/HTTP JSON over system `curl`, one bounded flush
  at short-lived CLI exit. Loopback delivery and collector refusal pass; no
  deployed collector or long-lived process has been qualified. Source coverage
  reports are verified; native CPU profiling remains an opt-in developer tool.

### 3. One signed, backend-portable archive per workload target

**Review boundary:** seal and independently verify one signed, compressed
application fixture and its signed base pin, without fetching, verifying or
booting the base. Review the archive format and trust model before implementing
the writer and reader. No registry, build-framework orchestration, new producer
trait, or VM launch in this slice.

- [x] Define `PackageManifest`, `PackageDigest`, `PublisherIdentity` and
  `VerifiedPackage` in [`tm-package`](../crates/tm-package/).
  Bind a versioned manifest to the guest architecture, ABI, required
  capabilities, entrypoint, provenance, and exact application artifacts.
  The Slice 3 development `.tinymachine` is a backend-neutral application
  archive, not a bootable image: it pins a separately verified TinyMachines
  base by exact digest.
  Keep volumes, secrets and RAM snapshots outside it. No legacy loader.
- [x] Keep signing and verification backend-neutral. Preserve the **exact
  signed application and base bytes** through verification and custody
  into the first native backend; do not rebuild, re-sign, or weaken the
  requirements. The first HVF launch and custody witness are in Slice 4.
- [x] Compress fixture members by default. Bind exact stored and decoded bytes,
  lengths and encoding to signed metadata. Authenticate all stored members
  before expansion, bound both sizes, and refuse malformed or unsupported
  encodings. Preserve already compressed inputs with identity encoding where
  appropriate; base image distribution and boot-byte checks are separate.
- [x] Seal known fixture inputs and verify them through one writer and one
  bounded reader, with an explicitly enrolled development publisher and
  independently provisioned offline trust evidence. `VerifiedPackage` grants
  no execution, egress, secrets, or storage and does not verify the base.
- [x] Bind application materialization to signed members and retain immutable
  owned bytes. Witness that replacing the verified archive path cannot change
  those bytes. Use expiring local trust evidence and an independent minimum
  generation; authenticated registry updates and durable floors are slice 6.
- [x] Witness an independent verification invocation and refusals for modified
  bytes, wrong or unenrolled publishers, missing trust evidence, incompatible
  targets, duplicate or unsafe names, and oversized expansion. Trace verification
  separately from materialization without recording payloads. These are
  development fixtures, not base, native, or release qualification witnesses.

The second-backend witness is **not** complete. [Slice 8](#8-second-backend-pinning-and-portability)
owns the open test that the same app and base digests run on another native
backend with the same guest target, and that an ineligible backend reports
the unmet capability.

### 4. One real cold launch

The accepted first target is the Apple Silicon macOS development path using
Hypervisor.framework. One-shot execution and the resident mailbox owner both
start through the same local admission and owned VM lifecycle. Keep this one
launch authority for future warm claims: reuse verified inputs and eligible
standby state, not a previous invocation's authorization. Attaching to a
running resident VM is not another launch and still needs its own grants.

- [x] Name the host-resolved `ExecutionPlan`: exact verified app and base
  digests, effective local policy, selected backend, capabilities and guest
  resources. The plan does not authorize execution; the runtime creates its
  private `AdmittedLaunch` only after reserving the slot and committing the
  signed admission decision. The client can inspect the plan and the signed
  lifecycle receipt separately, without a second plan wire format.

- [x] `LaunchRequest` becomes `AdmittedLaunch` only after fresh trust and
  policy checks, capability negotiation, resource reservation, signing and
  durable admission evidence. Only the admitted value reaches the backend.
  `RunningVm` is owned through confirmed teardown; an uncertain stop is not
  success. Local use needs no fleet account or backend service.
- [x] Assign a stable attempt ID before admission so successes and refusals
  can be read back from the same authoritative evidence. Explain what was
  requested, what policy layer or capability decided it, and what the host
  observed, without requiring trace correlation. Witness a recorded refusal
  that never started a VM.
- [x] Implement one real reference backend and one small `VmBackend` seam:
  report capabilities, start and stop. Keep backend-specific primitives out of
  the public operation. No mock success or silent downgrade.
- [x] Put low-level VM mechanics in `tm-vmm`:
  boot-artifact handoff, VMM/device setup, the vsock endpoint, resource
  enforcement and owned stop. The runtime selects a backend and admits the
  workload; the VMM executes that decision. Keep external VMM process control
  separate from native hypervisor mechanics. Do not build a second generic
  driver trait or an in-process device model for the first external backend.
- [x] `tinymachine machine run hello.tinymachine` independently verifies the app and
  bootable base under applicable trust, checks the application digest against
  an independently trusted expected digest, and checks the signed base pin
  and guest compatibility before admitted readiness. The generic package
  verifier does not require an expected application digest. Witness refusal
  of a different valid archive from the same publisher before backend start.
  Missing, mismatched, untrusted, or incompatible bases refuse before launch;
  there is no fallback to a newer or locally available base. Retain custody
  through backend handoff. Extend opt-in tracing across resolve, verify,
  admit, start, ready and stop without recording payloads or secrets.
  Native witness: boot and teardown using exact verified app and base bytes.
- [x] On a clean supported host, a signed install followed by `tinymachine machine run`
  needs no manual bootstrap, pre-pull, host Nix or Docker. Report automatic
  preparation separately from admitted readiness. If OS provisioning is needed
  (for example, access to `/dev/kvm`), diagnostics must name it rather than
  escalating privileges or switching backends.
  **Clean-host development witness:** on a separate Apple M1 Max runner
  (macOS 27.0.1, native HVF), no prior TinyMachines install, trust profile,
  cache, or state was present. The user-local install verified the detached
  signature with separately provisioned development trust and verified the
  entitlement-bearing macOS code signature. No build tooling, Nix, Docker,
  manual key generation on the target, or pre-pulled base was needed.
  - CLI SHA-256: `682343763354dbf52ff665aad1173a2d9d82a3e8a69f2feedf15cc5fddc99470`
  - App SHA-256: `a6116c93a5ffd4096bbb15b98cad46ed04420db7ca3d911d39f9faa689413291`
  - Base SHA-256: `814f5e46eb99fd5752b09e4b881a4a3672725e6693744ee236bfac674eb3103a`
  Bare `tinymachine machine run ./hello.tinymachine` fetched the exact pinned base
  in one HTTPS request (5,196,865 bytes) and cached the verified bytes. The
  second run reused that cache with the source stopped and network denied.
  | Run            | Installed preparation | Command to admitted readiness | Attempt                            |
  | -------------- | --------------------: | ----------------------------: | ---------------------------------- |
  | First download |                461 ms |                    772.154 ms | `0f86aac40a04b3609e1b08295db41845` |
  | Offline cache  |               15.7 ms |                    310.330 ms | `0cbb0966e2a3f481525394accc8e3824` |
  Each receipt confirmed stop and verified all nine attached audit records
  against the initial commitment, again on a separate network-denied verifier.
  Local evidence: `target/dev-install.BlvzkW/witness-m1/`. This qualifies the
  [development install](../README.md#witness-a-development-signed-installation),
  not official distribution or release signing.

- [x] Follow-up: discover archives with `package list`, create separate private
  evidence and local app signers on demand, and resolve a bare `run` from an
  independently installed trust profile. Native HVF witnesses bounded HTTPS
  acquisition, rejection before publication, and repeat boot from the exact
  pinned cache while the server is offline. The fixture proves the path, not
  an official install: published artifacts and release trust are not provisioned.
  This is historical Slice 4 evidence; Slice 6 replaces installed acquisition
  with self-contained launch.

  **Progress:** [`just proofs`](../proofs/README.md) proves the digest and base-pin
  equalities for `boot::verify`, `BootImage::check` and `launch::pins::check`,
  and that successful `verify_inputs` returns retain the objects accepted by
  the configured verifier/pin calls and all four observation callbacks. These
  functions are translated from Rust. The public wrapper also connects the
  attempt journal's signer fingerprint and all four scoped journal observations
  to that core, retaining the final journal state. The translated
  `assemble_boot_inputs` helper retains the verified bundle's images in
  `BootInputs`; Linux preflight and conditional start/staging, macOS worker
  rechecks, and the journal's successful frame-write ordering have separate
  proofs. The generic caller-to-backend dispatch and host filesystem and
  hypervisor behavior remain open boundaries.

### 4.1. Signed execution receipts and full audit logging

**Core gate before slice 5.** A first native boot is the input to this slice,
not permission to ship an unaudited execution path. Keep one audit owner and
one evidence format. Broker and fleet operations extend the same contract
when they ship.

- [x] Record a durable, ordered, chain-signed log from attempt allocation
  through terminal outcome. Audit verification, admission or refusal, start,
  readiness, and confirmed stop or unknown outcome at their owning boundary.
  Route the standalone signed refusal into the same log. Required decisions
  aren't sampled or contingent on a telemetry collector. No cleartext secrets
  or workload payloads. Test recovery from an interrupted append, and refuse
  new affected effects or successful completion when required evidence cannot
  commit; emergency stop still works.
- [x] Implement the portable `ExecutionReceipt` and evidence verifier in the
  [host-interface contract](plans/host-interface.md#execution-receipt-and-full-audit-log).
  Use signed Merkle roots, exact-position inclusion and append-only
  consistency proofs. Verify the independently trusted signer, ordering and
  full scoped coverage. Reject tampering, wrong-position proofs, omission and
  truncation against a known commitment. Keep an attested subset distinct
  from independently verified completeness.
- [x] Return signed high-level metadata **and the attached full scoped audit
  log** as the terminal host-interface receipt for a result or recorded
  refusal. A pending operation returns its attempt ID for receipt readback.
  Witness a real admitted run and a pre-boot refusal, then verify each
  complete receipt on a disconnected verifier with independently provisioned
  trust. Missing logs or unknown teardown must not verify as success.
- [ ] Strengthen launch-lifecycle verification beyond receipt integrity. For a
  claimed successful VM launch, require exactly one `Admitted` before any
  `Started`, then `Ready` and a confirmed stop, with no refusal in that
  lifecycle. Check the admitted application and base digests and policy digest
  against independently supplied expectations, and require `Started` to carry
  exactly the admitted machine configuration. Reject missing, duplicate,
  reordered or mismatched lifecycle events even when the signatures and Merkle
  proofs are valid. Add negative tests for each case and a native cold/warm
  receipt witness. Keep the host-resolved `ExecutionPlan` unsigned: the
  evidence signer attests to the committed launch decision, not a separate
  authorization artifact.

The native cold CLI test transfers the receipt and initial commitment for
both a confirmed HVF stop and a pre-boot digest refusal to a separate working
directory. The verifier receives an independently provisioned public key
and runs in a process sandboxed with networking denied; it checks the
outcome and complete attached log for both attempts.

### 5. Mailboxes and function-like work

**Owner sign-off:** accepted for the local Apple Silicon HVF development
scope. After a follow-up miss, the terminal audit batching change passed all
three native performance gates on the current fixture.

**Current development evidence.** The foreground broker accepts work while
one admitted native HVF VM is executing. Four outstanding requests (including
the running invocation) fill the queue. A further native Cast is refused
without acceptance or dispatch; a slot can be reused after completion. The client and CLI return the
listing `Call` reply (text and JSON), and submit a durable `Cast` with a tracking
ID but no application reply. Wrong callers and invalid input are refused without
dispatch. The lower-level probe observes filtered stdout and separate stderr.
Mailbox and stop receipts verify offline. A separate observer credential can
attach, detach and reattach to an active native Cast through the client and
CLI, with fresh output and a signed wrong-caller refusal. A foreground Call
with both grants streams native stdout/stderr before returning its reply;
`-it --json` emits NDJSON without attaching stdin. A separately authorized
stop interrupts a live native Call; submit and observe keys cannot stop the
VM. The launch receipt confirms HVF teardown and the Call receipt reports
`unknown` separately. The native crash test kills the foreground owner while
a fenced Call is streaming and a durably accepted Cast waits behind it.
The replacement broker seals the Call as `unknown` without replay; the Cast
retains its verified pre-fence prefix. An explicit restart readmits that Cast
under the current submit grant, the same artifact and policy pins, and a
fresh epoch, without changing its invocation identity. Wrong grants and
altered staging are refused; the original commit bounds replay to 24 hours.
A native cancellation test verifies both orderings: an authorized cancellation
closes a queued Cast with no dispatch fence, but cannot cancel the already-fenced
Call. The observer grant cannot cancel either. Restart refuses the cancelled
Cast even with its original staging bytes restored. A rebuilt native guest
checks relay credentials before readiness and workload credentials before
acknowledgement. The live client sees a split host-known value masked on
stdout and in the reply. A viewer paused through a 1 MiB output flood gets
an incomplete stream, but the host still seals a successful Call with
complete host-observed output. HVF returns `HV_BUSY` for a second VM in one
process; two entitled processes
can each hold a VM concurrently. One CLI foreground broker now admits two
distinct signed workloads under one evidence reservation and holds both
entitled workers at once. The primary still serves the host endpoint, and
explicit stop seals a separate teardown receipt for each worker before
confirmation. A pair exceeding its resource ceiling is refused. Native
worker loss during a fenced Call leaves the invocation `unknown` and VM stop
unconfirmed in separate receipts. Peer residency does not grant a route:
the native origin proposes both a Call and a Cast to the live peer and gets
a correlated denial for each. The source receipts record the denial; neither
proposal reaches peer admission. With an explicit one-way grant the native
origin gets the peer's actual inspected Call reply and durable Cast acceptance
before the peer finishes. The broker refuses an epoch from the previous
peer residency, enforces the shared submission budget, and links source and
peer receipts. It does not readmit guest-originated work on restart without
a fresh source invocation. On Apple Silicon,
`just coverage-check` requires the native mailbox
fixture and gates lines and regions at 90%; see
[fixture provisioning](../tools/boot-bundle/REFERENCE.md#native-mailbox-transport-witness).

**Earlier performance evidence.** The resident 1,000-sample release
baseline before the acceptance-batching change measured p95 129.6 ms for
actual Call replies and 167.6 ms for durable Cast acceptance. A 20-sample
spot check after batching measured 97.4 ms and 102.6 ms respectively. Rerun
the 1,000-sample gate on the final broker and add the live-output lane.
With the admission queue, the 1,000-sample native release run measured p95
128.1 ms for Call and 44.9 ms for idle durable Cast acceptance. The faster
Cast result does not qualify the Call or live output gates.

**Native performance qualification.** `just mailbox-perf` passed on an
Apple M4 Max (macOS 27.0.1) with 1,000 release-build samples per lane:

| Resident operation             |               Payload |       p50 |       p95 |        p99 | Samples/s |
| ------------------------------ | --------------------: | --------: | --------: | ---------: | --------: |
| Actual Call reply              |          1-byte input | 92.304 ms | 98.754 ms | 105.426 ms |      10.8 |
| Idle Cast durable acceptance   |          1-byte input | 38.423 ms | 41.577 ms |  43.684 ms |      11.7 |
| Guest write to attached client | 17-byte output record |  0.279 ms |  0.470 ms |   0.647 ms |     250.0 |

**Follow-up qualification:** `just mailbox-perf` on the same hardware and OS
with `target/post-slice5-mailbox` (the fixture with scoped application events)
ran 1,000 release-build samples per lane. The combined gate failed:

| Resident operation             |       p50 |        p95 |        p99 | p95 target |
| ------------------------------ | --------: | ---------: | ---------: | ---------: |
| Actual Call reply              | 96.504 ms | 106.276 ms | 121.377 ms |   ≤ 100 ms |
| Idle Cast durable acceptance   | 40.265 ms |  44.704 ms |  50.204 ms |   ≤ 100 ms |
| Guest write to attached client |  0.346 ms |   0.462 ms |   0.553 ms |    ≤ 20 ms |

**Current qualification:** with terminal audit batching and the shared
launch refactor, `just mailbox-perf` passed on the same hardware, OS, and
follow-up fixture
with 1,000 release-build samples per lane:

| Resident operation             |       p50 |       p95 |       p99 | Samples/s |
| ------------------------------ | --------: | --------: | --------: | --------: |
| Actual Call reply              | 62.937 ms | 72.042 ms | 77.850 ms |      15.8 |
| Idle Cast durable acceptance   | 39.241 ms | 43.526 ms | 49.159 ms |      15.6 |
| Guest write to attached client |  0.157 ms |  0.388 ms |  0.487 ms |     249.9 |

The broker still syncs acceptance and the dispatch fence separately. After
guest execution, the journal syncs the passive observations and terminal
record as one signed-record batch, then syncs the unchanged portable receipt.
Local verification requires the same complete signed log in both. A missing
or torn batch cannot establish success or make fenced work eligible for
replay. Older journal readers reject the new local layout rather than ignore
the terminal batch; old portable receipt readers need no change.

An earlier gate run missed the Call target at 100.419 ms p95. Staging now
syncs the file before creating the journal; the existing attempt-directory
barrier covers both links. The acceptance barrier and separate dispatch
fence remain intact. In three diagnostic listing Calls after the change,
commit took 31.3–33.7 ms, fencing 9.51–9.66 ms, native guest exchange
1.51–2.18 ms, and receipt sealing 37.2–41.7 ms. These traced samples were
separate from the 1,000-sample percentile runs.

Cold owner-to-socket readiness was 125–146 ms in the same run. The warm
latency lanes run serially, without saturation. Cast throughput includes
waiting between samples for the preceding receipt, unlike its acceptance
latency. Live timing uses the HVF virtual timer offset to align guest
write ticks with the client callback; it excludes receipt sealing.
Separately, the native backpressure scenarios refused a fifth outstanding
submission and completed a Call despite an unread 1 MiB output stream.
The queue holds four outstanding invocations, with up to 1,024 admissions
per residency; the host and peer body limits are 65,495 and 65,471 bytes.

**Ownership.** Keep shared message values and bounded wire framing in
`tm-contract`, the broker and its policy in `tm-runtime`, native I/O in
`tm-vmm`, and evidence in `tm-audit`. No separate `tm-mailbox` crate.

- [x] Run one explicit foreground host owner using `tm-runtime`. It holds the
  admitted VM and broker independently of any submitting or watching CLI.
  The CLI and library use `tm_client::Client` over a private local socket for
  independent sessions; authenticate callers at the broker and authorize
  submit, observe, and stop separately. The socket is not another authority.
  No installed `tm-hostd` service is required for this slice. Keep the CLI and
  `tm_client::Client` methods available regardless of local IPC support and
  refuse explicitly when the transport is unavailable. Keep Unix sockets for
  this slice; a Windows named-pipe adapter needs its own consumer and witness.
- [x] Qualify mailbox latency and throughput on native HVF using an
  already-running VM and a fixed small payload, with at least 1,000 samples
  in a release build. Gate real `Call` replies and durable `Cast` acceptance
  at p95 ≤ 100 ms, and live output at p95 ≤ 20 ms from guest write to receipt
  by an attached client. Report p50/p95/p99, payload and queue limits,
  backpressure and cold launch separately, and distinguish guest transport,
  durable commit, fencing, and receipt sealing. Do not weaken crash,
  authorization or evidence semantics to improve a timing.
- [x] Keep the Linux guest relay limited to the boot-bound mailbox, typed
  input to the signed entrypoint, and correlated replies and output. Keep
  privileged boot setup separate from the steady-state relay. Witness both
  the relay and workload running unprivileged after boot; a privilege drop
  in the workload child alone does not prove this for the relay. Package the
  guest component for the Linux target separately from the host, without a
  general-purpose `guestd`, shell, or terminal interface.
- [x] Define `WorkloadId`, `Epoch`, `MessageId`, `Call`, `Cast`, and `Reply`.
  Both submission kinds run the declared entrypoint, not a caller-selected
  shell command. Use bounded, binary, compressed messages. Specify the
  carrier's frame boundary and bound reads before buffering. Authenticate at
  the authority boundary;
  compression is not authentication. Do not mix secret and untrusted data in
  one compression context.
- [x] Route through the same host-owned broker. Use one or more vsocks only
  when isolation or backpressure warrants a separate channel, not a second
  permission path. Keep acceptance, reply, cancellation and observed stop
  distinct. Witness a correlated result and wrong-caller, stale-epoch,
  oversized and saturated-queue refusals.
- [x] Support local `Call` and `Cast` from a workload VM as well as from a
  host client. The same broker derives the guest caller's workload and epoch
  from the admitted vsock session; guest-supplied sender labels confer no
  authority. Apply explicit source-to-destination grants, the same queue and
  replay checks, and route inspection before forwarding guest output.
  Return any `Reply` only to the authorized originating invocation/session.
  Witness two distinct admitted VMs on the same native HVF host: a correlated
  guest-originated `Call`, a `Cast` without application reply, and an
  unauthorized guest refusal. Keep VM mechanics separate from broker
  authority; no direct guest link, new backend, or fleet routing.
- [x] Submit a `Cast` through the CLI and client. Return typed acceptance or
  refusal and a tracking ID, not an application `Reply`. Witness an accepted
  `Cast` execute on native HVF and read back its outcome and receipt through
  the client without a `Reply`. Witness a full-queue refusal rather than loss.
- [x] Invoke the signed workload's declared entrypoint from the CLI with
  typed input and display the actual reply in text and with `--json`.
  Use the same `tm_client::Client` operation as library callers and expose
  the execution receipt separately from the reply. Witness this on the
  native HVF backend; readiness or a receipt alone is not a result.
- [x] Stream the declared entrypoint's stdout and stderr as they arrive,
  through the same authorized invocation. Return the terminal reply and
  receipt independently of streamed output. An explicit CLI streaming mode
  displays output live; combined with `--json`, it emits newline-delimited
  JSON events rather than mixing raw bytes with JSON. Plain `--json` still
  emits one result. Witness output before completion, correct stdout/stderr
  attribution, and bounded behavior with a slow reader. This is output
  streaming, not a PTY, interactive shell, or caller-selected `exec`.
  `-it` is shorthand for the same output-only display; it never attaches
  stdin or forwards terminal controls or signals. Escape unsafe guest
  control bytes in the human view.
- [x] Allow a separately authorized client to attach to the live output of
  an existing invocation by tracking ID. The foreground streaming call
  uses the same attach path. Start with one viewer and live-only delivery;
  report the start position and any loss. No guest paths or per-application
  watch verbs. Detach or a slow viewer must not stop the invocation, which
  remains subject to owner-set lifetime and resource ceilings. Witness
  detach, a second authorized client's attach and fresh output, wrong-caller
  refusal, and explicit stop on HVF.
- [x] Witness real Linux-built, signed listing and log-following entrypoints
  on native arm64 Linux/HVF through the same client and CLI. The listing
  returns an `ls -la`-style one-shot reply; the follower streams newly
  appended lines from a declared guest log like `tail -f`, without a shell
  or a caller-selected path. Refuse requests to attach stdin or choose
  another executable. No runtime image pull or Alpine-specific log path.
- [x] Replace exact host-known secret values at the host side of vsock egress
  before exposing replies or live output. Keep bounded state across chunks of
  each UTF-8 stream, withhold invalid or uninspectable output, and report loss.
  Witness split secret matches at the receiving endpoint. Keep originals out
  of receipts, audit, telemetry and errors. Reply bodies belong to the
  workload; the mailbox does not define application-specific reply schemas.
- [x] Add durable acceptance/replay only with a real durable owner and crash
  witness. Separate commit, delivery and application acknowledgement; don't
  claim exactly-once external effects. Actor identity can outlive a residency
  epoch; restart from the recipe with fresh authority, not old keys. Recover
  explicit state and still-authorized messages, not implicit permissions.
- [x] Preserve terminal cancellation and epoch records wherever forgetting one
  would allow an old permit or request to run again. Bound their retention by
  the applicable replay window or a retained generation fence. Witness a crash
  after acceptance but before reply, and cancellation racing dispatch. An
  unresolved effect remains `unknown` until reconciled, not a reason to retry
  silently.

#### Next mailbox review gates

The [mailbox design](plans/mailbox-messages.md) and
[backend plan](plans/mailbox-backends-plan.md) own the remaining work. These are
acceptance checks for that work, not a second protocol or a new slice.

The backend trait, killed-broker witness and shared x86_64 KVM command lane
have landed. The shared scenarios now bound command-start to the admitted
mailbox socket becoming visible, separately from reply and teardown. The Mac
native run and an earlier direct Pi 5 run passed 300 ms. The owner subsequently
set Pi 4 to 500 ms while retaining 300 ms elsewhere. The approved `eccd179`
ten-launch Pi 4 batch missed 500 ms in five of ten launches. After #113 a new
approved batch at `b62722a` passed: all ten launches were below 500 ms, at most
443.1 ms, with confirmed stops and verified receipts. Protocol removal still
waits for the checks below.
The paired cold and mailbox start times passed at `453f923` on all four hosts.
The plain filter scenarios, including a reader that stops after part of the
output, passed on all four hosts on 2026-12-24. The filter item below stays open
for the removal it ends with. Each
board's limit is in its
[host definition](adrs/decisions.md#backends-and-host-definitions). See the backend plan for samples
and named test gaps; typed-fixture passes do not qualify the ordinary filter.

Pi 4 performance follow-up (diagnostic, not a protocol-removal gate): the
`bd4d34e` launch trace observed 423–433 ms through confirmed stop and
93–105 ms waiting for VM readiness, the largest measured phase. Measure CLI
entry to launch preflight and final audit seal to process exit before
optimizing guest boot. Keep traced runs separate from untraced qualification,
and do not sum overlapping or nested spans.

- [ ] **One carrier, two application interfaces.** Show the frame and size
  bounds, message directions, and completion rules together in the existing
  guest reference. Run the same small wire vectors through the host codec
  and the guest relay. A typed application may send a correlated reply; an
  ordinary application reads unchanged bytes from standard input and returns
  output and an exit status, without a control byte or special descriptor.
  Neither result confirms teardown. Keep readiness, progress and confirmed
  stop distinct; do not add another codec or application command path.
- [ ] On each required native backend, run the same unmodified filter with
  empty and nonempty input, explicit end of input, separate output streams,
  and a nonzero exit. Also stop a reader after it consumes only a prefix:
  an intact mailbox frame is not atomic consumption from a byte stream.
  Report uncertainty without inventing an acknowledgement or replaying input.
  Reuse the ordered, whole-frame, at-most-once, and nonblocking submission
  witnesses. Remove the cold-only guest protocol only after native parity
  and the readiness gate pass; retain cold boot. After that removal,
  `Client::run()` must use the common admitted launch path, not a separate
  `launch::run_cold` entry point. Input presence must not choose acquisition;
  do not add placeholder warm or restore APIs.
- [ ] **Reconnect to an open question.** An authorized client can inspect the
  broker's current structured question and submit an answer without replaying
  live output. Witness a disconnected submitter, a later authorized answer,
  and refusal of a wrong or stale answer. An output line or a blocked read is
  a hint, not approval. Keep transcript retention separate from question
  state; do not require a spool or read detection for the first witness.
- [ ] **Reserve space for evidence and stop.** Before admitting work, bound
  memory and disk use and reserve room for its terminal evidence. Replacing a
  fixed record count does not permit unbounded resource use. Witness storage
  pressure, interrupted commit, and emergency stop with an unavailable
  evidence sink. Never return a successful outcome with missing required
  records.

### 6. Build producers and signed public distribution

#### Owner sign-off checklist

Review build and distribution first, then host readiness and managed runs.
This is a summary; the detailed witnesses below govern each item.

- [x] **Keep one implementation per operation.** CLI forms, configuration,
  client adapters and artifact framing may translate inputs but must converge
  on the same operation owner. Remove duplicate publication and verification
  logic; do not register unfinished backends or producers. Unsupported
  requests must receive an explicit refusal, never a stub or fallback.
  Artifact publication is shared. Installed embedded launch now enters
  the same runtime verification as explicit launch, including enforcement
  of an independent owner base pin and durable refusal on mismatch. The
  local native installed test confirmed boot and teardown with no cache and
  a signed refusal receipt for a wrong owner pin. Installed launch now
  requires the self-contained file; the launch-time HTTPS downloader and
  base cache were removed. App-only + sidecar remains an explicit
  development input for existing witnesses, not an installed fallback.
  With native builder fixtures, `just check` passed and `just coverage-check`
  remained below the region gate (89.59% regions, 93.08% lines). `just deps`
  passed: 72 default, 76 with OTLP, 12 portable, and 77 lockfile packages
  after removing the launch-only HTTPS dependency and its closure.
  Audited 2026-12-24: launch, framing and publication each have one owner, and
  no unfinished backend or producer is registered. Fixed: the unused second
  builder selector and the repeated launch-configuration lookup are gone, a
  `mailbox serve` peer naming a model key is refused instead of losing it, and
  `base seal-builder` refuses x86_64, which no build can use yet. Owner
  decision 2026-12-24: a cold run ignores a configured model key, documented in
  `docs/operators.md`.

- [x] **Compose and seal.** Build with one signed pack, then two. Prove signed
  defaults, explicit overrides, hard requirements, deterministic pack order,
  collision refusal, and exact default and custom base pins. Preserve original
  publisher evidence and verify it again at destination admission.
  Audited 2026-12-23 at 38fdf89: `just coverage-check` passed with native
  fixtures (94.93% regions, 98.11% lines), including
  `native_pack_contribution_returns_one_mailbox_reply`,
  `base_selection_and_trust_have_no_fallback`,
  `packs_are_verified_composed_and_sealed_by_a_distinct_authority`,
  `pack_declarations_constrain_the_whole_composition` (file collisions),
  `carries_original_pack_evidence_in_signed_order` and
  `composed_packs_need_an_embedded_base_current_trust_and_their_memory_minimum`.
  This covers composing signed packs and pinned bases. It does not cover
  package version resolution or general image templates.
  Owner decision 2026-12-23, deferred to a later slice: resolving `packages`
  to versions (`build` refuses a project that lists any) and image templates
  beyond the flat, literal files `base build-template` accepts.
- [x] **Run and hand off one file.** On a qualified install, run a real signed
  example, scaffold and edit a project, and build one `.tinymachine`. Run the
  unchanged file on the disconnected M1 runner without an artifact cache or
  build toolchain. Refuse missing or altered members and wrong pins, targets,
  or trust. Qualify other backends separately using the same sealed bytes for
  the same guest target. Record first-result, cold-cache and repeat-build,
  and cold launch timings; warm VM launch remains Slice 7.
  2026-12-22, seed-built fixtures, release CLI at 214311c (ba50922 before a message-only rewrite), ad-hoc signed with
  the HVF entitlement (`sha256:3e8b6e1f...dd631`). `init`, an edit, `dev enroll`
  and `dev run` gave the edited reply in 3.71 s, then 3.49 s on a repeat; there
  is no build cache, so every build boots the builder. That file
  (`sha256:d8fcdc60...764e5f8`), a two-pack file (`sha256:42b83c1b...c9cdda`)
  and a cold one-shot file (`sha256:465c5017...3d8e3`) ran unchanged on
  `gha-runner@m1-runner` with the same hashes, fresh state, an empty
  environment apart from `PATH=/usr/bin:/bin`, and no cache directory. The
  runner's own evidence key verified the receipts. Altered app or base,
  truncated, missing or swapped base, wrong app pin, base pin, trust or ABI,
  and missing pack trust all refused with receipts; a missing trust file
  refused before any attempt (its message now names the file). Wall time on
  the runner was 1.21/0.70 s for the first mailbox call and 0.36-0.52 s on
  repeats. Cold readiness was 163-205 ms on repeats, but 374-492 ms on every
  launch with fresh state: **the first launch on a new install misses the
  300 ms target** (cause not yet profiled). Evidence:
  `/tmp/slice6-handoff.HxjwRw` on the runner.
  Disconnected rerun, same day and same unchanged files: the runner's Wi-Fi,
  its only route out, was switched off. It had no default route and could not
  reach `1.1.1.1:443` before and after the run. All three files ran with fresh
  state, every variant above refused, and no cache directory appeared. Wall
  time was 0.74 s for each first mailbox call and 0.38-0.46 s on repeats; cold
  readiness was 503 ms first, then 157-171 ms. Log:
  `/tmp/slice6-offline.2rao3i/offline.log` on the runner.
  The box stays open for a qualified install: this binary was ad-hoc signed,
  not installed from a signed candidate. The runner has build toolchains
  installed, though none was on `PATH`. Separately, `tinymachine` cannot
  launch inside another sandbox (the VM worker confines itself and macOS
  refuses a nested one); it fails closed but reports `StartUnconfirmed`,
  which does not say why.
  First-launch cost, profiled locally with `RUST_LOG=debug` spans: the extra
  time over a repeat is all durable writes before admission (creating the
  evidence key 102 ms, first app and boot trust acceptance 51 and 44 ms, in
  one trace). Running `tinymachine init` beforehand brought five fresh-state
  cold launches from 235-248 ms to 187-219 ms. Not measured with `init` on the
  runner, so its 300 ms miss stays open. Later split by operation on an
  M4 Max: Secure Enclave signing was the largest part, not the flushes. A launch
  now signs its trust entries under one certificate and only orders the writes
  before admission; the full flush that commits admission, or a refusal, makes
  them durable before a VM starts or the refusal is reported.
  2026-12-24, release CLI from 0db5f56, ad-hoc signed, a two-pack file built by
  `native_pack_contribution_returns_one_mailbox_reply`, five fresh states each,
  timed from command start to the `launch.wait_ready` span closing. On
  `m1-runner` (idle): first launch without `init` 201-290 ms (median 223), after
  `init` 134-167 ms (median 137), repeats 74-84 ms. The 300 ms target was met in
  every trial. The file and timing method differ from 2026-12-22, so this does
  not explain that run's 374-492 ms. Box stays open: not a signed install, and
  not measured on Linux.
  2026-12-26, `main` at bf928b8, `just bench-launch`'s benchmark on `m1-runner`
  (idle, as an `Interactive` launchd job), 100 launches each, until ready:
  fresh state 191 ms median, 367 slowest, 2 of 100 over 300 ms; repeat 106 and
  132, none over; warm 64 and 83, 93 over 50 ms (warm launch is Slice 7).
  A small test guest and a source build, not a signed install, so the box
  stays open.
  2026-12-26, signed candidate from `main` at 38a8d0d: Developer ID signature
  with hardened runtime and the hypervisor entitlement, in a disk image Apple
  notarized and that carries its ticket. On an M4 Max, installed from the image,
  `init`, an edited program, `run` of the folder and `build` worked (3.4-3.6 s
  each; there is no build cache). `build` signed with the install's own app
  signer. That one file ran unchanged on `m1-runner` with Wi-Fi, its only
  route out, switched off, under `PATH=/usr/bin:/bin` and with no cache
  directory. Altered app or base, truncated, missing or swapped base, wrong app
  pin, base pin, trust or target, and a missing trust file all refused. Whole
  command on the runner: 0.16-0.24 s with fresh state, 0.10-0.14 s on repeats,
  back to back. The installed `tinymachine` had been launched once while the
  runner was online: a first launch made offline stopped in the loader before
  any of our code ran, so installing without a network is not qualified.
  (Corrected 2026-12-28 under "Final signed build": quarantine stopped that
  launch, not the missing network.)
  2026-12-26, other backend: the file above failed `readiness_failed` under
  Firecracker, because arm64 HVF and Firecracker needed different guest inits
  and a signed application names one base. The guest now has one init for
  both; the Linux host asks it to listen with `TM_HOST_CONNECTS=1` on the
  kernel command line. One file built against that base then ran, same bytes,
  under HVF (M4 Max) and Firecracker (Raspberry Pi), and the good case and
  eleven bad ones gave the same results on both. Source builds, not the signed
  candidate.
  2026-12-26, disconnected rerun with that file (`sha256:e5c61607...7887526`):
  `tinymachine` built from `main` at 5fe3e39, ad-hoc signed
  (`sha256:1d8abfe6...d861308`), launched once online on `m1-runner`, then run
  with Wi-Fi off before and after all cases. The good file ran, the eleven bad
  ones refused as above, and no cache directory appeared. Whole command:
  0.16-0.27 s with fresh state, 0.10-0.13 s on repeats. The signed, notarized
  install was witnessed with the earlier base only; the sign-off candidate must
  repeat this from a signed install on the current base.
  Normal CLI and client workflows select a machine or run ID, never a
  socket path or credential file. Use one private host-state resolver with
  a `TINYMACHINES_HOME` override for isolated development and CI, inspired
  by `MVM_HOME`. The host owns endpoint allocation, discovery, credential
  custody, authorization, and cleanup. Reuse the existing mailbox transport
  for transient replies and live output; no second broker or CLI-only path.
  The local native two-pack test now witnesses installed
  `run FILE --input FILE` in reply-only and streaming modes using an isolated
  `TINYMACHINES_HOME`, no caller-managed socket or credentials, both stdout
  and stderr, and independently verified stop. The typed client also refuses
  oversized input before making an attempt and reports an incomplete stream
  separately from a confirmed stop after a viewer failure. This is local
  HVF, not the disconnected handoff. Long-lived mailbox control and the
  managed-run track are separate.
  The native scaffold witness used `init PROJECT`, edited the C entrypoint,
  verified the edited source digest in the build report, built one file,
  and verified installed-mode HVF teardown with an independently
  provisioned local profile. Machine
  `sha256:0902356c7430f052f8bc6f43770b9719b1d40dc3ea1f1d3e8e355aee7574f89d`,
  stop attempt `6b55932cdbdba462427673116ab4d1eb`. `just check`,
  `just coverage-check` (90.07% regions, 93.57% lines), and `just deps`
  passed with native fixtures. No dependency changes.
  The locally exercised handoff candidate is
  `sha256:5076ffb78699b289f86cbfe9e7ebba674b1250e9f06b97484ea6674166d0e561`,
  confirmed-stop attempt `e00b873c0bf7377db13cd6c319eed693`. Stage the same
  file and executable on the authorized runner with independently supplied
  test trust and a newly generated runner evidence signer. Process-scoped
  network denial is a separate witness from physical host disconnection.
  On `gha-runner@m1-runner`, the transferred file and entitled CLI matched
  their local SHA-256 pins (CLI
  `c9a3447f2964939e2787f9871690083723d8f21f04a241ee86699e79bea122b6`).
  With process-scoped outbound IP denied, fresh host state, no artifact
  cache, and a restricted system PATH, `run --input input --stream --json`
  returned both filenames and the expected stdout and stderr. Independent
  verification using the runner-generated evidence public key authenticated
  the nine-record invocation receipt `972eae5e4b1d1bf97add5d1d07f3d07e`
  and confirmed-stop receipt `6c38cfc52f3a67d72c3033c30b82c79a`. No private
  keys were transferred and no host network settings were changed. Evidence:
  `/tmp/slice6-handoff.O3MOfAt4` on the runner. This qualifies a second-host
  run under process network isolation, not physical host disconnection.
  The typed candidate superseded that witness: machine
  `sha256:7eb8064f4a91cabd9d39200b6a2d0bd35b7e7362f99478aa9c72f173c03389a8`
  and CLI `sha256:a539f283659546b8a37b28b544810c90bb5e673fb39ee84a86a92a04a38a8758`
  matched locally and on `gha-runner@m1-runner`. Under process-scoped IP
  denial, the runner verified reply and stop receipts
  `2d861c79a8b03feb4a9d4bc76cfeaf20` and
  `9b731c68081e6411d8be149924420572` (nine records each), and input refusal
  `850faeb5664a3603581ff543694a10d2` (two records, no dispatch fence,
  output, or reply) with separate confirmed stop
  `04d86143bcb1aec55c0b23dd5d2357c5` (nine records).
  Evidence is in `/tmp/slice6-typed.asAfAPUH` on the runner. The fresh state
  held only runner-generated evidence keys and receipts; no private keys
  were transferred or host network settings changed.
  Keep `run` as the everyday verb: request a workload result, optionally
  show live output, and report teardown separately. Do not make users select
  mailbox Call/Cast or provision IPC. Preserve those semantics internally;
  never silently turn a request for a reply into durable background
  submission. Expose background lifetime only when the host can own and
  witness it. Prefer the existing implementation and dependency graph
  over another transport or orchestration layer.
  `just check`, `just coverage-check` (90.05% regions, 93.54% lines), and
  `just deps` passed with the native fixtures. The socket-free path reuses
  the workspace's existing randomness provider; the dependency graph stayed
  at 72 default host, 76 with OTLP, 12 portable, and 77 lockfile packages.
- [x] **Prove typed mailbox boundaries.** Witness typed inputs and replies
  over the existing mailbox. Keep credentials and endpoint bindings
  host-owned, and refuse unsupported service requirements. Real PostgreSQL
  connector qualification is deferred to Slice 9, not a Slice 6 gate.
  Claude Code must complete one real streamed noninteractive model turn
  with an end-user API key held by the host. Its offline mailbox version
  witness below does not close this gate. Qualify Python after the Claude
  turn, using the same pack and software-disk path.
  Credential use must be bound to the destination host and port, named
  action, caller and live session ([decision](adrs/decisions.md#guest-boundary-and-external-effects)).
  The upstream origin, port and route are fixed in the source. The
  [fixture witnesses](plans/assurance.md#the-existing-service-grant-stays-with-its-admitted-invocation)
  exercise local submission authorization, live correlation, replay refusal,
  peer isolation and action checks. They use a scripted guest and redirected
  local service, not a production-port or native guest witness. Signed-sender
  identity and distinct OS-user authorization remain unverified.
  The first signed mailbox contract supports empty and nonempty UTF-8
  payloads on the existing Call path. Pack contracts must agree. Admission
  authenticates each publisher declaration; the owner refuses invalid input
  before durable submission and withholds replies of the wrong type. Local
  native HVF witnessed the typed reply, signed input refusal with no dispatch
  fence, wrong-type reply withholding, and confirmed stop. Machine
  `sha256:6ccaa9281db2985d288d7020190983ac661a24c2f665ff749c8e135c96bee9de`,
  confirmed-stop attempt `934ce09b209df52a00cb58e4a0329a41`. This does not
  qualify structured application schemas or a PostgreSQL connector.
  2026-12-24, at 0db5f56 on Apple silicon:
  `native_sealed_claude_completes_one_streamed_turn_with_a_host_held_key`
  passed with an end-user key held by the host: one streamed reply, receipt
  events `ModelFenced` and `ModelCompleted`, confirmed stop. Python from a pack
  passed in the same day's `just coverage-check`. Box stays open: neither runs
  on Firecracker, which has no software disks.
  Software disks on Firecracker, in order (tick only against a witness):
  - [x] Guest kernel has device-mapper, dm-verity, `dm-mod.create=` and ext4,
    built and booted on x86_64 and arm64. 2026-12-24: x86_64 built and booted;
    arm64 booted under Firecracker 1.19.0 on a Raspberry Pi 4.
  - [x] The shipped guest program, not a test fixture, mounts `/software/NAME`
    over the verified devices. Before this, `base build-init` mounted no
    software disk on any backend.
    2026-12-24, Apple silicon, with this program in the Claude and Python
    fixtures: `just check`, `just coverage-check` (94.78% regions, 98.02%
    lines), `just deps` and `just bdd` (40 scenarios) passed. No live model
    turn was run.
  - [x] Firecracker attaches the machine file as one read-only drive, with the
    software profile's memory and verity tables taken from signed evidence.
  - [x] Both sandboxes admit the drive, and receipts say the guest kernel does
    the block checking (`guest_checks_disks`).
  - [x] Witnessed on x86_64 and arm64, including a disk changed while the VM
    runs; then Python from a pack and one live Claude turn. 2026-12-24, x86_64
    (Firecracker 1.17.0, not the pinned 1.19.0):
    `native_guest_checks_its_software_disks` passed under both sandboxes; two
    disks read in full, and one byte changed before boot refused the launch.
    PR #96's KVM check then ran the same test under both sandboxes with the
    pinned Firecracker.
    2026-12-24, arm64 (Raspberry Pi 4, Firecracker 1.19.0, `bubblewrap`; no
    Landlock there, so the built-in sandbox refused): the same test passed once
    its disks had 4096-byte ext4 blocks. With 1024-byte blocks the guest
    refused to mount them, which the Python and Claude fixtures also had;
    `package` now refuses to sign such a disk.
    2026-12-24, x86_64 (Firecracker 1.17.0): a disk block changed under a
    running guest was refused on its next read, in a booted guest under both
    sandboxes and in a restored one under `bubblewrap`. The arm64 case
    passed on a Raspberry Pi 5 in main's `KVM ARM64` run at dbd71c4.
    2026-12-24, arm64 (Raspberry Pi 4, `bubblewrap`):
    `native_guest_runs_python_from_a_software_disk` booted the Python disk and
    got its exact output. It boots the disk directly, not through
    `build --pack`, and CI skips it for want of the disk.
    2026-12-24, same host: `native_claude_runs_from_a_software_disk` completed
    one live Claude turn with a host-held key (`ModelFenced`, then
    `ModelCompleted`). The guest ran the builder-profile kernel: the Firecracker
    workload kernel lacks what Claude Code needs (`futex`, `epoll` among them).
    The disk was sealed by the test, not by `build --pack`.
    That run predates plain-program `run --input`; the case has since been
    updated for it and not rerun on the host.
    2026-12-25, x86_64 (Intel host, Firecracker 1.19.0, both sandboxes):
    `native_guest_runs_python_from_a_software_disk` passed, and
    `native_claude_runs_from_a_software_disk` booted the builder-profile
    kernel and printed Claude Code's version, without a key, so no model turn.
    The Python test had been sending no input to an app that requires one, on
    every architecture; it was not rerun on arm64 after the fix.
    Later the same day, same host, `bubblewrap`: one live Claude turn completed
    from the x86_64 disk with a host-held key (`ModelFenced`, then
    `ModelCompleted`), the first since the mailbox became the only guest mode.
    The disk was sealed by the test, not by `build --pack`.
    Also that day, Apple silicon under HVF, `main` at 561653c: the same turn
    completed. Its Claude disk predated the x86_64 option added to
    `claude-fixture.sh`, which leaves the arm64 disk unchanged.
    2026-12-25, arm64 (Raspberry Pi 4, Firecracker 1.19.0, `bubblewrap`), the
    same day's `main`: the same turn completed, so all three backends have a
    live turn since the mailbox became the only guest mode. The fixed
    `native_guest_runs_python_from_a_software_disk` passed there too.
  The native fixture run passed `just check`, `just coverage-check`
  (90.07% regions, 93.58% lines), and `just deps` with no dependency changes.
  2026-12-25, #145: a typed contract witnessed in a real guest on every
  backend (`tests/features/typed.feature`): text in and back, non-text input
  refused before dispatch, a non-text reply withheld. Apple HVF (`just bdd`),
  Firecracker x86_64 (`KVM`, run 51857631298) and arm64 (`KVM ARM64`, run
  51857629892, Raspberry Pi 5). Still open: Claude and Python on x86_64, and
  live turns again, since both ran before #140. Signed-sender identity and a
  distinct OS user are deferred to the signed-sender work (owner,
  2026-12-25). CI reports the arm64 Claude and Python disk tests, and the Mac
  live turn, as passing when their disk or key is absent: that is a skip, not
  a witness.
  2026-12-26, closing: `native_python_runs_from_a_signed_pack` passed on
  x86_64 (Intel host) and arm64 (Raspberry Pi 4), both under `bubblewrap`.
  `package seal-pack` signs the Python disk, the machine takes its evidence and
  bytes from that pack, the guest returns CPython's exact output, and launch
  refuses the same machine without trust in the pack's publisher. The test
  composes the machine itself: `build --pack` runs only on Apple silicon, where
  `native_sealed_python_computes_offline_from_a_pack` covers it. The Pi's disk
  predated the current `python-fixture.sh`. The x86_64 and arm64 live turns and
  the typed contract are recorded above; Linux refusal of an unsupported
  requirement is `refuses_mixed_mailbox_backends_before_starting_either`.
  Signed-sender identity and a distinct OS user stay deferred, so credential
  binding to a caller is witnessed with scripted guests only.
- [x] **Close the remaining distribution scope.** Qualify or explicitly defer
  full-image builds and Buildroot, curated bases and OCI/external rootfs
  imports, static Python/TypeScript authoring and version pins, and registry
  fetch, publisher trust, and revocation including rollback refusal.
  Owner decision 2026-12-22, deferred to a later slice: full-image Yocto and
  Buildroot builds, OCI and external rootfs imports, the curated base catalog,
  Python/TypeScript declarations and decorators, and registry fetch and public
  packs. The existing revocation and rollback checks stay.
  Audited 2026-12-24: publisher trust, revocation and rollback refusal are
  implemented at launch admission; `a_revoked_publisher_key_is_refused_at_admission`,
  `refuses_a_revoked_boot_manifest` and the malformed-trust rows in
  `refuses_missing_stale_rolled_back_or_revoking_trust` close the gaps found.
  Rollback history applies at launch admission only; `inspect`, build and
  pack capture check the current snapshot without it.
- [x] **Finish the separate host review.** Review the existing `doctor`
  evidence and qualify managed runs that outlive the CLI: list, inspect,
  stop, logs, and wait. Witness durable refusal, normal exit, authorized
  stop, uncertain teardown, and denied logs and outcomes.
  Audited 2026-12-24: every item under "Host readiness and managed runs" is
  implemented and witnessed on HVF; uncertain teardown under a live owner is
  `worker_loss_keeps_stop_unconfirmed`. Owner decisions 2026-12-24: `doctor`
  for Firecracker and removing old runs are deferred, and `ps` showing run
  states without a grant is accepted (all grant files belong to one OS user).
  Stays open: managed runs and `doctor` do not yet work on every backend.
  Witness the [guest boundary](adrs/decisions.md#guest-boundary-and-external-effects)
  from inside a guest on each required native backend: no network interface
  other than `lo`, and a direct external connection fails. Source review found
  `NETDEVICES` disabled and no configured NIC; that is not a guest-native
  witness.
  2026-12-24, #137: witnessed from inside a guest. The test program exits 0
  only if `lo` is the sole interface and a connection to an outside address
  has no route. It passed on Apple HVF (`just bdd`), on Firecracker x86_64
  (`KVM`: the BDD scenario and `native_guest_checks_its_software_disks`) and
  on Firecracker arm64 (`KVM ARM64` on a Raspberry Pi 5, run 51706142421,
  `bubblewrap` only; the disk test, not BDD).
  2026-12-25, #141: managed runs witnessed on Linux. The five scenarios of
  `tests/features/detached.feature` (start, call, logs, stop and wait; the
  long names; durable refusal; another grant refused; a dead owner never
  reported stopped) passed on Firecracker x86_64 (`KVM`, run 51843809227)
  and arm64 (`KVM ARM64`, run 51843807230, Raspberry Pi 5), as did the
  guest-network scenario. Uncertain teardown under a live owner
  (`worker_loss_keeps_stop_unconfirmed`) is still witnessed on HVF only, and
  `doctor` for Firecracker stays deferred, so this box stays open.
  2026-12-25, #144: a lost virtual machine under a live owner is recorded as
  `unknown` / `stop_unconfirmed` on Apple HVF (`just bdd`), Firecracker
  x86_64 (`KVM`, run 51850232120) and arm64 (`KVM ARM64`, run 51850229152,
  Raspberry Pi 5). Ticked with the owner's approval; `doctor` for
  Firecracker and removing old runs remain deferred.
- [x] **Validate the sign-off candidate.** Match supported client and CLI
  behavior in text and JSON. Pass `just check`, `just coverage-check`, and
  `just deps`. Record exact witnesses and explicit deferrals; do not count
  a skipped, mocked, or merely configured lane as qualification.

**Every backend (owner, 2026-12-24).** A feature is not done until it passes
on every backend: Apple HVF and Linux Firecracker on x86_64 and arm64. A box
that rests on HVF witnesses alone stays open.

Compose and seal, ticked above: 2026-12-27, `typed.feature` composes one signed
pack's file into the base and the guest replies only if it is there. It passed
on Firecracker x86_64 (`KVM`, run 52079241701) and arm64 (`KVM ARM64`, run
52079727827). Still HVF only: the two-pack mailbox witness and composing
software disks through a build. `package seal` now composes packs around an
already compiled program on Mac or Linux, for either architecture, with no
builder. `build` still produces arm64 programs only.
2026-12-27, a signed software-disk pack composed with `package seal` (with
`build` on HVF) booted and the program read its file: HVF locally, Firecracker
x86_64 (`KVM`, run 52218804079) and arm64 (`KVM ARM64`, run 52219649015). That
is one disk through `package seal`, not two packs.
2026-12-28, `typed.feature` now composes two signed packs and the guest replies
only with a file from each. It passed on HVF locally; the pull request's `KVM`
and `KVM ARM64` jobs run it on Firecracker.
Owner decision 2026-12-28, deferred past Slice 6: building from source on x86_64
programs and on Linux hosts. `build` stays macOS and arm64; `package seal` covers
the others with an already compiled program.
2026-12-28, the client library records every build and seal, so library callers
and the command write the same operation log.

#### Sign-off record (2026-12-28)

Gates on `main` at 0e8d1c0, Apple silicon, all passed: `just coverage-fixtures`,
`just check` (605 tests, 4 ignored), `just coverage-check` (94.52% regions,
98.02% lines), `just deps` (72 packages, 107 in the lockfile) and `just bdd`
(66 scenarios ran, 1 skipped).

Witnessed on HVF, Firecracker x86_64 and arm64: the command scenarios, a
signed software disk composed by `package seal`, two signed packs, the typed
contract, managed runs, and the guest having no network. Witnessed on HVF
only, the platform `build` supports: `build`, `base build-template` (both a
default and a user template now boot and the guest reads each one's file), the
builders, the two-pack mailbox test
and `worker_loss_keeps_stop_unconfirmed`. #204 and #209 passed every required
check and the `KVM ARM64` job.

Accepted gaps (owner, 2026-12-28): usage errors print text even with `--json`; the package
list, evidence-only `init`, `trust enroll` and launch from `--config` or the
installed profile are command-only; a typed reply refused under `run` reports
the generic JSON reason `mailbox_call_incomplete`.

Decided by the owner, 2026-12-28. Ticked here: the producer trait, builder
selection (Buildroot deferred), lowering `tinymachine.toml` (Python and
TypeScript deferred), the headless builder as the normal path (#50: `just
builder` on the M1 runner, which has no Nix, then hello replied), default and
user templates, composing packs, and Nix and BitBake source builds (entrypoint
builds; full images deferred).

Deferred past Slice 6, and left unticked:

- publishing and qualifying the builder image, and the signed hello at the top
  of the quickstart: nothing is published, and there is no release trust
- the official registry and public packs
- unversioned package resolution
- OCI and rootfs imports, curated bases, the decorator SDK and their witnesses
- the signed revocation feed and the public-registry witness

First item of the registry work: pack policy and typed service and secret
bindings. Packs compose on every backend but cannot yet declare these.

Signed install of the final candidate, 2026-12-28, `main` at 905189f: Developer
ID signature with hardened runtime and the hypervisor entitlement, in a disk
image Apple notarized and that carries its ticket. On an M4 Max the copy taken
from the image compiled the guest init, sealed a base, ran an edited project and
built one `.tinymachine` file. On `m1-runner`, installed from the same image and
launched once online, that file ran with Wi-Fi off and no default route, under
`PATH=/usr/bin:/bin` and with no cache directory. Altered app or base,
truncated, missing or swapped base, wrong app pin, base pin, trust or target and
a missing trust file all refused. The 12 receipts verified on the runner. Whole
command: 0.20-0.26 s with fresh state, 0.13-0.15 s on repeats.

Limits: the builder and base were signed with development keys, since there is
no release trust; a first launch without a network is not qualified; this file
had no pack and was not run under Firecracker (both witnessed earlier, above and
in the one-file box). The one-file box's pack-policy and service-binding items
are deferred with the registry work.

#207 and #211 landed on `main` while this ran and are not in the signed build.

Final signed build, 2026-12-28, `main` at 1e2b24a, same signing and
notarization (disk image `sha256:acaa118d...7b32bb`, `tinymachine`
`sha256:ccefa710...56fde7`). It replaces the 905189f candidate, whose
`base build-init` made bases that booted under HVF and failed
`readiness_failed` under Firecracker: the builder compiled `guest-init.c`, and
only source builds compiled the init that could wait for the host (#218 made
them one). The installed copy ran `build-init`, sealed a base, signed a pack
that supplies a file, and built one `.tinymachine` file whose program prints
that file. The same file (`sha256:9a794f1a...096c36ef`) ran under HVF (M4 Max
and, offline, `m1-runner`) and under Firecracker (Raspberry Pi 5, with the
Linux CLI built from source at a6c649f, which #218 does not change). On each,
the good case printed the pack's message, 14 altered, mistrusted or
wrong-target cases refused, and all 35 receipts verified. On `m1-runner` it was
the build's first launch there, with Wi-Fi off, no default route,
`PATH=/usr/bin:/bin` and no cache directory. Whole command, fresh state and
repeat: M4 Max 0.18-0.21 and 0.11 s; `m1-runner` 0.23-0.31 and 0.12-0.16 s;
Pi 5 0.24-0.27 and 0.14-0.17 s.

First launch: a freshly notarized build copied from a quarantined disk image
hung on `m1-runner` with the network on and with it off, both as a bare binary
and as a stapled app bundle; without the quarantine attribute it launched
offline in about 2 s. The likely cause is an approval dialog that a headless
machine cannot answer; this has not been confirmed on a screen. The offline
run above used a copy without the attribute.

Still open: development keys (there is no release trust); what a person sees
on the first launch of a downloaded copy; no automated test boots a
`build-init` base under Firecracker; a failed guest compile reports only "could
not read the complete builder result".

Before shipping: a human security review of the sandbox.

#### Host readiness and managed runs

Review these operations separately from builds and distribution. They reuse
the host lifecycle and do not reopen the signed-off Slice 5 mailbox scope.

- [x] Add `tinymachine doctor` using the same host and backend capability
  checks as foreground `run`. Report actionable diagnostics without
  installing anything, escalating privileges, or switching backends.
  - A passing result means the current executable on the current host
  passed the named backend availability and entitlement checks. Report
  checks that could not be performed explicitly. Readiness does not prove
  VM creation, artifact verification, or workload admission.
  - Expose the same typed result through `tm_client::Client`, CLI text, and
  `--json`. Document stable reason codes and a nonzero refusal exit status
  for unsupported hosts, unsupported backend selections, and failed
  readiness checks. Give an actionable next step where one exists;
  never apply it automatically.
  - Witness entitled and unentitled copies of the same executable on
  `gha-runner@m1-runner`. With the valid signed cold fixture, witness
  foreground `run` succeeding when entitled and retaining durable refusal
  evidence when the shared readiness check fails. Cover unsupported host
  and explicit backend refusal, and verify matching client, text, and JSON
  behavior. `doctor` creates no attempt, reserves no resources, starts no
  VM, writes no evidence, and makes no host changes.
  - Keep artifact and trust checks, builder and registry probes, and
  managed-run diagnostics out of this increment. Run `just check`,
  `just coverage-check`, and `just deps`; record the exact witnesses,
  dependency changes, and anything not witnessed before checking this box.
  - Development evidence: entitled and unentitled binaries on `m1-runner`,
  signed cold launch and durable preflight refusal, a verified development
  install with no diagnostic state writes, and unprivileged Debian x86_64
  refusal in text and JSON. `just check`, `just coverage-check` (90.02%
  regions, 93.42% lines), and `just deps` passed. `tm-runtime` now includes
  the existing portable `tm-vmm` crate on non-HVF targets; no new packages
  or lockfile changes. HVF query failure and unreadable entitlement were
  tested by injection, not reproduced on hardware. No release signing or
  Linux VM launch was qualified.
- [x] Add list, inspect, stop, logs and wait for runs that can outlive the
  CLI. Use one host-owned lifecycle and authorization path for the CLI and
  future Studio clients. Inspect reads back admission and lifecycle evidence
  by attempt ID, including refusals, in human-readable and machine-readable
  output.
  - `machine run --detach`, `machine ps|call|logs|wait|stop`, plus `machine inspect RUN_ID`, over
    `Client::serve_run`, `list_runs` and `open_run`. The owner is the CLI run
    again in its own process group, given one serialized start request. A run
    serves until stopped, with no submission count, idle, lifetime or call
    deadline (owner decision 2026-12-10: no arbitrary limits). Foreground
    `mailbox serve` and `run --input` kept their earlier bounds until both the
    command and the limits were removed. The queue
    still holds four outstanding invocations. Client serving is now the single
    `serve_mailbox(options)` entry point.
  - Native HVF: `managed_runs_outlive_each_command_on_native_hvf` covers
    start, discovery, calls, streaming, logs, wait, stop, receipts, `inspect`
    of a run and of a refused start, a second start refused for the launch
    slot, and a killed owner reported `lost`, not stopped. A one-off run idle
    for 362 s still answered. `just check`, `just coverage-check` (90.04%
    regions, 93.80% lines) and `just deps` (72 default, 77 lockfile) passed.
    Not covered: removing old runs, and Linux.
- [x] Give local users a discoverable run reference so routine calls do not
  require copying socket paths and credential filenames from the fixture
  guide. A reference identifies a run, not a grant; keep submit, observe and
  stop authority separate. Witness discovery and use from separate CLI
  invocations, including refusal with the wrong grant.
  - The launch attempt ID is the reference. Each run holds separate submit,
    observe and stop grant files; the native witness refuses an unknown grant
    for every operation and the observe grant used to stop or call. The files
    belong to the operator's user, so they do not protect against that user.
- [x] Make a failed attempt diagnosable from its ID. Report the failed stage,
  whether guest work could have run, what evidence exists, and a safe next
  action when known. Witness a bad package pin, a denied caller, an application
  failure, and an unknown invocation outcome in human and JSON output. Do not
  turn durable acceptance into a reply or suggest blind retry of unknown work.
  - `inspect ID` explains a failure from the receipt's own events: stage,
    whether guest work may have run, and a next action only where one is
    known. It never advises resubmitting dispatched or unknown work. It now
    reads invocation and control attempts too; a launch-only check had refused
    them. An attempt without a receipt is reported incomplete.
  - Native HVF witnessed a wrong application pin, a denied caller, an
    application failure and an invocation interrupted to `unknown`, in text
    and JSON. `just check`, `just coverage-check` (90.12% regions, 93.85%
    lines) and `just deps` (72 default, 77 lockfile) passed.
- [x] Scope logs and wait to an authorized run. Keep guest output separate
  from host evidence and mailbox replies. Logs are unbounded in total size
  (owner decision 2026-12-21, per no arbitrary limits); they are read and
  written in fixed-size chunks, never held whole in memory, and the audit
  record carries counts and digests, not content. `wait` reports the
  host-owned terminal outcome, not a log line or a missing process. Witness
  a normal exit, an authorized stop, an uncertain teardown that is not
  reported as success, and denied access to logs and outcomes.
  - Witnessed: authorized stop, an owner killed without a result (not reported
    as success), and denied logs and wait. Uncapped log storage is now the
    decision.
    Owner decision 2026-12-22: an authorized stop is a managed run's normal
    end, and no separate exit path is added. This settles the normal-exit
    witness in this item.
  - `RunHandle::logs` took the whole log with `fs::read` into a `Vec`; it now
    hands one chunk at a time to a callback, and `machine logs` writes each as it
    reads it (the JSON shape is unchanged). A unit test streams 20,000 chunks,
    skips a partial tail, refuses a wrong grant and stops at the first
    callback error.

#### Build producers and distribution

- [x] Extend the existing offline `package inspect` for the installed
  workflow in human-readable and JSON output. Reuse configured app trust
  rather than requiring users to repeat fixture flags. Show the verified app digest,
  pinned base digest, declared entrypoint and mailbox contract, and resource
  requirements. Label these as package declarations, not evidence that the
  base has been verified or that any host has admitted a run. Keep this
  separate from inspecting a run by attempt ID.
  - `package inspect FILE` now takes the app and pack publishers from
    `installed.toml`; explicit trust flags remain all-or-none. Launch and
    inspect share one pack verifier. Tests cover the installed profile, a
    signed mailbox-ABI contract, missing pack trust and partial flags, and
    that inspection creates no evidence state. `just check`,
    `just coverage-check` (90.12% regions, 93.66% lines), and `just deps`
    (72 default, 77 lockfile packages) passed with native fixtures.
- [ ] Put the signed hello workflow first in the local quickstart: on a
  supported installation with release trust provisioned, run the archive
  without an account and use the declared mailbox to get a real reply.
  Keep operator trust provisioning and developer signing in separate guides.
  - Written and witnessed so far, box left open: the README now leads with
    a quick start (`docs/quickstart.md`) that runs a signed hello, with
    separate operator (`docs/operators.md`) and developer
    (`docs/developers.md`) guides. `examples/hello` replies `hello` to one
    mailbox Call. On native HVF the managed Nix builder built it and the
    plain `run` printed `hello` and `VM stopped; execution receipt: ...`
    (`native_examples_reply_and_refuse_outside_the_grant`, with an empty
    input file). That witness used development trust. There is still no
    release trust and no published signed hello, so the quick start's
    "release trust provisioned" condition is not yet met and the box stays
    unchecked.
- [x] Qualify one working source starter and one builder before broadening
  the authoring quickstart. From the starter, edit a reply, rebuild and seal,
  then get the changed reply through normal verification and admission.
  Use explicit developer trust enrollment, separate from release trust.
  Make toolchain provisioning explicit; do not require hand-editing digest
  pins or following the fixture key ceremony. Record the exact transcript,
  elapsed edit-to-reply time, and manual setup steps.
  - Witnessed on native HVF with the managed Nix builder
    (`native_dev_loop_shows_an_edited_reply`, `TM_NIX_BUILD_FIXTURE_DIR` and
    `TM_SLICE5_MAILBOX_PROBE_DIR` set). Transcript: `dev run` before enrolling
    refuses and names `dev enroll`; `dev enroll` reports `enrolled`, then
    `already_enrolled`; `init hello` then `dev run hello --input empty` replies
    `hello`; after changing the reply in `app.c` the same command replies
    `goodbye`, `confirmed_stop`. Edit to reply took 3.4 s and 3.6 s in two
    runs, almost all of it the managed build. Only the newest archive is kept
    under the state directory's `dev/`.
  - Manual setup, in full: an operator provisions `owner-build.toml` (the
    builder, its pins and trust, the workload base and its trust). The
    developer runs `dev enroll` once. There is no digest to copy, no run
    configuration, and no signing key path: `dev run` signs with the local
    signer and pins the digest it just built, and verification and admission
    are the same as `run`. `dev enroll` records `DeveloperEnrolled` in the
    signed operation log, trusts only this machine's own key, and has no
    expiry; deleting `keys/app.trust` withdraws it.
  - Owner decision 2026-12-23: the `dev` command is gone, with no alias. `run`
    takes a project folder or a file. The first successful build from a folder
    enrolls the local signer, so there is no enrollment step; `trust enroll`
    does it on its own for files packaged by hand. A folder run with no
    `--input` calls a mailbox machine with empty input. The transcript above
    records the earlier command names.
  - Not yet true: no builder or base is published, so the operator file is
    still made by hand from fixtures. `init` now writes the hello starter, so
    cold-ABI tests write their own entrypoint.
- [x] Add one tested example beyond hello that demonstrates why the boundary
  matters: for example, an artifact checker that returns a typed result for
  fixture input. Show the reply beside independently verified host evidence
  and demonstrate refusal outside the grant. Use already qualified
  capabilities; do not require host directory access, secrets or public ingress.
  - `examples/checker` replies to one mailbox Call with a JSON verdict. A
    source project may now use a mailbox base without a pack. On native HVF
    the managed Nix builder built it; it accepted a clean file, rejected
    trailing whitespace, and was refused `resource_ceiling` under a 64 MiB
    owner limit. `inspect` verified that refusal and reported no guest work.
- [x] Add an internal `WorkloadImageProducer` trait: pinned inputs and a
  guest target produce a `CandidateImage` with build provenance. Each
  implementation owns its toolchain-specific build and shares the headless
  builder infrastructure. All candidates go through the same verification,
  verified-boot preparation, health checks and sealer. A builder cannot grant
  runtime authority.
- [x] Let users select one builder for source builds in `tinymachine.toml`.
  Default to Nix only for a source build with no builder specified. Qualify
  Nix and managed Yocto (BitBake) first, then Buildroot as a third selectable
  implementation. Refuse unavailable or incompatible selections without
  falling back. Provision only the selected toolchain in the builder.
  - Configuration and exact dispatch are implemented: `[source] project`
    defaults to Nix, with `builder = "nix"`, `"bitbake"` (`"yocto"`), or
    `"buildroot"` as explicit choices. An external rootfs import does not
    select a builder. `WorkloadImageProducer` resolves only among explicitly
    provisioned implementations for the requested target; missing and
    ambiguous matches refuse. The HVF Nix and BitBake C-entrypoint adapters
    each returned an artifact that booted through `run`; full image
    production and Buildroot still need independent witnesses.
- [ ] Build and own the headless Linux builder image in TinyMachines. Use
  MVM's ABI 2 separation as the reference: the image recipe produces the
  Linux kernel and base, and TinyMachines supplies version-compatible init,
  job-runner, and privilege-drop helpers in an independently verified boot
  payload. Publish and verify exact image and payload identities and enforce
  their target and ABI compatibility. Do not ship dependencies on MVM or
  `mvm-images`, or retain a legacy builder boot path. An existing signed MVM
  ABI 1 set may be used only as a separate development witness; its signed
  bytes and ABI declaration must not change.
  - Keep the producer flake a small host/target matrix; share ext4 assembly
    across per-toolchain recipes and keep guest payload sources separate.
    The flake, image assembly, payload, and per-engine toolchains live in
    `crates/tm-build/builders/`; the Rust producer adapters live in
    `crates/tm-build/src/builders/`. BitBake is the engine for the Yocto lane.
    Expose arm64 and amd64 base recipes to both Linux and macOS developer
    hosts. These outputs do not qualify a native runtime or managed builder.
  - `tinymachine base seal-builder` (`Client::seal_builder`) now signs a
    builder's kernel, payload, base and lock digests under one manifest and
    records `BuilderSealed`. It was only a test helper before; the provisioning
    tests now build through verification with builders sealed by this one
    function. `just check` and `just deps` passed; coverage was not re-measured
    because the native fixtures were deleted (see the handoff note). Still
    open here: a reproducible, one-command assembly of the kernel, payload and
    base from this repo, publication, and qualification of the signed set.
  - The HVF boot layout no longer caps the kernel at 8 MiB and the
    initramfs at 24 MiB. `Layout::plan` keeps the old offsets for anything that
    fits them and moves the initramfs and device tree up (2 MiB aligned) for
    larger inputs, refusing only what cannot fit guest RAM. A unit test shows
    the small case unchanged and a 38 MB kernel with a 40 MiB initramfs placed.
    It was not run natively because the fixtures are gone. This is the first
    step of seeding the builder from a stock distro arm64 kernel (Alpine 7.3.9
    virt, 38 MB, with virtio-mmio, virtio-blk, vsock and ext4 as modules).
    The Alpine kernel is only that bootstrap seed and is never shipped. Our
    kernels start from `tinyconfig`; `build-kernel.sh` now also refuses
    a build that enables modules, any network device, wireless, USB, sound,
    graphics, input, PCI, ACPI, storage buses, power management, swap or
    tracing and debug features, and records the Image size. That list is a
    floor to extend as more is found. It has not been exercised on a real
    kernel build yet (the Linux environment is gone), so it may need
    adjusting when the first build runs.
    Still needed before it builds anything: a module-loading init, an offline
    root filesystem with Nix, and mediated build egress (an open item above).
  - Kernel size policy (owner, 2026-12-22): our kernels are as small as
    possible. `build-kernel.sh` starts from `tinyconfig`, builds nothing
    as a module and fails the build if any feature on a deny-list is enabled:
    network devices, wireless, Bluetooth, USB, sound, graphics, PCI, ACPI,
    storage buses, power management and debug, and now also netfilter, XFRM,
    BPF, LSMs, audit, kexec, crash dump, SysRq, debugfs, perf, cgroups,
    watchdog, RTC, hardware RNG and the NFS, FUSE, VFAT and ISO9660
    filesystems. Only a loopback `INET` remains because the pinned networking
    core will not link without it. The list is checked only when the script
    runs on a Linux producer, so the additions are not yet exercised; a
    failure names the offending symbols. The Alpine kernel above is a one-time
    bootstrap seed used only to run Nix and build our own kernel. It is never
    shipped, signed as a product or trusted, so its size does not matter.
    Record the built `Image` size here when the kernel is next built.
  - Seed boot witnessed natively on HVF (`hvf_builder_boot_probe`): the
    stock Alpine 7.3.10 virt kernel (38,207,488 bytes) booted in our VMM
    with the size-based layout, loaded its virtio-mmio, virtio-blk, ext4 and
    vsock modules from a 2.4 MB initramfs, mounted an ext4 disk read-only and
    opened an AF_VSOCK socket; the guest's own console reported each step and
    the VM was destroyed. The probe ends in a deliberate reboot, so it exits
    with the diagnostic's failure status. `tools/seed/mkseed.py` assembles the
    kernel, initramfs and disk from the extracted package; `tools/seed/init.c`
    is the init. The package download was not verified against Alpine's signed
    index yet. Next: an offline root filesystem with Nix (37 packages, about
    17 MB compressed) and mediated build egress.
  - Offline Nix witnessed natively (`hvf_seed_run`, a read-only 256 MiB ext4
    root of 58 SHA-256-pinned Alpine packages plus a 2 GiB scratch disk for
    `/nix/store`): `nix --version` printed 2.31.5, a derivation built offline
    and its output (14 bytes) came back through the scratch disk after the
    guest powered off. Every pin matches the size and control-stream checksum in
    Alpine's APKINDEX; the main and community index signatures were later verified
    against Alpine's published key (SHA-1 RSA, Alpine's scheme). The seed run
    has no wall-clock bound. `builder_seed_run` has no unit test and so no
    coverage yet; the coverage gate was not run. Still needed: mediated build
    egress, then building our kernel, base and payload with it.
  - Our own kernels built inside the seed VM (2026-12-22, no network, no Nix:
    the root carries 115 pinned Alpine packages including GCC 15.2.0 and
    the signed linux-6.12.121 source; the guest re-verified the SHA-256 and
    Greg Kroah-Hartman's detached signature against the pinned fingerprint
    before building). `build-kernel.sh` now builds natively on aarch64
    as well as cross from x86_64. Results: workload `Image` 4,245,512 bytes,
    builder `Image` 4,911,112 bytes (the Alpine seed kernel was 38,207,488).
    Booted natively under `hvf_seed_run` with the seed init: the builder
    kernel mounted ext4 and opened AF_VSOCK with no modules; the workload
    kernel opened AF_VSOCK and, as intended, has no ext4. Deny-list findings
    from the first real build: ARCH_VEXPRESS (selected PM and GPIOLIB) was
    dropped from the enabled symbols, and PM, SWAP, WIRELESS, INPUT, VT and
    HID are now disabled explicitly; DEBUG_KERNEL left the deny-list because
    EXPERT selects it and it only reveals menu entries. Reproduction witnessed: two
    separate VM runs on the same pinned inputs produced byte-identical Images
    and configs (workload SHA-256 eb0fd526...2de1, builder d262a5b5...dcf).
    Each profile's `seed.provenance` records the SHA-256 of `packages.json`
    (a0d67232...ad4f). The kernels are not yet sealed or pinned as the
    builder's kernel. A byte comparison against a different toolchain would not
    match even when honest, so the toolchain is identified by its pins and the
    signed index instead. The main and community index signatures verified
    against Alpine's published key (SHA-1 RSA, Alpine's scheme).
  - Builder payload, base and seal witnessed natively (2026-12-22). The ABI 2
    Nix job payload and a no-job boot probe built inside the seed VM.
    `plan-base.sh` verified nixpkgs against `flake.lock` and listed 1,188
    derivations; `fetch-substitutes.py` fetched 126 signed cache.nixos.org
    paths (126 MB) and `build-base.sh` built the 4 remaining derivations
    offline, with Nix checking every signature. The 1 GiB
    `builder-rootfs.ext4` and its input lock were byte-identical across two
    runs (SHA-256 ad71a48a...a882); it returns gzip-compressed (161 MB).
    Our builder kernel, the boot probe and that base booted under
    `hvf_builder_boot_probe` and powered off (354 ms wall). `base seal-builder`
    sealed them with a throwaway development key in temporary storage; nothing
    enrolls or pins it yet. Not witnessed: a Nix job through the sealed
    builder, which needs a signed workload base (its initramfs recipe is
    x86_64-only). Builds of this seed need 4 GiB of guest RAM and 8 GiB of
    scratch.
  - Native fixtures rebuilt from the seed (2026-12-22): the initramfs recipe
    now builds on aarch64 (`jobs/boot.sh`), and `fixtures.sh` assembles the
    builder, template, cold boot, mailbox and Linux-probe fixtures with new
    disposable keys. `tinymachine build` compiled an app in the sealed
    seed-built builder and ran it. Every test in the all-features workspace
    suite then passed on HVF. `just coverage-check` does NOT pass: lines
    97.88% against the 98% gate, regions 94.60%. The Claude witness and BitBake
    fixture lanes, which earlier passing runs included, are not rebuilt.
  - Claude witnesses rebuilt and the gate passes (2026-12-22). Claude Code
    2.1.337 (npm integrity, size and SHA-256 matched) and the six Debian
    glibc files (all digests matched) on a 448 MiB disk; the cold and mailbox
    inits first reproduced their old pins exactly. The cold witness then failed
    on our kernel: with `CONFIG_VT` denied, a boot without a console device
    starts PID 1 with stdin, stdout and stderr closed, and so did every app.
    `guest-init.c` now opens `/dev/null` there. Both witnesses pass with the
    seed-built builder kernel, whose SHA-384 the test now pins.
    `just coverage-check` passes: lines 98.03%, regions 94.78%. The BitBake
    lane is still not rebuilt.
  - Claude witness pins moved to the official Zig 0.16.0 (2026-12-22). The old
    pins came from Homebrew's Zig 0.16.0, which Homebrew no longer ships. In all
    three programs every ELF section except `.comment` is byte-identical:
    `clang version 21.1.0` and `LLD 21.1.0` replace `Homebrew clang version
    21.1.8` and `Homebrew LLD 21.1.8`. Only the file size and the header offsets
    after that section move with it. The download is pinned by SHA-256
    (`b23d70de...1489`). New SHA-384 pins: `init` `93e1fc94...aa9f`,
    `mailbox-init` `cc8db9a2...774a`, `fixture-app` `b1b9f219...5b75`.
  - `just coverage-fixtures` builds every native fixture from pinned sources, and
    the BitBake lane is rebuilt (2026-12-22, on `b9efae3`). The kernel, payloads,
    guest inits and both builder bases come from the seed VM; the builder kernel
    reproduces its pinned SHA-384. `just coverage-check` now refuses to start
    without every fixture, or with expired trust, and passes: lines 98.09%,
    regions 94.84%, 463 tests passed, 5 ignored. One native test still returns
    early there: the live Claude turn, which needs an API key.
- [x] Lower `tinymachine.toml` and, later, static Python and TypeScript
  declarations to the same authored `WorkloadSpec`. Resolve that intent to
  a pinned build request before entering `WorkloadImageProducer`: bind the
  selected toolchain, guest target, sources, and exact dependency pins.
  Keep that build IR separate from candidate provenance and the runtime
  `ExecutionPlan`; none of them grants admission.
  - Keep portable job and result framing in `tm-contract`, host build
    preparation and producer selection in `tm-build`, workload admission
    and lifecycle in `tm-runtime`, and VM mechanics in `tm-vmm`. `tm-build`
    currently reuses the runtime's workload loader, bounded reads and signed
    base verifier; `tm-runtime` never depends on `tm-build`. The working
    Nix implementation and its tests moved into `tm-build`; its source rules
    live in the Nix adapter, and the shared project path dispatches by the
    selected toolchain and target. The real BitBake fixture producer uses
    that same dispatch; no Buildroot stub is registered.
    Ship the builder guest payload separately from the host. Add an explicit
    `tinymachine build` and typed client operation when the full managed
    path works, not a placeholder or a host-toolchain command. `build`
    prepares artifacts; `run` remains the only workload launch front door.
    The bounded Nix wire headers and host candidate checks are implemented.
    The host checks source, lock and toolchain pins, response correlation,
    exact length, digest, and static ELF target. The collector accepted a real
    separately built Nix executable and refused malformed results; this is
    not yet wired to a managed source-build guest or a product `build` command.
    The host now connects that collector to the bounded HVF response stream:
    require a guest send-side close, verify the candidate before acknowledging,
    then require confirmed builder power-off and destruction. The stream
    limit and premature and extra writes are tested.
    The offline arm64 fixture now passed on `m1-runner`: `WorkloadImageProducer`
    sent pinned C source to Nix in the ABI 2 guest and received and verified
    the ELF (`sha256:f5edc960e98a72ed18eaeed057751b4a5289ccf76d9ffb9b4f93cfa3a5c1b6ea`)
    with confirmed builder destruction. The development sealer reused the
    independently signed workload base unchanged; native `run` confirmed stop
    and `audit verify` verified the nine-record receipt for attempt
    `31ac2829f7ac51c1880756b51d609815`. This uses the pinned fixture harness,
    not a shipped `build` command or independently signed builder distribution.
    An operator-provisioned development `Client::build` and
    `tinymachine build` now use the same producer with independent builder
    manifest trust, exact input pins, and unchanged workload-base verification.
    Native HVF witnessed omitted and explicit Nix selections and unavailable
    BitBake refusal without an output archive. The default-selection app
    (`sha256:193558e92acd254bf1bf3a27d2c88308b1c3753b47fd56f8b5102dc57289d0d0`)
    booted through `run`; its nine-record receipt verified for attempt
    `f2fe886e409ded199ea9d272dbe9733e`. Current scope is one offline C entrypoint,
    not general Nix projects, release distribution, BitBake, or Buildroot.
    BitBake feasibility only: pinned Poky Scarthgap `72983ac391008ebceb45edc7a8f0f6d5f4fe715c`
    compiled the arm64 fixture on Debian 12 outside the managed builder.
    Its signed output booted on native HVF against the unchanged workload
    base, with a verified receipt for `7bc032aa8db2c0d40aa7ce236ed8014a`.
    This does not qualify BitBake. Its offline guest needs a compatible
    toolchain and staged sources, plus bounded disposable build storage:
    the compile-only bring-up used roughly 7 GiB of temporary build state.
    Do not reuse x86_64-native BitBake caches as arm64-native outputs.
    Builder-only block scratch is now implemented and witnessed on HVF:
    the ABI 2 probe wrote, flushed, and read back `/dev/vdb`, confirmed
    teardown, and rejected the probe when scratch was absent. The verified
    `/dev/vda` base stayed unchanged. Scratch is anonymous and capacity
    bounded; that bound is not a host free-space reservation. Still required:
    provision the arm64 BitBake guest and dependency inputs, gate capacity,
    and execute a managed source build and signed workload boot.
    The arm64 BitBake base now boots on `m1-runner`, runs the pinned
    Poky `bitbake --version` unprivileged, and confirms guest power-off and
    VM destruction. The builder receives fresh host entropy and carries
    only the required `en_US.UTF-8` locale for that probe. A follow-up
    managed BitBake compile in the same headless path used the pinned
    BitBake engine and fixture recipe on disposable scratch, returned
    `sha256:73d9d508ae2bbb0c986a5f5dad059c678be8a396f59c74af776705fc8956e191`,
    and confirmed builder destruction. Its exact signed output booted
    against the unchanged workload base and verified a nine-record receipt
    for `e92f6ca223f060897ada06878a7e4641`. This proves the static entrypoint
    fixture, not a full Yocto image build or user-template support.
  - [x] Witness the initial offline Nix development build through both client
    and CLI, including native signed launch, unavailable selection and tampered
    builder signature refusals, and preservation of an existing output.
  - [x] Witness the initial offline BitBake C-entrypoint development build
    through `tinymachine build` on `m1-runner`, selected explicitly against
    an independently signed BitBake builder manifest. A Nix selection with
    that operator manifest refused without creating an archive. Its signed
    output (`sha256:47fbade566b26b7f6f4efbc27919d23d40dd8fb2c0799743d679f670f3a4052c`)
    booted with the exact existing base and verified the nine-record receipt
    for `27f4f794898e483a2a0e047746c8c2d9`. This does not qualify full Yocto
    image production, general templates, or Buildroot.
  - Development gates: `just check`, `just coverage`, `just coverage-check`
    (90.02% regions, 93.71% lines with the native builder fixture), and
    `just deps` passed. The coverage recipe validates the current mailbox
    source and artifact hashes and can use a private fixture outside the
    checkout. No Cargo packages or lockfile changes were needed.
  Today the managed builder compiles one offline C file for a project, and the
  mailbox init of its own boot base (`base build-init`). Whether general Nix
  builds belong in Slice 6 is open. Owner decision 2026-12-23: builds are
  mailbox machines unless the owner configuration says `boot_abi = "cold"`.
  `just builder` installs a locally signed Nix builder; a published, signed
  builder belongs to the signed candidate. 2026-12-23: on m1-runner, which has no
  Nix, `just builder` at f04f8f8 finished in 1071 s from an empty checkout, and
  the hello project then replied.
- [x] Make the headless builder the normal source-build path. Stage pinned
  inputs, submit a bounded job, and verify the returned candidate and
  provenance before preparation and sealing. Keep the builder separate from
  the workload VM; no interactive shell, host-side evaluation, host
  toolchain probe or fallback. Build fetches use explicitly mediated egress;
  pre-provisioned offline inputs need none. Users don't install Nix,
  BitBake, Buildroot, or another selected toolchain on the host. Signed
  archive launch does not start, download, or require the builder.
  - First product witness: on a host with no Nix, boot the verified
    TinyMachines-owned builder, build a pinned arm64 source fixture inside
    it, then boot the signed app on native HVF through existing admission.
    An unavailable builder or incompatible toolchain must refuse even when
    the tool exists on the host. Neither a manual Linux-host build nor a
    development boot of the MVM ABI 1 reference qualifies this path.
  - Development evidence: built arm64 and amd64 Nix bases, the verified-source
    arm64 builder kernel, and an ABI 2 boot probe. On `m1-runner`, the probe
    mounted the read-only base, ran unprivileged `nix --version`, and confirmed
    guest power-off and VM destruction. An incompatible ABI marker refused.
    A follow-up native probe received a fixed `nix-version` request and
    returned its distinct result over vsock while the read-only block device
    was attached. That proves the transport and device layout for the probe,
    not arbitrary build inputs, artifact return, or a managed source build.
    Release builder distribution and managed builds of full bootable images
    remain open; bounded vsock jobs and signed entrypoint launch have the
    development witnesses above. The workload and builder kernel
    recipes share the version, SHA-256, and release signer in
    `tools/pins.txt`; an advisory-driven update changes
    that pin and requires signature verification and requalification.
- [x] Support both TinyMachines-maintained default image templates and
  user-supplied source templates through the same producer contract. Pin
  exact template bytes, toolchain inputs, and target before the job; neither
  template origin grants trust or authority. Return a bootable-image
  candidate through the shared verification, preparation and sealing path;
  a standalone executable fixture is a narrower witness, not base-image
  qualification. Witness a default and an independent user template reaching
  signed native boot, and refusal of incompatible or unverified output.
  - [x] Witness the bounded offline Nix base-template format through
    `tinymachine base build-template`: bundled default and independent
    local literal-file templates both run in the same headless producer.
    The job pins its output format; the host validates the returned `newc`
    before acknowledging and then seals a new base around the independently
    verified parent kernel and init. Refuse a template attempting to replace
    init. On `m1-runner`, separate signed apps read each exact template's
    bytes and confirmed teardown. Receipts verified for default attempt
    `9fde80dd5d19324438444b3844840ef9` and custom attempt
    `170cb7cddf870fead60c018bede06354`. An independently signed but wrong base
    refused for `21007add809fb6e4f74f3327806a6d36`. This format does not execute
    user scripts, qualify arbitrary distribution roots or full Yocto image
    templates, or implement packs.
    `just check` and `just deps` passed. After refreshing the disposable
    fixture trust, `just coverage` and `just coverage-check` passed with
    the native Nix, BitBake, and base-template fixtures enabled: 90.05%
    regions and 93.67% lines. No product trust rules or thresholds changed.
- [ ] Keep OCI and pinned, independently built Linux rootfs imports
  (including Yocto and Buildroot output) separate from managed builds.
  Rootfs imports do not require a project-specific plugin. Running a signed
  archive needs none of the build toolchains.
  - [x] Witness the first bounded non-OCI rootfs contribution. `boot
    prepare-rootfs` and `Client::prepare_rootfs` verify the input base and
    independent `newc` pin, refuse unsafe paths, links and init replacement,
    and sign a new cold base without changing the original. The M1 workload
    read the contributed bytes as the unprivileged guest user, then exited;
    `audit verify` authenticated the nine-record receipt for
    `ba1a09ada5677b1bc2217a4277dd9cf2`. The signed base was
    `sha256:b76d76b7d1bda0b852f439bfe80e9d06bab3e70ddc9fea4a609c67aafda048db`.
    This limited `/opt/tinymachine` input does not qualify arbitrary rootfs,
    OCI acquisition, or managed default and user templates.
    `just check`, `just coverage`, and `just deps` passed for this increment;
    `just coverage-check` passed at 90.05% regions and 93.62% lines with
    both native builder fixtures enabled.
- [ ] Offer a small curated catalog of qualified, signed distribution bases
  alongside managed builds, OCI images and independently produced non-OCI
  inputs. Curated names are convenient selectors, not an allowlist. Select
  exactly one source in `tinymachine.toml` and resolve it to immutable inputs
  for the guest target.
  Define supported rootfs and boot-base formats with real fixtures rather than
  promising arbitrary filesystem images. A compatible, independently signed
  external base uses the same verifier without rebuild or re-signing.
  Published bases are signed with a release key, which is not made yet
  ([release keys](plans/release-keys.md)).
- [ ] Treat user-built rootfs bytes as inputs, not boot authority. Bind exact
  source bytes and target, validate the entrypoint and required runtime and
  boot capabilities, and prepare verified boot through the same package path.
  Refuse unsupported layouts, missing prerequisites, or posture the
  destination cannot enforce. For OCI, pin the selected manifest, record
  provenance and carry SBOM/advisory evidence where required. Keep static
  language declarations and project capture as authoring inputs, not new
  launch paths.
- [ ] **Decorator SDK (authoring):** support a Python workload decorator and
  an idiomatic TypeScript declaration for the entrypoint, inputs and
  requested capabilities. Read declarations statically; do not import or
  execute application code on the host. Lower to the same typed workload
  definition as `tinymachine.toml`, then use the same build, package and
  verification path. Neither source can grant permissions. Witness that a
  decorated function and its TOML equivalent resolve to the same workload
  definition. Keep source analysis out of runtime SDK dependencies.
- [ ] When resolving unversioned package inputs, choose the latest eligible
  published stable version from the configured source for the selected target.
  Record its exact version and immutable source pin for repeat builds; update
  explicitly. Refuse unavailable exact version requests.
- [ ] Add official TinyMachines Registry distribution
  and independently signed public packs through one resolver. Discovery does
  not enroll trust. Verify author, namespace, version, digest and target;
  apply current revocation on cache hits and at admission. Keep signing,
  publication review and revocation separate.
  - Move official pack definitions, recipes, and publishing workflows to a
    dedicated packs repository when ready. TinyMachines keeps the format,
    verifier, preparation and admission contracts, plus disposable test
    fixtures. The runtime does not depend on a pack source checkout.
    A repository or catalog entry is discovery, not trust enrollment.
    It is `tinylabscom/tinymachines-packs`, private, created 2026-12-29. It holds
    the Python recipe, and its `sources` release a copy of each pinned package.
  - Owner decision 2026-12-29: Python is the first official pack and Claude Code
    the second. Python needs no credential, so it can prove building, signing
    and publishing a pack, pinned by hand, before there is a registry.
  - **Second official pack: Claude Code.** Pin the actual upstream binary
    and target-specific runtime inputs. Run the binary through one signed
    noninteractive entrypoint: a bounded prompt enters as a mailbox message
    and an inspected result returns as a reply. Begin with a single turn
    and no tools, workspace sharing, hooks, or MCP. Qualify one real model
    exchange via the approved host-mediated Anthropic endpoint, with the
    upstream credential kept by the host and no guest NIC or raw socket to
    the service. Verify redistribution terms before publication. An
    unavailable host binding must refuse; offline boot alone is not a real
    model exchange.
  - **First official pack: Python.** Pin the interpreter, standard library
    and required runtime libraries for the qualified target. Allow the
    machine author to seal a fixed script as the entrypoint, with no `pip`,
    network, compiler, or install step at launch. Witness an offline
    version-and-computation example, then compose Python with Claude Code
    without changing the machine author's entrypoint or granting Claude
    use of Python implicitly. Qualify target variants separately.
    The bounded development fixture format does not qualify either runtime
    payload; measure and qualify the actual bootable format and payload sizes.
    2026-12-29: a recipe for the packs repository builds the `aarch64` and
    `x86_64` disks from pinned packages with a pinned `mke2fs`, to the same
    bytes each time. The x86_64 interpreter read back from its disk gives the
    result the test fixture must, and `package seal-pack` accepts both disks.
    License review, the same day: no GPL or LGPL library is on the disks, which
    leave out `readline` and GCC's libraries, and each license text is on them.
    The owner approved redistributing the software on these disks, and the pinned
    source packages in the packs repository's `sources` release, on 2026-12-29.
    Both disks booted the same day, each from its pinned bytes, sealed as a pack with
    disposable keys: x86_64 under Firecracker (Intel), aarch64 under Firecracker
    (Raspberry Pi 5) and HVF (M1). In three cold runs on each, Python gave the
    expected version, computation and digest, read its input, and could not write to
    the disk. A machine with its last byte changed was refused. Whole runs took
    230-240 ms on Intel, 374-388 ms on the Pi and 302-435 ms on the M1. These were
    one-time runs, not CI checks, and no warm launch was tried.
    Still open: an official publisher key. The
    owner makes that key and keeps it out of repositories, CI and agents' machines.
    These are catalog descriptions, not different pack formats. Both use
    the same signed `.tinypack` contract, resolver and sealer. A pack can
    offer an entrypoint preset, but the machine author selects the sealed
    entrypoint. Adding a pack does not change it implicitly.
  - Claude credentials are supplied by the user or operator to host custody.
    A guest that needs an authentication-shaped value sees only a scoped
    placeholder; the host broker may substitute the real credential on an
    authorized request to the configured endpoint. This is separate from
    filtering replies and output. Qualify the exact binary and gateway
    combination before supporting it. Later interactive Claude sessions
    should use streamed replies and typed follow-up messages on the same
    admitted mailbox path, not SSH, a shell, or arbitrary guest stdin.
    Upstream preflight: the official npm Linux arm64 native package
    `@anthropic-ai/claude-code-linux-arm64@2.1.337` reports 411,101,266
    unpacked bytes (the x64 counterpart reports 428,307,506). These are
    registry metadata, not VM measurements or approved version selections.
    Downloaded the arm64 tarball into disposable scratch and matched npm's
    SHA-512 integrity value: 194,088,942 compressed bytes; the unmodified
    `package/claude` member alone is 411,100,672 bytes. It was not executed
    or redistributed in that preflight. Follow-up: the intact arm64 ELF
    (`sha256:1159d8c5981163c3c988f8f543f0314ae2decee19d9c97926bad203ce93fb5ca`)
    is dynamically linked to `ld-linux-aarch64.so.1` and declares glibc
    versions up to 2.26. Its real `--version` returned `2.1.337 (Claude
    Code)` as UID/GID 65534 in the existing arm64 Linux container with
    network disabled, read-only mounts, no capabilities, and a 512 MiB
    memory ceiling. This was a loader/startup probe, not TinyMachines boot
    or model exchange. A 416 MiB default ext4 image ran out of blocks;
    a 448 MiB ext4 image built with no reserved blocks passed `e2fsck -fn`
    and `debugfs` readback matched the original binary byte-for-byte.
    This payload-only image is size evidence, not a qualified runtime base.
    The arm64 payload alone exceeds both the 4 MiB fixture contribution
    limit and the 64 MiB decoded boot-member limit. Qualify a bounded,
    verified read-only software payload and measure actual guest memory;
    do not raise fixture limits or fetch the binary at launch to pass.
    The current HVF fixture has only 24 MiB between its initramfs start and
    device tree, and stages the app separately in a bounded boot exchange.
    Keep a small initramfs and expose one independently verified, read-only
    disk member from the sealed machine using the existing virtio block
    mechanics. Retain verified bytes through VM destruction without
    expanding the complete software image into RAM. Qualify the exact
    loader, libraries, and memory profile before the live model exchange.
    `VerifiedFile` now witnesses bounded file-backed custody: stream the
    exact declared length through 64 KiB of working memory, verify the
    expected digest, and return only an anonymous read-only descriptor.
    `cargo test --locked -p tm-runtime --test software_custody` passed
    with the real 411,100,672-byte Claude ELF, including positional readback
    and synthetic wrong-digest, truncated, and oversized refusals. That
    increment did not wire disk framing, attachment, or guest mounting.
    On the source custody candidate, `just check`, `just coverage-check`
    (90.09% regions, 93.58% lines), and `just deps` passed with native
    fixtures and the exact 411,100,672-byte ELF staged. Dependency counts
    were 72 default, 76 OTLP, 12 portable, and 77 lockfile packages.
    This is custody-only evidence, not a disk or VM qualification.
    A later development startup witness used one sealed machine with a
    448 MiB ext4 software member, 512 MiB admitted guest RAM, and a small
    signed cold initramfs. The base signed the software length and digest
    and the app pinned that exact base. Native HVF exposed the retained
    member as read-only, and the signed entrypoint checked the unmodified
    ELF's exact `2.1.337 (Claude Code)` output at UID/GID 65534. The test
    independently verified the entitled CLI's confirmed-stop receipt for
    attempt `9d07d75ebd3ca1f85901a128c612fd9e`, machine
    `sha256:1919a6db5135724403ab99da72c07f7bef2c9295c1b17791aca6276fa1d0085e`,
    software disk
    `sha256:d68d581e0dddda0ab4333d4376a50de19ca62de324e458e3f77b74ddd836b99a`.
    The single run reported 706,980 µs from `run` to committed readiness
    (including launch verification, disk capture, and the startup check);
    not a cold-launch latency distribution or authoring timing witness.
    See the [startup fixture guide](../tools/boot-bundle/REFERENCE.md#development-only-claude-code-startup-witness)
    for the loader and library pins. Host verification also refused missing,
    truncated, changed, extra, and unsigned software bytes. This is not
    `.tinypack` preparation, a mailbox turn, or model qualification.
    On the pinned startup candidate, `just check`, `just coverage-check`
    (90.03% regions, 93.60% lines), and `just deps` passed with native
    cold, mailbox, Nix, BitBake, base-template, and real Claude startup and
    custody fixtures. No dependency changes (72 default, 76 OTLP,
    12 portable, 77 lockfile packages).
    The existing native mailbox worker now inherits the admitted, anonymous
    read-only descriptor, not the input path or a second copy of the disk.
    On HVF, `run --input FILE --stream --json` invoked the pinned real ELF
    offline and streamed and returned its exact version. The test verified
    the replied invocation `7df688faf22cc9f42fcbd8069af623b0` and separate
    confirmed stop `a00309f86f3c2c322b032080b4dd7842` for machine
    `sha256:695ff89f67681a4a94ee21034192b4a5f40b232515911ba8a09ed1b61e2948a3`.
    A missing declared disk refuses before native start, and a named file
    refuses at worker spawn. `just check`, `just coverage-check` (90.03%
    regions, 93.61% lines), and `just deps` passed with the real Claude
    startup, mailbox, and custody fixtures alongside the native suite.
    Dependency counts remained 72 default, 76 OTLP, 12 portable, and 77
    lockfile packages. The offline version reply qualifies worker custody
    and mailbox streaming, not inference.
    The development mailbox witness now stages the real 448 MiB disk as
    one signed `.tinypack` and streams it into retained custody after
    verifying the publisher statement. It also verifies the operator's
    exact whole-pack pin. The app carries the original publisher evidence
    and pins the base; launch checks that the base and publisher bind the
    same disk. The source pack is deleted before sealing and is not needed
    at launch. Native HVF streamed the exact offline version again for
    machine `sha256:1c00ba10c9293de5c228bf0f1cc1624fc71e2ea40ee5b256e6e008433c3bfe27`;
    invocation `74c39d7d7f27518f864eec2fab1d979c`, confirmed stop
    `c7a6d31c6cd68ef16cd5a3736c2a4715`. Host tests refused wrong pack pins
    and signatures, truncated, appended, and changed bytes, duplicate disk
    declarations, and a separately signed base substituting a different
    disk. This fixture is not a `build --pack` or registry witness.
    The final refusal-candidate rerun passed `just check`,
    `just coverage-check` (90.06% regions, 93.67% lines), and `just deps`
    with the real Claude and native build fixtures. Dependency counts
    remained 72 default, 76 OTLP, 12 portable, and 77 lockfile packages.
    The later normal `build --pack claude` path used the same verifier via
    the typed client. A pinned parent base declared support for mounting
    the disk, the offline managed Nix builder compiled the fixture
    entrypoint, and packaging streamed one `.tinymachine` through the
    existing no-overwrite publication path. The test removed the pack
    before `run`; native HVF verified the offline version reply again for
    machine `sha256:d76b32091dbbffe2006f406b3311d5272e0e26147e9b87573f77ded8023b2751`,
    invocation `c8f8a2edb9c743a14e5a0a846fe56a4e`, confirmed stop
    `8a0d37e15228b82cda78d8eb15f277a2`. This does not qualify an official
    build, registry, or inference.
    `just check`, `just coverage-check` (90.06% regions, 93.63% lines),
    and `just deps` passed with native fixtures. No dependency changes.
    After custody review, build stages outside the operator profile, checks
    writer and retained-reader identity before unlink, and rejects an output
    directory writable by other users. The native rerun built with a
    read-only operator profile and refused a shared output directory before
    entering the builder. `just check`, `just coverage-check` (90.02%
    regions, 93.60% lines), and `just deps` passed on that candidate.
    Block-hash software disk (2026-12-21): a machine now stores the disk
    followed by one SHA-384 per 64 KiB block. The pack publisher signs the
    root over those hashes (SHA-384 over a domain label, the length and the
    block hashes) as its contribution digest, and the base signs the same
    root, so the publisher's signature binds the exact bytes the guest
    reads. A software-disk publisher computes the root with
    `tm_runtime::disk::Tree`; no packs tooling exists here yet. Launch checks
    about 340 KiB of hashes for Claude's 448 MiB disk instead of the disk,
    and no longer copies it: the worker inherits the machine file and the
    virtio-blk device re-reads and re-hashes each block on every guest
    read, so a changed file reaches the guest as an I/O error, never as
    data. Native HVF, same fixtures: cold `ready_us` 417,128 to 478,311
    over four runs (was 821,188 and 862,493 with the whole-disk hash and
    copy). That figure still includes the guest starting the real Claude
    ELF, so it is not a host-only launch time, and it is above the 300 ms
    target. Measured split of one cold
    run (three runs, `RUST_LOG=debug` spans; `ready_us` 398,271 / 409,708 /
    409,493): `launch.verify` about 99 ms (application 21 ms, boot bundle
    49 ms, the rest about 29 ms), preflight 0.4 ms, admit 9 ms, start 18 ms,
    `wait_ready` 195-197 ms (the guest booting Linux and starting the real
    Claude ELF), stop 3 ms. Host work before the guest runs is about
    130 ms and the guest about 195 ms; the rest of `ready_us` is outside
    these spans. Both would have to shrink to reach 300 ms. The fixture is
    the 448 MiB Claude disk. The journal's disk syncs were about 70 ms of
    that (measured by turning them off for one experiment). Observations
    now stage and become durable in one write and one sync with the next
    record that grants authority or that the guest waits on, so a launch
    commits twice (admission, readiness) instead of about eight times.
    Measured after: Claude `ready_us` 346,482 / 354,870 / 352,903 /
    350,241, and the small signed fixture 187,859 / 179,410 / 177,377 /
    178,355 (was 289,935 to 324,687). The Claude disk run is still above
    300 ms; the small fixture is under it. Counting what the guest reads
    from the 448 MiB disk in one cold start (debug counters, since removed):
    2,631 block reads of 64 KiB (164 MiB), 10 ms reading and 140 ms hashing,
    but only 1,407 distinct blocks, and 1,103 of the repeats were the block
    just before (small requests inside one block). The device now keeps the
    last block that passed its hash and answers later requests from those
    verified bytes, with no second read of the file. Measured after: Claude
    `ready_us` 305,643 / 304,900 / 289,841 / 299,960. Worker threads now read and hash the next
    8 blocks while the guest runs (four threads, fixed because the sandbox
    hides the core count; with one thread it was slower than before), and
    the guest receives only blocks a worker already checked. Measured:
    Claude `ready_us` 215,818 / 219,049 / 220,165 / 213,050 / 221,322.
    Depth 4 to 32 and 2 to 6 workers all landed between 212 and 245 ms.
    A guest reset of the virtio device used to build a fresh device, which
    also cleared the refused-block flag; it now resets only the virtio state. What
    the read-ahead holds is kept inside the window around the request
    (`AHEAD + 1` blocks), so a guest jumping about the disk cannot make the
    host hold more. After it, one cold start spans: verification 62-66 ms
    (application about 21, boot bundle 30-37), preflight under 1 ms, admit
    15 ms, start 18-25 ms, guest to ready 66-107 ms, stop 3 ms. The guest
    reads about 88 MiB of the Claude disk, mostly three contiguous ranges
    (28, 25 and 16 MiB) of the 392 MiB executable plus scattered pages in
    its first 60 MiB; the disk is that executable and glibc, so there is
    nothing of ours to trim, and with hashing off the vCPU thread the read
    volume no longer sets the launch time. Those spans
    were the first launch against a fresh evidence directory, which also
    writes the accepted trust. Launching the same machine again against the
    same evidence directory (two repeats): `ready_us` 159,665 and 170,370;
    verification 13 to 21 ms (application 1.2 ms, boot bundle 11 ms),
    preflight 0.3 ms, admit 14 to 16 ms (the one durable commit: three
    syncs), start 18 ms, guest to ready 65 ms, stop 3 ms. Admission is bound
    by those syncs, which are the durability the receipt rests on. A refused block
    gives the guest an I/O error, and the run's receipt ends in
    `host_destroyed` with reason `disk_block_refused` (unit-witnessed at the
    device and in the teardown mapping; no end-to-end tamper witness yet). Machines and packs signed
    with a whole-disk digest are refused; re-seal them. An automated
    security review of the first version (base signed a root the pack did
    not) led to this binding.
    Disk format change (2026-12-24), replacing the 64 KiB hash list above:
    one format on every backend, the dm-verity hash tree (version 1,
    SHA-384, 4096-byte data and hash blocks, no salt), stored after the disk,
    top level first; the first disk
    starts on a 4096-byte boundary of the machine file, after zero bytes. The
    publisher signs its root and the disk's length,
    which must be a multiple of 4096. No older format is read; machines and
    packs with software disks are re-sealed. HVF checks blocks in the host
    and records `disk_block_refused` as before. Still open for Linux: the
    guest kernel options, guest dm-verity setup and the Firecracker drive,
    where the guest kernel does the checking and a receipt must say so. That
    kernel is not a validated cryptographic module, an open FIPS risk. Still
    open everywhere: a known-answer check against `veritysetup`.
    Timing on one Mac (release build, cold Claude disk, five alternating
    runs each, other work on the machine): `ready_us` median 177,252 before
    the change and 210,692 after, under the 300 ms target. Open for Linux:
    the disks are regions of the machine file and a Firecracker drive takes
    no offset. Decided: one read-only drive of the machine file, with the
    guest mapping each disk where it lies, so nothing is copied; guest root
    can then read the rest of the machine file, which holds no secrets.
    Next: witness bounded model streaming at the approved endpoint with
    a host-owned binding. Do not
    ship a guest credential, use raw egress, or add a standalone daemon.
    Bind the placeholder to the admitted invocation and an explicit
    Anthropic Messages operation. The host chooses and verifies the upstream
    TLS destination, refuses redirects and changed routes before substitution,
    and ties cancellation and stream bounds to the owning invocation.
    The pinned ELF's offline `--help` lists `--print`, `--output-format
    stream-json`, `--include-partial-messages`, `--tools ""`,
    `--strict-mcp-config`, and `--no-session-persistence`. Its `--bare`
    mode excludes OAuth and keychain authentication and does not suppress
    every managed hook. Treat it only as a possible development witness
    setting, not a product launch default or proof of network/auth behavior.
    The pinned ELF subsequently made one real noninteractive request on
    isolated arm64 Linux loopback using the development settings in
    `tests/support/claude-gateway-preflight.py`. The probe observed
    `POST /v1/messages?beta=true`, `anthropic-version: 2023-06-01`, an
    `anthropic-beta` header, the inert placeholder in `x-api-key`, no
    `Authorization` header, `stream: true`, and no tools. The probe only
    refused the request. No model response, external network access, or
    usable credential was involved. This establishes the request shape
    for this binary and mode, not gateway compatibility end to end.
    The default test request asked for 32,000 output tokens. Setting
    `CLAUDE_CODE_MAX_OUTPUT_TOKENS=256`,
    `CLAUDE_CODE_DISABLE_ADAPTIVE_THINKING=1`, and
    `MAX_THINKING_TOKENS=0` produced one 784-byte request with 256 tokens
    and thinking disabled. These are fixture settings, not policy; check
    the model, output token ceiling, and request and response byte bounds
    independently at the host before substituting a credential.
    Host transport feasibility: Homebrew OpenSSL 3.6.4 (default provider
    on macOS arm64) completed a credential-free TLS 1.3 handshake to
    `api.anthropic.com:443`, with certificate and hostname verification,
    offering only `X25519MLKEM768`. It negotiated that group and
    `TLS_AES_256_GCM_SHA384`; a wrong expected hostname refused. No HTTP
    request or model call was sent, and TinyMachines did not perform this
    handshake. This witnesses hybrid key agreement on that upstream
    connection, not the FIPS/post-quantum release configuration, the
    mailbox path, or post-quantum certificate signatures.
    Owner decision (2026-12-10): the host connector uses `rustls` with the
    `aws-lc-rs` provider. Add it with the connector; its hybrid group and
    FIPS mode still need witnesses here. The Claude and Python packs move
    to the end of Slice 6, Claude first.
    Implement the next witness as one invocation-scoped Messages effect:
    the guest HTTP listener is loopback-only, the host fixes the upstream
    HTTPS origin and operation independently, and the VM never gets a
    generic socket proxy. Bind request count, byte limits, deadline and
    cancellation to the mailbox invocation. No wall-clock bound is put
    on a turn's length, only stop, cancellation and byte limits.
    An upstream that sends nothing for ten minutes fails the turn: that bounds
    silence, never length. Stop does not wait for a stalled lookup or connect.
    Follow-up: development sealing fixes the publisher names `fixture` and
    `boot-fixture`, so a key change can only be refused per trust file. Give
    development publishers distinct names, then refuse it per publisher. One turn per
    attempt is the qualification limit, not a product limit; later
    interactive follow-ups reuse the mailbox for more turns. Keep
    credentials, prompts and model bytes out of audit and telemetry.
    Host request validation now checks the exact Messages route and
    approved protocol headers, one matching user prompt, the pinned model,
    streaming, and the 256-token limit. It refuses tools, extra turns,
    ambiguous JSON, and alternate authorization or account-scope headers.
    The isolated preflight checks the real binary's request before
    emitting a sanitized shape for the Rust tests. The validator returns
    an output ceiling, not guest-controlled JSON or headers to forward.
    A future admitted connector must construct its upstream request from
    the authorized prompt and host-owned values. It must not echo guest
    system text or identity metadata. This validator has no credential or
    transport access and is not yet wired into mailbox admission or dispatch.
    The reviewed candidate passed `just check`, `just coverage-check`
    (90.13% regions, 93.66% lines), and `just deps` with the sanitized
    real-request shape and native fixtures. The runtime now uses the
    workspace's existing `serde_json`; no packages were added
    (72 default, 76 OTLP, 12 portable, 77 lockfile packages).
    Anthropic's published terms for offering Claude Code in a product
    require an unmodified binary, preserving its built-in authentication
    methods, and end-user credentials and direct billing. Confirm that a
    host-held user credential and the proposed gateway/UX meet those terms
    before distributing a binary. Never weaken the guest credential
    boundary to satisfy a publication deadline.
    [Legal and compliance](https://code.claude.com/docs/en/legal-and-compliance)
    distinguishes customer-managed API/provider keys from Claude.ai
    credentials and session tokens, which third parties must not collect,
    store, or intermediate. The [gateway protocol](https://code.claude.com/docs/en/llm-gateway-protocol)
    documents `ANTHROPIC_BASE_URL`, the Messages endpoint, and streaming
    requirements; it does not establish compatibility with this boundary
    or permission to intermediate usage. Use only an authorized end-user
    API credential for the development witness, billed to that user.
    Confirm the exact product arrangement with Anthropic before distribution.
    Claude subscription sign-in is a [deferred follow-up](#deferred-follow-up-claude-subscription-sign-in),
    not part of the Slice 6 API-key witness.
  - Witness the common catalog workflow with one TinyMachines-signed pack
    on a compatible base, then add a second pack and reseal. Keep each pack
    scoped to the software and minimum requirements for its advertised
    purpose. Official status must not bypass target compatibility,
    signature and revocation validation, or destination policy enforcement.
- [x] Compose signed `.tinypack` inputs before sealing. Packs contribute
  software but cannot grant permissions. The prepared signed application
  has one entrypoint and pins its exact verified base. If composition changes boot
  filesystem bytes, prepare and verify a new base and sign the app against
  that digest. Do not merge layers or widen authority at launch.
  - Development builds now compose up to four `.tinypack` files in the
    declared order, with a shared 4 MiB rootfs budget. Duplicate file paths
    refuse, and shared directories must agree on mode and timestamp. The
    signed app binds the ordered original publisher evidence and exact
    prepared base. Admission requires current independently provisioned
    trust for each pack. Local HVF booted a two-publisher machine, returned
    both contributed filenames through one mailbox Call, and verified
    teardown; a file collision refused before publishing an archive.
    The exact machine was
    `sha256:da8ec466b67d0299d241776d80a71d21456d2c201f5c65c4f9bc004af977063e`,
    confirmed-stop attempt `81f643fcc1134ffa2195839e937790e6`.
    Host verification preserved publisher order and refused a missing
    second trust entry or revoked second statement. `just check`,
    `just coverage-check` (90.28% regions, 93.87% lines), and `just deps`
    passed with native fixtures; no dependency changes.
    Signed memory defaults and minima now use the existing resource policy
    resolver. Later pack defaults, project values, and `build --memory-mib`
    take precedence in that order; every minimum still applies. The resolved
    memory request is signed and rechecked at admission against original
    pack evidence, the fixed development backend profile, and owner ceilings.
    The native two-pack test refused a 120 MiB override, built with 128 MiB,
    refused the resulting machine under a 64 MiB owner ceiling with a signed
    receipt, and booted the same bytes under an eligible ceiling. Machine
    `sha256:9ea52d6acd589d89180b0c112950606af42d0a2bd4360fb29d9cd16a641f183b`,
    confirmed-stop attempt `8b640fa2c469873744dfc90592d5d463`.
    `just check`, `just coverage-check` (90.30% regions, 93.93% lines with
    native fixtures), and `just deps` passed. No dependencies changed.
    This qualifies memory precedence and enforcement, not general resource
    sizing, typed service bindings, base selection, or official signing.
  - The development verifier authenticates exact publisher manifest bytes
    and the detached signature under independent trust, checks guest target,
    and verifies the declared contribution length and digest. Its unit test
    uses a disposable signer; it does not qualify official signing. This
    first schema refuses unknown declarations, including policy and service
    requirements it does not yet support. The first build integration uses
    an explicit operator-provisioned and pinned `.tinypack` file.
    `cargo test --locked -p tm-package`, `just check`, `just deps`, and
    `just coverage-check` passed (90.11% regions, 93.76% lines with the
    native Nix, BitBake, and template fixtures). No dependency changes.
- [x] Seal the signed application and its exact signed base into a self-contained
  `.tinymachine`. Witness one-file native HVF launch on a disconnected,
  eligible host with configured trust, no artifact cache, and no toolchain.
  Verify that the app can read a signed pack's contribution. Refuse a
  tampered pack or undeclared file collision during preparation, and missing,
  altered, or swapped archive members at launch. The file supplies boot
  bytes, not trust enrollment or runtime authority.
  - Keep the sealed bytes backend-neutral for the declared guest target.
    Each compatible backend must consume them unchanged through admission;
    neither sealing nor launch can substitute bytes or fall back to another
    backend. Native HVF is the first witness; other backend claims require
    separate qualification.
  - Proposed authoring UX: omit the base to select the compatible default,
    or select a curated name such as `alpine` once a signed variant is
    qualified for the guest target. Expose author settings through either
    CLI flags (for example, `build . --base alpine --pack tools`)
    or `tinymachine.toml`; the file saves inputs for reuse, not a second
    authoring path. Both lower to the same typed build request. Explicit
    flags override the corresponding authored fields; repeated `--pack`
    flags replace the configured list in the supplied order. Omitted flags
    leave authored values unchanged. Neither source can override publisher
    requirements, destination policy, or independent trust. Sealed-file
    launch does not accept build overrides. Resolve the selector only during
    preparation and record the immutable pin. An unavailable explicit
    selection refuses; a sealed machine never resolves the name again.
    Pack selectors use the operator's `pack_sources` table of exact local
    archives, pins and publisher trust. Projects and CLI flags name packs
    without enrolling trust or supplying endpoints. Unknown names refuse;
    neither path consults a registry yet.
    Native HVF verified that two explicit flags replaced the project's list
    and refused an unprovisioned selector without producing a machine.
    Machine `sha256:c51344c2343ecc5c255afc0b4fef76cc387f3501c96698e3a77816295c5f1f19`
    returned both filenames and confirmed stop for attempt
    `33ec900df05873d2c45daaf8793ba33e`. `just check`, `just coverage-check`
    (90.10% regions, 93.59% lines), and `just deps` passed with native
    fixtures. No dependencies changed.
    Development selection uses the operator-provisioned signed default or a
    named independent `[custom_bases]` entry. `--base` overrides the project
    selector through the same client build request. Build reports the exact
    input and final base digests. On local HVF the default build preserved
    the original base bytes, and a two-pack build using an independently
    signed custom parent returned both filenames and verified teardown:
    machine `sha256:41c2bd22099d98eb3b75b82fa0f27ebf8001fce3ebb55d91166b5590f4bdc4c9`,
    attempt `63b03ee2dff5ed516f8e5d4e9b851914`. An unprovisioned override
    and a mismatched custom pin refused without falling back. This is not
    an official catalog or Alpine witness.
    `just check`, `just coverage-check` (90.32% regions, 93.93% lines),
    and `just deps` passed for the base-selection change.
    Preserve explicit pack order in the seal. Define precedence by field:
    author overrides apply to defaults, while order cannot override hard
    requirements, authorize file replacement, or widen destination policy.
  - Measure install to first guest result, edit to result on a cold build
    cache and on repeat runs, and sealed-file launch to admitted readiness.
    A warm build cache is not warm VM launch; report qualified warm VM
    timings separately in Slice 7.
  - Development `build` always packages the exact signed application and
    base; it no longer has a separate app-only output mode. With explicit
    run configuration, omitting the separate base path
    selects the embedded pair; both still enter existing trust, exact-pin,
    and admission checks.
    `build` also works with the independently provisioned home operator
    profile and no `--config`; writable profiles refuse. The Nix native
    test verified the resulting embedded app inventory and explicitly
    reported that inspection did not verify the base or admit execution.
    `just check`, `just coverage-check` (90.09% regions, 93.55% lines), and
    `just deps` passed without dependency changes.
    The launch verifier refused an altered embedded base. Installed launch now always requires
    the embedded pair, refuses legacy download configuration, and has no
    base cache path. Local HVF installed launch confirmed
    teardown with no cache directory and a verified nine-record receipt
    for `071863df66ba646ae0919c2105c8d647`. Carried pack evidence remains open.
    Installed-config gates passed: `just check`, `just deps`, and the
    `just coverage-check` rerun at 90.06% regions and 93.71% lines.
    On the local Apple Silicon host, Nix built the app through the headless
    builder and the resulting one-file archive booted via HVF without a base
    path in run configuration. Attempt `92a553ae3e5392d6d1722e26b2b1ebca`
    confirmed teardown and its nine-record receipt verified. This was not
    the disconnected runner handoff or a signed-pack witness.
    The first full run passed `just check` and `just deps`; `just
    coverage-check` fell short at 89.99% regions and 93.63% lines.
    Added native CLI coverage for emitting the machine archive and
    framing tests for truncated headers and impossible member lengths.
    The rerun passed `just check` and `just coverage-check` with native
    Nix, BitBake, and template fixtures: 90.07% regions, 93.70% lines.
  - Target workflow: declare one user entrypoint and list optional packs.
    Default to the compatible TinyMachines base and pin its exact digest;
    verify an explicitly selected custom base without fallback. Prefer one public input extension,
    `.tinypack`, for composable applications such as PostgreSQL or Claude
    Code and reusable software layers. A machine author selects the
    entrypoint explicitly; adding a pack does not replace it. Keep the signed application component and its
    exact base pin internally; do not require a separate `.tinyapp` file
    in the common workflow. Resolve and verify exact inputs
    during preparation. Produce one `.tinymachine` file that a recipient can
    pass directly to `tinymachine machine run`, without a separate import, pack
    install, or base download.
  - First integrate the archive with existing admission using an unchanged
    signed base and no packs. Verify both embedded artifacts before spawn;
    refuse missing, altered, or mismatched members. Then add one bounded
    signed pack contribution using the existing rootfs preparation path,
    and witness it with both the built-in and custom base selections.
    Keep registry discovery and general package installation out of this
    increment.
    The host-only `machine_verifies_embedded_base_without_a_sidecar` test
    verifies the embedded pair, then authenticates refusal receipts for an
    altered base, an authentic but differently pinned base, a base signed for
    the mailbox ABI, an unenrolled base signer, and app-only bytes supplied
    as a machine. This test does not start a VM or qualify signed packs.
    On the reconciled worktree, `just check` and `just deps` passed. The
    dependency totals were 87 default, 91 with OTLP, and 12 portable contract;
    the imported 92-package lockfile is unchanged.
    `just coverage-check` passed at 90.06% regions and 93.71% lines with
    the native Nix, BitBake, and template fixtures enabled.
  - Expose preparation and one-file launch through `tm_client::Client` and
    matching CLI text and JSON. Validate the disconnected handoff on
    `gha-runner@m1-runner`, then run `just check`, `just coverage-check`
    and `just deps`; record what ran before checking any boxes.
    Tailscale SSH access to `gha-runner@m1-runner` was rechecked and reports
    `Darwin arm64`; that is not a disconnected boot witness. Provision the
    entitled executable, independent trust, and an empty run state on the
    recipient before isolating its network; bring only the sealed file as
    the workload artifact.
  - Development integration: explicit operator configuration can supply
    one pinned `.tinypack` framing the original manifest, detached
    signature, and bounded contribution.
    Preparation verifies them before the builder runs, prepares and verifies
    a new base, and seals its exact pin and the original publisher evidence
    into the app inventory. CLI build emits an embedded-base machine for
    this case. Admission requires independently configured pack trust and
    never composes layers. `cargo test --locked --test launch_verification`
    verified acceptance under current pack trust and refusal for missing or
    revoking trust; this was host-only verification. Publisher defaults and
    requirements, multiple packs, and disconnected native handoff remain
    open.
    `just deps` passed with no dependency changes. After refreshing expired
    trust in disposable fixture copies, `just check` passed with native
    builder fixtures. `just coverage-check` completed but missed the
    region threshold: 89.57% regions and 93.12% lines. Add coverage through
    the pack preparation and CLI acceptance scenarios before sign-off.
  - Transient output witness: prepare a signed mailbox-ABI machine with a
    pack that contributes a named file. Dispatch one existing mailbox Call
    to the sealed entrypoint, verify the reply identifies that file, and
    verify confirmed teardown separately from the reply. Do not add a new
    mailbox opcode, arbitrary executable selection, or a stdout transport.
    Build-time entrypoint selection is explicit CLI flag, then project file,
    then a supported template default; sealed-file launch cannot override it.
    Development preparation now preserves an explicitly selected mailbox
    ABI through the verified base and pack seal. Host tests confirm the
    prepared base retains that ABI and its exact initramfs contribution,
    and the default cold preparation refuses a mailbox base.
    `native_pack_contribution_returns_one_mailbox_reply` witnessed local
    Apple Silicon HVF: the managed Nix builder produced the entrypoint,
    build sealed the contributed `pack-witness.txt` into the embedded
    mailbox base, and one existing mailbox Call returned the filename.
    The test independently verified the confirmed-stop receipt. Host
    admission counts only guest members when checking for one executable;
    verified pack evidence stays host-side. Client and CLI both refused
    a tampered publisher signature before the builder started. This is
    not the disconnected runner handoff or official pack qualification.
    Exact local witness: machine
    `sha256:0fc73b0213072cabb1a2f3eb2fa886c61bb77b8c54026c4ffeff6790f2faabdd`,
    verified confirmed-stop attempt `7035d891a484cd23e85396ddadc16037`.
    With the native cold, mailbox, Nix, BitBake and template fixtures enabled,
    `just check`, `just coverage-check` (90.20% regions, 93.81% lines), and
    `just deps` passed. Dependency counts stayed at 72 default, 76 with OTLP,
    12 portable, and 77 lockfile packages.
    The follow-up reran that native test using a single `.tinypack` file.
    It refused mismatched file pins and an invalid signature, then returned
    the filename and verified stop for machine
    `sha256:ec9f2d5d9e154d19d5d665db84f72f2479792fd0b9123e120a87d20001b6afd3`,
    attempt `5084d41e7592d0c8904dc1f94fd3181e`.
    This rerun passed `just check`, `just coverage-check` (90.21% regions,
    93.82% lines with native fixtures), and `just deps` without dependency
    changes.
  - Compose multiple application or reusable layer packs. Carry their
    original signed manifests (including policy declarations) and signatures
    into the machine archive. Bind the pack identities, composition order,
    and prepared output digests in the signed machine manifest. Witness
    refusal of stripped or altered pack evidence, revoked publishers, and
    unmet or conflicting pack policy without granting new permissions.
    Witness an explicit user override winning over a pack policy default,
    while hard pack requirements and destination admission remain enforced.
    Bind the resolved settings without rewriting publisher-signed evidence.
    Preserve the same sealed bytes for compatible qualified local,
    self-hosted, and hosted runtimes; qualify each separately.
  - Bind typed service dependencies, host-owned secret references, and
    mailbox input/output declarations from the signed pack manifests.
    Keep deployment bindings and secret values out of sealed artifacts;
    secrets never cross into the guest. Test missing, unauthorized, and
    incompatible bindings without changing the Slice 5 mailbox protocol.
    First witness typed inputs and replies over the existing mailbox.
    Do not register an unfinished connector or treat metadata as a binding.
    The actual PostgreSQL operation and custody witness move to Slice 9.
- [ ] Persist the latest accepted revocation position in the appropriate trust
  domain and refuse an older signed feed. Witness stale, missing and rolled-back
  evidence on cache hits. Offline use is allowed only with acceptable locally
  verifiable evidence, not merely an archive that verified once.
  - Admission now remembers each publisher's highest snapshot generation and
    its revocations, and refuses older trust as `trust_rolled_back`, even when
    the newer snapshot was only seen by a refused launch. Hermetic tests cover
    rollback, expiry and a damaged record. Snapshots are still unsigned
    operator files: the signed feed and cache-hit witness remain open.
  - Owner decision 2026-12-24: the signed revocation feed and the cache-hit
    witness are deferred to the later slice that adds the public registry.
- [x] Witness real Nix and Yocto source builds in the headless builder,
  including default and explicit selection, and boot their signed outputs
  through the same native launch path. Witness refusal of an unavailable
  selection without falling back. Require the same build-to-boot evidence
  before claiming managed Buildroot support.
- [ ] Witness one real public-registry fetch/verify/run, wrong-publisher and
  revoked-cache refusals, and a disconnected run on a prepared host with
  the app, its exact pinned base, and acceptable trust evidence for both.
  Keep `run` the one front door for a project, archive or pack; report any
  build or fetch as preparation.
  Deferred with registry fetch (owner, 2026-12-22 and 2026-12-24).
- [ ] Witness a curated signed base, a fetched OCI image, and an independently
  built non-OCI rootfs reaching the same verified package and native launch
  path. Refuse target mismatches and incompatible inputs before spawn.
  Complete acquisition before sealing. One-file launch must not fetch even
  a pinned base, resolve a tag, substitute bytes, or change either signature.

### 6b. Packs: declared applications and boot-time choice

New work after the Slice 6 sign-off. Owner decisions 2026-12-29. A pack never
makes a `.tinymachine` on its own: the builder includes it in one, with its
publisher's signature. Packs sit side by side in declared order; no pack builds
on another or carries a bootable disk or kernel. A machine has one entrypoint,
with a default set at build and a choice allowed at boot.

Packs compose; machines run and talk. `.tinymachine` files are never merged.

One command wherever possible. `tinymachine machine run` builds, adds packs,
asks about a new publisher, selects the application and signs the boot request
itself, with options on that command. A separate command, `package install`
included, is never a required step.

The guest startup change comes first, because the rest depends on it.

- [x] Let the guest start a declared application from a pack disk, with its
  arguments and environment. Today it runs one program sent from the
  application package, with no arguments and an empty environment. This needs
  new bases and a new builder image, which holds the recipe for
  `tools/boot-bundle/guest-init.c`. Same-named packs from two publishers refuse
  until disk names and mount paths carry the publisher. Pull request #222 changes the same file and
  the kernel build, so land it first.
  Done in the guest, manifest and command line (design:
  `specs/plans/pack-applications.md`). Each owner builds and signs their own
  bases; publishing bases signed with a release key belongs to the curated
  bases item in slice 6 (owner, 2026-12-31). The published `python` 3.14.11-r3
  ran `python -c` on HVF. The owner reviewed the guest init change. The
  `@linux` application scenario passed on Firecracker x86_64 and arm64. Launch
  timing on a Raspberry Pi 5, `main` against the change, two alternating rounds
  of 100: median ready 122/124 ms against 126/125 ms cold fresh, 66/63 against
  62/63 ms cold repeat, 24/28 against 28/27 ms warm. Both had occasional slow
  launches.
- [x] Require a signed pack version before outside publishers exist
  ([design](plans/pack-version.md)). Pack identity is
  `publisher/pack`, and the pack already carries its publisher's public key and
  its named applications. No component and license list (owner, 2026-12-29):
  nothing would read or check it, and a pack's disk carries its license texts.
  Done with format, command and scenario tests on macOS. The Python pack is
  sealed with a version as published (`python` 3.14.11-r3).
- [ ] Add what a pack needs, each field together with the code that enforces it,
  as optional manifest fields: what it needs from the base, with the base
  contract; and at run time, with forwarding: other packs, each by publisher,
  name and key ID, and named services with their ports. Refuse a missing one
  before boot by name. A required pack is added by the same command only from
  installed packs, files given to it and the sources of publishers already
  trusted, sits side by side, and needs its own publisher's trust. A credential
  is never a declared environment value: it belongs to a service. This replaces
  the earlier plan to change the manifest once: a field nothing checks would
  promise what is not true, and an optional one leaves existing packs valid.
- [ ] Prerequisites for forwarding, in either direction:
  - several vsock streams at once, with flow control, on HVF and Firecracker;
    the HVF device refuses a second stream today. The host treats everything
    the guest sends on them as hostile input.
  - the [vsock refusal for applications](#next-security-follow-up-deny-application-created-vsock-connections),
    so only the trusted guest program can open one.
  - a connection log without a fixed record count, tied to the signed receipt.
    A receipt has no record limit. A connection is refused if its record
    cannot be written.
- [ ] No credential enters the guest, not even a placeholder where the host can
  avoid it (owner, 2026-12-29). The host's credential proxy logs in to the
  service: the application connects without a password, the host authenticates
  to the real server with the credential it holds, over TLS where the server is
  remote, then passes bytes unchanged. Start with PostgreSQL. A service that
  needs a credential in a protocol the proxy does not speak refuses.
- [ ] Connect a declared service outside the machine without a guest network:
  no network device, address or name lookup beyond loopback. The trusted guest
  program listens on the declared loopback port and carries each connection
  over vsock; the host connects it only to the address the operator gave for
  that name. The application opens an ordinary socket and never opens vsock.
  Only the host's operator sets an address, on the run command or in host
  configuration; a signed request selects names and never supplies one. Each
  connection's opening and closing, and the address it resolved to, are
  recorded, not its contents (owner, 2026-12-29). Every pack in a machine
  shares its services, so the trust prompt lists them, and duplicate service
  names or ports refuse.
  Witness an undeclared service and a missing address refusing, and measure
  the cost to a database query on each backend.
- [ ] Forward a port inward the same way, so a web application works unchanged
  (owner, 2026-12-29). A pack declares the ports it serves; nothing is exposed
  unless the run command asks. The host listens on its own loopback address
  only, and each connection crosses vsock to the guest's `localhost`. The guest
  still has no network. The signed boot request names the ports, and the receipt
  records each connection, not its contents. Any local user or process can
  connect to such a port, and so can web pages in a browser on that host, so
  the application authenticates its own callers and checks `Host` and `Origin`.
  Listening on any other host address is not offered.
- [x] Let a machine with a pack disk set its memory with an option on the run
  command; 512 MiB, fixed today, becomes the default. Both backends, warm
  snapshots and the Firecracker sandbox rules expect exact sizes, so change and
  witness each. Done (2026-12-31) on Apple Silicon and on Firecracker, x86_64
  and arm64. Past 512 MiB, signing needs `--memory-mib`. Measured on x86_64 with
  NVMe at 2048 MiB against 512: a run that takes a waiting VM is no slower
  (medians 61–74 ms through the test harness, both sizes), and readying the next
  VM takes about 4 s instead of about 1 s.
- [x] Add a pack in the same command that runs it: `--pack` takes a file or a
  name. It applies when building; a sealed `.tinymachine` refuses it. The
  official publisher name is reserved, and the prompt shows publisher, pack and
  full fingerprint. An unknown publisher's key fingerprint is shown and trusted only on a
  yes, then remembered with the file's hash. Without a terminal, refuse unless
  the key is supplied. The official public key ships with `tinymachine`.
  Sealing a pack creates a signing key if there is none, with no host tools.
  Build on `package install`, which already verifies a pack and records trust in
  its publisher for packs only; keep one owner for that rule.

  Partly done, 2026-12-29 ([plan](plans/pack-run.md)): `machine run --pack
  <file or name> -- SCRIPT` adds a pack file, asks about a new publisher, takes
  `--key` without a terminal and runs the script. Signed versions, official
  packs by name and applications came after, and `package seal-pack` without
  `--key` makes this machine's pack key. Versioned names and the manifest fields
  are the items below and above.

  Witnessed with the Python 3.14.11 pack (release `python/3.14.11-r1`) on HVF,
  Firecracker x86_64 (AMD host, hard disk) and arm64 (Raspberry Pi 5): both a
  `#!/usr/bin/env python3` script and a direct interpreter path ran. An unknown
  publisher without a terminal or `--key`, an official name under another key,
  and `--pack` with a sealed file refused. One command with an installed pack,
  median of 10: 624 ms, 1.87 s and 2.55 s. Launches without a pack, `main`
  against this change, median of 40 each: sealed file on the AMD host 421 and
  421 ms; project folder on HVF 3587 and 3554 ms.

  The command scenarios passed on HVF (83 ran, 5 skipped) and the Pi 5 (81 ran,
  7 skipped). On the AMD host the two launch-time limits failed on `main` and on
  this change alike (508 to 773 ms against 300, 327 to 405 ms against 100),
  though CI passes on that machine; the cause is unknown. A builder made before
  the current sources ran `env` lines but not a direct interpreter path (exit
  126): rebuild it.
- [ ] Name packs by version and fetch them at build (owner, 2026-12-29).
  `--pack python/3.14.11-r0` is the official publisher, from the releases of
  `tinylabscom/tinymachines-packs`; `publisher/pack/version` is anyone else;
  `./file.tinypack` is a local file. The guest architecture picks the variant.
  - Refuse a download whose name or signed version differs from the request.
    A published version never changes.
  - With no version, take the newest the source lists and record the exact one.
    A source can withhold a newer version; only the signed revocation feed,
    still deferred, addresses a bad old one.
  - A publisher's source address is enrolled with their key, on first use.
  - Download over HTTPS from `tinymachine` itself, with no host tools, only
    while building. A built machine runs offline. Record the dependency cost.
  This brings fetch by name, from release downloads, out of the deferred
  registry work. A hosted registry stays deferred. `package search` lists
  the same built-in packs `--pack NAME` can fetch (owner, 2026-12-29).
- [ ] Replace a publisher key: the operator confirms the new key and revokes
  the old; a planned change accepts both for an overlap. Affected machines are
  rebuilt.
- [ ] Remove the 4-pack and 512 MiB per-disk policy limits, keeping only what the format
  or virtual hardware forces, and say what that is. Lift the size limit after
  measuring large disks on the Pi and on HVF.
- [ ] Write down the base contract (architecture, ABI version, kernel features,
  filesystem) and refuse an unmet requirement before boot, naming both values.
- [ ] Add a conformance test that every base passes on every claimed backend.
- [ ] Build a pack's contents in the builder VM. The publisher's signing key
  never enters that VM.
- [ ] Fix how the entrypoint finds another pack's programs. Each pack carries
  its own libraries.
- [ ] Let boot select one declared application, with only the arguments and
  environment names it accepts. Refuse anything else; permissions don't change.
  Loader variables such as `LD_PRELOAD` are refused even if
  declared; other names can still change what runs. Values reach only the
  application's environment, never PID 1's. The builder can turn boot-time
  choice off for a machine. An application that
  takes arguments to an interpreter runs whatever it is given, inside the
  sandbox.
- [ ] Sign the boot request: machine digest, application and every run option,
  including arguments, environment, service names, published ports, volumes,
  memory and any required CPU profile, with a one-time value, an expiry and the
  target host's identity. Only keys the operator enrolled for requests may
  sign; the launch owner, a warm host included, verifies before admission.
  Refuse a mismatch or replay. Signing is optional for local use
  and a deployment can require it. The receipt records the request digest, or
  that it was unsigned, and salted digests of argument and environment values,
  the salt held by the requester.
- [ ] Keep host CPU IDs out of the archive. Pinning stays a destination
  requirement, qualified in [Slice 8](#8-second-backend-pinning-and-portability).
- [ ] Keep every pack feature working from the single `.tinymachine` file, one
  per guest architecture, with no network, on HVF and Firecracker (x86_64 and
  arm64). Publisher trust, revocation, boot requests and secrets stay outside it.
- [ ] Measure cold and warm launch before and after on real disks, on each test
  machine. An unsigned launch gets no slower. A signed launch adds at most 5 ms
  on the host (owner, 2026-12-29), not counting the requester's signing.
  Replay protection adds no extra flush: the used value is created exclusively,
  kept until it expires and covered by a flush a launch already makes, which
  on Linux includes the directory for a new name. Each pack adds a
  signature check, so measure with one, four and many packs.
- [ ] Give a pack application started at boot the same stdin, stdout and stderr
  behaviour as any other program, with mailbox messages as its input.
- [ ] Refuse earlier `.tinypack` and `.tinymachine` files with a clear message.
  Nothing is published, so there is no compatibility path.
- [ ] Before marking an item done, give each new command a passing and a
  refusing scenario. Review the signed boot request and the guest startup change
  for security before merge: both are new ways into a machine.
- [x] Give every machine a `/tmp` in guest memory, gone at stop; today only
  machines with pack disks have one, and the same is true of loopback. Persistent
  state uses [Slice 7](#7-volumes-checkpoints-and-warm-launch) volumes: a pack
  declares that it needs a named volume, the operator attaches one at boot, the
  signed request names it, and neither the data nor the grant is in the archive.
  `/tmp` and loopback are done in the guest, and passed on Apple Silicon and on
  Firecracker (x86_64, arm64). Done (2027-01-01): the published guest files
  hold this init, and a base the owner signed from these sources ran a program
  that used `/tmp` and loopback on Apple Silicon.

Next after 6b: a pack's service can instead be a background program in the same
machine, reached on the same loopback port. The guest starts it, waits for it,
starts the entrypoint and stops both together. Its data needs Slice 7 volumes.

Claims stop here: a signed request and receipt show what a trusted host started,
not what the program did next or that the host was uncompromised.

Open: whether a warm launch can receive the boot-time choice. The saved VM is
taken before any application is loaded, so it should; witness it, with ports
and services set up only after restore and nothing carried between claims.

### 7. Volumes, checkpoints and warm launch

- [ ] **Named persistent machines:** use MVM's operator-owned machine name
  and explicit volume attachments as the UX reference. Persist the pinned
  recipe and authorized state, not a PID, socket path, or prior admission.
  Stop, restart, and restore go through the same lifecycle; a restarted
  incarnation gets fresh admission. Do not port live host-directory shares
  or backend-specific machine ownership.
- [ ] **Volumes:** `VolumeId` and `WriteLease` own named encrypted state.
  Preserve it across stop and replacement, bind custody to exact backing
  objects, hold through flush and confirmed teardown, and refuse a competing
  writer. Add locked-volume checkpoints separately from VM state.
- [ ] **VM state:** `Checkpoint` and `RestoreRequest` distinguish quiesced disk
  capture from backend-specific full VM state. Verify compatibility, lineage,
  keys, and integrity; re-admit under a fresh epoch before effects. Refuse
  unsupported recovery without falling back. Portable package ≠ portable RAM.
- [ ] **Copy-on-write checkpointing is required.** Capture a consistent disk
  generation under writer custody, seal it as a read-only parent, and give each
  fork or restore its own writable CoW layer. Use native reflinks or backend
  snapshots where qualified; a reflink alone is not proof of immutability or
  crash consistency. If CoW is required but unsupported, refuse. A separately
  requested full copy must report its actual mechanism and cost. RAM CoW earns
  a separate backend witness; disk CoW does not imply it.
- [ ] Prove parent and sibling isolation after writes, crash-safe publication,
  and retention while any child still uses the parent. Measure capture and
  fork-to-ready separately, plus physical bytes allocated before and after
  representative writes. Do not count a full copy as a CoW result.
- [ ] Compress checkpoint exports and cold retained snapshots before
  encryption. Preserve sparse and CoW-friendly backing objects for live disks,
  fork parents and warm claims. Don't force a full decompression or disk copy
  into every checkpoint, fork or warm launch just to make a retained artifact
  smaller.
- [ ] **Snapshot integrity without per-launch hashing of guest RAM:** verify
  a retained memory image once, then hold the verified object so it cannot
  change (a sealed descriptor or filesystem-enforced integrity). A checksum
  stored beside the image is not evidence. Witness refusal of an altered or
  replaced image; a refused restore never becomes a silent cold boot. Keep
  whatever each launch still verifies inside its reported time.
- [ ] **Clean warm claim:** use a `StandbyLease` only for an immutable,
  authority-free parent. No reuse of a previous workload's memory, credentials
  or grants. Measure real compatible claims; misses are cold or refusals.
  Built on Apple Silicon; the M1 measurement and Firecracker remain:
  [warm-launch.md](plans/warm-launch.md).
- [ ] Qualify **<300 ms cold and <50 ms warm** for 95% of qualifying
  invocations on a quiet host, to admitted readiness, including checks. Report download, build, first-use
  preparation, first useful response, and safe replacement separately.
  Separate a fresh boot with cached verified bytes from a real standby claim
  or a restore. Measure disk-only checkpoint, clean standby and full state
  separately; neither a cached boot nor a resident call is a warm launch.
  For lazy loading, fix the workload's touched working set and measure both
  readiness and the first useful reply, so deferred work is visible. Include
  no-slot and incompatible-state refusals, not just successful claims.
- [ ] On restore, invalidate both old sessions and pending completions before
  accepting effects in the new epoch. Witness an external fixture recording
  an effect just before its reply is lost: no host replay, no reply delivered
  to the old waiter, and an unknown outcome when not independently resolved.
  An application retry is a new request, not a rollback. Do not promise
  duplicate-free external effects without a downstream contract that
  actually enforces them.
- [ ] Make both latency ceilings blocking on **every PR** once the respective
  native cold and warm paths have qualified. Record reference hardware, OS,
  backend, exact workload/archive, cache state, sample count and raw results.
  Required lanes that skip or miss the ceiling do not pass. Keep installed
  signed-candidate checks in the release gate; source-build timing is not a
  substitute.

### 8. Second backend, pinning and portability

- [ ] **Witness effective isolation.** Record the guest-visible device
  inventory, effective worker privileges, and the allowed host effect paths
  on each claimed backend. No guest network interface is necessary but not
  sufficient: a socket device must not grant ambient host sockets. Verify an
  allowed broker operation, refusal of an ungranted route and an unsupported
  capability, and confirmed cleanup. Make active-host trust a separate
  eligibility requirement; signed identity and receipts do not establish
  measured execution or protect an ordinary guest from its active host.
- [ ] Revisit a smaller guest kernel, execution engine or confinement
  mechanism only for a named workload and a measured cost in the baseline.
  Compare the full trusted path, including host services, application
  compatibility, state recovery, and required native witnesses. Do not
  substitute shared-kernel or language isolation for a required hardware
  boundary, or inherit a proof from an upstream component.
- [ ] Qualify Linux KVM/Firecracker and Apple Silicon HVF separately. Add the
  second backend through `VmBackend`. Let an operator explicitly select an
  available backend without bypassing eligibility or admission. Refuse an
  unavailable or ineligible explicit selection without falling back. Split
  optional recovery or memory operations only where implementations prove
  they vary.
- [x] Witness the signed mailbox CLI lifecycle on x86_64 Firecracker.
  In addition to VMM boot, idle stop and abort, AMD and Intel ran the detached
  and foreground workflows, including refused grants, routed peer calls,
  journal replay, and signed receipts. This is a development witness, not a
  qualified release.
- [x] Run the command scenarios on x86_64 Linux KVM with `just bdd` and
  `tools/seed/linux-fixtures.sh`. Witnessed by hand on one Intel host; the
  assurance register records the result and what it skips.
- [x] Run them as the `Linux KVM scenarios` job, on the runner labelled
  `tinymachines-kvm`.
- [ ] Build, test and qualify arm64 Linux separately.
  Keep Intel macOS and Windows unsupported until each has a native backend,
  confined worker, authenticated local transport and native qualification.
  Recommended next steps, after Linux qualification and owner approval:
  1. Prototype Intel macOS first. HVF and the Unix owner protocol already
     exist, but the arm64 vCPU setup, kernel loader, interrupt controller and
     timer do not apply to Intel. First boot a pinned x86_64 cold guest on
     real Intel hardware; then port mailbox I/O and prove worker confinement,
     peer admission and confirmed teardown on that same machine.
  2. Treat Windows as a separate backend decision. Evaluate Windows
     Hypervisor Platform with a minimal cold guest before promising a guest
     transport. Prototype a restricted worker and private named pipe with
     Windows token/ACL checks **in addition to** mailbox grants. Prove worker
     termination and independent receipt verification before exposing
     detached runs. Neither prototype should relax current unsupported-host
     refusals or change existing guest-image pins.
- [ ] Require real native launch, refusal and teardown witnesses on Linux
  x86_64/KVM and macOS arm64/HVF. Record the OS, architecture, hardware,
  hypervisor and exact installed candidate; a mock, cross-compile or emulated
  boot does not qualify a native backend. These two hosts cover different
  guest architectures. To prove backend portability for **the same app and
  base digests**, also qualify two backends that support the same guest
  target, such as macOS arm64/HVF and Linux arm64/KVM. Don't count two
  architecture-specific builds as that witness.
- [ ] For the native VMM, preserve the separation between hypervisor/vCPU
  operations and kernel loading, guest memory, device handling and the run
  loop. Reuse verified-boot and vsock contracts from the first backend;
  select device implementations at the platform boundary, not in admission.
  Keep the native build and dependency boundary in `tm-vmm`. Scope restore
  and snapshot formats to the capabilities actually implemented and witnessed.
- [ ] Support shared-vCPU and hardware-pinned CPU profiles. Guest vCPU count
  describes what the guest sees; host placement describes where those vCPUs
  may execute. The shared profile uses normal host scheduling. The pinned
  profile requires an admitted set of host CPU IDs, with exclusive reservation
  when requested. Keep the guest topology, CPU quota, affinity and exclusivity
  distinct. For physical-core exclusivity, account for SMT siblings; pinning
  one hardware thread is not proof of isolation from its sibling. Keep this
  a destination placement requirement, not host IDs baked into a portable
  application archive. No direct CPU passthrough claim.
- [ ] Keep `RequiredCapabilities` and achieved enforcement distinct. Treat
  required core pinning (`CpuSet`) as a hard constraint, enforce at spawn and
  read back effective placement. Refuse if unavailable. A preferred reservation
  is not pinning, and quota is not placement.
- [ ] Qualify a workload pinned to a named CPU set on a supported host.
  Witness actual effective affinity, competing allocation refusal for an
  exclusive set, and preservation after supported restore or replacement.
  Never report a preferred CPU or a reserved slot as achieved pinning.
- [ ] Qualify opt-in GPU compute after the base runtime. Start with the existing
  CUDA/NVML remoting model: explicit accelerator grant, an optional pinned
  host device, and calls mediated by the host over vsock. Keep GPU code and
  vendor libraries out of the CPU-only guest and normal host build. Witness a
  real device operation and refusal for a missing grant, unavailable device,
  or an unsupported backend. Do not imply passthrough or silent CPU fallback.
- [ ] Measure minimal rootfs, total guest and package bytes separately, plus
  incremental host memory, idle CPU, tasks, descriptors and queue/backpressure.
  Use 20 MiB rootfs, 50 MB default artifact and 8 MiB idle guest-agent
  RSS budgets as baselines, not TinyMachines results. Design for 1,000
  simultaneous workloads per suitable host; qualify on named hardware under
  idle, active and saturated workloads. Under bulk transfers, full queues and
  slow peers, verify that stop, expiry and revocation remain within declared
  control deadlines. Record timings and enforce bounded backpressure. Keep
  waiting actors off the CPU.
- [ ] Qualify KVM-capable Pi as its own hardware row. Browser Wasm/WASI and
  ESP32 task tiers share applicable contracts but cannot borrow native VM
  isolation or vsock claims. Bare-metal Pi, other MCU targets and Windows
  are not supported by aspiration. Required unavailable enforcement refuses.
- [ ] Keep Windows as a future native adapter. Evaluate Windows Hypervisor
  Platform (WHP) when there is a real Windows host and workload to qualify.
  Do not bake Unix descriptors or Linux resource types into the shared
  backend contract. Require a native boot and teardown, qualified private
  state and resource custody, and the same vsock-only/no-unmediated-egress
  boundary before advertising support.

#### Next security follow-up: deny application-created vsock connections

Assume a compromised application knows it is in a VM. Metadata reduction is
hygiene, not an escape boundary or an undetectability claim. Do not fork
Firecracker for CPUID masking, normalize timing, add a general syscall
allowlist, or change the mailbox protocol in this follow-up. The application
must retain ordinary Unix sockets and loopback networking; PID 1 and the
trusted relay keep their existing authorized mailbox channel.

- [x] Record the descriptor boundary before changing the kernel: the app child
  inherits only its sealed executable and declared pipes, never a vsock
  descriptor. Seccomp prevents new operations; it does not revoke an inherited
  descriptor. Keep the existing inheritance witness with this filter.
- [x] Enable `SECCOMP` and `SECCOMP_FILTER` in the workload kernel and assert
  both in `build-kernel.sh`. Measure and record the kernel/config delta. Rebuild
  and reseal affected boot bases; an old base has no new enforcement claim.
- [x] Put one small architecture-aware BPF policy in the shared guest init.
  Install it in the app child after its declared descriptors are arranged and
  immediately before `execveat`, under the existing `no_new_privs` rule. Return
  `EAFNOSUPPORT` for `socket(AF_VSOCK, ...)` and allow the other operations the
  app already uses. Do not filter PID 1 or the relay. Filter-install failure
  refuses execution and readiness; there is no unfiltered fallback.
- [x] Audit socket creation beyond `socket(2)` on both guest architectures. If
  the pinned kernel enables io_uring socket creation, deny io_uring setup in the
  app or prove that operation unavailable; do not leave a bypass. Check exact
  syscall and audit-architecture values rather than reusing host constants.
- [x] Add fixture witnesses for the actual filter: `AF_UNIX` and loopback
  `AF_INET` still work, `AF_VSOCK` is refused, a wrong architecture cannot
  select another syscall table, and setup failure prevents `execveat`. Keep
  these checks independent of the native VM witnesses.
- [x] Add native application witnesses on x86_64 Firecracker and arm64 HVF;
  include arm64 Firecracker when that backend is otherwise qualified. From the
  unprivileged app, require `EAFNOSUPPORT` on a new vsock and successful Unix
  and loopback sockets. Then prove the trusted relay still completes an
  authorized invocation and clean shutdown. Repeat after every supported warm
  or snapshot activation so each new app process receives the filter.
Built 2026-12-29. The filter refuses `socket` and `socketpair` for `AF_VSOCK`
and all of `io_uring_setup`, and kills a call from another architecture. The
arm64 workload kernel gains `SECCOMP` and `SECCOMP_FILTER` and the `Image` stays
4,775,944 bytes. It has no `IO_URING`. It had no `UNIX` either, so the
application had no Unix sockets until a follow-up added them for ordinary
programs, at 67,584 bytes of `Image`; `the guest reaches no network` now
requires a Unix socket pair. Native witnesses passed on x86_64 and
arm64 Firecracker (PR 222 checks) and, by hand, on arm64 HVF cold and from a
waiting VM. They try `vsock` and `AF_INET` sockets and finish the invocation;
loopback traffic is not exercised there. An init with the filter refuses to run an
application on a kernel without seccomp.

- [x] Update boot provenance, fixture pins and the assurance register with the
  exact enforced boundary and native evidence. Record remaining CPUID, timing
  and device-observation channels without calling them closed. If native
  enforcement cannot be witnessed on a claimed backend, mark that backend's
  claim missing rather than inheriting another architecture's result.

#### Follow-up: host facts, a threat model and first impressions

After the vsock refusal above, in this order. None of these admits a workload
or strengthens an isolation claim.

- [ ] **Host facts in `doctor` (Linux):** report SMT state, kernel
  same-page merging, and each entry under
  `/sys/devices/system/cpu/vulnerabilities/`, in text and JSON. They are
  reported facts: they do not change the exit status or admission. An
  unreadable value is `unknown`, never a pass. macOS reports them as not
  checked. Add BDD scenarios and README text.
- [ ] **Can guest memory be merged?** Before the report gives advice about
  same-page merging, check on each backend whether the VMM's guest memory is
  eligible, including a process-wide setting inherited from the service
  manager. If it can be, decide whether to opt out or refuse, and witness it.
  So far: a source search found no code here that marks memory mergeable.
  The external VMM and an inherited process-wide setting are not checked.
- [ ] **Threat model page** (`docs/threat-model.md`, one page): what is
  defended, what is trusted, and a table of remaining risks (active host,
  CPU side channels between VMs, timing, CPUID and device observation, denial
  of service), each with what an operator can do. Link the assurance register
  for evidence; make no claim that it does not support.
- [ ] **Readiness refusals name the fix:** where `doctor` knows the remedy,
  print the exact command. It never runs it.
- [ ] **Published speed numbers** state hardware, backend, cache state, sample
  count, and where the clock starts and stops: command to first reply, with
  verification and audit included.
- [ ] **README comparison table:** compare isolation approaches by property
  (guest kernel, guest network device, signed workload, audit log), naming no
  other project. Every TinyMachines cell links to its evidence.

### 9. Generated runtime SDKs, Studio, MCP and A2A

- [ ] Before expanding host effects, specify the exact operation, destination,
  expiry and revocation cutoff at the broker. Witness denial before send, a
  queued request after revocation, and the disposition of already-sent work.
  Provision values outside the guest and ordinary input; show only scoped
  references and provisioning status. Expanding a destination grant requires
  new owner authorization. Test that denied requests send nothing and that
  configured credentials stay out of guest bytes and evidence. Exact literal
  filtering is not a general sensitive-data guarantee.
- [ ] **First typed service connector (deferred from Slice 6):** qualify one
  named and versioned read-only operation against real PostgreSQL with an
  operator-owned read-only role and endpoint. Enforce bounded typed inputs
  and replies, refuse unlisted or unauthorized operations, and show that
  credentials never enter the guest, mailbox, archive, audit, or telemetry.
  No arbitrary SQL, raw sockets, or transparent database sessions.
- [x] **Local application domain events:** make the stable mailbox attempt
  reference available to the signed workload and to authorized evidence
  readers. Enforce explicit broker authority, bounded opaque framing, and
  nonblocking export to an operator-selected local collector. Keep raw
  application data out of evidence and telemetry. A native HVF witness
  correlates synthetic MedLog-compatible and unregistered-schema events
  with the same verified receipt and refuses an ungranted route. Runtime
  evidence attests to the socket disposition, not to application claims
  or durable collector storage.
- [ ] **Runtime SDKs (execution):** generate Python/TypeScript request,
  reply, error and method metadata, and expose the same typed operations as
  `tm_client::Client`. Make drift fail CI. Extend to other languages when
  needed; don't hand-maintain parallel operation tables.
- [ ] Native local stdio MCP exposes admitted operations with generated tool
  schemas. A2A is a requested adapter: map task
  submit/status/result/cancel to the same mailbox and lifecycle. Translate at
  the host edge; no alternate scheduler, task store, egress or credentials.
- [ ] Publish a short copyable agent setup prompt and a tested CLI recipe
  before requiring MCP. Have an agent inspect the verified contract, call a
  declared operation and explain a refusal without broadening its authority.
  If interactive approvals are added later, show the exact target, artifact,
  operation, scope and expiry; approval does not replace node admission or
  mailbox authorization.
- [ ] Witness installed bindings and real clients, not just schema parsing.
  An installed binding invokes a declared entrypoint through the shared host
  interface without shelling out or bypassing admission, observes the result,
  and retrieves and verifies the signed `ExecutionReceipt` with its
  attached full scoped audit log.
  Duplicate work, reconnect, and denial must mean the same thing across
  entry points. Show requested cancellation separately from confirmed stop.
- [ ] Keep Studio a separate project. Its first integration witness is
  observing a real run and reading its receipt through the thin
  `tm-client`. Studio does not import the VMM or host policy
  evaluator, infer readiness from a PID, or create another authority.

### 10. Fleet coordination (`tinymachinesd`) and independent assurance

- [ ] Keep `tinymachinesd` a separate fleet project outside the local runtime
  closure. Any authenticated eligible host can run a compatible recipe.
  Hard-filter architecture, isolation,
  resources, core placement, device and state custody before scoring locality.
  The destination verifies a bounded signed permit and retains local refusal;
  stale epoch, wrong boot, replay, and wrong fleet fail. Relocation is not RAM
  migration. No default controller database without a demonstrated durability
  requirement; durable semantics still need an owner.
- [ ] Prefer eligible hosts that already hold verified immutable inputs or
  a compatible CoW parent. Prefer a fork's source host only when all placement
  and custody constraints still hold. If a portable base can be acquired
  elsewhere, measure the transfer and preparation separately. If required
  state cannot move, refuse rather than relabel a cold boot as a fork.
  Witness both a locality win and a cached host correctly filtered out.
  When placement has multiple destinations, do not wait on a stale or
  unavailable host while holding shared admission state. Witness that a stalled
  candidate does not block an eligible one and recheck eligibility and capacity
  at reservation. Do not add distributed discovery to the one-node witness.
- [ ] Use the same CLI for local and remote runs. Bare `tinymachine machine run`
 stays local; selecting a named remote target is explicit and launch output
 identifies it. Remote launch takes an already-sealed `.tinymachine`, not
 source to build or sign on the destination. Adding a target or signing in
 does not change the local default.
- [ ] First fleet witness: from one workstation, run the signed hello archive
 locally, then explicitly target a fleet with one enrolled node. Send the
 same mailbox request and verify the expected reply on both runs. Show that
 both runs used the same app and pinned base digests. The node boots only
 after checking a scoped permit and passing its own admission. Also witness
 that the enrolled node rejects a stale permit. Trace candidate filtering,
 reservation and transfer separately from node admission and guest readiness;
 report the failed stage and an actionable next step when one is known.
- [ ] Document the single-host operator workflow alongside the local
 quickstart: who owns durable state, what survives a restart, and how a
 disconnect differs from lease expiry. Limit the first hosted workflow to
 authenticated launch and mailbox use; it does not require a registry,
 public ingress, or managed tenancy.
 Distinguish calling an existing run from launching the same package
 elsewhere: portable bytes do not carry volumes, keys, grants or queued work.
 Expose measured resource use before considering billing.
- [ ] Preserve useful fleet capabilities as separate review items: reservations
  and reconciliation, encrypted mailbox routing, integer usage receipts,
  bounded offline leases and expiry, and verified replacement. No assumed HA
  or hosted tenancy.
- [ ] Managed workloads stop at signed lease expiry by default. Reconnect
  retries are bounded and cannot renew authority; re-admit on reconnect with
  current trust and generation checks. A disconnect is not a stop or wipe.
  Witness expiry while disconnected, including when the coordinating service
  is unavailable, and refusal of stale authority afterward. Identify what
  enforces and confirms stop where the guest runs. Unconfirmed stop is not
  permission to start a second owner.
- [ ] For replacement, record **build → verify → admit → ready → switch**.
  Keep the old workload serving on candidate failure if its boundary is still
  trustworthy; otherwise quarantine or stop it. Fence the old epoch before
  transferring writer or mailbox authority, preserve still-authorized durable
  messages, and never transfer the old keys. Witness a failed candidate and
  interrupted cutover. Development watch recompilation is not safe cutover,
  and production rollout needs explicit policy.
- [ ] Keep assurance an independent scanner and evidence consumer. Use the
  typed provider/receipt boundary; distinguish fixtures, live witnesses and
  certifying evidence. Missing required evidence is inconclusive, not an
  authorization or certification.

## Capabilities to revisit only with a workflow

- [ ] Before qualifying filesystem access, witness a workload reading an
  authorized guest file but not a neighboring file or a path alias that
  bypasses the restriction. Witness a separately authorized read-only
  single-file host input without exposing neighboring files or later host
  edits. Refuse required restrictions that cannot be enforced. Defer directory
  imports and live shares until a workflow needs them.
- [ ] After mailbox replies work, add file results when a workflow needs them:
  grant a bounded, empty output area, collect allowed entries after teardown,
  return a digest manifest and refuse without overwriting host files. No
  writable host share required. Witness both collected output and refusal
  with the host destination unchanged.
- [ ] Review workspace diff/review/apply and undo/redo, conversation
  checkpoints, replay and lineage navigation, and
  inspectable cleanup. Keep host writes reviewed and journaled. Replay is not
  a guarantee of deterministic external effects.
- [ ] Review brokered secret substitution, bounded approvals, model-spend
  metering, instruction provenance, host service bindings, safe display/input,
  and stream edges. All use the same authority/egress path. Current previews
  need separate backend evidence.
- [ ] When mediated effects ship, test signed cumulative action budgets at
  host-observable boundaries, such as broker calls or outbound bytes. A child
  or restore must not widen or reset a budget assigned to the logical workload.
  Refuse unsupported required accounting; do not claim to count effects the
  host cannot observe.
- [ ] Review the existing private diagnostic capture, bounded retention, and
  explicit export workflow. Separate encrypted payloads from payload-free
  evidence and report loss rather than implying a complete recording.
- [ ] Review signed topology, state cells, failover, and hosted sandboxes when
  needed. Do not promote proposed host-blind durable mailboxes, compromised-host protection,
  cross-epoch continuation or generalized live policy apply into launch claims.

### Deferred follow-up: Claude subscription sign-in

After the Slice 9 client and session work, revisit whether to support Claude
subscriptions for interactive sessions. This is low priority and is not a
requirement for Slice 6 or Slice 9. Confirm Anthropic's terms for the exact
deployment and qualify sign-in through Anthropic's own flow with the unmodified
Claude Code binary. TinyMachines must not collect, store, or intermediate
Claude.ai credentials or session tokens. If the sign-in flow cannot preserve
the guest and host boundaries, leave it unsupported.

### Deferred follow-up: PII policy and detection

Not a Slice 5 gate. Revisit only after mailbox execution and streaming are
witnessed, and with a concrete workflow that needs PII handling.

- [ ] Design owner-controlled, route-scoped PII policy. Use application-owned
  schemas for declared sensitive fields and document supported detectors and
  limits for free text. Do not add application-specific types to the mailbox
  protocol. Witness what the destination receives, including split matches
  and unsupported encodings. Keep originals out of evidence and diagnostics.
  Do not claim comprehensive PII detection or exfiltration prevention.

## Review and release rules

- [x] Add a GitHub Actions workspace check for pull requests, merge queues,
  and updates to `main` only. Run `just check` with the Rust toolchain pinned in
  `rust-toolchain.toml`, plus the locked all-features tests on Linux.
- [ ] Treat fast PR merges as a CI requirement. Measure median and p95 time
  from a PR update to required checks completing, and from merge-queue entry
  to landing. Break out runner wait, build and test time, and queue retries.
  Baseline representative PRs and set an explicit latency budget before
  adding jobs to the required path; measure the impact of each new gate.
- [ ] Keep the merge path short without weakening required evidence.
  Cancel superseded PR runs, avoid duplicate builds and tests where the
  checked inputs and guarantees are equivalent, and run independent required
  checks in parallel. Keep dependency scans and short applicable checks on
  the PR path; run longer fuzz campaigns and release qualification in their
  own lanes. A skipped required check is not success, and a change that
  needs native evidence still needs it before merge.
- [ ] Verify that the destination organization enforces the `main` ruleset
  after transfer: require pull requests and **Workspace checks**, block force
  pushes and deletion, and allow no bypass actors.
- [x] Keep Apple Silicon `just coverage-check` in a separate, opt-in workflow for
  pull requests from this repository, merge queues and `main`. Native mailbox coverage checks the redacted byte stream, reply,
  and receipt without assuming live chunk boundaries. The portable mailbox
  output test controls frame boundaries and verifies partial secrets are
  withheld.
- [ ] Provision a dedicated, credential-free HVF runner, run **Native coverage**
  from `main` to confirm setup, then require it for `main`. GitHub passes a
  skipped required job, so enable it first. Until then, run
  `just coverage-check` on Apple Silicon before merging native changes. The Linux
  PR check does not qualify a native backend or release artifact.
- [ ] Check the locked Cargo dependency graph against a TinyMachines-owned
  policy for advisories, yanked crates, licenses, sources and dependency bans
  on pull requests and release candidates. Do not inherit MVM's waivers.
  Schedule an advisory scan on the default branch so new
  advisories surface even when `Cargo.lock` has not changed. Pin third-party
  actions to commit SHAs and scanner tools to specific versions. Keep signing
  and publishing credentials out of PR and scheduled scan jobs.
- [ ] Add a GitHub Actions release matrix with a separately built, packaged
  CLI binary for each declared OS and architecture. Start with Linux
  x86_64/arm64 and macOS arm64; prepare a Windows build lane, but do not
  advertise or promote a native Windows runtime binary until its backend
  and installer have qualified on Windows. A compile-only or preview lane
  does not establish supported execution.
- [ ] Define the allowed backend and Cargo feature set per release target.
  Linux ships its qualified KVM/Firecracker support, macOS arm64 its
  qualified HVF support, and Windows its future qualified native adapter
  only. Compile out platform-inapplicable backends and dev/test tooling;
  keep optional GPU/vendor or assurance dependencies out of default packages
  unless that target explicitly includes them. Test the feature matrix and
  inspect each artifact's dependency closure and size. Unsupported capabilities
  refuse without falling back to another tier.
- [ ] Build each release candidate once from the locked inputs and canonical
  Rust pin. Sign the exact platform archives or their digest manifest under
  the release identity. Verify signatures and digests, check the packaged CLI
  and boot bundle for unexpected guest services or dev/test authority, and
  witness tamper refusal on the claimed backend. Test installation, supported
  backend behavior, and artifact readback on the claimed platform before
  promotion. Keep the FIPS/post-quantum evidence scoped to the exact target and supported
  configuration; a successful build or signature alone does not qualify it.
- [ ] Write customer-visible behavior as named Rust integration scenarios,
  with clear setup, action and observable outcome. Run the hermetic cases
  through the normal `just test` path; keep native backend witnesses and
  exact-installed-candidate scenarios in explicit lanes. Keep a short
  claim-to-witness list starting with signed app and base admission, mailbox
  permissions, and receipt verification. For each claim, name the backend
  and trust boundary, link the success and refusal scenarios, and record
  whether they passed against a fixture, a native backend, or the installed
  release. Check that named witnesses still exist; a missing, skipped, or
  unrun required witness is not a pass. No separate BDD runner or duplicate
  feature files unless a real authoring or execution need appears.
  **Progress:** the [assurance register](plans/assurance.md) covers admission, custody,
  signers, trust, receipts and mailbox permissions, and `just test` checks that
  its witnesses exist. This stays open: nothing records whether a native witness
  ran, and no claim has installed-release evidence.
- [ ] Fuzz TinyMachines' bounded `.tinymachine` and `.boot` envelope parsers,
  mailbox frame decoder, and receipt decoder. Run short checks in CI and
  longer runs on a schedule. Keep the targets tied to the formats we ship
  rather than importing MVM's backend-specific targets or CI matrix.
- [ ] For each supported operation, keep one contract, happy path and refusal
  vectors, stage timing and evidence obligations. Use typed IDs and reason
  codes; keep audit, telemetry, payload retention and verified receipts
  separate. Required audit is durable and not sampled; missing evidence or
  lost outcomes remain explicit. Emergency stop never depends on an exporter.
- [ ] Name the required evidence sources for admission, lifecycle, broker,
  and mailbox operations. A missing required source refuses the affected
  operation; report active, unsupported, or degraded coverage explicitly.
  Witness an unavailable source and a dropped diagnostic event. Never treat
  an empty trace as proof that nothing happened.
  Record device topology, applicable address and transport decisions, session
  identity, message validation and effect disposition at the owning boundary.
  Mark layers with no applicable operation, rather than inventing events.
  Keep payloads out of evidence; distinguish host observations from guest
  reports. Verify known-prefix truncation with a commitment held independently
  of the evidence being checked.
- [ ] Compress machine-owned binary messages, retained workload output and
  exported evidence bundles by default. Use bounded records or segments that
  remain independently verifiable and recoverable. Do not compress secrets in
  the same context as untrusted data. Live terminal output stays readable, and
  SDK, MCP, A2A and telemetry adapters honor their external wire contracts.
  Report compressed bytes, decoded bytes, codec CPU and peak memory on
  representative inputs; keep any required launch-time expansion in the
  readiness measurement.
- [x] Require at least 90% line coverage in the all-features host suite
  (`just coverage-check`). Report function coverage and missing lines; do not
  exclude project source to pass. This gate does not replace native or
  branch-level evidence.
- [ ] Run scoped format/lint/test checks and named native witnesses. Test the
  **exact signed candidate**, clean install and published readback on claimed
  targets. Promote those same bytes only after required lanes pass. Missing
  hardware or an unrun witness is not success. Keep the last good release.
- [ ] For one named release target, rebuild twice in clean environments from
  the same locked inputs. Compare the canonical outputs in reproducible scope
  and explain permitted signing differences separately. Inventory each
  cryptographic service against its own approved configuration and operating
  environment; an algorithm name or an approved provider elsewhere in the
  process is not qualification. Keep mechanically verified claims scoped to
  the checked source and assumptions; add a new proof tool only for a named
  invariant existing witnesses cannot cover.
- [ ] Witness the official one-command install-to-ready path on a clean
  supported host with a published signed executable, a published signed
  `hello.tinymachine`, and independently provisioned release trust. Separate
  installation and artifact acquisition from running the self-contained file:
  the normal run must work offline without fetching a boot base and must
  refuse missing or altered members. No manual signing, image preparation,
  or host build tools. Report time and transferred bytes by stage, logical
  and allocated storage, and a second offline run with current admission
  still active. The development install is not this release witness, and
  first-use timing is separate from the steady-state latency gates.
- [ ] Extend the installed witness through the first typed mailbox reply and
  independent receipt verification. Record exact commands, manual steps and
  time to first reply for cold and verified-cache runs. Have someone
  unfamiliar with the specs follow the published path without coaching.
  The experience witness does not replace installed-byte or security
  qualification.
- [ ] Keep authoring and review easy by hand: short README, tested examples,
  machine-readable errors and agent docs generated from the same surface.
  `ohmyrust` and `ponytail` are contributor tooling, not runtime dependencies.
  Prefer small readable code over speculative traits, more crates, or tiny
  files that make one operation harder to follow.
- [ ] Stop for owner review at each slice. Check a box only against evidence
  in the rewrite; don't substitute a historical test, a fixture, or a
  benchmark that excludes mandatory admission.

## The repository

`tinylabscom/tinymachines` is public and started from one commit on 2026-12-29
(owner). The earlier history and pull requests are in the private
`tinylabscom/tinymachines-archive`; commit hashes and pull request numbers cited
in `specs/` refer to it.

- Workflow runs from every outside contributor need approval. An approved run
  executes that contributor's code on a self-hosted runner, and so does pushing
  a branch.
- "Protect main" requires twelve checks and no approvals. Require at least one if
  other people will merge. Merges go through the merge queue.
- Auto-merge is switched on for every pull request from a branch in this
  repository, unless it is a draft or a bot's (`auto-merge.yml`, owner). It needs
  the `AUTOMERGE_TOKEN` secret of the `automerge` environment, which admits only
  `main`: a fine-grained token for this repository with Contents and Pull
  requests write. The built-in token would not start the queue's checks.
  It runs on `pull_request_target`, which GitHub blocks on public repositories;
  an Actions policy allows it for `auto-merge.yml` alone. Without the policy the
  workflow fails at startup.
- A changed guest source on `main` runs **Guest files** (`guest-files.yml`), which
  publishes the release and opens a draft pull request with its pins, using
  `AUTOMERGE_TOKEN`. Marking it ready is the owner's approval. Until it merges,
  the change is listed in `tools/guest/unpublished`. A bumped `linux` or
  `firecracker` pin still needs the workflow run by hand.
- `fixture-sources` holds `source-*.tar` for every GPL, LGPL and MPL Alpine
  package, and `publish-sources.sh` adds them for new pins. The demo kernel's
  source is in `kernel-source-1e0d5d967b1b`.

## Later: 11. Workflows: machines as nodes

**Not being worked on (owner, 2026-12-29).** The last slice. Do not start it
until the owner asks, and not before slices 9 and 10; only the fleet item needs a
second host. A user connects machines into a graph: a trigger starts a run, each
node does one step, and its output goes to the next.

A node is an admitted `.tinymachine` run through its declared entrypoint. An
unmodified program is enough: input on standard input, output on standard output
and an exit status. No node SDK, plugin interface or second packaging format. A
workflow is not another authority: each step passes the same admission, mailbox
grants and audit as a single run, and the graph cannot widen any node's policy.
Machines are never merged and have no direct link; the host carries each edge.

- [ ] **Design first.** Record in the [design decisions](adrs/decisions.md) the
  file format, run states, what crosses an edge, restart and retry rules, and
  which host component owns a run. The client and CLI drive it through
  `tm_client::Client`; admission and routing stay in `tm-runtime`.
- [ ] **Declare a graph in one file.** Name each node's archive by digest and
  each edge's source and destination, with the same strict parser rules as
  `tinymachine.toml`. An edge passes bytes unchanged. Refuse unknown nodes,
  cycles, unpinned archives and a route no owner granted, before anything runs.
- [ ] **Run a chain locally.** One command runs three nodes on native backends
  and returns the last output, with a run ID that links every step's signed
  receipt and verifies offline. A failed node stops its downstream nodes. Lift
  the two-workload and queue bounds only as far as resource admission allows,
  and witness refusal when the host cannot hold the next node.
- [ ] **Survive a restart.** Keep run state in the existing journal. After the
  owner is killed, completed steps do not run again. A step with an `unknown`
  outcome holds the run for an operator, unless its declaration says it is safe
  to repeat. Witness cancel and both restart cases.
- [ ] **Branch, fan out and join.** The host chooses a branch from a node's exit
  status or a declared field of its output, inside the existing bounds. No
  expression language and no loops until a workflow needs them.
- [ ] **Triggers.** Manual first, then a schedule, then an authenticated inbound
  webhook. The webhook listener is host-side and is new inbound exposure: it
  needs its own threat model, replay and size refusals, and it is off unless the
  operator configures it. A trigger supplies input, never grants.
- [ ] **Actions on outside services** use the slice 9 typed connectors and the
  host-held model key, with credentials on the host. Each new service needs a
  named operation and owner grant. A shared connector catalog needs a new design
  decision, because the current rules refuse a generic connector framework.
- [ ] **Wait for a person.** A step can hold the run for an approval, using the
  mailbox's open question. It survives restart and refuses a wrong or stale
  answer.
- [ ] **One graph across a fleet.** Place nodes through `tinymachinesd`, with the
  destination admitting each one. Witness one edge between two hosts, and a lost
  host leaving its step `unknown` rather than running it twice.
- [ ] **Editors and callers.** A visual editor belongs to Studio; it reads and
  writes the same file and watches runs through the same client. MCP and A2A may
  expose a whole workflow as one operation. Hosted multi-tenant service, billing
  and a node marketplace are not part of this slice.
