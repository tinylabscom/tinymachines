# MVM feature inventory for the TinyMachines rewrite

This is the parity baseline, not a promise that every feature ships at once. The
[review plan](../plan.md) determines order and acceptance. This inventory
consolidates the original research from MVM `2c046ee` and `mvm-packs` `3cae6ab`.
“Existing” means source or documented evidence at those revisions, not a fresh
release witness. “Required” means a TinyMachines requirement even when MVM only
had a proposal. Follow the original MVM ADR-001 for its security claims and
backend limits; no claim automatically transfers.

The `mvm-contract` crate is the precedent for the portable contract boundary:
protocol and verification code without a VMM or async runtime. MVM's schema,
host-crypto and FIPS feature layers show why the default closure needs a clear
boundary. Its generated SDK stubs and drift checks are worth keeping, but the
base SDK still pulls compiler and source-analysis code with the compiler feature
disabled. The TinyMachines plan keeps authoring tools out of the SDK closure.

The signed `ExecutionReceipt` in `mvm-core/src/receipt.rs`, the evidence
archive in ADR-110, and the RFC 6962 Merkle verifier in `mvm-contract` are the
precedent for full-log evidence. The archive includes raw chain entries and
binds receipts and citations to their exact leaf positions. Full-chain coverage
can be independently derived; filtered completeness is host-attested. Carry
the evidence guarantees forward, not the legacy archive format or signing
profile.

`mvm-vmm` separates complete backend lifecycle drivers from native
hypervisor/vCPU primitives. Its in-process engine handles kernel loading,
memory, device state and the vCPU run loop; process-backed drivers need not use
that engine. Keep this boundary below admission and fleet selection, including
verified boot handoff, vsock, and owned teardown. Carry over behavior as needed,
not the complete driver matrix or every abstraction.

## Execution, authoring, and distribution

| Capability | MVM baseline and rewrite boundary |
| --- | --- |
| One-command VM launch | Existing `run`/`machine run` handles preparation before launch, then reports the outcome. TinyMachines has one front door for the project, a signed archive, or a pack. Explicit build/fetch/verify are useful for CI but not required setup steps. No local fleet dependency. |
| Machine lifecycle | Existing transient one-shot, named/persistent, detached and TTL runs, start/stop/restart, list/inspect/logs, resource reconfigure, reconciliation, quarantine and explicit replacement. Preserve outcomes and ownership, not CLI synonyms. Process absence is not proof of teardown. |
| Configuration | Existing manifest, strict parsing, policy includes, groups/profiles, conditionals and provenance. TinyMachines uses one `tinymachine.toml`, one canonical workload definition and explicit composition. Start with one human-editable file, no alias or legacy loader. |
| Image producers | MVM has Nix flakes/`mkGuest` and an isolated builder, OCI import, static Python/TypeScript declarations, workload IR, entrypoints and services, and authoring hooks. Its pinned Yocto rootfs import is not an in-product BitBake build or a witnessed signed package boot. TinyMachines plans selectable managed builders and separate OCI and rootfs imports in [Slice 6](../plan.md#build-producers-and-distribution). Reuse one producer contract and one verifier/sealer; no trust bypass for a user-supplied rootfs. Keep persistent builder and artifact-cache options out of the default runtime. |
| Onboarding and iteration | Existing minimal/service/worker/language presets, project-environment capture to IR, local build cache, input-drift diagnostics, deploy records, and `watch` recompilation. `watch` does not currently prove automatic verified cutover. Keep source detection out of launch, and add features only when a customer workflow needs them. |
| Signed single archive | MVM exports `.mvmpkg` as a tar with a signed manifest, an enrolled publisher key, and streamed artifact length/digest checks. The installed gzip path expands the outer container before finding the manifest. Preserve explicit trust, a signed inventory, bounded reads, and separate admission, not the tar/legacy readers or outer gzip. The Slice 6 `.tinymachine` carries the signed application and its exact signed base per workload target, **not per backend**. Verify both independently at the destination. A prepared offline host needs acceptable configured trust evidence but no artifact cache. |
| Signed public registry | MVM's official catalog provides discovery, pull, verify, lock/pin, inspect/update/remove, publisher enrollment, reviewed release and revocation. Its catalog is not a trust root. The inspected catalog had 11 manifests: two aarch64 application versions in one line and nine historical policy-only versions. Community intake, signed target fan-out and component publishing were not qualified. TinyMachines requires both official registry and independently signed public packs through one verification path. Compose packs before sealing, preserve publisher evidence, and verify it again at admission. |
| Supply chain | Existing signed release/image sets and guest runtime, pinned kernels, OCI provenance, SBOM/CVE scanning and sealing. The dependency-volume seal is checked on cache reuse but not attached or verified on launch. Preserve build provenance and current trust checks; don't silently extend scanner coverage. Keep Linux base image production distinct from the runtime release. |

## Security, messages, and data

| Capability | MVM baseline and rewrite boundary |
| --- | --- |
| Admission and containment | Existing signed plans, freshness and nonce checks, audited admission, capability negotiation, resource ceilings, verified boot on qualified paths, workload privilege drop, sealed no-shell/no-PTY posture, quarantine and destination refusal. Rootless-host and stronger never-root claims need their own witnesses. A malicious active host is a different threat. |
| Monotone policy | Existing request folding, deny precedence, sticky blocks, tightest ceiling, narrowed secret destinations, read-only defaults and separate owner grants. Keep each decision explainable. Pack and application requests cannot authorize themselves; do not invent a second merge engine or imply live policy widening is shipped. |
| One host-mediated network path | Existing NIC-less vsock/FlowMux and default-deny egress, DNS/address checks and typed plan-bound broker calls. TinyMachines must not add guest NIC, SSH, generic `exec`, pass-through forwarding, or backend-specific egress. Multiple bounded vsocks can share the same broker and policy. External MCP/A2A retain their standards at the host edge; internal messages are binary and compressed. |
| Credentials and approvals | Host-held credentials with scoped placeholder substitution where qualified; typed terminal, webhook and SDK approval surfaces; bounded action and provider-specific model-usage budgets. No secret in guest logs or traces. PII replacement, taint tracking and a hard prepaid model cap are not blanket current guarantees. |
| Actor and mailbox model | One VM incarnation per actor, function-like Call/Reply, explicit input/result, bounded effects and a fresh epoch on restart. Existing local mailbox and depth-one child lifecycle slices do not establish full continuation. Separate acceptance, durable commit, delivery, application ACK/reply, expiry, cancellation and external effects. Preserve still-authorized messages across replacement, not old keys. V3 is proposed, not working wire parity. |
| FIPS and post-quantum confidentiality | **Both required in the same supported release configuration.** MVM's FIPS profile is bounded to its validated module and operating environment; its V3 proposal calls for hybrid protection of message keys with no classical-only fallback. Neither qualifies TinyMachines. Verify approved-mode services and post-quantum key protection on installed release bytes. Treat long-lived post-quantum signatures, hardware attestation and compromised-host confidentiality as distinct claims. See [the release requirements](../plan.md#release-requirements-fips-and-post-quantum-encryption). |
| UOR and binary representation | Canonical object identity is independent of compression, exact archive bytes, task/delivery identity and authority. The rewrite codec currently addresses one CBOR byte-string shape and matches a UOR reference vector without UOR runtime dependencies. Model-to-artifact verification and object-transfer optimizations are references; don't include a language model or reconstruction framework by default. |
| Volumes and host workspaces | Existing named encrypted local volumes, RO/RW mounts, exclusive writer custody, crash recovery, lock/unlock, volume snapshot/restore and copy-on-attach host directories. Preserve reviewed diff/apply/undo/redo and bounded file output without a live writable host share when a workflow needs them. Remote volume flags do not prove fleet volume support. |
| Snapshots, copy-on-write and lineage | Existing disk-only checkpoints, backend full VM capture, encrypted retained state, fork, lineage verification/diff/rewind/advance and recorded-input replay. MVM has reflink cloning primitives for macOS and Linux; actual sharing depends on the filesystem and backend. TinyMachines requires CoW checkpoint/fork paths with sealed parents and private writes. Measure physical allocation and latency; report full copies separately. Disk CoW does not imply RAM CoW. Firecracker live-memory and HVF save/restore differ. No general RAM migration, deterministic external replay, or reuse of old grants. |
| Agent sessions and optional services | Existing durable/ephemeral events and cursors, per-turn encrypted replay input and optional checkpoint, plan-bound application streams, redacted fleet edges, host KV/time/audit/beacons and scoped topology state cells. Preserve useful typed operations and distinct outcomes. Display view/input, GPU API remoting, instruction signature checks and protected output have narrower target or preview scope. No GPU passthrough assumption. |
| Evidence and observability | Existing host/guest telemetry, phase spans, audit chain, `doctor`/`explain`, sealed transcripts and verifiable receipts. Record all security decisions, broker and mailbox effects, readiness and cleanup at the owner. OpenTelemetry is operational telemetry, not proof of completeness. Keep payloads out of spans, report capture loss, distinguish host-witnessed events from guest assertions and unknown outcome from failure. Signed host identity with a nonce is not measured boot. |

## Targets, UX, and related projects

| Capability | MVM baseline and rewrite boundary |
| --- | --- |
| Cold, warm, and density | **<300 ms cold / <50 ms warm** for 95% of qualifying invocations on a quiet host, through admitted readiness; separate acquisition, preparation and first response. Existing benchmark windows and historical readings are not qualification. Preserve small-image baselines (20 MiB minimal rootfs, 50 MB default artifact set, 8 MiB idle guest-agent RSS) and measure archive size separately. **1,000 simultaneous workloads** on suitably provisioned hosts is a design target, not a witnessed capacity. Bound host memory, idle CPU, FDs, queues, workers and backpressure. |
| Core placement and native hosts | Linux/KVM Firecracker is the strongest existing workload tier; Apple Silicon HVF has narrower capabilities. Keep hard signed placement and actual cpuset readback, distinct from quota and preferred hints. If required pinning is unavailable, refuse. Keep memory reclaim, warm claims and recovery backend-qualified. Explicit dev/test adapters must not become silent fallbacks. |
| Browser and devices | Direct WASI and browser-emulated Linux differ; both are claim-free with respect to native VM isolation. A KVM-capable Raspberry Pi needs named native evidence, not extrapolation from a direct VMM probe. Bare-metal Pi and ESP32/MCU task tiers are future capability-limited targets. Windows/WHP is unqualified. |
| Human and agent DX | Existing first-run guides, diagnostics, generated `llms.txt` and Markdown docs, setup/plugins and native local stdio MCP. Keep examples tested, refusals actionable and outputs structured. Current Rust client plus Python/TypeScript host-library SDKs and schema generation are the baseline; Kotlin is authoring only. A2A is new required interoperability, not shipped parity. Generate from one contract and test actual installed clients. |
| Conformance and release | MVM already has claim registers, vectors, BDD, fuzzing and installed-release checks; not every named test proves enforcement. TinyMachines requires fast per-slice checks, native positive/refusal/cleanup witnesses and release promotion of the **same signed bytes** that were installed and exercised. Explicitly label unrun lanes. Use `ohmyrust` and `ponytail` to shorten the human development loop, not as product dependencies. |

Outside the baseline: legacy commands and readers, container fallback, guest
TUN/TAP, unqualified hosted or shared-tenant claims, blanket encryption or
physical-erasure claims, and a second runtime or authority to serve an adapter.
