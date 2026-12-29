# TinyMachines design decisions

These decisions govern the TinyMachines rewrite. They are not implementation
or release claims. The [plan](../plan.md) owns build order and acceptance; the
[feature inventory](../plans/feature-inventory.md) records historical context.

| Area | Decision |
| --- | --- |
| Verification and validation | A core goal, not a release step. Every security claim names evidence that it holds, evidence that it refuses, and what is still missing. Claim only what the evidence shows. See [the rule](#verification-and-validation) and the [assurance register](../plans/assurance.md). |
| Execution authority | Verify the artifact, then admit the invocation under current policy on the destination. Only the admitted request reaches the selected backend. Reuse verified bytes, never authority. Fail closed on missing enforcement; no implicit fallback or second entry point. Local execution does not require a fleet service. |
| Policy and effects | Requests are not grants. Resolve grants, denials and ceilings once; untrusted inputs can only narrow authority. Use bounded vsock for VM interaction and one host broker for effects. Work goes to a declared entrypoint via mailbox messages, not generic `exec`, SSH or a guest NIC. |
| Build and distribution | Producers return candidate images; they do not grant runtime authority. The Slice 6 target is a self-contained `.tinymachine` boot archive carrying a signed application and its exact, independently signed boot base. Verify both under configured trust; never fetch or substitute missing members at launch. Preserve backend neutrality for eligible hosts. Public discovery does not enroll a publisher. Keep mutable state and credentials outside distribution artifacts. |
| Compression | Compress binary messages and distributed or retained artifacts by default. Verify exact stored bytes and bound expansion. Keep live disk objects sparse and CoW-friendly; don't pay for whole-artifact expansion on every warm claim. Leave human-facing and external protocol output usable at its boundary. |
| Work, identity and recovery | A workload identity can outlive its VM incarnation. Separate an epoch, a message ID and a UOR content label. Distinguish acceptance, durable commit, delivery and reply. Re-admit after restart or restore. Use sealed parents and private CoW layers for checkpointing and forks; disk CoW does not qualify RAM CoW. |
| Keys and evidence | Require FIPS 140-3 validated cryptographic services in their approved configuration and post-quantum mailbox key protection in the same supported release configuration, without classical-only fallback. Keep long-lived signature qualification separate. Host-witnessed audit is distinct from telemetry, guest assertions and receipt verification. A trusted software host is not a malicious-host protection claim. |
| Code and interfaces | Keep a portable contract and one host authority in `tm-runtime`. The CLI calls the product-wide library `tm-client`; `tm-vmm` owns backend mechanics and `tm-audit` owns durable execution evidence. Generate SDKs from the same operation contract; MCP and A2A translate at the host edge without separate launch or authorization logic. |

## Verification and validation

Linux mailboxes reuse the same admitted owner, grants, replay and evidence as
HVF. Only transport and VM custody vary. A primary and its peer are both
preflighted before either starts. Firecracker runs under our own namespace sandbox
for **cold as well as mailbox** guests; neither a missing sandbox nor an
ineligible backend permits fallback. An idle mailbox closes cleanly only if
guest PID 1 reports relay success over a separate finish channel and the host
confirms VM teardown. Carrier EOF or a zero process exit is not that proof.

TinyMachines exists to run workloads its users can check, so being able to
check it is part of the product. Verification shows that the code does what we
claim; validation shows that the real system, as shipped, does what its user
needs. Neither replaces the other.

- **Claims need evidence.** A change that adds or widens a security claim adds it
  to the [assurance register](../plans/assurance.md) in the same pull request, with a
  success, a refusal, the evidence level and the gap. A change that weakens the
  evidence updates the entry.
- **State the gap.** A missing, skipped or unrun witness is not a pass. Do not
  describe a claim more strongly, in docs or output, than its level allows.
- **Make checks hard to bypass.** Prefer a type that only verification can
  create over a rule that callers must remember. Keep security decisions in
  small functions without I/O so they can be tested exhaustively or proved.
- **Match the tool to the risk.** Refusal tests for every check, fuzzing for
  every parser of untrusted bytes, and proofs for the few decisions where one
  wrong input breaks the product. Do not try to prove the whole runtime.
- **Let others check.** Receipts and signed artifacts must verify offline, on a
  machine other than the one that made them.

## Code organization

Keep each behavior with the module that owns its rules. Adapters translate
inputs and outputs; they do not duplicate policy, validation, or lifecycle
logic. Put subcommand arguments and dispatch under `src/commands/`, grouped
by command family. Use `clap` derive only; the workspace lint rejects direct
`clap` builder constructors. Keep `main.rs` responsible for startup and exit
status, not workload behavior.

`tinymachine --help` lists only everyday commands, in the order people use them,
and names the operator and authoring families below as advanced. Give a common
operation a short top-level command and a safe default before a required flag.
`--input -` buffers bounded standard input on the host; it never attaches a
stream to the guest.

Keep tests and fixtures easy to find from the capability they prove. Put CLI
scenarios under top-level `tests/` and crate cases under the crate's `tests/`.
If a white-box case needs private access, include it from `tests/support/`
under `#[cfg(test)]` rather than adding a test-only public API or putting a
`tests.rs` beside implementation files. Split a
module when distinct responsibilities make it easier to navigate, and split
crates only for a concrete boundary or measured build cost. Do not scatter a
single operation across generic helper modules for the sake of smaller files.
Every subcrate gets a `README.md` describing its purpose, boundary, and checks.

Define custom error types, their constructors, and their `Display` and
`Error` implementations in an `error.rs` owned by the relevant crate or
module. Re-export types from the owning interface where needed. Keep the
conditions that produce errors next to the operation so its failure paths
remain readable.

## Policy and client boundaries

- **Contract:** the pack registry and other consumers can share workload and
  policy request types and validate what a pack asks for. These types confer
  no authority. Registry publication checks do not decide what a destination
  may allow.
- **Host:** `tm-runtime` loads definitions, resolves includes, and evaluates
  requests against independently supplied owner grants and ceilings. Do not
  give the registry or a backend its own admission path.
- **Client:** export `tm_client::Client` for all supported TinyMachines
  operations, not only runtime operations. The CLI, embedded callers,
  Studio, and generated SDKs use that contract. A later remote adapter
  keeps the same operations without linking the VMM or host evaluator.
  The client translates and delegates; it does not own another authority.

## Guest boundary and external effects

These are requirements, not claims that the code meets them; the
[plan](../plan.md) owns their witnesses. They also govern the
[mailbox proposal](../plans/mailbox-messages.md).

- **One external path.** vsock is a guest's only external communication path.
  No NIC, TUN or TAP is attached to a guest, on any backend. Only the host
  reaches external networks.
- **Loopback stays.** Unmodified software reaches guest-local services over
  loopback, so the guest kernel keeps `NET` and `INET`. Loopback is not an
  external path, and removing it is not a size reduction we want.
- **Host-held credentials.** External-service credentials supplied by the host
  stay on the host. Bind each use to the destination host and port, named
  action, authorized caller and live session.
- **Named destinations only.** The host authorizes operations it names, or a
  byte stream to one service the operator named (see service bindings below).
  No generic connector framework and no destination chosen by the guest.
  Broader named effects need their own design; they are not Slice 6 work.

## Backends and host definitions

Decided 2026-12-24.

- **A backend** is how a workload is run and isolated: HVF and Firecracker now,
  Windows later. Behaviour, security properties and evidence belong to it.
- **A host definition** is what is particular to one kind of machine on a
  backend: test limits, which sandboxes it can provide, its host checks, and
  what has been witnessed there. Raspberry Pi 4 and Pi 5 are host definitions
  on Firecracker, not backends, and a Jetson Nano would likely be another.
- **A host definition never weakens a backend.** It adds no fallback, skips no
  check and repeats no code. A machine that needs different isolation behaviour
  needs a backend decision.
- **Add one only when the machine is real.** WASM/WASI is not a virtual machine
  and needs its own backend and protection claims. ESP-32 cannot run the Linux
  guest and needs its own design before it is either.

The Pi definitions today are these facts, with no new code type:

| Host | Launch limit in `just bdd` | Sandbox |
| --- | --- | --- |
| Raspberry Pi 4 | under 500 ms (`TM_BDD_LAUNCH_BUDGET_MS=500`) | `namespaces`; no Landlock on the witnessed kernel |
| Raspberry Pi 5 | 300 ms | `namespaces`; no Landlock on the witnessed kernel |

## Launch authority and backend selection

Cold boot, warm standby claim, snapshot restore, and a new resident VM use
one launch path. Resolve and verify their inputs, select a backend against
host availability and required capabilities, and commit fresh local admission
before handing the VM to a workload. Source-specific preparation or activation
belongs at the backend boundary; all modes return to the same readiness,
ownership, teardown, and evidence rules. A resident attachment is not a new
launch and still needs its own authorization.

Cold, warm, and restored describe the source of a VM, not separate user
operations or authorities. Once acquired, the VM has one host-owned
lifecycle and uses the same workload data path. Keep one implementation
each for readiness, stop, and any future pause or resume; adapters provide
only the backend mechanics, not their own policy, lifecycle, or evidence
rules. Report the actual source for performance and evidence. If policy
requires a particular source, refuse when it is unavailable rather than
falling back. Do not expose a lifecycle operation until it works end to end.

The operator may explicitly choose among backends available on the host.
Treat an explicit choice as a requirement, not a preference: unavailable,
incompatible, or unsupported choices refuse without substituting a backend or
launch source. Backend names are destination choices, not signed package
targets. Keep the shared contract in `tm-vmm` and platform selection and
concrete exports under `tm_vmm::backends`; the crate root is platform-neutral.
Warm and snapshot activation remain future witnesses, not alternate authorities.

## Application archive boundary

[`tm-package`](../../crates/tm-package/) owns the envelope,
cryptography, and custody tests. Keep the portable contract free of the host
signature provider, and the archive crate free of CLI, filesystem, admission,
and backend dependencies. Use one versioned envelope with a bounded plain
TOML manifest and compressed members; the development suite is not a release
profile. Exact application archive identity, verified base identity, and
current admission authority remain separate.

## Base image sources

Offer a small curated catalog of qualified, signed distribution bases as a
convenience, not an allowlist of all supported distributions. A catalog entry
resolves for a target to one exact signed base digest. OCI references and
independently built non-OCI inputs are first-class alternatives. The build
system is not part of the launch contract. Any build tool can produce
compatible inputs without a project-specific plugin.

Normalize and validate source inputs before signing. For OCI, resolve a tag
at preparation time, pin the selected target manifest, and verify blob
digests and sizes before importing. An externally produced bootable base in
the supported format can enter directly through independent base verification
and configured publisher trust. A root filesystem alone is a candidate, not
boot authority. All sources converge on the same signed artifacts and the same
local launch path. Preserve the signed inner application and base formats
and exact app/base pins. A change to base bytes requires a new signed base
and an app archive with the new pin; fetching an existing base cannot change
either. One-file launch never fetches a base.

Fetch is required for supported distribution and remains separate from trust.
Reuse one bounded HTTPS transport where it meets the actual registry
requirements. Do not add a container daemon, another TLS stack, or host build
toolchains to the launch closure for image import. Keep registry credentials
out of guest inputs, archives, and traces. No tag resolution during admission.

## Pack composition

Signed `.tinypack` inputs package applications or reusable software (for
example, PostgreSQL or Claude Code), with their own policy defaults and
requirements. Compose and validate them before sealing. The machine
author chooses the machine entrypoint; adding another application pack
does not silently replace it.

The official catalog offers TinyMachines-signed packs with the minimum
software and declared requirements needed for their advertised purpose.
One pack on a compatible base is a complete composition. Preparation uses
the compatible TinyMachines base by default and pins its exact digest.
Users can add packs or explicitly select a custom base, verified under the
same target, trust, and boot requirements. An invalid custom selection
refuses instead of falling back. Catalog listings and
official signatures establish discoverability and publisher identity, not
runtime permissions or an exemption from verification and admission.

Pack manifests declare named, typed service dependencies, host-owned
secret references, and mailbox input and output contracts. For example, a
pack can require a PostgreSQL service binding without carrying a database
URL with credentials or acquiring a guest network. The host's credential
proxy logs in to the service; no credential enters the guest. Deployment
configuration binds logical names to authorized host-side services and
secret handles; it never puts secret values into the archive, guest, or
mailbox payload. The existing mailbox boundary carries typed requests and
results where supported; a declaration does not introduce a new connector,
transport, or permission. Refuse missing required bindings or a contract
the destination cannot enforce.

A declared service may be reached as a byte stream (owner, 2026-12-29,
replacing the V1 rule against transparent database sessions): the guest still
has no network, the host connects only to the address the operator gave for
that name, and it records each connection rather than its contents. The host
cannot check the operations inside such a stream. Where per-operation checks
are needed, bindings expose named, versioned, allowlisted operations. The host
connector authorizes each operation for the admitted workload and validates
bounded typed requests and responses. Guest-initiated calls need their own
reviewed connector contract; do not reinterpret Slice 5 mailbox Call/Reply
as a connector. Until supported, refuse workloads that require such calls.

Pack policy defaults have the lowest precedence. Explicit machine-author
settings override them before sealing, subject to destination admission
policy. Preserve the signed original defaults and requirements and bind
the resolved settings in the machine manifest. Distinguish defaults from
hard compatibility or enforcement requirements: an override that leaves
a hard requirement unmet refuses; it cannot manufacture runtime authority.

The prepared signed application pins its exact base. Changes to boot
filesystem bytes require
a newly verified base; reuse a compatible unchanged signed base without
rebuilding or re-signing it.

Carry each contributing pack's original signed manifest and signature into
the `.tinymachine`, including its publisher, content digests, and policy
declarations. Bind that exact pack set, composition order, and the prepared
output digests in the signed machine manifest. Preserve publisher signatures;
the machine signature attests to the composition, not to authorship of the
inputs. Admission verifies the carried pack evidence under configured trust
and revocation rules. Pack policy can declare requirements or restrictions;
it cannot grant permissions. Refuse conflicting or unsupported requirements
rather than dropping them or broadening authority.

The `.tinymachine` contains the prepared signed app and base bytes, not a
launch-time layer graph. Build and cache storage may share bases by digest;
the portable file must not depend on that cache. A disconnected host still
needs an eligible runtime and acceptable locally configured trust and
revocation evidence. An archive cannot enroll publishers or grant admission.

Large prepared software is a separate, raw read-only member, not a bigger
initramfs or a launch-time fetch. The development frame carries one disk
per composed pack, at most four of 512 MiB each. The independently signed
boot base binds each disk's pack name, exact length and digest; the
independently signed app pins that base. The guest mounts each at
`/software/<pack name>`. Verify and
stream the disk into anonymous read-only file custody before starting the
VM. The backend receives only that descriptor and keeps it until teardown.
The compatible signed base owns guest mounting before privilege drop. Neither
the disk nor its mount changes egress, host file permissions, or the machine
author's entrypoint. Small existing two-member machines remain unchanged.
For pack-bearing machines, each carried publisher statement may declare
one software disk. Its signed disk identity must agree with the signed
base's entry of the same name, and preparation must check the exact
operator-pinned pack envelope. Use the same `.tinypack` framing as bounded rootfs contributions;
the signed contribution kind selects the validation and custody rules.
A pack-bearing machine cannot carry a disk that none of its publishers
declared. Base-only disk fixtures do not qualify adding rootfs-only packs
to a base that already has a disk.
Managed preparation requires the verified parent to declare software
mount support before adding a disk, and the mount-only parent is not
itself launchable. The client streams the sealed frame and hashes the
written bytes; the CLI publishes through the same atomic no-overwrite path
used for small artifacts.

The UX target is to build once and run the same sealed bytes locally, on
self-hosted infrastructure, or on a hosted runtime with a compatible guest
target and qualified backend. Moving the artifact does not require rebuilding
or re-signing it, and does not carry local credentials or bypass admission.
The pre-Slice 6 development format used `.tinymachine` for the app-only
archive; that format is not evidence of one-file boot.

## File access

A guest path permission limits the workload entrypoint inside the guest. It
requires guest-side enforcement; VM isolation alone does not prove it. A
backend that cannot enforce a required path restriction must refuse.

Host data enters through a separate, owner-authorized input. Start with a
named, captured single file exposed read-only at a declared guest path, not
an ambient host path or a live share. The input grant does not grant guest
read access, and a guest read grant does not authorize importing host data.
Read-only access does not stop a workload from copying data it can read.
Build-time filesystem access is a separate authority. Neither file-access
mechanism is implemented by the configuration slice.

## Memory layout

Use Rust's default representation unless an external ABI or a measured hot
layout requires a different one. When explicit representation is justified,
state the invariant and check size and alignment on the relevant targets.
`repr` is not a serializer: wire formats and signed bytes remain explicitly
encoded and versioned.

## Native multi-VM mailbox ownership

An entitled Apple Silicon probe created one HVF VM, then got `HV_BUSY` from
a second `hv_vm_create` in the same process. Two entitled processes could
each hold an HVF VM concurrently and destroy their own VM successfully.
This proves the process boundary, not guest-to-guest delivery.

Keep one local broker in `tm-runtime` and put each native VM in a separate
owned worker process. Threads alone cannot host both VMs; two independent
mailbox servers would split permission and replay decisions. Give each
worker a private broker-owned channel for VM mechanics. Bind the source
workload and its epoch to the admitted worker session, not guest-provided
identity. Only the broker checks the source-to-destination grant and owns
admission, fencing, and reply routing. A worker exit or lost connection
does not on its own establish an invocation outcome.

The foreground CLI can hold two independently verified workloads under one
evidence reservation. Admission checks the primary's aggregate resource
ceiling and the peer's own policy. The broker commits each admission before
sending exact boot inputs on a socketpair inherited through Darwin
`posix_spawn`; the worker receives no audit signer or mailbox grants. A
native stop receipt requires both an explicit native teardown result and
successful worker exit; process termination alone is not evidence of
teardown. Peer admission does not grant any traffic route.

## Post-quantum signing and hardware keys

Status: built on macOS arm64; witnessed there by the gates (`just check`,
`just coverage-check`, `just deps`) and by native launches of cold, mailbox and
builder guests. Not yet run on a real Linux or Windows host with the full
native lane, and no release has been signed or published. Do not claim
post-quantum protection for a release until that is witnessed.

- Sign with ML-DSA-87, the parameter set CNSA 2.0 permits for national
  security systems; ML-DSA-65 and ML-DSA-44 are not. One suite, with no
  classical fallback and no hybrid pair to keep in step.
- Hash with SHA-384. Package, boot, evidence and trust digests are SHA-256
  today, so the suite change moves them together under one new suite id.
- Replace `ring` with `aws-lc-rs`, already the approved TLS provider, so one
  cryptography dependency serves both. Its FIPS build must be a released
  configuration of its own, not the default one; confirm the module certificate covers ML-DSA first.
- Size every signature-bearing bound from the suite. A signature is 4627
  bytes and a public key 2592, against 64 and 65 today.
- Appending to a signed log must stop re-verifying every earlier signature:
  check the hash chain and the newest signature. (Not done: a software
  verification costs 0.05 ms, so the operations log is cheap for now; revisit
  when it is long.)

Hardware keys follow the suite. Only the Secure Enclave signs ML-DSA-87
(macOS 26 and later); TPM 2.0 and the Windows Platform Crypto Provider have no
post-quantum signatures, so their code was removed and those hosts keep file
keys. Hardware is optional and the operation log names which kind holds each
key. An Enclave signature takes about 15 ms (software 1.5 ms), so the Enclave
signs one statement per attempt rather than every record: it certifies a key
made for that attempt (the operations log has its own scope), which signs the
records, roots and receipt. The certificate names its scope and travels with
each signature, the verifier refuses an object about another attempt, and the
key lives only as long as that attempt's signer, so the Enclave key stays the
only trust anchor and verification stays one function, `verify_evidence`. Measured
on this host (release build, cold launch, 11 runs, median): file key 162 ms to
ready, Enclave key with one certificate per attempt 182 ms, Enclave signing every record
about 300 ms. A same-user process that can use the Enclave key can certify its
own attempt key; the key's blob is not a secret from that user. A hosted
`tinymachinesd`, in cloud or on premises, is where stronger key custody
belongs. Audit logging is core.

`aws-lc-rs` replaces `ring`. With its `fips` feature it uses the AWS-LC module
(CMVP certificates #5595, dynamic, and #5596, static: both security policies
list ML-DSA KeyGen, SigGen and SigVer for ML-DSA-44, -65 and -87 under FIPS
204; the static Linux build matches #5596). That module builds statically only on
Linux; on macOS and Windows it is a shared library that would have to sit
beside the signed, entitled binary, which breaks the one-file handoff and the
worker confinement. So the FIPS module is an option on Linux, the `fips` feature
(`just build-fips`), and every other build uses the plain `aws-lc-rs` backend with the
same algorithms. The owner chose this on 2026-12-26: the module tests itself and
gathers entropy in every process, which kept warm launches on Linux over their target
([measured](../plans/warm-launch.md#the-fips-module-on-linux)). The normal Linux build
makes no FIPS claim. Shipping the
library everywhere, for example delivered by `tinymachinesd`, stays open. A
FIPS build needs cmake, Go and clang.

The plain backend is built with `AWS_LC_SYS_NO_JITTER_ENTROPY` (see
`.cargo/config.toml`), so it seeds from the operating system's random source
alone. By default it also gathers entropy by timing the CPU, once per process:
36 ms on an M4 Max, more than half the 50 ms warm target. Without it, a repeat
launch took 68 ms instead of 97 (80 matched pairs, median). Those builds make no
FIPS claim, and already rely on the system source for everything else. The FIPS
module keeps its validated entropy source.

## Anthropic terms for the host-held model key (read 2026-12-21)

Not legal advice; the pages below are the evidence. Commercial Terms
(effective 2025-06-17), Usage Policy (2026-12-08) and the Claude Code
[legal and compliance](https://code.claude.com/docs/en/legal-and-compliance)
and [gateway](https://code.claude.com/docs/en/llm-gateway) pages.

- Each end user supplies their own Anthropic API key, or provider credential,
  and is billed directly. A key placed in a development environment or machine
  image is allowed if usage is not resold or intermediated. TinyMachines takes
  the user's own key from their own file and calls only api.anthropic.com for
  their own invocation; it never pays for, pools or resells usage.
- Claude.ai subscription credentials must not be collected, stored or
  intermediated by a third party. TinyMachines does not accept them.
- Claude Code must be unmodified, installed as published, with its built-in
  authentication left in place. The pinned binary is verified byte for byte.
  The guest runs it with a placeholder key against a loopback gateway, and the
  host substitutes the real credential only on the verified TLS connection.
  The gateway pages allow `ANTHROPIC_BASE_URL` with `ANTHROPIC_API_KEY`.
- The Claude Code LICENSE reserves all rights and defers to the Commercial
  Terms; the legal page requires them for preinstalling Claude Code in a
  product, unless otherwise agreed. Do not ship the binary in a TinyMachines
  release or pack without that agreement. Today it is a user-supplied input.
- Names and logos: say it runs Claude Code; do not use the names in a product
  name.
- Open: the pages do not say whether a host process holding the user's key for
  a sandboxed guest is "intermediating". The reading above (own key, own
  invocation, no resale) is ours; ask Anthropic before distribution.
- Gateway fidelity: the loopback relay forwards the Messages request shape the
  host validates, not arbitrary client fields. Claude Code's other traffic
  (`HEAD /api/hello`, `/v1/models`, `count_tokens`) is refused or disabled by
  `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`. This is deliberate and narrower
  than a general gateway.

Write a TinyMachines ADR when a consequential choice needs a record of
alternatives, tradeoffs and evidence. The qualified cryptographic release profile and backend-specific recovery
guarantees are still open.
