# TinyMachines host interface

This is the planned contract, not an implementation or a support claim.
The [plan](../plan.md) owns the delivery order. Use the same host interface for
local and fleet requests: the destination resolves, verifies, admits, enforces
and records the operation. The guest submits and receives messages over vsock
and need not know where the request came from. Fleet coordination may choose a
node and present a permit. It cannot grant local effects or bypass refusal.

## Library client

Export `tm_client::Client` as the public Rust client for TinyMachines as a
whole, not just VM execution. Every supported product operation is callable
through the library as it ships: configuration, packaging, execution,
evidence, and later volumes, mailboxes, and fleet operations. The CLI calls
this client and formats results. Embedded consumers do not spawn the CLI,
parse stdout, or invoke a VMM. Do not add placeholder operations.

Ship each new or changed product operation with its typed client method and
client-level acceptance scenarios in the same change. For native lifecycle
qualification, use the public library to launch, submit work, and verify
success, refusal and confirmed teardown without starting the owner through
the product CLI. Native worker helpers are allowed. Keep mixed CLI and
library tests as integration evidence, not a substitute for that witness.
Reuse fixtures for CLI checks of argument mapping, output and exit status;
do not duplicate the behavior suite or introduce CLI-only authority. When
SDKs ship, generate them from the same contract and reject binding drift.

`tm-runtime` owns host policy, admission and orchestration. `tm-vmm` owns
backend mechanics, and `tm-audit` owns durable evidence and receipts. The
client delegates each operation to its owner; it is not another runtime or
policy authority. Start with a local library path. Choose an out-of-process
transport when Studio or another client needs one; the remote client must
not link the runtime or VMM. SDKs expose the same operation contract.

## Request and outcome

For a local launch, `LaunchRequest` selects inputs. The runtime resolves
an `ExecutionPlan` from the verified app and base, effective policy, backend,
capabilities, and guest resource profile. The plan is a description, not
permission to run. Only the private `AdmittedLaunch` can start a backend
through the product path, after reservation and durable admission. The
client can read the resolved plan separately from the signed receipt of
what the host observed.

- Allocate an attempt ID before admission. Bind operation, caller, node and
  boot identity, workload and epoch where assigned, effective policy identity,
  and exact verified app and base digests where known. Managed requests also
  carry independently verified fleet scope, audience, expiry, and replay and
  generation bounds. Local requests need no fleet enrollment.
- Read back a typed decision and observed outcome through the same client
  contract. Distinguish refused, admitted, ready, confirmed stop and unknown.
  For mailboxes, distinguish acceptance, durable commit, delivery, reply and
  cancellation. A retry is not a fresh grant and a connection is not admission.
- Extend the contract as effects ship, not as empty methods. Apply the same
  broker and signed policy to volumes, secrets, mailbox, egress and resource
  limits. Require hardware assurance only when policy calls for it, and
  report what was actually checked.

## Mailbox calls, casts, and live output (Slice 5)

Keep the portable mailbox types and framing in `tm-contract`, not in a
separate mailbox crate. One foreground `tm-runtime` owner holds the admitted
VM and broker; a private local socket lets different `tm_client::Client`
sessions submit or attach without giving the socket or the CLI independent
authority. The owner, not the submitting process, owns the invocation's
lifetime. No installed host daemon is required for Slice 5. The CLI and client
API are platform-independent; the local IPC adapter is not. Without an adapter
(for example, on Windows today), refuse explicitly rather than hide the
operation. Any future native IPC adapter must use the same broker and policy;
client transport is separate from the host VM backend.

The Linux guest uses a small relay for typed submissions to the verified
entrypoint and correlated replies and output. Only boot setup needs a
privileged phase; verify that the steady-state relay and workload are both
unprivileged. The guest relay is not a shell, PTY, or general-purpose guest
service, and does not grant host effects.

Following the Erlang-style distinction in MVM ADR-057, `Call` expects one
correlated application `Reply`; `Cast` expects none. An asynchronous `Call`
still expects a reply. Both carry typed input for the signed workload's
declared entrypoint, not a command, and use the same broker, admission
checks, and queue bounds.

A caller may be a host client or an admitted VM on the same host. For a guest
caller, the broker derives source workload and epoch from the owned vsock
session, not from envelope claims, and checks the owner's grant for that
source, destination, and operation. A reply is bound to the originating
call and source session; it cannot be redirected or delivered to a replacement
source epoch by default. Guest-to-guest forwarding uses the broker's output
inspection policy and does not create a direct guest-to-guest transport.

`Cast` returns a typed acceptance or refusal with a tracking ID. It is not
a best-effort send that silently drops work when the queue is full.
Acceptance means only the stated admission level, not delivery, successful
execution, or durability unless durable commit was explicitly confirmed.
Read the observed outcome and terminal execution receipt through the same
client; neither is an application `Reply`.

A `Call` returns the correlated reply and the execution receipt separately.
Live stdout and stderr are optional output from that same invocation, not
proof of success or permission to access another invocation's output.

A foreground streaming Call authenticates both submission and observation
credentials and installs its first viewer before dispatch using the same
live output path. Only that initiating connection receives the application
reply. An authorized client can attach to a live invocation by tracking ID.
Starting work, observing it, and stopping it are independently authorized.
The foreground streaming CLI uses the same attach path. An attachment
starts at the current live position, does not replay older output, and grants
no stdin, PTY, control channel, or access to the original caller's reply.
The viewer can observe a terminal outcome without seeing that reply. `-it` is display-only shorthand. Detaching
does not cancel or stop work. The invocation remains subject to its host-owned
resource and lifetime limits, including when nobody is attached. A separate stop grant authorizes
explicit teardown, not cancellation or a successful Call. Report confirmed
stop only after native destruction and durable launch evidence. An interrupted
Call can remain `unknown` even when VM teardown is confirmed.

On the local foreground broker, the submission grant may cancel a pending
invocation. Cancellation and dispatch compete for the same pending entry.
The broker confirms cancellation only after its terminal receipt commits;
a refusal after the fence makes no claim about delivery or external effects.
On restart, an operator may seal a verified fenced invocation as `unknown`,
but this does not grant permission to send any old input. Explicit pre-fence
readmission requires a clean signed prefix, the same artifact and policy
pins, authenticated input under the current submission grant, and an
original commit younger than 24 hours. Readmission preserves invocation
identity, records a fresh epoch, and still requires the durable dispatch
fence. The host must retain the signed fence and terminal history throughout
the replay window. This assumes a trustworthy host clock and exclusive
custody of the private store, not defense against restoring an old filesystem
snapshot. The broker does not garbage-collect the evidence.

Expose ordered, bounded output chunks through the client, correlated to the
invocation and labeled by source (stdout or stderr). Bound buffering at the
guest, host, and client boundaries. Specify backpressure and report any
limit or interruption that makes the stream incomplete; do not report
partial output as complete or invent a terminal reply. Keep output payloads
out of telemetry and audit logs. Live streaming does not imply durable
output retention or replay.

The CLI renders the final reply as text or one JSON result by default. Its
explicit streaming mode can display chunks before completion. With `--json`
that mode emits newline-delimited JSON events (including a terminal result
or failure). Any supported byte encoding is applied after output inspection,
not used as a way around it.

The host replaces exact host-known secret values in UTF-8 replies and live
output before forwarding to another guest or a local client. Each stream
holds bounded state across chunks. If a reply or output cannot be inspected,
withhold it and report failure or an incomplete stream; no raw fallback,
audit payload, or diagnostic carries the original. Reply schemas belong to
workloads, not the mailbox. PII detection and schema-aware filtering are
[deferred follow-ups](../plan.md#deferred-follow-up-pii-policy-and-detection).

### Application domain events (Slice 9)

An acknowledged signed workload can query its opaque mailbox task reference
from its own invocation. It matches the attempt ID in authorized, verified
runtime evidence and stays stable across pre-dispatch readmission. It is
not a bearer credential, content hash, or guest assertion.

On native HVF, a `serve_mailbox` domain event socket grants
the admitted primary workload route `1` to one existing Unix datagram
collector. No option means no grant. The broker connects to the
operator-selected socket once, before accepting work; it does not reconnect
or let the workload supply a path. Keep the collector socket and its parent
under trusted operator custody. A peer workload does not inherit the grant.

The broker accepts bounded opaque schema labels and bodies, without parsing
either. It attempts a single nonblocking datagram send: full or unavailable
sockets refuse the send, with no broker spool or retry. The signed mailbox
log contains only fixed export decisions: denied, fenced before send,
queued, or unavailable. A fence without a disposition leaves delivery
unknown. Queued means the local socket accepted the datagram, not that the
collector read or persisted it. Neither the task reference nor the receipt
authenticates application claims. Schema and body bytes stay in the export
path, not runtime audit, receipts, or telemetry. Collector access and
retention are the operator's responsibility.

## Execution receipt and full audit log

**Core requirement:** an `ExecutionReceipt` is a required output of execution
through the host interface, local or managed. It consists of signed high-level
metadata and the attached full scoped audit log. Neither a metadata-only
summary nor a diagnostic trace satisfies the contract. A synchronous execution
returns its terminal receipt with the observed result. An asynchronous
execution returns an attempt ID while pending and delivers the terminal
receipt through the same interface. Readiness is not a terminal execution
outcome. A recorded pre-boot refusal returns a refusal receipt and may have
no workload epoch.

The receipt binds the observed result, exact inputs and policy where
available, achieved enforcement, and a commitment to the audit evidence.
If the outcome cannot be confirmed or the required evidence cannot be
committed and signed, report an explicit failure or unknown outcome with the
attempt ID, not an unsigned substitute or a successful result.

Chain-sign the canonical audit records with monotonically ordered sequence
positions and a previous-record digest. Commit the exact record bytes in an
append-only RFC 6962-style Merkle tree. Sign the root with its log identity,
scope and tree size. Index a receipt by its source record's position and
digest: a reader must be able to trace a receipt back to the actual event and
read forward through later committed events in that log. Verify the inclusion
proof against the claimed **position**, not just against any leaf in the root.
Use consistency proofs between independently trusted earlier and later signed
roots to prove append-only extension; one signed root alone does not establish
freshness or rule out a withheld tail.

Receipts written now (version 2) attach the whole log and recompute its root,
so they carry no inclusion or consistency proofs; earlier receipts still do.

Attach the **full, compressed audit log for the declared attempt or run scope**
to the receipt. The attachment may stream or be stored beside the signed
metadata in the same evidence bundle; it must be part of the offline-verifiable
receipt, not an optional export or a reference to a remote service. Missing
attachment bytes mean the receipt is incomplete. Do not substitute a filtered
set of interesting events for a full scoped log.
The export identifies the scope, sequence bounds, count, integrity commitment
and whether the evidence closed cleanly. Verify signature, integrity and
coverage independently. A complete result needs evidence that lets a verifier
check that all committed entries in scope are present and in order; a filtered
export with only a signed assertion of completeness is labelled attested, not
independently complete. A missing, corrupt or unsealed tail stays incomplete.
Even a complete export does not prove that a compromised host recorded
everything it should have.
Account for every committed record in scope, even when there is no receipt type
for it. Resist substitution, reordering, omission and truncation; do not infer
cross-host ordering from timestamps.

Each required event carries a version, stable identity, origin, sequence and
clock-quality information as applicable, plus bounded reason and integrity
metadata. Every host operation that accepts work, makes an authority decision,
mediates an effect, or changes or observes execution state must record its
decision and outcome, including failures and unknown outcomes. Record events
at their owning boundary once rather than duplicating them at each caller.
A full **audit** log is not a payload dump or a function profiler: secrets,
raw mailbox bodies, workload output and debug traces do not belong in it.
Export those separately only when authorized.
Required evidence commits before the affected success or effect is reported;
emergency stop must still work if recording or exporting is unavailable.
OpenTelemetry uses the same correlation IDs but is not the evidence store.

## Disconnected and air-gapped operation

- A prepared air-gapped host verifies the exact app archive and pinned base
  against independently provisioned trust roots, acceptable revocation
  evidence and its high-water mark, and locally verifiable time as required.
  For a Slice 6 self-contained `.tinymachine`, obtain the boot bytes from the
  file and verify any carried publisher evidence against that configured
  trust. The file does not enroll trust or authorize effects, and admission
  must not fetch missing members or compose packs.
  Missing, stale or unverifiable required evidence refuses; do not fetch
  silently or treat a signature as a waiver. Local execution and export need
  no network, fleet service or telemetry collector.
- Export the signed receipt, audit log, and verification material as a
  bounded, offline-readable bundle. Verify it with independently provisioned
  trust; never enroll a signing key from the export itself. Keep exact stored
  bytes authenticated and limit decompression. Witness verification on a
  disconnected verifier, and refusal of tampering, gaps and the wrong signer.
- A managed node operating disconnected still needs a valid signed lease.
  Stop at expiry by default; reconnect reconciles authority and epochs before
  work resumes. Buffer bounded evidence by priority, deduplicate by source
  identity and sequence, and declare gaps on reconnect. Studio distinguishes
  current, last-known and missing evidence. No invented file or network path
  from the guest to the control plane.

## Review witnesses

- **Slice 4:** local admitted boot and refusal use the same attempt vocabulary.
- **Slice 4.1:** verify the receipt and full scoped audit log offline,
  including exact-position membership and append-only consistency across two
  signed roots. Witness an
  altered record, a wrong-position proof, an omitted entry and a truncated tail
  against a known later root or terminal commitment. Missing evidence or
  uncertain teardown cannot verify as success.
- **Slice 5:** add mailbox operations and their distinct outcomes to that trace
  and audit vocabulary without recording message bodies.
- **Slice 10:** a placed workload uses the same local admission and evidence
  path. Disconnect and reconnect with duplicated or missing events; verify
  that revoked or expired authority does not revive and readback labels stale
  or missing evidence correctly.
