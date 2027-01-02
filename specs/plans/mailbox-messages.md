# Mailbox messages: guest questions, signed senders, encryption

**Status: signed senders (section 4) and machine names (section 1) are built.
The rest is proposed.**

Mailboxes are how anything reaches a TinyMachines VM; there is no SSH, `exec`
or guest network. This proposes what is missing from that path: a guest that
can ask for input, messages that say who sent them, and a clear place for
encryption.

## What exists today

- A host client sends a `Call` (expects a reply) or `Cast` (expects none) to the
  signed entrypoint. The host broker admits it, records it, then releases it to
  the guest over vsock.
- Every message is signed by its sender's key, and the receipt names it.
- Messages are not encrypted. A pending body is a plaintext file,
  mode 0600, in the evidence directory until it is dispatched or cancelled.
- An app must know it is in a TinyMachine. Its stdin holds a kind byte and one
  message body, then ends; it acknowledges and replies on fd 3. `stdout` and
  `stderr` are already streamed back.
- A guest can start a request of its own: to a peer VM, or one model turn. It
  cannot ask a person for input.

## Message guarantees

Mailboxes keep actor-model guarantees. Every change in this document has to
preserve them.

| Actor model | Here |
| --- | --- |
| Messages from one sender to one process arrive in the order sent. | Holds: one broker queue, served first in, first out. A resumed message runs before anything accepted after the restart. |
| A message arrives at most once, and may be lost. Nothing is retried behind your back. | Holds: a message is never sent again after its dispatch is recorded. The outcome is `unknown` instead. |
| A message arrives whole and unchanged. | Holds. Signing adds that it came from the named sender. |
| Sending does not wait for the receiver. | Holds for `cast`, which also says whether the message was accepted. |
| A mailbox holds as many messages as memory allows. | **Does not hold.** At most four messages may be outstanding; the next is refused. Proposed: remove the limit and refuse only when the host is short of disk or memory. |
| A monitor tells you when a process dies, and why. | **Partly.** `wait` reports how a machine ended. Proposed: a `down` message to a VM that has a route to a peer which stops, and to anyone watching a queued `cast`. |
| A caller chooses how long to wait. Giving up does not stop the callee. | **Missing.** Proposed: `call --timeout`, with no default. It ends the caller's wait, not the work. |

A sender is always told of a refusal: nothing is dropped silently. That is
stronger than the actor model, and stays.

Two VMs that call each other while both block would wait forever once there
are no deadlines. Peer routes are one-way today, so it cannot happen. Before
routes go both ways, the broker must refuse a call that would close a cycle.

## 1. Addressing a machine by name

An actor runtime reaches a process by its pid or by a registered name. Here a run ID is
the pid: 32 hex digits, new for every run. A machine also has a name, which it is given or
passed.

```sh
tinymachine machine run ./builder.tinymachine --detach --name builder
tinymachine machine call builder --input job.txt      # or the run ID
tinymachine machine stop builder
```

- Every command that takes a run ID also takes its name. `ps` shows both.
- A name belongs to one running machine on this host. A taken name is refused,
  and it is freed when the run ends. A name cannot look like a run ID.
- A name is an address, not a permission. The sender still needs the right.
- The client resolves the name to a run ID **before signing**, so a message
  cannot reach a later machine that took the same name. The receipt records both.
- A VM may name a peer the same way. The broker resolves it only for a granted
  route, and a reply never goes to a replacement.

## 2. Any app, through stdin, stdout and stderr

An app needs no knowledge that it is in a TinyMachine. It reads stdin, writes
stdout and stderr, and exits. No header, library or extra file descriptor.

| The app sees | The sender does |
| --- | --- |
| bytes on stdin | sends a message |
| end of input | closes stdin |
| writes to stdout and stderr | follows the two streams |
| its exit | gets the exit status and receipt |

A run starts the app **once**. Each message is appended to its stdin, so a
program that prompts, a REPL and a filter all work.

```console
$ tinymachine machine run ./release.tinymachine --detach --name release
$ tinymachine machine send release --input job.txt
$ tinymachine follow release
Which branch should I release?
$ echo main | tinymachine machine send release --input -
$ tinymachine machine send release --eof
```

`machine run ./filter.tinymachine --input data.txt` is the short form: send, close
stdin, print the output, exit with the app's status.

### Rules

- **Bytes, unchanged.** Nothing is added to stdin. Message boundaries are not
  visible to the app: stdin is a stream.
- **The guarantees still hold.** One sender's messages are written in order, at
  most once. A message is delivered when all its bytes are in the pipe, which
  does not mean the app read them. If the app exits partway, it is `unknown`.
- **No request and reply on a running app.** Nothing says which output answers
  which input. A call is a whole run: input, close, output, exit status.
- **Waiting is a notice, not a permission.** See below.
- **Output is untrusted text.** It is redacted on every route and escaped only
  when written to a terminal. See below.

### First: one `run --input`, before `send`

The first piece is the short form alone: one message that is the whole of stdin,
against an unmodified program. It needs no running app, `send` or `follow`.
`call` and `send` are unchanged.

**Using it**

- **Text output only.** Output that is not valid UTF-8 is withheld, so a filter
  such as `gzip` or an image converter does not work yet. The error and the docs
  say so. Input may be any bytes.
- **Streams stay separate.** The program's stdout goes to stdout and its stderr
  to stderr, as it arrives and with no prefix. Everything TinyMachines says,
  including the receipt line, goes to stderr.
- **Piped input is used.** `cat f | tinymachine machine run x` passes `f` without
  `--input -`; today it is silently ignored. With a terminal on stdin and no
  `--input`, nothing changes, and `--detach` never reads stdin. Empty piped
  input, such as `/dev/null`, counts as none. A machine built from a folder
  still gets empty input.
- **Exit status.** `run` exits with the program's status, so a `grep` with no
  match is not reported as a broken run. TinyMachines' own failures are reported
  separately on stderr.
- **Limits.** Input is at most 65,495 bytes. There is no interactive use.
- **Breaking change.** A program that replies on fd 3 no longer works under
  `run`. The same change rewrites `hello` (also the `init` template), `checker`
  and the test programs. Machines already built need rebuilding.
- **Buffering.** A C program may hold its output until it exits, because it
  buffers when not writing to a terminal.

**Security**

- **Escape sequences.** Control characters are escaped on a terminal. Redirected
  or piped output is passed through, so data is not altered.
- **Redaction stays.** Secrets the host knows are still replaced with
  `[REDACTED]`, piped or not, so output is not always byte for byte.
- **No call deadline.** A plain run lasts as long as the program. Peer calls it
  makes keep the call limit.
- **Weaker evidence.** A plain program never acknowledges its input. The receipt
  shows that it was delivered and how the program exited, not that the program
  read it.
- **Host checks.** The host refuses replies and model or peer requests until the
  program acknowledges. That is relaxed for plain runs only, and tests show that
  `call` and `send` still refuse.
- **`--json`.** Output stays wrapped and escaped as JSON. It is the safer form
  for scripts that handle untrusted output.

**Performance** (macOS arm64 only)

- The existing launch timing checks pass.
- Output travels in pieces of at most 4,096 bytes. Runs producing 1, 16 and
  64 MiB took 0.19, 0.68 and 2.38 s, including boot and teardown.

**Output size** is not capped while it streams. `--json` holds both streams in
memory until the program exits, so it stops a run that passes 64 MiB. Evidence
records whether output was complete, not its bytes.

### Telling that an app is waiting

The guest relay can read `/proc/<pid>/syscall` for the app and its children. A
throwaway test on aarch64 Linux (a container, not our guest kernel) found:

| The program | What the relay sees | Correct? |
| --- | --- | --- |
| `cat`, shell `read`, Python `input()`, a shell's child reading | blocked in `read` on stdin | yes |
| Python `select` and `asyncio`, Node `readline` | watching stdin | yes |
| busy or sleeping without reading; busy with a reader thread | not waiting | yes |
| a reader thread while another thread waits on something slow | blocked in `read` | **no** |
| Node listening on stdin while a timer is pending | watching stdin | **no** |

So a blocked `read` is a good hint, watching stdin says little, and neither is
proof. `ps` may show `waiting`, but nothing is authorized or refused because of
it. An app that needs to be exact configures it, with `ask` (section 3).
The guest does not mount `/proc` today; this needs it.

## The sender may not be connected

Senders talk to the [host interface](host-interface.md) on the machine that
runs the VM, never to the VM. The person, controller or fleet service behind a
message may be somewhere else, or not connected at all.

- A call from an app waits at the host. No client needs to be attached when it
  is raised; an authorized one finds it later and answers it.
- The host verifies each signed answer against the run's own sender list,
  whoever carried it. A fleet service can carry one but cannot grant it.
- A disconnected host keeps its rules. What it may do without asking comes from
  grants or a signed lease made beforehand; anything else stays waiting.
- Credentials are held by the host that makes the request.
- Every operation is a `tm_client::Client` method; the CLI calls it.

Open: host-interface.md says live output is not retained. Someone who connects
later must still see the prompt, so a detached run would have to keep unread
output, bounded by disk. It also says attaching grants no stdin or PTY, which
the stdin requirement replaces.

### Reaching any host

Every machine runs the same host interface and makes its own decisions. What
can change is how a message gets to it.

```mermaid
flowchart LR
    U["Person, controller or agent"] -->|"signed message"| T{"Any transport"}
    T -->|"local socket"| H
    T -->|"direct connection"| H
    T -->|"relay the host dials out to"| H
    H["Host interface: verifies, admits, records"] -->|vsock| V["VM on any backend"]
    F["Fleet coordinator"] -.->|"picks a host, grants nothing"| H
```

- A transport only carries signed messages. It cannot create or grant one.
  Because the host can dial out to a relay, it works behind a firewall.
- Waiting questions and numbered output stay on the host. A client that
  reconnects resumes from the last number it saw.
- An address is a host and a machine name or run ID. Each host has its own key.
- Choosing a host is fleet work ([plan.md](../plan.md) slice 10). The chosen host still
  admits or refuses.
- Across hosts, messages are also encrypted (section 5).

## Requests that leave the VM

The guest requests a named, versioned operation with bounded inputs over the
mailbox. Vsock is the sole path for guest external effects. There is no guest
network interface, network stack for external effects, transparent socket
proxy, or guest trust authority for upstream connections.

- The authorized host endpoint derives the caller from the live workload
  session. It validates the inputs and checks that the grant covers that
  caller, the exact destination host and port, and the named action. The
  action fixes the protocol, method, path, input and response schemas, and
  credential placement. A guest cannot choose arbitrary sockets, commands,
  or request fields outside that contract.
- Only the authorized endpoint may use the host-held credential. The guest
  sees at most a scoped reference or provisioning status, never the value.
  An encrypted relay carries messages; it cannot decrypt them or authorize
  effects. Refuse unlisted operations and withhold responses the host cannot
  validate or safely return.
- If a supported action allows an approval request, show exactly what the
  host will do, not the app's description. Only a caller with the `answer`
  right can approve the exact request, for the stated expiry and number of
  uses. No approval means no send. Revocation must prevent new effects under
  the old grant; define the disposition of in-flight work for each connector.
  A cancelled wait is not proof that an effect did not occur.
- The host gives each request an ID and records it durably before sending
  anything. Every record and reply about that request names it. Where the action's
  service accepts an idempotency key, the host sends this ID. The guest cannot
  choose it. A request that may have been sent is `unknown` and is not sent
  again by the host; asking again is a new request with a new ID and needs its
  own grant or approval.

The existing model connector is a narrower preview, not evidence that this
general contract is implemented. Resource policy for external effects needs
separate review; this design adds no limits or timeouts to backend convergence.

### Programs that expect a terminal

On a pipe, many programs hold output back until a buffer fills, so a prompt
never appears. Proposed: pipes by default (binary safe, stdout and stderr
separate), and `run --tty` for a pseudo-terminal, where prompts appear but the
two streams merge and input may be echoed.

### What this does not solve

The app still starts as one sealed executable with no arguments and an empty
environment. Programs that need arguments, variables or files need those in the
signed package.

## Every backend

**Hard requirement: everything here works on every backend.** Today that means
Apple Silicon HVF with arm64 guests, and Linux KVM/Firecracker with x86_64 and
arm64 guests. A backend added later, such as Windows, meets it before it is
supported.

- A feature is not done, merged as supported, or documented as working until
  the same scenarios pass on each backend.
- A backend supplies a VM and a vsock stream. The protocol, broker and guest
  relay are shared; nothing is written twice per backend.
- **The trait requires it.** The mailbox stream is part of `RunningVm`, the
  `tm-vmm` backend contract, so a backend without it does not compile. Change
  the trait wherever a feature here needs more.
- CI needs a Linux KVM job that runs the VM scenarios and is required to merge,
  beside the Apple Silicon one.

The mailbox runs on HVF and on Firecracker. x86_64 needs its own test of the
waiting notice.

## 3. A question from an app that knows (optional)

Stdin covers input. An app written for TinyMachines can also ask a question the
host recognizes as one, which adds a `waiting` state and a signed record of
which question was answered. Nothing requires an app to do this.

The running app sends a question and blocks until the host answers. This follows
the model turn, which already pauses an invocation while the host waits.

A VM can ask only while it is handling a `Call` or `Cast`: the app runs only
then. To have a machine work on its own and ask along the way, `send` it the job.

```mermaid
sequenceDiagram
    participant A as App in VM
    participant B as Host broker
    participant P as Person or process
    P->>B: call (signed)
    B->>A: Call
    A->>B: Ask "Which branch?"
    B-->>P: run is waiting
    P->>B: answer (signed)
    B->>A: Answer
    A->>B: Reply
    B-->>P: reply and receipt
```

### In the VM

The app writes its question to the effect pipe (fd 4) and reads the answer from
fd 5, framed like the other effects: a code, a four-byte big-endian length, then
the bytes. `read` blocks until someone answers.

```c
static int ask(const char *question, char *answer, uint32_t capacity)
{
    unsigned char head[5] = { app_ask };
    store_be32(head + 1, strlen(question));
    if (write_all(4, head, 5) || write_all(4, question, strlen(question)) ||
        read_all(5, head, 5))
        return -1;
    uint32_t length = load_be32(head + 1);
    if (head[0] != app_answer || length > capacity)
        return -1;              /* declined or refused */
    return read_all(5, answer, length) ? -1 : (int)length;
}

/* While handling a call: */
char branch[256];
int n = ask("Which branch should I release?", branch, sizeof(branch));
```

### On the host

```console
$ tinymachine machine send builder --input release-job.txt
$ tinymachine question builder --wait
Question from workload `builder`:
  Which branch should I release?
$ echo main | tinymachine answer builder --input -
answer delivered
```

`question --wait` blocks until one is open, so a script or a person learns of it
without polling. (`send` here is the detached counterpart of `mailbox cast`.)

### Protocol

| Direction | Message | Guest pipe code |
| --- | --- | --- |
| guest to host | `Ask(body)` | `app_ask = 22` |
| host to guest | `Answer(body)` | `app_answer = 23` |
| host to guest | `AskEnd(Declined \| Refused)` | `app_ask_end = 24` |

The codes use the existing effect pipes. `Ask` carries bytes; their meaning is
the workload's business, as with `Call`.

### Rules

- **Declared and granted.** The signed mailbox contract says the workload may
  ask. A run grants it by enrolling at least one sender with the `answer` right.
  Without both, the guest gets `Refused` at once.
- **One open question per invocation.** More may follow in sequence.
- **No time limit.** A question ends when it is answered or declined, or the run
  stops. If the host dies, the invocation is `unknown`; nothing is replayed.
- **Every way of running.** The five-second call deadline on `run --input` and
  `mailbox serve` is removed, and so are the 30-second idle and five-minute
  total limits on `mailbox serve`. Any of them would end an open question.
- **The queue waits.** The guest runs one invocation at a time, so queued calls
  stay queued while a question is open.

### Commands

```text
tinymachine machine ps                            # shows `waiting`
tinymachine question <name|run-id>        # prints the open question; --wait blocks
tinymachine answer <name|run-id> --input <file>   # or --input -
tinymachine answer <name|run-id> --decline
```

A blocked `call --stream` also emits a `question` event. The client library offers
the same operations.

### A question is untrusted text

A compromised workload can use a question to ask for a password. So the host
runs it through the same secret redaction as replies, escapes control
characters before showing it, labels it as coming from the workload, and never
answers it automatically.

## 4. Signed senders

### Keys and rights

A sender is an ML-DSA-87 public key, the same suite as every other signature
here. `run --detach` enrolls this host's own client key, which may `submit`,
`observe` and `stop`, so local use needs no new step. Senders listed in
`senders.toml` may `submit` and `observe`; the host reads the list for each
message. `answer` comes with step 6.

### What is signed

```text
"tinymachine/mailbox-message/v1\0" || suite || operation
  || host id || run id || workload || epoch
  || message id || expiry || question id and question hash (answers only)
  || commitment
commitment = SHA-384(salt || body)
```

- A message names its destination host and run, carries a random ID and expires
  24 hours after signing unless accepted by then. The host records the ID before
  delivery and refuses it again, so a captured message cannot be replayed
  or redirected. No live connection is needed to sign it.
- The client sends the signed header first. The broker verifies it and reserves
  a queue slot before reading the body, as it does now, then checks the body
  against the commitment.
- An answer signs a hash of the question as it was shown, so the receipt proves
  what was approved and not only that something was.
- The receipt keeps the key ID, signature and commitment, never the body. The
  random salt stays with the body: without it, a short answer such as `yes`
  could be guessed from a bare hash. To prove later what was sent, disclose the
  salt and body.

### Messages from the guest

The guest gets no signing key; anything it holds, a compromised workload holds.
The host takes its identity from the vsock session it created, and the host's
signed audit log is the witness for what it asked or replied.

### Cost and limit

Signing takes about 1.5 ms in software and 15 ms in the Secure Enclave, once per
message and not during boot. A signature proves a key was used, not that a
person meant it: anything running as your user can still ask your key to sign.

## 5. Encryption

| Path | Encrypt? | Why |
| --- | --- | --- |
| client to broker, local socket | no | Same host and user; the host reads the plaintext anyway. |
| broker to guest, vsock | no | A trusted host can read guest memory. |
| pending body on disk | not yet | A key on the same disk, for the same user, adds little. |
| across hosts (slice 10) | **required** | The network and any relay are not trusted. |

For cross-host delivery: sign, then encrypt to the destination broker with
ML-KEM-768 and AES-256-GCM, so relays see neither body nor keys. Whether to add
X25519 as a hybrid depends on the FIPS qualification in the
[release requirements](../plan.md#release-requirements-fips-and-post-quantum-encryption),
which still govern. The signed header carries a suite ID now, so an encrypted
suite is added without changing the format, and an unknown suite is refused.

## Audit log and transcript

The mailbox is always on. Every message, in either direction, is audit logged.

- The **audit log** gets one record per message or output chunk: direction,
  sender, order, size and a salted fingerprint. It holds no contents.
- The **transcript** beside it holds the contents, encrypted, so a person with
  the right can read what was said. Secrets the host knows are removed first,
  and the fingerprint is of the stored bytes.
- A message is delivered only after its record is committed.
- Neither has a count limit. The 32-record cap goes. The host refuses new
  messages when disk runs short and keeps room to record the stop.

This covers everything that crosses into or out of the VM. Files written and
processes run inside it are not seen unless the app reports them.

## Snapshots and clones

A **snapshot** saves a paused machine: memory, processor, devices and disks. A
**restore** resumes it. A **clone** starts a new run from it and leaves the
original alone. [plan.md](../plan.md) slice 7 owns how state is captured and
copied; these are the rules for messages.

**The guest's memory is copied. The host's authority is not.**

| Thing | In a clone or restore |
| --- | --- |
| Run ID, epoch, audit log | New; the log names the snapshot it came from |
| Name | Not copied |
| Senders, grants, approvals | Not copied; admitted again |
| Queued messages | Stay with the original; never delivered twice |
| Bytes already in the app's `stdin` | Copied with memory; the log records the last message ID delivered |
| An open question or approval | Raised again under a new ID; the old answer is refused |
| A request on its way out | Fails; never sent again |
| Transcript | New, linked to the parent's at the snapshot point |

- The guest relay has to learn it was restored: open a new vsock session,
  reseed randomness and set the clock. The host admits effects under the
  new session and epoch; it does not carry over grants.
- An app that knows nothing about us keeps what it had in memory. Clones share
  its random state and any secret typed into `stdin`.
- A snapshot holds all guest memory, so one that is kept is encrypted at rest;
  [clone.md](clone.md#the-saved-state) covers a clone, which keeps none.
  Credentials the host substitutes are never in it.
- A snapshot restores only on the backend and architecture that made it.
  Anything else is refused.
- **Every backend.** `pause`, `snapshot` and `restore` join the backend trait.
  Firecracker has its own snapshot support; on HVF we have to save the state
  ourselves.

### Restoring safely

- Each restore or clone gets a new machine generation ID, and the guest is told
  before its processors run. It adds fresh randomness from the host and reports
  back before the app resumes. Values an app already holds stay duplicated.
- A clone gets a new machine identity and host name.
- The host sends the time.
- Every connection is dead after a snapshot, including the original's. Messages
  carry IDs, so a reconnect cannot repeat one.
- Memory is mapped privately from the saved file, which stays unchanged while in
  use. A disk with clones layered on it is not deleted.
- Kept memory, processor state and disks are encrypted and authenticated.
- A restore is refused if the backend, architecture, processor features or
  format differ, or if the machine holds state bound to its host.
- Booting from scratch always remains possible; a changed image or app discards
  its snapshots.
- On HVF the registers, timer and interrupt controller have to be saved and put
  back in a fixed order.

[clone.md](clone.md) owns the commands and how the saved state is kept.

## Risks and how to meet them

| Risk | Proposed fix |
| --- | --- |
| **A waiting VM blocks every other run.** A host has one launch slot, and a question has no time limit. | Run several machines at once, bounded by the host's memory. Needed before `ask`. |
| **An unlimited log or mailbox can fill the disk.** A compromised app can ask in a loop, above all if a script answers. | No count cap. The host checks free space before accepting a message or question, refuses when low, and keeps room to record the stop. `ps` shows how many questions a run has asked. |
| **A crash or reboot loses waiting work.** | Report `unknown`, never replay. Saving and resuming a VM is later work. |
| **A leaked key stays valid for the life of a run.** Senders are listed at start. | Built: deleting its `senders.toml` entry removes it, and the change is recorded. |
| **An older base does not understand `ask`.** | The base declares support as a capability, and launch refuses up front. |
| **Two people answer.** | The first accepted answer wins. The second is refused and told so. |
| **A secret typed as an answer can come back in output.** | Treat answers like other input: never logged. An answer marked secret is also redacted from replies and output. |
| **Answers come only from the same host.** The socket is local. | Accept for now. Approving from another device needs cross-host delivery, and so encryption. |

## Order of work

0. **The mailbox on Firecracker and x86_64,** with the Linux KVM check.
1. **Signed senders.** Built. Changes the wire format and receipts, so it is the first change to the protocol,
   before any release fixes them.
2. **Names.** Built.
3. **Remove the limits:** call, idle and total time, the audit record bound and
   the outstanding-message bound, with the disk and memory checks that replace
   them. Add `call --timeout` and `down` messages.
4. **Several machines at once,** then **snapshots and clones.**
5. **Plain stdin, stdout and stderr:** one running app, `send`, `send --eof`,
   `follow` and `--tty`. It changes the guest ABI and needs a new base.
   The one-message `run --input` form (section 2) comes ahead of this order,
   because backend convergence needs an unmodified filter to compare.
6. **Ask and answer**, and the waiting notice.
7. **Requests that leave the VM**, with approval.
8. **Encryption**, with cross-host delivery.

Every step is done only when it passes on every backend.

Each step ships its scenarios in `tests/features`:

- an unenrolled key, a key without the right, a replayed message and a changed
  body are refused;
- the receipt names the sender and holds no body;
- a taken name is refused, and a freed one can be used again;
- a question is answered, declined, and left open across `stop`;
- a workload that did not declare `ask` is refused;
- a question containing control characters is shown escaped;
- an ordinary program with no TinyMachines code reads two messages from stdin
  in order, sees end of input, and returns its own exit status;
- an invocation with far more than 32 audit records verifies;
- messages from one sender run in the order sent, with more than four waiting;
- a caller that times out leaves the work running;
- a second answer is refused;
- a question left open does not stop another machine from launching.

The assurance register gets a claim for each as it lands.

## Decisions

Owner decisions, 2026-12-24: the mailbox is always on; remove cold mode after
the Linux port; audit every message and keep contents in an encrypted
transcript; lift the 32-record cap; support snapshots and clones. The rules for
them above are proposed.

Owner requirement, 2026-12-24: applications need no knowledge that they are in
a TinyMachine; `stdin`, `stdout` and `stderr` are supported, and messages can be
`stdin`. An app may also configure it explicitly. Credentials are substituted
by the host on the way out. How these work, above, is proposed.

Owner requirement, 2026-12-24, hard: all of it works on every backend.

[plan.md](../plan.md) still says interactive agent sessions use typed messages and
not arbitrary guest stdin; this requirement replaces that.

Owner decisions, 2026-12-23: keep the actor-model message guarantees, and the four
below. The proposed fixes above are not yet decided.

1. **No record bound for mailbox attempts.** An attempt's audit log holds 32
   records today, about seven questions. Each record stays bounded; their number
   does not. So the verifier and the client must read a receipt record by record
   instead of loading it whole, and the receipt size limit derived from the
   count goes too.
2. **No call deadline** on `run --input` or `mailbox serve`.
3. **Signatures replace credential files.** No compatibility with them.
4. **Answering is its own right**, so a process that submits work cannot also
   approve what that work asks for.
