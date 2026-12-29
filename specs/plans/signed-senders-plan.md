# Signed senders, machine names, no `mailbox serve`: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** every background machine has a unique, memorable name, only `run --detach` starts one, and the audit log says who sent each message, with nothing to set up for your own use.

**Architecture:** first delete the second way of serving a machine, so later changes have one entry point. Names are resolved by the client. Signatures replace both the credential files and `run`'s in-memory token, so there is one way to authorize a message.

**Tech Stack:** the workspace language and `tm-keys` (ML-DSA-87). No new dependencies.

**Spec:** [mailbox-messages.md](mailbox-messages.md), sections 1 and 4.

## For your review

Owner decisions: remove `mailbox serve`; every machine gets a generated `<adjective>-<noun>-<short id>` name unless one is passed, and names never conflict; the audit log says who sent what; sender keys come from a config file; build signed senders, with a way to remove one; commands work without setup or extra flags.

These are proposals. Change any of them before work starts.

1. **There is no unsigned mode.** Plain `run` signs its input too, with a key this host makes on first use.
2. **A signed message expires 24 hours after signing**, unless the host has accepted it by then. Once accepted it waits as long as the run lives. A person who takes a week to answer a question signs when they answer, so the week does not count.
3. **A generated name is never generated again. A name you pass is free again once its machine stops.** The log records the run ID beside the name, so history stays clear.
4. **A listed sender may send and watch.** Only this host's own key stops a machine.
5. **Peer routes and domain events lose their only command.** They stay in the library, tested, with no CLI. The other choice is to delete them too.

Until several machines can run at once (spec step 4), only one machine runs at a time.

## Global Constraints

- The same scenarios pass on HVF and on Firecracker x86_64 and arm64. A skip is not a pass.
- Every command has a passing and a refusing scenario in `tests/features` and a README row.
- No new limits or timeouts beyond the message expiry above. No compatibility with credential files.
- No new flag unless this host cannot work out the value itself.
- Every message is audit logged; a receipt holds no body.
- Each client operation is in `tm_client::Client`; the CLI only translates.

## Review Focus

1. Many machines started together: every name is different (Task 2).
2. A generated name that already exists, running or ended: another is drawn (Task 2).
3. A captured message is sent again, or to another run: refused (Task 3).
4. A machine still running from the previous version: `ps` lists it, and `call` says to stop it and start it again (Task 3).
5. A `senders.toml` or key file others can read, or a broken one: refused, and no key is printed (Task 4).

---

### Task 1: Remove `mailbox serve` and its client commands (PR 1)

The six `mailbox` subcommands all need a served socket. `machine run --detach`, `call`, `logs`, `wait` and `stop` remain, with asynchronous submission spelled `machine send <machine>`. `cancel` and `attach` go from the CLI and stay in the library.

**Files:**
- Delete: `src/commands/mailbox.rs`; move the reply and output helpers that `machine.rs` and `project.rs` use into `src/commands/reply.rs`
- Modify: `src/commands/mod.rs`, `machine.rs`; `crates/tm-runtime/src/mailbox/{local,owner}.rs`; `crates/tm-client/src/lib.rs`, `transient.rs`
- Modify: `tests/{mailbox_cli,firecracker_cli,runs_cli,refusals_cli,mailbox_portability}.rs`, `tests/support/firecracker_mailbox.rs`, `tests/features/{mailbox,host}.feature`, `tests/bdd.rs`, `README.md`, `docs/operators.md`, `examples/signed-boot/README.md`

**Removed with it:** `SubmissionLimit` above one, the 5 s call, 30 s idle and 5 min lifetime limits, and `reconcile_fenced` and `resume_pending`, which only a restarted `serve` could use. `until_stopped == false` then means one submission, which is what `run` needs.

- [ ] **Step 1:** Move the `mailbox.feature` behaviour to `run --detach`: call, refused grant, stop, confirmed stop. The launch-budget timing then measures the `run --detach` command. Run `just bdd`; expect PASS before anything is deleted.
- [ ] **Step 2:** Add `tinymachine machine send <machine>` (`src/commands/machine.rs`, over `Client::cast_mailbox`), which prints the message's attempt ID. A passing and a refusing scenario.
- [ ] **Step 2b:** Add a `host.feature` scenario: `mailbox serve` is refused as an unknown command. Expect FAIL.
- [ ] **Step 3:** Delete the command and the options listed above. Move native witnesses that drove `serve` (peers, crash at the dispatch fence, cancel, attach) to `Client::serve_mailbox`, keeping each assertion. List any that cannot move in the PR.
- [ ] **Step 4:** `just check`, `just coverage-check`, `just bdd` on a Mac and x86_64 and arm64 Linux. Expect PASS.
- [ ] **Step 5:** Commit: `Serve a background machine only through run --detach`.

### Task 2: Names (PR 2)

**Files:**
- Create: `crates/tm-client/src/names.rs` (our own two word lists, no dependency)
- Modify: `crates/tm-client/src/managed.rs`, `src/commands/{run,runs,inspect}.rs`
- Test: `tests/features/detached.feature`, `tests/runs_cli.rs`

**Interfaces, produced:**
- A run records its name in a `name` file, and `RunSummary` gains `name: Option<String>`; `None` only for runs from before this change.
- `Client::serve_run(..., name: Option<&str>, ...)`; `None` generates one.
- `Client::open_run(runs, reference: &str)`, where a reference is a name or a run ID.

**Rules:** a generated name is `<adjective>-<noun>-<4 hex digits>`, checked against every recorded run, ended ones included. `--name` (with `--detach`) takes priority: `[A-Za-z0-9._-]`, starting with a letter or digit, not 32 hex digits, and refused while a running machine has it. Both are claimed under one lock in the runs folder. `call`, `send` and `stop` find the running machine; `logs`, `wait` and `inspect` find the latest with that name. `run --detach` prints it and `ps` shows it. `call` and `send` read piped input as `run` does.

- [ ] **Step 1:** Tests: `a_started_machine_gets_a_name`, `a_passed_name_wins`, `a_passed_name_in_use_is_refused`, `a_generated_name_already_recorded_is_drawn_again`, `concurrent_claims_give_different_names`, `an_unknown_name_is_refused`; scenario: `run --detach --name builder`, `call builder` with piped input, `stop builder`. Expect FAIL.
- [ ] **Step 2:** Implement, run them, expect PASS; then the gates from Task 1 Step 4.
- [ ] **Step 3:** Commit: `Give every background machine a name`.

### Task 3: Sign every message (PR 3, with Task 4)

**Files:**
- Modify: `crates/tm-contract/src/mailbox.rs`, `crates/tm-runtime/src/mailbox/{local,owner}.rs`, `local/unix.rs`, `crates/tm-client/src/{lib,managed}.rs`, `crates/tm-audit/src/{mailbox,event,receipt}.rs`, `src/local/mod.rs`, `src/commands/{runs,audit}.rs`

**Interfaces, produced:**
```rust
// tm_contract: the signed bytes, integers big-endian
// "tinymachine/mailbox-message/v1\0" || suite:u8 || operation:u8 || host:[u8;48]
// || run:[u8;16] || workload:[u8;16] || epoch:u64 || message:[u8;16]
// || expiry:u64 /* unix seconds, 0 = none */ || commitment:[u8;48]
pub struct SignedHeader { /* those fields */ }
impl SignedHeader { pub fn encode(&self) -> Vec<u8>; }
```
- `key_id` = SHA-384(public key). `host` = the `key_id` of this host's evidence key. `commitment` = SHA-384(salt || body).
- On the socket: `key_id || header || signature`, then, once a queue slot is reserved, `salt || body`.
- Every message record also holds the sender's name (`owner`, a name from `senders.toml`, or the sending machine's name) and the time it was accepted. A refused message records the key that was presented, marked unverified.
- Rights: `submit`, `observe`, `stop`. `answer` arrives with `ask`.
- `run` creates `state/keys/client.key` if absent (with `tm_keys::generate`, as for other keys) and enrols it with every right, detached or not.
- `expiry` is the signing time plus 24 hours. The host checks it when it accepts the message.
- `MailboxRequest.caller_id` becomes `sender: Option<SignedBy { header, key_id, signature }>`. The public key is not stored.
- Each message's receipt carries one record with the sender's public key, so `audit verify` checks the signature with no extra argument.

- [ ] **Step 1:** Tests in the scripted broker: an unenrolled key, a key without the right, a replay, another run's message, an expired message and a changed body are each refused before dispatch; a message accepted before it expires still runs afterwards; the receipt names the sender, holds no body and verifies; each new record fits `MAX_OBJECT` (16 KiB). Expect FAIL.
- [ ] **Step 2:** `tinymachine machine inspect <machine>` lists each message of that run: time, sender, command, outcome. A passing and a refusing scenario.
- [ ] **Step 2b:** Implement; delete `Credential`, the grant files and `run`'s token. `logs` and `wait` read local files, so they only check that the presented key is enrolled with `observe`.
- [ ] **Step 3:** Run; expect PASS. Run the launch timing checks with signing on the Mac (hardware key), x86_64, Pi 5 and Pi 4. A miss stops the work and is reported; do not add an unsigned path to pass.
- [ ] **Step 4:** Gates from Task 1 Step 4, plus `proofs/check.sh`.
- [ ] **Step 5:** Commit: `Sign every message to a background machine`.

### Task 4: Other senders, from a config file (PR 3)

**Files:**
- Create: `crates/tm-client/src/senders.rs`
- Modify: `crates/tm-client/src/managed.rs`, `crates/tm-runtime/src/mailbox/owner.rs`, `src/local/mod.rs`, `README.md`, `docs/operators.md`, `specs/plans/{mailbox-messages,assurance}.md`

`senders.toml`, in the TinyMachines folder, owner-only:

```toml
[[sender]]
name = "ci"
key = "ci.key"      # relative to this folder; made on first use
```

A process signs as a listed sender with `TINYMACHINES_SENDER=ci`; without it, it signs as `owner`. There are no key or sender commands or flags. The host reads the file again for each message, so deleting an entry removes that sender from running machines at once; work already accepted still runs. Each change the host sees is written to the operation log.

**Interfaces, produced:** `Senders::load(root: &Path) -> io::Result<Senders>`; `Senders::verify(key_id) -> Option<(&str /* name */, &[u8] /* public */)>`.

- [ ] **Step 1:** Scenarios: a listed sender's message is accepted and `inspect` names it; an unlisted, removed or `owner`-named entry is refused; a file or key others can read is refused without printing the key. Expect FAIL.
- [ ] **Step 2:** Implement; run; expect PASS.
- [ ] **Step 3:** In `mailbox-messages.md`, drop "Nothing here is built" and the statements about cold machines and Linux scenarios; mark steps 1 and 2 built. Add the assurance claims. Say that senders under one account can read each other's keys.
- [ ] **Step 4:** Gates from Task 3 Step 4.
- [ ] **Step 5:** Commit: `Read other senders from a config file`.
