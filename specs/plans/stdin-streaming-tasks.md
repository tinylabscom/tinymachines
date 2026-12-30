# Chained Audit Log Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Measure input reaching a running guest, then give the audit log any number of records, with small unsigned chunk entries covered by periodic signatures.

**Architecture:** Signed records stay as they are. A chunk entry is a fixed binary record in the same hash chain; the next signature covers it. A new streaming receipt replaces the bounded one for writing; earlier receipts still verify.

**Tech Stack:** Rust (`tm-audit`, `tm-contract`, `tm-keys`, `tm-client`), C (`tools/boot-bundle/guest-init.c`), zlib framing already in the workspace.

**Spec:** [stdin-streaming.md](stdin-streaming.md). This plan is its steps 0 and 1. Protocol and guest, foreground, detached and `--tty` get their own plans.

## Global Constraints

- No ceiling on bytes, chunks or records. Refuse only when short of memory or disk.
- A chunk entry is durable before the guest gets the chunk.
- Only the newest periodic signature is kept.
- Fail closed: a damaged, reordered or truncated log or receipt is refused.
- Receipts and journals written before this change still verify and recover.
- Every backend: HVF, Firecracker x86_64 and arm64.
- No new dependency without the owner's agreement; `just deps` passes.
- No attribution of any kind in commits or PRs.
- Work from a fresh clone of `main`. Older clones hold replaced history.

## Review Focus

1. Power cut part way through a frame of chunk entries: recovery reads `Incomplete`, never an integrity error or a success (Task 3).
2. A chunk entry removed, repeated or swapped in a log or receipt: refused (Tasks 3, 4).
3. Disk full during an append: the journal is poisoned and no receipt is published (Task 3).
4. A receipt far larger than memory should hold at once: verifies with bounded memory; a truncated one is refused (Task 4).
5. An unsigned entry trying to stand for anything but a chunk: the format cannot express it, and an unknown tag is refused (Task 3).

---

### Task 0: Prototype — input reaching a running guest

Throwaway. Nothing from it is merged. It answers one question: how fast do chunks reach a program's stdin, on each backend?

**Files:**
- Modify (scratch branch only): `tools/boot-bundle/guest-init.c` (`relay`), the host end of the mailbox exchange under `crates/tm-runtime/src/mailbox/`
- Create: `specs/plans/stdin-streaming-measurements.md` (the only kept output)

**Interfaces:**
- Produces: a table of MB/s and round-trip milliseconds that the protocol plan sizes its window from.

- [ ] **Step 1:** In a scratch branch, make the guest ask for the next chunk after writing one, and the host answer from its stdin. Keep polling stdout and stderr while waiting. No signing, no log.
- [ ] **Step 2:** Run `head -c 1G /dev/zero | tinymachine machine run` with a program that counts bytes. Expected: it prints `1073741824`.
- [ ] **Step 3:** Measure MB/s at windows of 1, 4 and 16 chunks of the largest frame, and the time for one line to go in and come back, on HVF, both Firecracker hosts and the Raspberry Pi 4.
- [ ] **Step 4:** Write the table and the commands used to `specs/plans/stdin-streaming-measurements.md`.
- [ ] **Step 5:** Commit that file only, then stop and show the owner the numbers.

---

### Task 1: Incremental Merkle tree

**Files:**
- Modify: `crates/tm-audit/src/merkle.rs`

**Interfaces:**
- Produces: `pub(crate) struct Tree` with `fn push(&mut self, leaf: Hash)`, `fn root(&self) -> Hash`, `fn count(&self) -> usize`, `Default`. Memory grows with the logarithm of the count.

- [ ] **Step 1: Write the failing test** in `merkle.rs`:

```rust
#[test]
fn a_tree_built_leaf_by_leaf_has_the_root_of_the_whole_list() {
    let leaves: Vec<Hash> = (0u32..130).map(|n| leaf(&n.to_be_bytes())).collect();
    let mut tree = Tree::default();
    for n in 0..leaves.len() {
        tree.push(leaves[n]);
        assert_eq!(tree.count(), n + 1);
        assert_eq!(tree.root(), root(&leaves[..=n]));
    }
}
```

- [ ] **Step 2:** Run `cargo test -p tm-audit a_tree_built`. Expected: fails to compile, `Tree` not found.
- [ ] **Step 3:** Implement `Tree` as a stack of complete subtree roots, combined as RFC 6962 does, using the node hash `root` already uses.
- [ ] **Step 4:** Run the same command. Expected: PASS.
- [ ] **Step 5:** Commit: `Build the audit Merkle tree one record at a time`.

---

### Task 2: Chunk entry format

**Files:**
- Create: `crates/tm-audit/src/chunk.rs`
- Modify: `crates/tm-audit/src/lib.rs`

**Interfaces:**
- Produces:
  - `pub enum Direction { Input, Stdout, Stderr }`
  - `pub struct Chunk { pub direction: Direction, pub sender: u32, pub number: u64, pub length: u32, pub digest: PackageDigest }`. `digest` arrives already salted; the caller owns the salt. `sender` is 0 for output.
  - `pub(crate) fn encode(chunk: &Chunk, predecessor: Hash) -> [u8; CHUNK_LEN]`
  - `pub(crate) fn decode(bytes: &[u8]) -> Option<(Chunk, Hash)>`
  - `CHUNK_TAG: u8 = 2`, the first byte; `split_evidence` already refuses this tag, so older verifiers refuse the log. `CHUNK_LEN` is 114: tag, direction, sender, number, length (big endian), digest, predecessor.

- [ ] **Step 1: Write the failing tests** in `chunk.rs`: `a_chunk_survives_encoding` (round trip of each direction, `number = u64::MAX`, `length = u32::MAX`); `anything_else_is_not_a_chunk` (`decode` is `None` for 113 and 115 bytes, tag 1, direction byte 3).
- [ ] **Step 2:** Run `cargo test -p tm-audit chunk::`. Expected: FAIL.
- [ ] **Step 3:** Implement the module and export `Chunk` and `Direction`.
- [ ] **Step 4:** Run again. Expected: PASS.
- [ ] **Step 5:** Commit: `Add the audit log's chunk entry`.

---

### Task 3: Chunk entries in the journal, with no record limit

**Files:**
- Modify: `crates/tm-audit/src/journal.rs`, `wire.rs`
- Test: `crates/tm-audit/tests/receipts.rs`

**Interfaces:**
- Consumes: `Tree`, `Chunk`, `Direction`.
- Produces on `AuditJournal`:
  - `pub fn chunk(&mut self, chunk: Chunk) -> Result<(), Error>`: stages one entry. Allowed only after `DispatchFenced` and before a terminal event.
  - `pub fn sync(&mut self) -> Result<(), Error>`: makes everything staged durable in one frame and one write.
  - `pub fn sign_chain(&mut self) -> Result<(), Error>`: syncs, then replaces `audit/chain.root` with a signed `Root` over every record and entry (write `.pending-root`, `sync_ordered`, rename).
- `MAX_RECORDS` no longer limits writing or reading `journal.audit`. It stays only where the old `NNNN.audit` and `terminal.audit` files are read.
- The writer keeps a `Tree` and the last entry's hash, not the chunk entries.
- A record's `position` and a `Root`'s `count` count signed records and chunk entries together. `verify_checkpoint` loses its upper bound.
- Until Task 4, `finish` refuses a journal that holds chunk entries.

- [ ] **Step 1: Write the failing tests** in `receipts.rs`, with a helper `fenced(fixture) -> (PathBuf, AuditJournal)` built from `mailbox_request(InvocationKind::Run)`, `commit_mailbox` and `DispatchFenced`:
  - `chunks_far_past_thirty_two_records_recover`: 10,000 chunks, `sync` every 100, one `sign_chain`; `inspect_open_mailbox` returns phase `DispatchFenced`.
  - `a_chunk_needs_a_fenced_open_message`: `chunk` before `DispatchFenced` and after a terminal event returns `Error::Integrity`.
  - `a_cut_frame_of_chunks_reads_as_unfinished`: truncate the last frame at each of its first, middle and last bytes; recovery is `Incomplete` or `Ok(None)`, never `Err`.
  - `a_changed_dropped_or_swapped_chunk_is_refused`: after `sign_chain`, flip a digest byte, remove one entry, swap two (rewriting frame digests); each is `Err(Error::Integrity)`.
  - `only_the_newest_chain_signature_is_kept`: after three `sign_chain` calls, `audit/` holds one `chain.root` and no `.pending-root`, and the log grew by `CHUNK_LEN + 4` per chunk plus frame overhead only.
  - `a_failed_append_publishes_nothing`: make the log unwritable after fencing; `sync` errors, `finish_mailbox` errors, no `execution.receipt` exists.
- [ ] **Step 2:** Run `cargo test -p tm-audit --test receipts chunk`. Expected: FAIL.
- [ ] **Step 3:** Implement. In `read_log`, read one frame at a time from a buffered file instead of the whole file into a bounded buffer. In `verify_records`, an object starting with `CHUNK_TAG` is checked for position in the chain and state, and is not authenticated by itself. A `chain.root` that does not match the prefix it counts is `Error::Integrity`. In `reauthorize_mailbox`, drop the `MAX_RECORDS` half of the condition.
- [ ] **Step 4:** Run `cargo test -p tm-audit`. Expected: PASS, including the tests of earlier log layouts.
- [ ] **Step 5:** Commit: `Record stream chunks in the audit log without a record limit`.

---

### Task 4: A receipt with no size limit

**Files:**
- Modify: `crates/tm-audit/src/receipt.rs`, `journal.rs` (`finish`, `inspect_journal`), `lib.rs`, `crates/tm-client/src/lib.rs` (receipt reading near line 624), `src/commands/audit.rs`
- Test: `crates/tm-audit/tests/receipts.rs`

**Interfaces:**
- Produces:
  - Magic `TMRCPT\x02\0`: signed summary, signed terminal root, then the compressed journal as a stream. The inclusion and consistency proofs go: the whole log is attached and verification recomputes the root.
  - `pub fn verify_receipt_from(reader: impl Read, trust: &[u8], known_prefix: Option<&VerifiedCheckpoint>) -> Result<VerifiedReceipt, Error>`
  - `verify_receipt(bytes, ..)` calls it. Version 1 receipts verify through the existing code, unchanged; nothing writes them.
  - `pub struct StreamTotal { pub direction: Direction, pub sender: u32, pub chunks: u64, pub bytes: u64 }` and `VerifiedReceipt::streams(&self) -> &[StreamTotal]`. Chunk entries are not kept in memory.
  - `MAX_RECEIPT_BYTES` applies to version 1 only and is no longer public. Callers pass a file.

- [ ] **Step 1: Write the failing tests:**
  - `a_receipt_totals_each_stream`: chunks from senders 0 and 1; `streams()` equals the expected counts and bytes.
  - `a_receipt_of_a_hundred_thousand_chunks_verifies`.
  - `a_truncated_or_altered_stream_receipt_is_refused`: cut at several lengths, one flipped byte, one trailing byte; each `Err`.
  - `a_known_checkpoint_must_be_a_prefix`: a checkpoint from a different history is refused.
  - `a_version_one_receipt_still_verifies`: a receipt made by the old `issue` in the existing legacy unit test.
- [ ] **Step 2:** Run `cargo test -p tm-audit receipt`. Expected: FAIL.
- [ ] **Step 3:** Implement with the workspace's zlib in streaming form, feeding each record into the chain check, `Tree` and totals as it is decompressed. Change `tinymachine audit verify` to open the file and pass it through.
- [ ] **Step 4:** Run `cargo test --workspace --locked`. Expected: PASS.
- [ ] **Step 5:** Run `just check`, `just deps`, `just coverage-check`, then `just bdd` on HVF and x86_64 Linux. Expected: all pass, launch timings within their budgets.
- [ ] **Step 6:** Update `crates/tm-audit/README.md` and the assurance register with the new claim and its tests.
- [ ] **Step 7:** Commit: `Verify receipts of any size`. Open the pull request.
