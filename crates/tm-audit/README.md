# tm-audit

Host-owned execution evidence for TinyMachines. The audit writer records typed
authority and lifecycle observations; it does not decide or enforce those
operations. The verifier needs the receipt bytes and an independently enrolled
public key, not the runtime, a VM, or a telemetry collector.

Each attempt has a log of its own, of any length. Audit records sign their exact
bytes and bind their sequence position and predecessor. A chunk of a program's input
or output has an unsigned entry of 114 bytes instead: its stream, sender, number,
length and salted digest, and the digest of the entry before it. It never holds the
chunk itself.

The terminal receipt is a signed summary, the signed Merkle root of the whole log,
and the log itself, compressed. It has no size limit. The verifier reads it as a
stream: it checks each record's signature, each entry's link to the one before, the
root, and the digest of the compressed bytes, and keeps the records but only totals
of the chunks, per stream and sender. An earlier commitment supplied independently
gives the verifier a prefix it can check without trusting a replacement history in
the receipt. Receipts from before chunks, of at most 32 records, still verify;
nothing writes them.

## What is not signed

Entries after the newest signature are linked but not signed. Every record is a
signature over all entries before it. Between records, `audit/chain.root` holds the
newest signature over the whole log, renewed when the host asks for it.

An attempt closed by its own writer has no unsigned entries: its last record is
signed after them. After a crash it can have some, because recovery finds them on
disk and cannot tell whether they are what the host wrote. The receipt then states,
under its signature, how many it found (`VerifiedReceipt::unsigned_tail`, and
`unsigned_tail` in `audit verify --json`). Whoever could write the evidence folder
between the crash and recovery could have:

- changed or added such chunks, which count as unsigned;
- deleted `chain.root`, so that every chunk since the last signed record counts as
  unsigned and could have been changed;
- cut entries off the end, signed records included, after deleting `chain.root` if it
  covered them. **Nothing shows this**, so an interrupted attempt with no unsigned
  chunks may still have lost some.

No signed record, nor anything before one that is still there, can be changed. A
power cut can also undo the newest renewal of `chain.root`, which leaves more
entries unsigned. A checkpoint counts records and chunk entries together;
`audit verify` counts signed records only.

## The log on disk

The log is in one file, `audit/journal.audit`. Each commit adds one frame: a length,
the records and chunk entries, and a SHA-384 of them. One sync makes it durable before
the launch goes on. The file starts as 64 KiB of zeros, because a drive
overwrites bytes sooner than it grows a file. Frames go over them and then past them,
and closing the attempt cuts off what is left. Only zeros may follow the last frame. A
frame that a power cut stopped part way is never read as a record, and its attempt is
never replayed or closed. One that left no trace reads as a commit that never began,
which nothing acted on. The digest only finds interrupted writes; the signatures are the evidence.
The first frame also holds the signed checkpoint that `audit/initial.root` is a
copy of. Attempts from earlier versions, with a numbered file for each commit,
stay readable, except mailbox messages and controls recorded before messages were
signed, which no longer verify. Earlier versions refuse the new file rather than
miss records.

Audit contains typed decisions and outcomes, never workload bytes, stdout,
credentials, or a dump of trace events. This development suite does not
establish release cryptographic qualification or a malicious-host guarantee.

Run the standalone evidence tests with `cargo test --locked -p tm-audit`.

## Read an execution receipt

A recorded terminal run or refusal prints the path to its
`audit/execution.receipt`. The receipt is a binary envelope with a compressed
log; opening it as text cannot show the log. To authenticate and recover the
complete attached records as text:

```sh
tinymachine audit verify path/to/execution.receipt \
  --trust-key path/to/enrolled-audit-signer.der \
  --show-log
```

The trust key is the independently enrolled raw ML-DSA-87 public key for the
evidence signer (2592 bytes), not the app or boot
publisher's key. Add `--prior-checkpoint path/to/initial.root` if that signed
checkpoint was retained independently; this checks extension from the known
prefix. No VM, private key, network, or collector is needed. The CLI prints
the terminal outcome, then the authenticated records in sequence order
with digests rendered as `sha384:<hex>` instead of decimal byte arrays.
Omit `--show-log` for a summary only. A receipt that fails verification
prints no records. A verified refusal or unknown outcome is not success.

For machine processing, use `audit verify --json --show-log`. The JSON
result has `outcome`, `record_count`, `unsigned_tail`, and an ordered `records` array.
Without `--show-log`, it contains only the verification summary.

For Firecracker launches, the `admitted` and `started` machine records name
`linux_firecracker_bubblewrap` or `linux_firecracker_builtin`. Older receipts
can still verify as `linux_firecracker`; they do not identify a confinement
provider.

To save the readable output, redirect `--show-log` output to a `.txt` file.
That text is a display view, not the signed encoding. Keep the original
binary receipt for verification.
