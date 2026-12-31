# Messages to a running program

**Status: approved by the owner, 2026-12-30.** Fills in section 2 of
[mailbox-messages.md](mailbox-messages.md) for every way a machine runs.

## Why

An ordinary program must work unchanged, however it was started. Today:

- `machine run` reads stdin to its end before the VM starts, and refuses it past
  65,495 bytes, so `tail -f app.log | tinymachine machine run …` waits and then
  fails.
- A detached machine starts its program again for every message, and only a
  program written for TinyMachines can receive one.

## One model

A machine runs its program **once**. The program has one stdin that senders
append to, and a stdout and stderr that followers read. Every way of running is
this model with different people attached.

| Way of running | Who writes stdin | Who reads output |
| --- | --- | --- |
| `machine run` (file or folder) | This command, until its input ends | This command |
| `run --detach`, named or not | Any authorized `send` | Any authorized `follow`, `logs`, `wait` |
| Warm start of a foreground run | As `machine run`; only the start is faster | As `machine run` |
| `run --tty` (foreground only) | The terminal | The terminal; one merged stream |
| Image (container) machine | As above | As above |
| A peer VM | A granted `cast` appends to stdin | Nobody; a plain program cannot be called |

`machine run` is `run --detach`, `send --stream`, `send --eof` when the input
ends, `follow` and `wait`, in one command. There is one delivery path.

A program written to be called keeps `call` and `cast` as they are, and starts
once per message. Which kind a program is becomes a signed flag in the
application, plain unless it declares otherwise (a typed reply implies it); the
sender cannot choose. Today nothing signed says this, so programs that answer on
their own descriptor are rebuilt with the flag.

A plain program's limits on model, peer and domain-event requests stop being per
message: any number, one outstanding at a time, each allowed by a grant and
recorded.

## Goals

- **No ceiling** on bytes, chunks, records, messages or unread output. The host
  refuses or ends work only when it is short of memory or disk.
- No new flags for piped input. Small input costs what it costs today.
- HVF and Firecracker on x86_64 and arm64.

Not here: restarting a program that exits, telling that it is waiting for input,
binary output, the encrypted transcript (until it exists the log says
how much was sent and a fingerprint, not what), questions from the guest, and
reaching a machine on another host.

## Sending

- `send` takes a whole input (a file, or a pipe that ends). The host stores it
  before delivery, so it reaches the program whole or not at all, and the sender
  need not stay connected.
- `send --stream` delivers as input arrives. `machine run` does this.
- Senders are served one at a time, in the order the host accepts them. One
  send's bytes are never mixed with another's, so an open stream makes later
  sends wait, and they are told so.
- `send --eof` closes stdin for everyone. It needs the right to stop.
- A stored input is deleted once it has been delivered or refused.
- A sender that did not stay connected can ask what became of its send: waiting,
  delivered, cut, or never delivered because the program had exited.
- A chunk is whatever is waiting, up to what one mailbox frame holds. This is
  framing, not a limit. The first travels with the run message.
- The guest asks for more, so a slow program slows the writer and host memory
  stays flat.
- **A broken input is never end of input.** A foreground run fails. On a detached
  machine a `send --stream` that dies is recorded as cut, the machine keeps
  running and the next sender's bytes follow (owner's choice, 2026-12-30). The
  program may see half a line; a dropped connection does not take down a
  long-running service.
- Each chunk is numbered, signed and checked. A gap, repeat or bad signature ends
  the run. Nothing is resent.
- A program that exits early (`| head -1`) ends the run normally.

## Following

- A foreground run keeps no output, as today.
- `--json` keeps its report format and collects output on disk, so it no longer
  stops at 64 MiB.
- A new `machine rm` removes an ended machine's kept output and stored input. Its
  receipt and log stay.
- The operator may set a disk budget for a machine, covering its kept output,
  stored input and log. It is off unless set. A machine that reaches it is ended
  like one on a short disk, so one program cannot fill the disk for the others.
- When the disk runs short the host refuses new sends, and ends the run with a
  signed record saying so. It keeps room to write that record. Output is never
  dropped silently. `follow` replaces `logs`.
- A detached machine keeps its output on the host until the machine is removed,
  in the evidence folder, mode 0600, with known secrets redacted. `follow` shows
  it from the start and then live. Any number may follow, and a slow one does
  not hold up the program.
- Ctrl-C in `follow` or `send` leaves the machine running. In `machine run` it
  stops the VM and seals a receipt saying end of input was not sent; a second
  Ctrl-C exits at once and the run is `unknown`.
- A terminal on stdin is not read unless `--input -` or `--tty` asks.
- Under `--tty` the terminal is raw: Ctrl-C goes to the program, and window size
  changes are sent to it. The VM stops when the program exits or on
  `machine stop`.

## Signing and the audit log

**In transit.** The sender signs every chunk with a key made for the run and
certified once by its own key, as audit evidence already is (`tm_keys`). A Secure
Enclave signature takes about 19 ms here, too slow for each chunk. The host
checks the signature before delivery and does not keep it. A stored `send`
carries one signature over the whole input.

**On disk.** A signed record per chunk would be about 5 KB (an ML-DSA-87
signature is 4,627 bytes), so 100 short lines a second would leave about 1.8 GB
of log an hour. Instead:

- Each input and output chunk has a record: direction, sender if input, number,
  length, salted fingerprint (of the redacted bytes, for output) and the previous
  record's digest.
- An input record is durable before the guest gets the chunk. Output records are
  committed in batches and never hold output back.
- About once a second, and when a send or the run ends, each sender signs a chain
  of its own chunks, and the host signs the chain of all records. The host also
  signs before it acts on a model, peer or domain-event request from the guest.

Only the newest signature from each signer is kept: it covers the whole chain
before it, so an older one adds nothing. Keeping them all would add about 800 MB
a day to a busy stream. Nothing is signed while nothing new arrives.

A reader cannot tell that the newest signature was removed. After a crash,
someone who can write the evidence folder can delete it and alter anything after
the last signed record, so the receipt states how far a signature had reached.

Records since the last signature are linked but not signed. After a crash the run
is `unknown`, and someone who can write the evidence folder could alter that
tail. Between a sender's signatures, who sent a chunk rests on the host's word.
Output is not held for a signature, so whatever reads it may act on it first.

The receipt states, for each sender, the chunks and bytes delivered, and whether
end of input was sent. It does not claim the program read them.

## What has to change

| Part | Change |
| --- | --- |
| Audit log and receipt | A new format: chained records, periodic signatures, no 32-record limit, read and verified record by record |
| Mailbox protocol | Input chunk, end of input, request for more, sender per chunk |
| Guest relay | One program fed by many messages, draining output meanwhile, including while a model or peer request waits. The hardest part |
| Host | Queue senders without the limit of four outstanding messages, store whole sends, keep detached output |
| Build and seal | The signed flag for programs written to be called |
| CLI | `send` for plain programs, `send --stream`, `send --eof`, `follow`, `machine rm`, `--tty`, Ctrl-C |
| Bases | Rebuilt. A base without the new relay is refused; nothing is released |

## Order

The guest and protocol are designed once for all of it, so bases change once.

0. A throwaway prototype of the guest relay that measures input reaching a
   program, on every backend. Nothing is built on it until its numbers are seen.
1. The new log and receipt format (its own change).
2. Protocol and guest relay, with several senders and a terminal in mind.
3. Foreground `machine run`.
4. Detached: `send`, `send --eof`, `follow`.
5. `--tty`.

Each step passes on every backend with locally built bases. Signing published
bases is the owner's separate step.

## Measured cost

2026-12-30, a throwaway program: two ML-DSA-87 signatures, one verification, one
append and `sync_data`, median of 200, software keys. It times a signed record
per chunk, not the chain above, and leaves out vsock, compression and the pipe.

| Host | ms per chunk, reserved / growing log | MB/s at 64 KiB |
| --- | --- | --- |
| Intel, NVMe | 0.7–1.1 / 1.1–1.3 | 59 / 49 |
| AMD, hard disk | 1.1–1.6 / 2.9–3.5 | 42 / 19 |
| Raspberry Pi 4, SD card | 3.1–4.0 / 7.2–8.4 | 16 / 8 |
| Apple Silicon Mac | 4.5–5.3 / 5.2–5.4 | 12 / 12 |

The disk sync dominates. Chunks that arrive during one sync should share the
next; the log can commit several records at once, but gathering them during a
sync is new work.

## Done when

- One unmodified filter gives the same output run in the foreground, detached,
  and from a warm start.
- A filter that flushes prints a result for a line before input ends. (Through a
  pipe, Python and C hold output back unless they flush; the docs say so.)
- Two senders' inputs arrive whole and in order, and neither is mixed, with
  more than four waiting.
- A plain program makes a second model request in one run.
- A killed `send --stream` leaves the machine running and the record marked cut.
- Input far past 65,495 bytes and 32 records arrives unchanged, host memory
  stays flat, and the receipt verifies.
- A read error, a dropped chunk, a replay, a changed chunk, a sender without the
  right and a `call` to a plain program are each refused.
- Ctrl-C during an endless foreground input leaves a receipt that verifies.
- A machine given a disk budget is ended at it, and its receipt verifies.
- The new decoders, in the host and in the guest relay, are fuzzed.
- Launch timing checks still pass; bulk and line-rate throughput are measured.
