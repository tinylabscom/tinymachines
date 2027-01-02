# Honest run outcomes: implementation order

**Status: planned. Nothing here is built.** Three changes, each designed in the
plan it belongs to. This file holds only their order and what each waits for.

| Order | Change | Design | Waits for |
| --- | --- | --- | --- |
| 1 | `--json` collects output on disk | [stdin-streaming.md](stdin-streaming.md#following) | Nothing: it is host-only |
| 2 | Receipt says whether each volume was unmounted | [volumes.md](volumes.md#attaching) | Lands with attach (volumes step 3) |
| 3 | Every outbound request has a host-assigned ID | [mailbox-messages.md](mailbox-messages.md#requests-that-leave-the-vm) | The first general outbound request (mailbox step 7, after ask and answer) |

Each is done only when its scenarios pass on HVF and Firecracker (x86_64 and
arm64), and the assurance register names its tests and what is missing.

## 1. Output of any size with `--json`

- [ ] Collect both streams in private temporary files, not in memory, and write
  the same report from them.
- [ ] Secrets are redacted and non-UTF-8 output is refused as now, before
  anything is written to disk or printed.
- [ ] Remove the 64 MiB stop and the README sentence that states it.
- [ ] Scenarios: output past 64 MiB arrives whole; a full disk ends the run with
  a refusal and never a shortened report.

## 2. Volume unmount outcome

Done in the same change as attach, so that the receipt format changes once and
no release attaches a volume without saying whether it was saved.

- [ ] The guest reports the result of unmounting each volume before it resets.
- [ ] The receipt records `clean` or `unknown` for each volume, apart from the
  exit status. A missing report is `unknown`.
- [ ] `machine inspect` and `audit verify` show it.
- [ ] Scenarios: a clean stop says `clean`; a failed unmount and a killed VM say
  `unknown`.

## 3. Outbound request IDs

- [ ] The host assigns the ID and records it durably before sending.
- [ ] Send it as the idempotency key where the action's service accepts one.
- [ ] Never resend a request that may have been sent.
- [ ] Scenarios: a reply lost after the service acted leaves `unknown` and one
  request at the service; a guest that supplies its own ID is refused.
