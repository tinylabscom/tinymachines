# Design: run an application that a pack declares

First milestone of [Slice 6b](../plan.md#6b-packs-declared-applications-and-boot-time-choice).
Follows the [script run](pack-run.md).

## Intent

A pack's publisher names the programs it offers. A user runs one with arguments,
in one command, without writing a script:

```sh
tinymachine machine run --pack ./python.tinypack --app python -- -c 'print(1)'
```

## Goals

- A software-disk pack declares named applications in its signed manifest.
- `machine run --app` and `package seal --app` select one, with arguments and
  accepted environment variables.
- The result is an ordinary `.tinymachine`, running offline on HVF and
  Firecracker (x86_64 and arm64).
- The application gets the same stdin, stdout, stderr, exit status and mailbox
  input as any other program.

## Not in this milestone

Choosing at launch from a built file, signed boot requests, pack versions and
fetching, required packs, services, ports, volumes, a project folder with
`--app`, more than one application per machine.

## Constraints

- The guest never reads a manifest. The host verifies it and tells the guest
  what to run.
- The boot protocol does not change.
- A run without `--app` behaves as it does today, including
  `--pack … -- SCRIPT`.
- No launch gets slower.
- Credentials never go in environment values. Arguments and environment are
  readable by anyone who holds the built file; the help text says so.

## Approaches

1. **A record in place of the program (chosen, 2026-12-29).** The host writes
   the path, arguments and environment where the program's bytes go. The
   existing hash and signature cover it. Arguments are fixed at build.
2. **A separate boot message.** Arguments could change per launch, but it
   changes the boot protocol and both backends, and admits unsigned input
   before signed boot requests exist.
3. **The guest reads the manifest.** Puts a parser in PID 1. Rejected.

## Manifest

An optional list, allowed only for a software disk:

```toml
[[application]]
name = "python"                 # same identifier rule as pack names
program = "usr/bin/python3"     # relative to the disk's root, no `.` or `..`
args = []                       # optional, always passed first
takes_args = true               # default false
env = ["PYTHONHASHSEED"]        # accepted names; default none
```

A program that is a script needs an absolute `#!` path; `#!/usr/bin/env` is not
handled for applications yet (design call).

Names are unique within a pack. An accepted name may not be empty, contain `=`,
or start with `LD_`. A pack without the list encodes exactly as today, so packs
already published keep verifying. A pack with it is refused by an older
`tinymachine`.

`package seal-pack --applications FILE` takes a TOML file of these tables.

## Command

- `--app NAME` picks the one pack among those given with `--pack` that declares
  `NAME`. If two do, it refuses and asks for `PACK/NAME`.
- With `--app`, everything after `--` is the application's arguments. Arguments
  to an application that takes none are refused.
- `--env NAME=VALUE`, repeatable, needs `--app`. An undeclared or repeated name
  is refused.
- `--app` with a script, a folder or a built file is refused.
- `package seal` takes `--app` in place of the program, with the arguments
  after `--`.
- Trust on first use, `--key`, memory defaults and `--input` work as they do for
  a script.

## Record

`TMRUN01\0`, argument count and environment count (16-bit, big endian), then
that many NUL-terminated strings: `argv[0]` is
`/software/PACK/PROGRAM`, then the arguments, then `NAME=VALUE`.

One function owns the format; its size limit is the program limit (4 MiB). The
record takes the program's place, so its digest is what `package seal` reports
as `program`. `application` and receipts are unchanged.

The host checks the record against the pack's declaration when it builds, not at
launch: whoever holds the app signing key already decides what runs (design
call).

## Guest

`exec_app` in `guest-init.c` recognizes the magic. It accepts the record only if
the counts match the strings exactly and `argv[0]` starts with `/software/`,
then calls `execve` with those arguments and that environment. Anything else
exits 126, as a failed start does today. The privilege drop and the vsock filter
apply before it, unchanged. A program that merely starts with the magic gains
nothing: it could already run anything in its own machine.

## Rollout

- The init changes, so new signed bases and a new builder image are needed.
- An older base cannot start a record and exits 126. A named refusal before boot
  belongs to the later base-contract item (design call).
- The official Python pack needs a new release that declares `python`. Signing
  it, and the bases, is the owner's step.

## Evidence before the boxes are ticked

- Guest parser checks under sanitizers: truncated, extra strings, wrong counts,
  relative `argv[0]`.
- Manifest and record refusals in unit tests; old packs still verify.
- A passing and a refusing scenario for `--app`, `--env`, `package seal --app`
  and `seal-pack --applications`, on HVF, Firecracker x86_64 and arm64.
- Cold and warm launch of a sealed machine before and after, on real disks.
- Security review of the guest change before merge.
