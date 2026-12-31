# Design: run an application that a pack declares

First milestone of [Slice 6b](../plan.md#6b-packs-declared-applications-and-boot-time-choice).
Follows the [script run](pack-run.md).

## Intent

A pack's publisher names the programs it offers. A user runs one with arguments,
in one command, without writing a script:

```sh
tinymachine machine run --pack ./python.tinypack -- python -c 'print(1)'
```

## Goals

- A software-disk pack declares named applications in its signed manifest.
- `machine run` and `package seal` select one by the word after `--`, with
  arguments and accepted environment variables.
- The result is an ordinary `.tinymachine`, running offline on HVF and
  Firecracker (x86_64 and arm64).
- The application gets the same stdin, stdout, stderr, exit status and mailbox
  input as any other program.

## Not in this milestone

Choosing at launch from a built file, signed boot requests, pack versions and
fetching, required packs, services, ports, volumes, a project folder with an
application, more than one application per machine.

## Constraints

- The guest never reads a manifest. The host verifies it and tells the guest
  what to run.
- The boot protocol does not change.
- A run that names no application behaves as it does today, including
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
env = ["PYTHONHASHSEED"]        # names the user may pass; default none
set = { HOME = "/tmp" }         # values the publisher always sets
```

A program that is a script needs an absolute `#!` path; `#!/usr/bin/env` is not
handled for applications yet (design call).

Names are unique within a pack. An accepted name may not be empty, contain `=`,
or start with `LD_`. A name in `set` may start with `LD_`, because the
publisher already supplies the program, but may not also be in `env`. Values
are public, like the rest of the pack. A pack without the list encodes exactly as today, so packs
already published keep verifying. A pack with it is refused by an older
`tinymachine`.

`package seal-pack --applications FILE` takes a TOML file of these tables.

## Command

The first word after `--` chooses what runs:

```sh
tinymachine machine run --pack ./python.tinypack -- python -c 'print(1)'
tinymachine machine run --pack python -- main.py
```

- `--pack` names the packs, by file or installed name. The word after `--` is
  looked up only among them, never among everything installed.
- If one of them declares that application, it runs and the rest are its
  arguments. `PACK:NAME` is needed when two declare the same name. Arguments to
  an application that takes none are refused.
- Otherwise the word is a script, as today, and takes no arguments. If it is
  not one either, the refusal lists what each named pack declares. A script
  with the same name as a declared application is written `./NAME`.
- `--env NAME=VALUE`, repeatable, applies only to an application. An undeclared
  or repeated name is refused.
- A folder or a built file with an application is refused.
- `package seal` takes `-- NAME ARGS…` in place of `--program`.
- Trust on first use, `--key`, memory defaults and `--input` work as they do for
  a script.

## Record

The image launch record's layout under its own magic, so PID 1 has one parser:
`TMRUN01\0`, user and group ID (32-bit, zero), argument count and environment
count (16-bit), all big endian, then NUL-terminated strings: the directory (`/`),
`argv[0]` as `/software/PACK/PROGRAM`, the arguments, then `NAME=VALUE`. The IDs
and directory are unused: an application runs as any program does.

One function owns the format. It has no limit of its own: sealing refuses what
Linux would not pass to a program (a string of 128 KiB or more, or 2 MiB in all)
and the counts past 16 bits. The guest reads any record up to its 4 MiB program
limit, for image records too. The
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
  it is the owner's step. So is signing published bases, which is later release
  work: until then each owner builds and signs their own.

## Evidence before the boxes are ticked

- Guest parser checks under sanitizers: truncated, extra strings, wrong counts,
  relative `argv[0]`.
- Manifest and record refusals in unit tests; old packs still verify.
- A passing and a refusing scenario for an application run, `--env`, `package seal -- NAME`
  and `seal-pack --applications`, on HVF, Firecracker x86_64 and arm64.
- Cold and warm launch of a sealed machine before and after, on real disks.
- Security review of the guest change before merge.
