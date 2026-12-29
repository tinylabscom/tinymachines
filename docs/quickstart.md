# Quick start: run the signed hello

This is the shortest path from a signed `hello.tinymachine` to real output
from a VM. It needs no account, no keys and no network.

You need:

- an Apple Silicon Mac running a supported macOS, with the entitled
  `tinymachine` installed;
- an installation whose operator has provisioned trust for this exact
  `hello.tinymachine`. The [operator guide](operators.md) says how, and it is
  separate on purpose: a download and the files beside it never establish
  their own trust.

Run it:

```sh
echo hi | tinymachine machine run ./hello.tinymachine
```

You get the program's output, then the receipt on stderr:

```
hello
VM stopped; execution receipt: <path to the signed receipt>
```

What happened, in order: the host verified the application and its exact base
against the installed pins, admitted the launch under your resource limits,
started a VM with no network and no shared files, gave the program the input as
its stdin, took its output and exit status, and destroyed the VM. The receipt is
signed, and it records each of those steps without the input or the output.

Check the receipt without trusting the guest or this run:

```sh
tinymachine machine inspect <attempt-id>
```

The attempt ID is the receipt's directory name. Inspection reads your local
evidence store and verifies its signed records against your own evidence key.

Add `--json` to `run` for the output, exit status and attempt ID as one JSON object.

If it refuses, the message names the first thing that did not match: a missing
pin, a trust snapshot that is expired or older than one already accepted, or a
limit the machine asks to exceed. Nothing runs when a check fails.

Next:

- [Operators](operators.md): provision trust and limits, read receipts.
- [Developers](developers.md): sign your own machine, build the
  [`examples/hello`](../examples/hello/app.c) source, and change what it prints.
