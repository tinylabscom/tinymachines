# Operator guide

An operator decides what a host will run: which publishers it trusts, which
exact digests it will admit, and how much a machine may ask for. This guide is
about that trust. Signing your own software is in the
[developer guide](developers.md), and running a signed machine is in the
[quick start](quickstart.md).

## Provision a one-command installation

A machine runs the files it built itself with no profile. To run someone else's, or to
allow one exact build, the installer or operator supplies
`~/.config/tinymachines/installed.toml`.
Use directories controlled by the operator, not shared writable
directories or paths distributed with the archive. Trust snapshot filenames
are relative to `installed.toml`. The profile and snapshots must not be
symlinks or writable by group/others. A profile may name only some settings; the
[README](../README.md#launch-settings) says where the rest come from. Pin the
digests from independently trusted distribution metadata:

```toml
expected_application = "<exact SHA-384 of the signed inner application>"
expected_boot_bundle = "<digest printed when the .boot was signed>"
max_vcpus = 1
max_memory_mib = 128

[app]
trust = "app-trust.toml"
publisher = "<app publisher>"
minimum_generation = 1

[base]
trust = "boot-trust.toml"
publisher = "<separate base publisher>"
minimum_generation = 1

```

Pins use 96 lowercase hex characters, without `sha384:`. Remove legacy
`embedded_base` and `[download]` fields from installed profiles; neither is
accepted. Installed setup failures happen before a runtime attempt and do
not produce an execution receipt.

Set `TINYMACHINES_HOME` to an absolute directory for isolated development
or CI. It replaces `~/.config/tinymachines` as the one directory holding the
profile, `state/` and `packages/`. This does not enroll artifact trust.

Every machine speaks the mailbox, which is how a guest gets input and returns
results. A program that takes no input runs the same way. A Firecracker guest
needs its own initramfs, not the HVF image. A machine or boot bundle sealed for
the removed cold mode is refused with `rebuild this machine: cold mode was
removed`; delete any `boot_abi` line from `owner-build.toml`.

A software disk must be ext4 with 4096-byte blocks, or `package` refuses to sign
it and `build` refuses the pack. Make one with `mke2fs -t ext4 -b 4096`; small
filesystems often default to 1024.

A machine with a software disk boots with 512 MiB. `build` and `package seal`
refuse any other `memory_mib`; leave it unset or set it to 512, within your
`max_memory_mib`.

Under Firecracker the guest kernel, not the host, checks a software disk: the
machine file is attached as one read-only drive, the kernel builds dm-verity
devices from the signed roots, and the receipt says `guest_checks_disks`. The
guest's root user can read the whole machine file, and the guest kernel's
hashing is not a FIPS-validated module. This needs a boot base built by the
current `build-kernel.sh`. It has been run on x86_64, and on arm64 (Raspberry
Pi 4) without the built-in sandbox, because that kernel has no Landlock.

For a sealed mailbox machine, `run` gives the program an input file or piped
data as its stdin:

```sh
tinymachine machine run ./filter.tinymachine --input ./input.bin
tinymachine machine run ./filter.tinymachine --input ./input.bin --json
```

A machine can make a model turn when the owner grants one (today, one per
invocation). Name the end-user's key file with `--model-credential`, in the run
configuration, in `installed.toml`, or in `owner-build.toml` for `run <folder>`, with
`model_credential` (a path under the owner directory; the file must be a
regular file with mode 0600 holding one token).
A run with `--pack` takes the flag, or `TINYMACHINES_MODEL_CREDENTIAL`, too; for a
folder, a key in `owner-build.toml` is used before the variable's. Every
program it starts may use the key, so name it only with packs you trust with it. A
`model_credential` in a run configuration or `installed.toml` is not applied to it.
The host reads it, connects to `api.anthropic.com` over certificate-verified
TLS 1.3 (hybrid post-quantum key exchange where the platform provides it), and
streams the answer back through the mailbox. The guest has no network device,
no socket to the internet and only a placeholder key, so the credential never
enters it. The receipt records the fenced request and its completion or failure,
never the prompt, reply or key.

Each invocation of `run` or of a detached machine may use the key. A peer
workload, which only the library can connect, is refused if its configuration
names one.

The installed profile supplies trust; no socket or token arguments are
needed. The first command passes through the program's inspected stdout, stderr
and exit status; the second prints them as one JSON object. A reader that goes
away ends the run, and the host still waits for confirmed teardown.


## The FIPS build

The normal build uses the AWS-LC library and takes its randomness from the operating
system. **It makes no FIPS claim.** Where you need the FIPS 140-3 validated AWS-LC
module, build this instead, on Linux with cmake, Go and clang installed:

```sh
just build-fips
```

Both builds use the same algorithms for signatures and hashes, so each accepts what
the other signed. The FIPS build offers only approved ciphers and key exchanges to the
model API. It does not build on macOS or Windows, where the module cannot be part of a
single file.

Every FIPS process tests the module and gathers its own entropy as it starts, so every
command, and so every launch, is slower:
[measured times](../specs/plans/warm-launch.md#the-fips-module-on-linux). The module
validates cryptography, not TinyMachines: see the
[release requirements](../specs/plan.md#release-requirements-fips-and-post-quantum-encryption).

## What is recorded

Launches and mailbox calls keep their own signed receipts. Everything else that
signs or grants goes into one signed, chained log in the evidence directory:
new signing keys, sealed applications and boot bundles, built machines and
bases, and newly accepted trust generations. A seal or build is recorded before
its file is published, so a damaged log stops publication.

```sh
tinymachine audit operations          # verify and list; --json for the same
```

It prints the digest of the newest entry. Save that elsewhere: a log cut short
still verifies, and only the digest shows it. Anyone who can use the evidence
key can forge entries (see [Signing keys](developers.md#signing-keys)). These records are made by the CLI. A program embedding `tm-client` calls `record_operation`
itself.

Set `RUST_LOG=info` to trace each command. Traces carry command names and
digests, never arguments, secrets or payloads.

Each message to a machine is signed by its sender, and its receipt keeps the
signed header and signature, not the message. `tinymachine machine inspect MACHINE` lists
who sent what; `tinymachine audit verify` checks a receipt's signature. The
sender key is `state/keys/client.pkcs8`; its creation is in the operation log of
the run that first needed it, so with `--config` it is in that configuration's
evidence directory.
Other senders are listed in `senders.toml` in the TinyMachines folder (see the
[README](../README.md)). The log records the creation of each of their keys, and
each different list a running machine reads.

## Rolled-back trust is refused

Admission remembers, for each publisher, the highest snapshot `generation` it
has read and what that generation revoked, in `accepted-trust.toml` in the
evidence directory. It refuses an older snapshot, or one at the same
generation that drops a revocation, with `trust_rolled_back`.

It also remembers the key each trust file named. A file that names another key
without a higher `generation` is refused with `trust_key_changed`. This is
judged per file: two separate files may share a publisher name and hold
different keys, and each key is written to the signed operation log. So the
check does not stop someone who can point the configuration at a different
file. Raise `generation` whenever you change revocations or a key. The one
exception is `tinymachine trust enroll`, also done by the first run of a project
folder, which lets this machine's own `keys/app.trust` name
a new key at the generation already held, and logs that key. To go back
on purpose, delete `accepted-trust.toml`. Each evidence directory keeps its own
record. This protects against an old file being put back; it is not a signed
revocation feed.

The same record keeps the latest time admission has seen, so turning the clock
back does not revive expired trust. Trust that is expired only by that later
time is refused with `clock_behind`. If the clock was once set far ahead, fix
it and run `tinymachine trust reset-clock` (with `--evidence-root` and
`--evidence-key` for an evidence directory other than the installed one). It
keeps every generation and revocation and is written to the signed operation
log. Offline `verify` commands keep no record and use the host clock.

## The guest runs in a confined process

On Apple Silicon every guest, including the builders `tinymachine build` boots,
runs in a separate worker process that gives up access to files, the network and
new programs before it reads any input. It inherits only its pipes and at most
one unnamed disk.

**The Mac build has no protection against speculative store bypass**
(CVE-2018-3639), and does not check for it. The refusal of unprotected hosts
below applies to Linux only. An M4 Max offers no switch that turns the behavior
off, and we found none that macOS applies for you on other Apple chips. Code in a
guest is still held by the hardware VM boundary and the confined worker, but we
have not tested an attack. Where that is not enough, run untrusted code on a
Linux host that `doctor` accepts.

On Linux, both cold and mailbox launches require KVM and an operator-pinned
static Firecracker executable. The default `[firecracker]` policy,
`sandbox = "namespaces"`, is our own namespace sandbox, which needs no program on
the host but `tinymachine` itself. An unavailable provider refuses before
admission.

A host that restricts user namespaces, such as Ubuntu 24.04 or later, needs
`tools/apparmor/tinymachine`, installed as its comments say, once, with root.

**That profile lets any local user create user namespaces**, by injecting code
into `tinymachine` with `LD_PRELOAD` or a debugger. It does not give root on the
host or weaken the sandbox around a VM. On Ubuntu as installed this changes
little: any user can already do the same through Ubuntu's own profiles with
`aa-exec`. If you have set `kernel.apparmor_restrict_unprivileged_unconfined=1`,
that way is closed and this profile would open another. Installing it is then a
choice between that and running no VM in this sandbox.

A library caller's program must call `run_sandbox_setup` when its first argument
is `SANDBOX_SETUP_ARG`, before it starts any thread.

For qualification only, `sandbox = "builtin"` selects a separate direct-child
launcher. It needs Landlock, a seccomp notification listener, pidfds, procfs
and exclusive child-reaping ownership. A successful readiness probe does
not qualify this mode for production or establish equivalence to namespaces.
There is no unconfined fallback or provider switch after a failed check.

Some Linux hosts are refused, in either sandbox unless noted:

- **Any arm64 host** whose kernel cannot rule out or force the mitigation for
  speculative store bypass. A Raspberry Pi 4 on older boot firmware is one; newer
  firmware forces the mitigation and the board is accepted.
  A Lima machine on an M4 Mac, using Apple's virtualization, is another, and
  nothing set inside it changes that. No TinyMachines setting turns this check
  off.
- **Kernels newer than we have reviewed.** The built-in sandbox accepts Landlock
  ABI 2 to 12. Both sandboxes refuse a VM process with a thread name they do not
  know, which a kernel update can add. After a kernel update, run `doctor` for
  your sandbox and then launch one machine: `doctor` starts no VM, so it cannot
  see the threads.

`tinymachine` keeps its own memory, keys included, out of crash dumps. On Linux
you therefore cannot attach a debugger to it as an ordinary user, and most of its
`/proc` entry belongs to root. A crash still reports its error on standard error.

The VMM can open `/dev/kvm`, its own staged files and private socket directory,
but not the operator's home, signing keys or host network. Firecracker's
default seccomp filter stays enabled; this is not Firecracker's root jailer.
See the [VMM notes](../crates/tm-vmm/README.md) for the startup and teardown
boundary. The namespace launcher uses a per-launch subreaper, including for
its readiness probe. Killing the owner during setup can still leave private
staging files, and is not evidence of a clean stop. Don't remove another
owner's state.
Windows and Intel macOS still have no VM backend.
