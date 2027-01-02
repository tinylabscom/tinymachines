# TinyMachines

TinyMachines is a Rust runtime for running declared workloads in isolated VMs.
The first product milestone is one command that boots an admitted VM from a
signed `.tinymachine` application archive and its pinned bootable base. The
host verifies the base independently and refuses if it is missing or does not
match the signed digest.

Submit work to the VM's declared entrypoint through an authorized mailbox.
Do not expose a general-purpose `exec` command or SSH. The host broker owns
mailbox authorization; the shared contract describes messages and outcomes.

**Verification and validation are core goals.** Each security claim names the
tests that show it holds, the tests that show it refuses, and what is still
missing, in the [assurance register](specs/plans/assurance.md).

## Quick start

From a checkout, on an Apple Silicon Mac or on Linux with KVM:

```sh
just run
```

It builds [`examples/hello`](examples/hello/app.c), signs it, boots it in a VM
and prints `hello`, then the path of a signed receipt. The first run also builds
whatever is missing: about 20 minutes and several GiB on a Mac, and two
Linux kernels on Linux. Later runs reuse that work.

Edit `app.c` and run it again, or give it a folder of your own with an `app.c`:

```sh
just run /path/to/project
printf 'name = "demo"\n' | just run examples/checker   # input for the program; hello reads none
```

You need [`just`](https://just.systems), [Rust](https://rustup.rs) and CMake, and:

- **Mac:** `brew install dtc e2fsprogs openssl@3`
- **Debian 12:** `sudo apt-get install bc bison curl flex g++ gpgv libelf-dev make xz-utils zlib1g-dev`,
  and read and write access to `/dev/kvm`

The keys it makes are development keys for this machine. A launch goes through
the same signature, pin and policy checks as any other. On a Mac you can then use
`tinymachine machine run <folder>` directly; see the
[developer guide](docs/developers.md#edit-build-and-run). Linux has no builder
yet, so there `just run` compiles `app.c` with the host's `cc`, ignores the
folder's `tinymachine.toml`, and keeps its keys in `.fixtures/run`.

The commands above build from a checkout. Released programs are on the
[releases page](https://github.com/tinylabscom/tinymachines/releases).
A `.tinymachine` file from anyone else runs only after you provision trust for it,
and is refused until then.

- [Run a signed machine](docs/quickstart.md) whose trust is already provisioned.
- [Operator guide](docs/operators.md): installed profile, pins, limits,
  receipts, rolled-back trust, and what is recorded.
- [Developer guide](docs/developers.md): signing keys, building and sealing
  your own machine, and the development-signed installation witness.

## Design

- [Design decisions](specs/adrs/decisions.md): the consolidated TinyMachines ADRs.
- [Assurance register](specs/plans/assurance.md): what is claimed, what shows it, and what is missing.
- [Rewrite plan](specs/plan.md): the ordered review checklist and required evidence.
- [Feature inventory](specs/plans/feature-inventory.md): historical context, not a list of shipped TinyMachines features.

## Local packages and state

```sh
tinymachine package list
tinymachine package list --dir . --json
tinymachine init
```

`package list` discovers immediate regular `.tinymachine` files in sorted
order, without opening or verifying them. It defaults to
`~/.config/tinymachines/packages`;
a missing managed store is empty. The JSON result has status `discovered`,
the scanned `directory` and a `packages` array of paths.

`init` creates the same private state as the first installed run:
`~/.config/tinymachines/state`, with `0700`
directories and a `0600` evidence signer at `keys/evidence.pkcs8`. It reuses
that signer and reports the path to `keys/evidence.public` for receipt
verification. It does not configure app/base trust or create a release key.
On Unix, `package seal-fixture` without `--key` creates and reuses a separate
local `keys/app.pkcs8` on demand and writes `keys/app.public` for explicit
developer enrollment. It neither changes the evidence identity nor trusts
any downloads. Keep `--key` for disposable or externally managed keys.

### Where local files live

The CLI keeps everything it manages in one directory. Set `TINYMACHINES_HOME`
to an absolute path to choose it; the default is `~/.config/tinymachines`
(`$XDG_CONFIG_HOME/tinymachines` if that is set). On Windows the home
directory is `%USERPROFILE%`, and privacy comes from the profile's access list
rather than mode bits.

| Contents                                         | Path                              |
| ------------------------------------------------ | --------------------------------- |
| Operator profile, build profile and trust files  | `installed.toml`, `owner-build.toml` |
| Discovered packages                              | `packages/`                       |
| Signing keys, evidence, built and running machines | `state/`                        |

The directory must not be a symlink or writable by group or others. Earlier
versions used `~/.local/state/tinymachines` and
`~/.local/share/tinymachines/packages` (or the matching `XDG_*` directories),
or `config/` and `data/` under `TINYMACHINES_HOME`. If files remain only
there, the command that needs them stops and names the move. It never moves
files itself or starts a second signing identity; if both places exist, the
old one is ignored. Update absolute paths in any `run.toml` after moving.

## Commands

Every command below has a passing and a refusing scenario in
[`tests/features`](tests/features), and each of its options a passing one; a
command without these, or missing from this list, fails the tests. So does a
shell command or `just` recipe anywhere in this file that no scenario runs
([`readme.feature`](tests/features/readme.feature)); those that take hours run
only with `TM_BDD_SLOW=1`, which `just release-check` sets. CI runs only the scenarios that need no VM, to keep merges
fast. `just bdd` runs them all, first updating its fixtures on Apple Silicon (on x86_64 Linux with KVM it builds Firecracker fixtures and lists what it skips), and `just release-check` runs them with every
other gate before a release.
[examples/config](examples/config/README.md) has an example of each configuration file.
`--json` works on every command.

| Command | What it does |
| --- | --- |
| `tinymachine init` | Create a starter project, or this host's evidence signer |
| `tinymachine build` | Build a project into one signed `.tinymachine` file |
| `tinymachine machine run` | Run a project folder, a signed file or a public image; `--detach` keeps a file running |
| `tinymachine machine warm` | Keep a VM ready, so that `run` starts a signed file faster |
| `tinymachine machine ps` | List background machines; `--all` adds the ended ones |
| `tinymachine machine call` | Send input to a background machine and print its reply |
| `tinymachine machine send` | Send input without waiting for it |
| `tinymachine machine logs` | Print its output so far |
| `tinymachine machine wait` | Wait for it to end |
| `tinymachine machine stop` | Stop it and wait for its receipt |
| `tinymachine machine inspect` | Explain a run or call from its signed evidence |
| `tinymachine volume create` | Make a named volume with its own key (`--size`); no machine attaches one yet |
| `tinymachine volume ls` | List volumes |
| `tinymachine volume rm` | Destroy a volume, its data and its key |
| `tinymachine doctor` | Check native backend prerequisites without launching a VM |
| `tinymachine audit operations` | Verify and list the log of keys, seals, builds and trust |
| `tinymachine audit verify` | Verify a receipt offline |
| `tinymachine base build-template` | Build a signed base from a template |
| `tinymachine base prepare-rootfs` | Add a pinned rootfs contribution to a base |
| `tinymachine base build-init` | Compile the mailbox init with the builder |
| `tinymachine base seal-builder` | Sign a builder's inputs |
| `tinymachine base seal-fixture` | Sign a kernel and initramfs as a boot base (`--software-mount` for disk packs) |
| `tinymachine config check` | Validate a workload definition |
| `tinymachine key generate` | Make a signing key: `NAME.key` and `NAME.public` |
| `tinymachine package list` | List stored machines |
| `tinymachine package search` | Search the published packs `--pack` can fetch |
| `tinymachine package seal-fixture` | Sign an application |
| `tinymachine package seal` | Seal a compiled program and packs into a machine, no builder |
| `tinymachine package seal-pack` | Sign software as a pack that `build` or `package seal` can add |
| `tinymachine package build` | Build and sign a pack for both architectures from one recipe |
| `tinymachine package install` | Verify a publisher's pack and let builds here select it |
| `tinymachine package verify` | Verify an application offline |
| `tinymachine package inspect` | Show what a package declares |
| `tinymachine trust enroll` | Trust your own signer for files you package |
| `tinymachine trust reset-clock` | Reset the latest time trust checks remember |

A new key is written to the operation log before it can be used. If that fails,
the command fails, and the next one records the key before using it. A log can name a
key twice, or a sender key that was never published, but no key in use is missing.

Building and sealing are recorded by the client library, so a program that uses
`tm-client` writes to the same log, under the same folder, as this command.

Neither `run` nor a detached machine puts a time limit on a call.

## Run an ordinary program

The program in a machine needs no code of ours. It reads stdin, writes stdout
and stderr, and exits. A project folder and a file built on this machine run as they
are; [anyone else's file](#launch-settings) needs to be told whom to trust:

```sh
printf 'name = "demo"\n' | tinymachine machine run ./checker.tinymachine
tinymachine machine run ./checker.tinymachine --input artifact
```

- The program can be a script if a pack's disk has its interpreter: start a Python
  script with `#!/usr/bin/env python3` and seal it with `package seal --program`.
- Its stdout and stderr are the command's, as they arrive, and so is its exit
  status; a signal reads as 128 plus its number. TinyMachines' own messages,
  including the receipt, go to stderr. `--json` prints one object holding both
  streams and the status instead. It keeps the output in private files beside
  the run's receipt until the program exits, so the disk is what limits it. If
  the output cannot be kept, the run fails and says it is not complete.
- `--input FILE` or piped data becomes stdin, at most 65,495 bytes. With
  neither, a mailbox machine run from a project folder gets empty input.
- Output must be text (UTF-8). Anything else is withheld and the run fails.
  Secrets the host knows are replaced with `[REDACTED]`, and control characters
  are escaped only when writing to a terminal.
- The receipt shows that the input was delivered and how the program exited,
  not that the program read it.
- A program that answers calls, or a workload that declares a typed reply, is
  for `run --detach` and `call`, not for this. Machines built before this need
  rebuilding.

## Run a public image

On an Apple Silicon Mac, or on Linux with KVM:

```sh
echo 'cat /etc/alpine-release' | tinymachine machine run alpine:3.21
echo 'print(6 * 7)' | tinymachine machine run python:3.12-slim
```

The first run sets this machine up: it downloads the guest kernel and init (and
Firecracker on Linux) from this repository's releases, checks each against a
digest built into `tinymachine`, makes a signing key of this machine and writes
`owner-build.toml`. The download is about 11 MB on a Mac, 15 MB on arm64 Linux and
32 MB on x86_64 Linux. A configuration you already have, such as one
`just builder` wrote, is left as it is. A failed download changes nothing; run the
command again. The files' licences are attached to their release.

It then downloads the image for this machine's architecture, makes it one disk, signs
that with a key of this machine, and runs the image's own command in a VM. The disk
and the built machine are kept in `state/images`, so later runs of that name use no
network and only verify and boot. The machine is built again when the image, the
build configuration or a file it names, a signing key or `tinymachine` changes. A kept machine
whose base is no longer trusted, for example because its trust expired, is refused.
`--pull` asks the registry what the name leads to now. Nothing removes old images:
delete `state/images` to free the space. An existing file or folder of that name, and
anything written as a path, such as `./alpine`, is never taken for an image.

- **The image is not verified as anyone's.** It is checked against the digest the
  registry gives, not a publisher's signature. Name a digest (`alpine@sha256:…`) to
  get exactly that image.
- The command takes no arguments and no `--env` yet, only standard input, and the
  guest has no network. What it writes is gone when it stops.
- On a Mac the guest's clock starts at 1970, as in every machine that is not warm.
- The image must fit a 512 MiB disk, and its registry must need no login.
- `--detach`, `--require-warm` and `--pack` do not take an image.

`just images` runs the scenarios in
[`images.feature`](tests/features/images.feature) against Docker Hub.

## Local cold-launch development fixture

### Build and run a self-contained machine

On Apple Silicon, use an HVF-entitled `tinymachine` and an
operator-provisioned `owner-build.toml` for the supported managed C-entrypoint
fixture. The build configuration selects the independently signed builder
inputs, exact workload base, trust snapshots, and app signing key. It is not
the run configuration.

`tinymachine --help` lists the everyday commands first, then the advanced ones.
Create a starter with `tinymachine init ./project`. It writes an editable
`tinymachine.toml` and an ordinary C program that prints `hello`, into a new directory. It does not overwrite an existing project,
install a builder, or enroll trust. To edit, build and run it in one step with
`tinymachine machine run ./project`, see the
[developer guide](docs/developers.md#edit-build-and-run). The steps below
are the same build and run with explicit pins.
Plain `tinymachine init` still initializes local execution evidence.

```sh
tinymachine build ./project --config ./owner-build.toml --output ./app.tinymachine
tinymachine init --json
tinymachine machine run ./app.tinymachine --config ./run.toml
```

`build` alone builds the current directory into `<directory name>.tinymachine`.

Omit `--config` for `build` when an operator has provisioned `owner-build.toml` in the
local config directory (`$TINYMACHINES_HOME` when overridden). With no
`app_signing_key` there, `build` signs with this machine's own key and trusts it, and
the file then runs here with no `run.toml`. Otherwise name the signer, as in
[launch settings](#launch-settings), from trust snapshots you provisioned
independently. `init` creates the local evidence directory and signer; it does not
enroll artifact trust. The fixture method below is a separate development path that
still uses a base sidecar.

A `#!` script whose interpreter is in a pack runs in one command, on Apple
Silicon and Linux:

```sh
tinymachine machine run --pack ./python.tinypack -- main.py
tinymachine machine run --pack ./python.tinypack --env GREETING=hi -- main.py one two
```

The words after the script are its arguments, and `--env` takes any name but a
loader variable (`LD_…`). A base built before scripts took arguments exits 126 on
either, so build it again.

A pack can also declare applications, which run without a script. The first word
after `--` names one and the rest are its arguments:

```sh
tinymachine machine run --pack ./python.tinypack -- python -c 'print(1)'
tinymachine package seal --pack python app.tinymachine -- python -c 'print(1)'
```

A script sharing an application's name is written `./NAME`, and `PACK:NAME`
picks between two packs. An application takes only the `--env` names its
publisher lists. Arguments and values are stored in the machine, where anyone holding it
can read them, so never pass a credential. A publisher declares applications with
`package seal-pack --applications FILE`, a TOML list of `[[application]]`
tables. The published `python` pack declares `python`.

The machine built for a command is kept in `state/dev`, so repeating the command only
verifies and boots it. One is kept: a different command, argument or script, or a
change to what an image's machine is built again for, seals anew.

Every pack is sealed with `--pack-version VERSION`. Another version of an
installed pack is refused until its `[pack_sources]` entry is removed.

It adds the pack, seals the script with it, signs the machine with this
machine's key and runs it.

An official pack can be named instead of given as a file:

```sh
tinymachine machine run --pack python -- main.py
```

Official packs are listed in `index-v1.toml` in the
[packs repository](https://github.com/tinylabscom/tinymachines-packs). The first
time, the pack for this host is downloaded from there, about 67 MB for Python,
checked against the listed size and SHA-384 and the official signature, and
installed. `machine run`, `build` and `package seal` all do this, for `--pack`
and for the packs a project names.

A pack installed this way is looked up again at most once a day, and replaced only
by a higher version. The check gives up after two seconds, and if it or the
download fails the installed pack is used. A pack you installed with
`package install` or from a file is never replaced, nor is a `.tinymachine` you
already built. A pack installed by an earlier release stays too; remove its entry to
have it follow the list. `tinymachine package search [NAME]` reads the list; `python` is
the only pack so far.

Any other pack can be named by an `https` URL wherever `--pack` takes a name, as in
`--pack https://example.com/tools-1.tinypack`. `--pack 'URL#KEY_ID'` also says which
publisher to trust.

The first time, a terminal shows the publisher's key ID and asks whether to trust
it, even when you pipe input to the program. Where nobody can answer, as in CI,
put the ID after `#`, or pass `--key` to `machine run`. One yes trusts that
publisher's packs from anywhere. An installed URL is not downloaded again, so a
new release needs a new URL. A URL pack takes no bare name, and a project cannot
name one.

A publisher not yet trusted here is shown with its
key's full SHA-384, and trusted only if you answer `y`; compare it with the ID
the publisher gives. Without a terminal, such as in CI, pass `--key` with the
publisher's public key file instead. The official packs, from `tinylabscom`,
are trusted without asking under the key built into `tinymachine`; another key
under that name, or any key under `tinymachines`, is refused. The machine still needs `owner-build.toml`, which
`just builder` or the Linux seed script writes; on Linux that file pins
Firecracker in a `[firecracker]` table, as `run.toml` does. `--pack` also takes an installed pack's name, and works for a project
folder; a `.tinymachine` already holds its packs and refuses it.

The pack development path accepts up to four ordered, operator-provisioned
`.tinypack` files. Each contains its signed manifest and bounded contribution.
Install one with its publisher's public key and that key's ID:

```sh
tinymachine package install tools.tinypack --key tools.public --key-id <SHA-384 of the key>
```

Get the ID from the publisher, not from where you downloaded the pack: it alone
decides whom you trust. The command verifies the pack, copies it and the key to
`packs/` beside `owner-build.toml`, and adds the `[pack_sources.NAME]` entry
below. That trust covers packs only. To replace or remove a pack, delete its entry
first; to stop trusting its publisher, also delete `packs/PUBLISHER-trust.toml`.

Composing packs also needs the top-level `boot_signing_key` for the new base and
`[prepared_base_trust]` in that file. `just builder` writes both, and a base named
`disk-packs`, which is used for a pack that holds a disk when no base is named.
`disk-packs` runs on the kernel for ordinary programs, with threads and `epoll`.
A third base, `image`, is for running a command with a container image's filesystem
as `/`; `package seal` uses it for an
[image launch record](tools/boot-bundle/REFERENCE.md#development-only-alpine-image-witness).

```toml
[pack_sources.tools]
archive = "tools.tinypack"
archive_pin = "<SHA-384 of the exact .tinypack file, in hex>"

[pack_sources.tools.trust]
snapshot = "tools-trust.toml"
publisher = "tools-publisher"
minimum_generation = 1

[prepared_base_trust]
snapshot = "prepared-base-trust.toml"
publisher = "boot-fixture"
minimum_generation = 1
```

Select from those names with `packs = ["tools"]` in `tinymachine.toml`,
or `tinymachine build . --pack tools --output ./app.tinymachine`.
Repeated `--pack` flags replace the project's list in the order supplied.
An unprovisioned name refuses; a project cannot enroll its own publisher.
[Make a pack](docs/developers.md#make-a-pack) says how to sign one.

The build embeds the newly signed base and original pack evidence in the
supplied order. File collisions refuse; shared directory entries must agree.
The machine that built it takes the trust for these from `owner-build.toml`. Elsewhere,
in `run.toml`, use the prepared base signer's trust for `boot_trust` and add
one independently provisioned `[[packs]]` table per pack in the same order,
with `trust`, `publisher`, and `minimum_generation`. The archive supplies
no trust snapshots.

For this development path, a signed pack can declare
`[resources].default_memory_mib` and `[resources].minimum_memory_mib`.
The last pack that supplies a default wins unless the project sets
`[resources].memory_mib` or `build --memory-mib` overrides it. All signed
minima still apply. The result is a signed request, not an allocation:
a machine without a software disk accepts an explicit request only when it
matches the fixed 128 MiB profile and the destination permits it.

The development build path also accepts one publisher-signed
`software_disk` contribution on a parent whose boot signer declares
software-mount support. It streams the exact disk into the sealed file
instead of expanding it into the initramfs. Such a machine gets 512 MiB, or the
size the project, a pack or `--memory-mib` asks for, on either backend. The size
is signed into the built machine, and the destination's `max_memory_mib` must
allow it. A machine with a software disk is signed with more than 512 MiB only
when you pass `--memory-mib` yourself, to `machine run`, `build` or `package seal`,
whatever the project or a pack asks for. On Linux a larger machine takes longer to
get its next warm VM ready; a run that finds one ready is not slowed.
The pack contributes software only: it does not select an entrypoint,
grant network access, or carry credentials. See the
[Claude Code fixture](tools/boot-bundle/REFERENCE.md#development-only-claude-code-startup-witness)
for the tested offline build-to-mailbox path.

A mailbox-ABI pack can also sign a `[mailbox]` contract with `input` and
`reply` set to `empty` or `utf8` (nonempty text). Contracts must agree across
packs; a later pack cannot override one. The host refuses invalid input
before dispatch and withholds invalid replies. This applies to local
request/reply execution, not peer routing or background submissions, and
does not alter the mailbox transport.

Omit `base` in `tinymachine.toml` to use the operator-provisioned signed
default for this development build. Set `base = "custom"` or pass
`build --base custom` to select a separately provisioned base. `--base`
overrides the project setting; `--base default` explicitly selects the
default again. The operator config supplies the exact archive, pin, and
trust for any named custom base:

```toml
[custom_bases.custom]
archive = "custom.boot"
pin = "<digest printed when the base was signed, in hex>"

[custom_bases.custom.trust]
snapshot = "custom-base-trust.toml"
publisher = "boot-fixture"
minimum_generation = 1
```

Build reports the selected parent digest as `input_base` and the final
bootable digest as `base`. They are the same when the base is reused without
changes. An unavailable, untrusted, or incompatible explicit base refuses;
it never selects the default. A launched machine does not resolve base names.

### Create `hello.tinymachine`

Use the [boot builder](tools/boot-bundle/README.md) to prepare `Image`,
`initramfs.cpio`, `boot.provenance`, and the separate `fixture-app`. In a fresh
operator-controlled staging directory containing those files, with
`tinymachine` on your `PATH`, create two disposable signing keys and seal the
base and app:

```sh
umask 077
for name in boot app; do
  tinymachine key generate "$name"
done
base_digest="$(tinymachine base seal-fixture --kernel Image \
  --initramfs initramfs.cpio --provenance boot.provenance \
  --key boot.key fixture.boot | sed 's/.*sha384://')"
tinymachine package seal-fixture --app fixture-app --base-digest "$base_digest" \
  --key app.key hello.tinymachine
app_digest="$(openssl dgst -sha384 -r hello.tinymachine | awk '{print $1}')"
printf '%s\n' "$app_digest"
```

Make the two short-lived development trust snapshots from those local signers:

```sh
now="$(date +%s)"
for name in boot app; do
  publisher=fixture
  if [ "$name" = boot ]; then publisher=boot-fixture; fi
  public_key="$(od -An -v -tx1 "$name.public" | tr -d ' \n')"
  cat > "$name-trust.toml" <<EOF
version = 1
suite = "tm-dev-mldsa87-sha384-v1"
generation = 1
valid_from = $now
valid_until = $((now + 86400))
publisher = "$publisher"
public_key = "$public_key"
revoked_keys = []
revoked_manifests = []
EOF
done
```

The app pins the digest printed for the **sealed** `fixture.boot`, not just the
kernel. That digest covers the signed manifest and its signature; the manifest
holds the digests of the kernel and initramfs, so it identifies the whole file.
It is not the SHA-384 of the file. Use `app_digest` as `expected_application` only because you built the
fixture yourself. For a download, the file and any adjacent snapshots don't
establish trust. Keep private signing keys out of archives and release artifacts.

To see what a package declares before running it, use
`tinymachine package inspect app.tinymachine`. It takes the app and pack
publishers from `installed.toml`, or without one this machine's own, and shows the application digest, base pin,
entrypoint, Call contract and memory request (`--json` for the same fields).
It does not verify the base, read run evidence or admit a launch. For another
publisher without an installed profile, pass all of `--trust`, `--publisher`, `--arch`, `--abi`
and `--minimum-generation`; that path cannot check pack publishers.

### Check native host readiness

Run `tinymachine doctor` to check the native backend, or select one explicitly:

- On Linux, `tinymachine doctor --backend firecracker --json` calls the
  Firecracker host readiness probe. The `kvm_access` check means the current
  process opened `/dev/kvm` for reading and writing. It does not verify a
  Firecracker executable or its pin, launch a VM, or attest workload confinement.
- On Apple Silicon macOS, `tinymachine doctor --backend hvf --json` checks the
  running executable's hypervisor entitlement and queries native HVF availability.

Neither check admits a workload. Success exits 0. Refusals exit 1 with a reason
code in text and JSON: `unsupported_backend`, `unsupported_host`,
`firecracker_unavailable`, `missing_entitlement`, `entitlement_unchecked`, or
`hvf_unavailable`. For a failed Firecracker probe, the message gives the cause.

From a source checkout on Apple Silicon, use `just doctor` or
`just doctor -- --json`. The recipe signs a disposable development copy under
`/tmp`; it does not change the executable in your `PATH`.

A plain Cargo build does not carry the hypervisor entitlement; `just build` adds
it. For a witness, use the
[development-signed installation](#witness-a-development-signed-installation)
steps, and invoke the signed copy directly so your shell
doesn't pick up an older binary on `PATH`. The installed-candidate test checks
`doctor` on the verified bytes without requiring run configuration or trust files.

### Inspect a recorded launch

Run `tinymachine machine inspect <attempt-id>` or add `--json` for structured
records. This reads the private installed evidence store and verifies its
signed records against the local evidence public key. For a custom run
configuration, pass `--evidence-root <directory> --trust <public-key-file>`.
Use an independently provisioned key, not a key taken from the receipt.

A closed attempt shows the verified outcome and complete lifecycle records,
including pre-boot refusals. An incomplete response does not establish
whether a VM is running or stopped. Inspection requires no hypervisor
entitlement and does not initialize or change the evidence store.

### Run the prepared fixture

On entitled Apple Silicon macOS, use one trusted local TOML file instead of
repeating trust, resource and evidence flags. Run `tinymachine init` and set
`evidence` and `evidence_key` to the resulting local paths. This example
supposes `TINYMACHINES_HOME` is unset and your home directory is `/Users/you`:

```sh
tinymachine machine run hello.tinymachine --config run.toml
```

```toml
expected_application = "<96 lowercase hex characters, provisioned by the owner>"
app_trust = "app-trust.toml"
app_publisher = "fixture"
app_minimum_generation = 1
boot_bundle = "fixture.boot"
boot_trust = "boot-trust.toml"
boot_publisher = "boot-fixture"
boot_minimum_generation = 1
max_vcpus = 1
max_memory_mib = 128
evidence = "/Users/you/.config/tinymachines/state/evidence"
evidence_key = "/Users/you/.config/tinymachines/state/keys/evidence.pkcs8"
```

Paths inside `run.toml` are relative to that file (or absolute). The
application argument is relative to the current directory. Keep `run.toml`
under operator control; never accept it from an application publisher.
Provide an existing private evidence directory and store only a path to the
independently provisioned evidence signer, never key contents in TOML.
This path is a development witness, not a qualified installed release.

On Linux with KVM, add the Firecracker executable and its SHA-384
(`sha384sum firecracker`):

```toml
[firecracker]
program = "/usr/local/bin/firecracker"
sha384 = "<96 lowercase hex characters, provisioned by the owner>"
```

Launch hashes the executable and runs a private copy of those exact bytes. A
mismatch refuses before any VM starts. The app and base must be signed for the
host's architecture (`--arch x86_64` on x86_64). The same `[firecracker]`
table works in the independently provisioned `installed.toml` for `run` or
`run --detach` without `--config`. The policy digest in the receipt covers the
pin. Without this table, launch uses the one in `owner-build.toml`; with neither, it
selects HVF and refuses on Linux.

Cold and mailbox Firecracker launches require usable KVM and namespace
permissions, and by default use our own namespace sandbox, with no program to
install. A host that restricts user namespaces needs the AppArmor profile in
`tools/apparmor`. An explicit `[firecracker]`
`sandbox = "builtin"` selects the experimental provider for qualification;
it is never selected automatically. Check it with `doctor --backend
firecracker --sandbox builtin`. For a mailbox, build the native kernel
and a **Firecracker mailbox** initramfs and sign the mailbox app and base.
A peer needs its own verified application, policy and executable pin. The peer
may not require a software disk. See [operator setup](docs/operators.md) and
the [assurance register](specs/plans/assurance.md) for qualification limits.

The [boot builder](tools/boot-bundle/README.md) produces the guest inputs.

`tm_telemetry::timed!("launch.phase", || operation())` records an opt-in phase
duration and outcome without logging arguments or error values. It does not
commit required audit evidence. The CLI delegates to `tm_client::Client`;
the runtime records typed observations with `tm-audit` independently of tracing.

A recorded refusal or terminal run publishes
`<evidence>/<attempt-id>/audit/execution.receipt`: the signed summary and
complete compressed audit log, with its signed Merkle root. It has no size limit.
Verify it without a VM, collector, or network:

```sh
tinymachine audit verify path/to/execution.receipt \
  --trust-key "$HOME/.config/tinymachines/state/keys/evidence.public"
```

Add `--show-log` to print the complete authenticated record bodies in sequence
order. Records are not printed if verification fails.

The verifier accepts an independently obtained raw ML-DSA-87 public key
(2592 bytes), not a key taken from the receipt.
Add `--prior-checkpoint path/to/prior.root` to check extension from an
independently retained signed checkpoint (for example the attempt's
`audit/initial.root` acquired earlier). Successful receipt verification
does not imply successful execution: read the reported outcome.

All operational subcommands accept the global `--json` flag. They write one
JSON result to stdout (`machine call --stream` instead writes one JSON line per
event, ending with the result), including command failures and launch refusals; the
exit status still distinguishes a failed command. Diagnostic traces stay on
stderr, and help and argument-usage errors still use normal CLI text.
`run --json` reports the terminal result without human readiness lines.
Combine `audit verify --json --show-log` for a `records` array with structured
events and hexadecimal digests. Retain the original binary receipt for
verification; neither JSON nor the text view is signed independently.

## Mailbox library

A detached machine is served by `tm_client::Client::serve_mailbox`. The library
can also connect a second signed workload as a peer and grant a domain event
route to a local collector. It can also attach to a call, cancel a queued one,
seal a crashed half-sent message as `unknown` (`reconcile_fenced`) and resume a
message that was never sent (`resume_pending`). None of these has a command.
The native tests witness them through `examples/mailbox_driver.rs`, which plain
`cargo test --test` does not build.

With a rebuilt native fixture, qualify the Slice 5 latency targets using:

```sh
TM_SLICE5_MAILBOX_PROBE_DIR="$PWD/target/slice5-mailbox-probe" just mailbox-perf
```

This requires Apple Silicon HVF and runs the native mailbox scenarios and
1,000 release-build samples each for a resident `Call`, idle durable `Cast`
acceptance, and live output. It fails if p95 exceeds 100 ms for `Call` or
`Cast`, or 20 ms for live output. The Call and Cast inputs are one byte.
Live output uses 17-byte records stamped immediately before the guest
write. The client takes the receiving timestamp in its live callback and
aligns it using the actual HVF virtual timer offset. This measurement does
not use wall-clock synchronization or count terminal receipt time as live
delivery. Run it without other builds or native test lanes competing for the
host. The throughput figures describe sequential service, not saturation.

For a separate diagnostic run with per-phase traces:

```sh
cargo build --locked --release --example mailbox_driver
TM_MAILBOX_TIMINGS=1 TM_SLICE5_MAILBOX_PROBE_DIR="$PWD/target/slice5-mailbox-probe" \
  cargo test --locked --test mailbox_cli --release -- --nocapture
```

This reports owner-to-socket and client timings separately. Owner phase
telemetry records durable commit, dispatch fencing, exchange, and receipt
sealing durations without payloads or credentials. For a resident sample,
set `TM_MAILBOX_LATENCY_SAMPLES=1000` in the same command (without timing
traces). It measures sequential 1-byte Calls and durable Cast acceptances in
separate resident executions and prints p50/p95/p99 and throughput. The
Cast latency sample waits for the previous terminal receipt between measured
submissions, so it does not count that prior dispatch time. It is not a
saturation benchmark. Set `TM_MAILBOX_LIVE_TIMING=1` for the live-output
sample separately, without enforcing the qualification limits.

## Example: an artifact checker

[`examples/checker`](examples/checker/app.c) is a source project whose one
entrypoint checks a text file on stdin and prints a JSON verdict. The guest gets
the file as its only input: no host directory, secret or network. Run it from a checkout, with the file on its input:

```sh
printf 'name = "demo"\nversion = 1 \n' | just run examples/checker
```

It prints `{"accepted":false,"line":2,"reason":"trailing whitespace"}`, because the
second line ends in a space, which is one of the things it rejects. Without that
space it prints `{"accepted":true,...}`. The first run builds whatever is missing.

Each run also prints its attempt ID, as `attempt:`, and the path of its signed
receipt. On a Mac this verifies and prints that attempt's records,
independently of the guest (`--json` for one object):

```sh
./target/release/tinymachine machine inspect ATTEMPT_ID
```

To ship it as one file, build it. This machine runs what it built with no further
setup:

```sh
./target/release/tinymachine build examples/checker --output checker.tinymachine
printf 'name = "demo"\n' | ./target/release/tinymachine machine run checker.tinymachine
```

The project asks for 128 MiB: with `--max-memory-mib 64` the run is refused with
`resource_ceiling` before boot, and inspect reports that guest work did not run.

## Launch settings

`machine run FILE`, `run --detach` and `machine warm` take each setting from the first
of these that names it:

1. a flag, such as `--max-memory-mib 512`
2. the `--config` file, or without one `installed.toml`
3. an environment variable, such as `TINYMACHINES_MAX_MEMORY_MIB=512`
4. this machine's default

| Flag | In a `--config` file | Default |
| --- | --- | --- |
| `--expected-application` | `expected_application` | any the publisher signed |
| `--expected-boot-bundle` | `expected_boot_bundle` | any the base's publisher signed |
| `--app-trust FILE,PUBLISHER,GENERATION` | `app_trust`, `app_publisher`, `app_minimum_generation` | this machine's own signer |
| `--boot-trust FILE,PUBLISHER,GENERATION` | `boot_trust`, `boot_publisher`, `boot_minimum_generation` | the base's trust in `owner-build.toml` |
| `--pack-trust FILE,PUBLISHER,GENERATION`, once per pack | `[[packs]]` | the packs' trust in `owner-build.toml` |
| `--boot-bundle` | `boot_bundle` | the base in the file |
| `--max-vcpus` | `max_vcpus` | 1 |
| `--max-memory-mib` | `max_memory_mib` | what the file asks for |
| `--evidence DIRECTORY,KEY` | `evidence`, `evidence_key` | this machine's evidence |
| `--model-credential` | `model_credential` | none |
| `--firecracker PROGRAM,SHA-384[,SANDBOX]` | `[firecracker]` | `[firecracker]` in `owner-build.toml` |

A variable is `TINYMACHINES_` and the flag's name in capitals, with the flag's value;
several packs are separated by `;`. A file may name any part of its settings, but a
signer's three values go together, and so do the two for evidence. Paths in a file are
relative to it, and others to the current directory.

By default every file this machine has signed runs, older builds included. To allow
one build only, pin it: `--expected-application` takes the `application` digest `build`
printed, without `sha384:`. A file someone else signed is refused until you name its
signer. Running a file never makes this machine trust anyone.

If your `owner-build.toml` was written before this, it names a separate
`app_signing_key`, and files signed with that are refused without `--app-trust`. Run
`just builder` again, or delete that line, and rebuild.

## Warm launches

`warm` boots a machine's base once, saves that VM before it has an app, and
keeps a copy waiting. `run` uses it when it matches:

```sh
tinymachine machine warm app.tinymachine                 # until you stop it with Ctrl-C
tinymachine machine run app.tinymachine                  # from another terminal
tinymachine machine run app.tinymachine --require-warm   # refuse to boot a VM instead
```

A warm launch checks the app, the base's signature, trust and every pin again.
It does not read the base's kernel and initramfs again, because the saved VM
already booted them; its receipt says so and names the saved VM. The output says whether a run was `warm` or `cold`.
One VM waits at a time, so a run straight after another may be cold. If the base
is no longer trusted, `warm` drops the saved VM and stops. The saved VM is never
kept after `warm` ends. See [the design](specs/plans/warm-launch.md).

On Linux this needs the namespace sandbox, the default; the built-in one cannot save a VM.
A host keeping one machine warm holds two copies of the VM's memory in the
temporary directory: 128 MiB each, or with software disks the machine's size. A warm launch
there typically takes 23 to 34 ms, against a target of 50 ms, but about 55 ms on a
Raspberry Pi 4. The [FIPS build](docs/operators.md#the-fips-build) takes longer.

To keep several machines warm on one host, use an SSD. On a hard disk their launches
wait for each other's writes: with three launching at once, about half took over
50 ms, against 1% on NVMe.

## Managed runs

`run --detach` boots a signed mailbox machine in a background process and returns
its name and run ID. Later commands find it by either; no socket paths or
passwords to pass around.

```sh
tinymachine machine run --detach app.tinymachine --name builder
tinymachine machine ps                              # --all adds stopped and failed ones
cat FILE | tinymachine machine call builder         # or --input FILE; add --stream for live output
tinymachine machine send builder --input FILE       # returns at once; `inspect` the ID it prints
tinymachine machine logs builder
tinymachine machine stop builder
tinymachine machine wait builder                    # fails unless the stop was confirmed
tinymachine machine inspect builder                 # or the attempt ID a failed call prints
```

Without `--name`, the machine gets a name such as `quiet-otter-4f1a`, which no
recorded run has had and which is never generated again. A name you pass starts with
a letter or digit, holds letters, digits, `.`, `_` and `-`, and is refused while
a running machine has it; it is free again once that machine stops. A name means
the running machine that has it, else the last one that did; while a machine is
still starting, that is the previous one. `call` and `send` send what is piped to
them, as `run` does, and wait for that input to end: add `</dev/null` to send
nothing from a script that holds its input open.

`ps` (or `ls`) lists the background machines that are running or lost, and with
`--all` (`-a`) the stopped and failed ones too. A foreground `run` belongs to
its terminal. `machine run --detach`, `ps`, `call`, `send`, `logs`, `wait` and
`stop` operate on those machines.

`inspect` takes a name, a run ID or the attempt ID a failed call prints. For a
failure it names the stage, says whether guest work may have run, and suggests a next
step only when one is safe. With `--config`, also pass `--evidence-root` and
`--trust`.

A run serves until you stop it. It has no submission count, idle timeout,
lifetime or call deadline; `stop` is how to end a hung call. The queue still
holds four outstanding invocations. One run at a time can hold a host's launch
slot.

Every message is signed. The first command that sends one creates your sender
key in `state/keys/client.pkcs8`, held by the host's security hardware when it
has any. A machine accepts that key, and those you list below. A signature
names one run on one host and one body and is accepted once. This command sets it
to expire 24 hours after signing; work already accepted still runs. `run` signs its
input the same way, with nothing to set up.

`inspect` lists the messages sent to a machine: when, who sent each (`owner` for
your key, `unverified` when the signature was not accepted), what was asked and
how it ended. `audit verify` checks the signature in a receipt and names the
sender. A receipt holds a salted SHA-384 of the message, never the message.

To let something else, such as a CI job, send under its own name, list it in
`senders.toml` in the TinyMachines folder (`~/.config/tinymachines`, or
`TINYMACHINES_HOME`), readable only by you:

```toml
[[sender]]
name = "ci"
key = "ci.key"      # beside this file; made on first use
```

`TINYMACHINES_SENDER=ci tinymachine machine call builder` then signs as `ci`, and
`inspect` says so. A sender's name is at most 64 characters. A listed sender may
`call`, `send`, `logs` and `wait`; only your own key may `stop` or cancel another's
work. `run` always signs as you. A running machine reads the list for each message,
so deleting an entry removes that sender at once; work already accepted still runs.
A machine writes the list to the operation log when it receives a message and the
list differs from the last one logged, so a removal made while no machine ran is
logged by the next one. Senders under one account can read each other's keys, so a
name records which key signed, not which program held it.

A machine started by an earlier version takes no commands: start it again, ending
its process first if it is still running. Anyone who can read your files can use your key.

`logs` prints the workload's inspected stdout and stderr. They are stored with
the run, uncapped, and nothing deletes old runs yet. A run whose owner process
died is listed as `lost`: the host does not claim its VM stopped.

## Implemented: message framing

The first slice is the binary codec, not a VM or mailbox. A frame contains a
version byte (`1`), a big-endian `u32` decoded length, and exactly one zlib stream
(RFC 1950). The carrier supplies the frame boundary and must enforce the wire
limit before buffering. The codec limits decoded payloads to 64 KiB and bounds
compressed frames independently. It rejects trailing bytes and does not define
an uncompressed fallback.

Content identity is the UOR-ADDR CBOR SHA-384 label of one deterministic byte
string containing `tinymachine/message/v1`, one NUL byte, then the exact payload
bytes. Compression does not affect the label.
The label is neither a delivery ID nor proof of authorization. No transport,
encryption, admission, audit, or runtime telemetry is implemented here.

The codec uses two direct dependencies: `miniz_oxide` for zlib and `sha2` for
SHA-384, both with default features disabled. It only addresses the one CBOR
shape above; it does not need a general UOR library or CBOR parser. Keep
telemetry at the runtime boundary rather than adding it to the codec.

## Implemented: workload definition and policy resolution

Use one `tinymachine.toml` at the project root:

```toml
entrypoint = "/bin/worker"
packages = ["jq", { git = "2.56.1" }]
build_files = ["build/custom.nix"]

[source]
nix = "."
```

At the top of the file, `include = ["config/base.toml"]` composes local
fragments before the containing file. Includes stay inside the project and
are relative to the declaring file. Exactly one `nix` or `yocto_rootfs` source
is required across the definition; a second declaration is not an override.
The [composed example](tests/fixtures/composed/tinymachine.toml) exercises the
inputs below:

- `[resources]`: requested `cpus` and `memory_mib`, not upper bounds. The
project wins over team, organization, then pack defaults. The host supplies
those defaults and all applicable ceilings separately. The resolver reports
the request, tightest ceiling, effective value, and their origins.
- `[permissions]`: exact `egress` and `deny_egress` endpoints (`host:port`) and
a sticky `block_network`. A request that survives restrictions still needs
a separate owner grant. No workload file can supply its own grant or choose
an organization or team.
- `packages`: use a name alone for the latest eligible published version,
or a one-entry table for an exact requirement. An exact version wins over
an unversioned request, identical pins deduplicate, and conflicting pins
are refused with both file origins. The loader does not fetch versions;
the producer will resolve and record exact inputs before building.
- `build_files` compose in include order, with the containing file last
and duplicates kept once at their first position. Paths are relative to the
declaring file and normalized to project-relative locations. Producers must
let native definitions take precedence over overlapping generated package
inputs without discarding unrelated packages. This slice does not open or
execute build files, generate templates, or fetch signed packs.

`config::load` preserves file origins. `policy::resolve` returns policy and
sizing decisions, not a launch admission or evidence of enforcement.

## Implemented: local host traces

`tinymachine config check [PATH]` accepts either a definition file or a
project directory containing `tinymachine.toml`. For example:

```sh
cargo run --locked -- config check tests/fixtures/composed
RUST_LOG=info cargo run --locked -- config check tests/fixtures/composed
RUST_LOG=debug cargo run --locked -- config check tests/fixtures/composed
```

Telemetry is off when neither local tracing nor remote export is requested.
`RUST_LOG=info` opts into local operation summaries on stderr;
`RUST_LOG=debug` adds phase timings, including separate file reads and TOML
parsing. Traces are colored on a terminal and plain otherwise, or when `NO_COLOR`
is set. An empty `RUST_LOG` selects `info`.
Configuration contents, filesystem paths and endpoint values
are not trace fields. User-facing validation errors are separate diagnostics.
The library also emits spans for host policy resolution but does not install a
subscriber. This command does not admit a workload or enforce policy. Command
and subcommand definitions use `clap` derive under `src/commands/`, with
default features off. CI-style linting rejects handwritten clap constructors
such as `clap::Command::new`.

Use `just coverage` with `cargo-llvm-cov` and the pinned toolchain's
`llvm-tools-preview` component for an optional HTML source report. For
CPU profiling, build the release executable with source symbols
(`CARGO_PROFILE_RELEASE_DEBUG=1 cargo build --release --locked`) and use a
native profiler such as Instruments or `perf`. Profile a repeatable workload;
one short `check` invocation may not produce enough samples. Neither coverage
nor sampled profiles are durable audit evidence.

### Optional remote tracing

Build with `otlp` and set an OTLP/HTTP base URL. A normal build needs no
collector; an OTLP-enabled build without an endpoint does not export.
Setting the endpoint does not also enable local traces.

```sh
OTEL_EXPORTER_OTLP_ENDPOINT=https://collector.example.com \
  cargo run --locked --features otlp -- config check tests/fixtures/composed
```

TinyMachines sends one bounded batch of operation summaries to `/v1/traces`
after the command finishes, over its own TLS connection (TLS 1.3), without
proxying, redirects, or retries. The collector's certificate must chain to a
public CA; the host's certificate store is not read. Plain HTTP is accepted
only for literal loopback addresses with an explicit port. Export has a
one-second limit; failure is reported without changing the command result. Local debug
phase spans are not exported. Successful HTTP delivery is not audit evidence
or a guarantee of collector retention.

Run `just test-otlp` to exercise loopback delivery,
collector failure and endpoint validation, without a deployed collector.
`just bench-otlp` compares warmed release invocations with telemetry off,
with a loopback receiver, and with an unavailable receiver. It reports
medians and ranges, not a pass/fail latency threshold.

## Source and tests

- Portable [framing](crates/tm-contract/src/frame.rs), [frame conformance tests](crates/tm-contract/tests/frame.rs), and [workload intent](crates/tm-contract/src/workload.rs).
- Host [TOML loading](src/config.rs), [policy resolution](src/policy.rs), and [workload composition tests](tests/workload.rs).
- CLI [command families](src/commands/mod.rs) and [config subcommands](src/commands/config.rs); host rules stay in the library.

## Verify

Rustup uses the toolchain pinned in `rust-toolchain.toml`. Release version,
edition, and publish settings are inherited by every crate from
`[workspace.package]` in the root `Cargo.toml`. The host package owns TOML and
local policy; `tm-contract` owns portable intent and framing.

Install `rustup`, `just`, and ordinary native build tools (a C/C++ compiler and
linker). On Linux, the [FIPS build](docs/operators.md#the-fips-build), `just check` and
coverage, which all build the FIPS module, also need cmake, Go and clang. Proof tooling currently supports Apple Silicon
macOS and x86-64/aarch64 Linux; see its [prerequisites](proofs/README.md).

```sh
just bootstrap
just check
just proofs
```

Lean 4 is an offline check of conditional properties of the production Rust
launch verifier: successful verification must retain the checked and pinned
objects. Normal builds do not run Lean or embed its proof results; at launch
time the compiled Rust performs the checks, with no Lean runtime on the host
or in the VM. The proof does not establish that a backend boots those objects.
See [what the Lean proof establishes, how it is checked, its trust boundary and
remaining gaps](proofs/README.md).

`just bootstrap` runs `cargo fetch --locked`, activating the pinned Rust
toolchain and its rustfmt/Clippy components, then prepares the pinned proof tools
in `target/proofs`. It does not install system packages or download VM/image
fixtures. Normal builds and `just check` do not depend on bootstrap or proofs.
Optional Wasm, coverage and hardware checks below remain separate.

The [Justfile](Justfile) wraps the Cargo commands for local development:

| Command                 | What it does                                                                                                                                                                        |
| ----------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `just` or `just --list` | Lists the available commands.                                                                                                                                                       |
| `just bootstrap`        | Prepares the pinned Rust toolchain, locked Cargo dependencies and proof tools; the first run downloads several GiB.                                                                  |
| `just run [FOLDER]`     | Boots a project in a VM, `examples/hello` by default, first building whatever is missing. |
| `just build`            | Builds the optimized local CLI at `target/release/tinymachine`, signed to start VMs on a Mac.                                                                                                                     |
| `just build-fips`       | On Linux, builds the CLI at the same path with the [FIPS-validated crypto module](docs/operators.md#the-fips-build). Its launches start slower.                                      |
| `just build-otlp`       | Builds the optimized CLI at the same path with optional OTLP support.                                                                                                               |
| `just clean-preview`    | Runs Cargo’s dry-run for cleanup of this checkout’s `target/`.                                                                                                                      |
| `just clean`            | Removes this checkout’s Cargo outputs from `target/` only; refuses a symlinked target.                                                                                              |
| `just check`            | Runs `fmt`, `lint`, `test`, and `doc`. No extra targets or VM hardware required.                                                                                                    |
| `just fmt`              | Checks formatting across the workspace without rewriting files.                                                                                                                     |
| `just lint`             | Runs Clippy across workspace targets and the features this host can build, treating warnings as errors. Shipped code may start processes only through `tm_vmm::command`.                                    |
| `just test`             | Runs the locked workspace tests, including framing and workload composition.                                                                                                        |
| `just test-otlp`        | Tests opt-in OTLP delivery and failure over loopback.                                                                                                           |
| `just bench-otlp`       | Times release `config check` with telemetry off, loopback delivery, and an unavailable receiver.                                                                                    |
| `just doc`              | Builds API documentation without documenting dependencies.                                                                                                                          |
| `just deps`             | Counts unique direct and indirect normal/build dependencies across all targets, excluding each root package. Reports the whole lockfile separately.                                 |
| `just contract-wasm`    | Compile-checks the portable contract for browser Wasm and WASI; it does not run the tests there.                                                                                    |
| `just proofs`           | Translates the launch verifier to Lean and checks [the launch identity proof](proofs/README.md), without installing proof tools.                                                      |
| `just bench`            | Times host operations: framing, manifest loading, and policy resolution. It launches no VMs and has no latency thresholds.                                                          |
| `just bench-launch`     | Times VM launches to readiness and first output; fails unless 95% of cold ones take under 300 ms and 95% of warm ones under 50 ms.                                                                    |
| `just coverage`         | Generates HTML coverage at `target/llvm-cov/html/index.html` from the same suite as `just coverage-check`, including OTLP. On Apple Silicon it leaves out the BitBake builder test, and says so, unless that fixture is already built.                                                                                                       |
| `just coverage-check`   | Requires 98% line and 94% region coverage of every crate in the all-features host suite on Apple Silicon, where native guests run, and 90% of both on other hosts. On Apple Silicon both coverage commands build or renew the local native fixtures when needed. |

If you do not have `just`, run the Cargo commands from the `Justfile`
directly. The extra Rust targets are needed only for `just contract-wasm`:

```sh
rustup target add wasm32-unknown-unknown wasm32-wasip1
just contract-wasm
```

For coverage, install `cargo-llvm-cov` and the pinned toolchain's
`llvm-tools-preview` component. OTLP tests use loopback,
not a deployed collector. The coverage gate is separate from `just check`.
On Apple Silicon, install the fixture tools first:

```sh
brew install dtc e2fsprogs openssl@3
just coverage-check
```

`just coverage` and `just coverage-check` run `just coverage-fixtures` themselves
when a fixture is missing or stale, or its 30-day trust has expired. The first
build of the kernels takes about 20 minutes. To save disk, `just coverage` does not build
the BitBake builder, which one test uses; `just coverage-check` requires it.
`just clean-bitbake-fixtures` deletes a built one, freeing about 2 GB until the
next `just coverage-check` or `just coverage-fixtures`.

`just coverage-fixtures` runs [`tools/seed`](tools/seed/README.md) end to end in
our own VM and keeps the results in `.fixtures/`, which `just clean` leaves alone.
Set `TM_COVERAGE_FIXTURES` to an absolute path to share one copy between
checkouts. The gate stops if a fixture is still unusable after that, or if one you
supplied through its own `TM_*` variable is, because a native test without its
fixture returns early and passes.

The gate reports function coverage and uncovered lines as well; line coverage does
not prove branch coverage or native backend conformance.

### Commit and merge checks

Run `just check` before committing. GitHub Actions runs it and, on Linux,
`just coverage-check`, whose all-features tests use the FIPS build, on pull requests,
merge queues, and updates to `main` after merging. Feature-branch pushes do not run a second copy of the
checks; open a draft PR for early feedback.

Protect `main` with an active branch ruleset that requires a pull request and
the **Workspace checks** and **Linux coverage** statuses, blocks force pushes and deletion, and has no
bypass actors. The `push` workflow trigger observes updates; it does not
allow direct pushes. Verify these rules in the destination organization after
transferring the repository. The Linux check does not exercise Apple Silicon
HVF.

Linux coverage runs the real Landlock payload fixture. Local runs select
`landlock` by default: it needs enabled Landlock, not KVM. CI selects `builtin`,
adding built-in readiness and sealed-surface checks. To run that suite locally, use
`TM_LINUX_COVERAGE=builtin just coverage-check`
as an ordinary user with read/write access to `/dev/kvm`, seccomp user notification
and permission to use `pidfd_getfd` on a child. No guest or Firecracker binary is
needed. Missing prerequisites fail the selected suite; they do not downgrade it.
Linux profiles include parent-side setup, not counters from pre-exec children
that terminate with `_exit`.

**Workspace checks** run on GitHub's runners for pull requests, and on
self-hosted Linux x86-64 runners for the merge queue and `main`, so that the queue
does not wait behind pull requests. **Linux coverage** always uses GitHub's, with
access to `/dev/kvm` and unprivileged user namespaces switched on for the job.
Each of our runners needs a C and
C++ compiler, CMake, curl and git, and a service that runs as an ordinary user:
the jobs on them refuse root. The workflows keep their own Rust, Go and crate downloads
in the runner's tool cache. If the runners are down, set the repository Actions
variable `TM_LINUX_RUNNER` to `"ubuntu-24.04"`, quotes included, to use GitHub's
instead. The warning below about unreviewed branch code applies to these machines
too: a pull request can edit the workflow that routes it.

The **ARM64 Linux** workflow runs the workspace tests. On GitHub's runners it also
runs the `landlock` fixture; Raspberry Pi OS builds its kernel without Landlock, so
a self-hosted Raspberry Pi skips that step. Pull requests and the merge queue use
GitHub's `ubuntu-24.04-arm` runners, which count towards the account's Actions
minutes, so they do not queue behind each other. Updates to `main` use a self-hosted
ARM64 machine such as a Raspberry Pi, set up the same way. To send pull requests and
the queue there too, set the repository Actions variable `TM_ARM64_RUNNER` to
`["self-hosted", "Linux", "ARM64"]`. The check is required, and GitHub cannot skip
an offline runner, so a merge then waits for that machine.

The **KVM ARM64** workflow boots guests in the namespace sandbox on a Raspberry Pi 5 labelled
`tinymachines-kvm-arm64`, for updates to `main` and for pull requests that change
the Firecracker backend or its guest. It does not cover the built-in sandbox, which
needs Landlock. The runner's user needs read/write access to `/dev/kvm`, and the
machine needs `bc bison cmake curl flex g++ gcc git gpgv libc6-dev make
python3 xz-utils zlib1g-dev`. Do not make it a required check either.

The separate **Native coverage** workflow runs `just coverage-fixtures` and
`just coverage-check` on an Apple Silicon Mac you provide, in merge queues and when
dispatched by hand. It is off until you enable it. Pull requests skip it, because
they would queue for the Mac, so a Mac-only failure first shows in the queue. The
queue has its own runner, labelled `tinymachines-hvf-queue`, which may be a second
runner on the same Mac.

**It runs unreviewed branch code on that Mac.** Anyone who can push a branch can
run commands there, because a pull request runs its own copy of the workflow
file. For the same reason the workflow's `if` condition does not protect the Mac.
Keep "Run workflows from fork pull requests" off in the repository's Actions
settings, and remove the runner before making the repository public. Review any
pull request that edits `.github/workflows/`: it can also make this check pass.
Use a dedicated machine or a separate macOS account with no personal files,
signing keys or other credentials, and never one that builds releases.

1. On that Mac, install rustup, `just`, and `brew install dtc e2fsprogs openssl@3`.
   The workflow installs `cargo-llvm-cov` and the pinned toolchain's `llvm-tools`.
2. Register it as a self-hosted runner for this repository with the extra label
   `tinymachines-hvf`, and a second one, in its own directory, with the label
   `tinymachines-hvf-queue`. Fixtures go in `tinymachines-fixtures` in the runner
   account's home, and need about 8 GB free. To move them, set
   `TM_COVERAGE_FIXTURES` in the runner's environment to an absolute path outside
   its work directory.
3. Set the repository Actions variable `TM_NATIVE_COVERAGE` to `1`.
4. Dispatch the workflow from `main` to verify the setup. The first run builds the
   fixtures, including three kernels that take about 20 minutes.
5. After it passes, add the **Apple Silicon HVF coverage** status to the `main`
   ruleset and require branches to be up to date. GitHub counts a skipped job as
   passing, so requiring it while the variable is unset checks nothing.

Until then, run `just coverage-check` on Apple Silicon, on top of the current
`main`, before merging a change to measured code. The Linux gate covers no HVF
code.

### Test scope

Cargo and the pinned toolchain are the verification baseline. `blaze` and
`forge` are optional development experiments: compare clean and one-file
edit-to-test times and verify the same results before adopting either. For
local build-cache cleanup, `cargo gc --dry-run` previews which stale Cargo
artifacts could be removed. It does not compress release artifacts, and no
standard recipe runs cleanup automatically.

The tests include independently encoded frames and a known UOR label, boundary
sizes, checksum and truncation refusals, trailing data, and a mismatch between
advertised and decoded sizes. They prove codec behavior, not release-installed
VM behavior.

Run `just bench` for repeatable, opt-in timing baselines. The harness reports
median and range across five batch averages after warm-up: frame
encode/decode/address over a compressible 1 KiB payload, load of the three-file
composed fixture with a warm filesystem cache, and policy resolution against a
preloaded definition. Host timings compare no subscriber, local operation
summaries, and local debug phases, formatting into a discarded sink. This
excludes terminal I/O and remote export. Compare like hardware and fixtures;
these timings are not cache-residency, cold-boot, or release evidence.

Run `just bench-launch` to time VM launches from command start, both until the
VM is admitted and ready and until its program's first output. It prints p50, p95,
p99 and the maximum for launches with fresh state and for repeats, and fails
unless 95% of each (p95) are ready in under 300 ms. It also shows how many were
not. First output has no target of its own: it also waits for the input to be recorded and delivered, and for the program. On macOS,
fresh state includes creating the evidence key; on Linux the key already
exists. The warm row launches from a VM that `tinymachine machine warm` keeps ready, and
fails unless 95% are ready in under 50 ms. The host rests
for 200 ms before each launch. On Linux the files are in `/var/tmp` unless `TMPDIR`
names another place; one that is in memory hides the wait for the drive. Set `TM_BENCH_SAMPLES` to change the
100 launches per row. Run it without other work competing for the host.

On Apple Silicon it uses the guest from `just coverage-fixtures`, or the one in
`TM_BENCH_GUEST_DIR`. Linux needs `/dev/kvm`, with `TM_FIRECRACKER` naming the
executable and `TM_FIRECRACKER_GUEST_DIR` a directory holding `kernel`,
`initramfs.cpio` and `fixture-app`. Results from a source build are not
release evidence.

To see the CLI's phase timings on successful cold launches, run the BDD
cold-launch scenario directly with prepared `TM_BDD_FIXTURES` (and
`TM_FIRECRACKER` on Linux):

```sh
env -u TM_BDD_TIMING TM_BDD_LAUNCH_TRACE=1 TM_BDD_REQUIRE_VM=1 \
  TM_BDD_ONLY='a built machine answers within the cold-launch target' \
  cargo test --release --locked --test bdd -- --nocapture
```

Set `TM_BDD_LAUNCH_BUDGET_MS=500` for the Pi 4 profile. The harness prints
the CLI's phase timings and full command durations side by side. This is a
diagnostic run: tracing adds overhead and the harness rejects combining it
with timing qualification.

## License

[Apache License 2.0](LICENSE).
