# Set up on the first image run

Status: the code is written and does nothing until guest files are published and
pinned. No machine has been set up with it. Plan: [tasks](image-setup-tasks.md).

## Why

On a machine that was never set up, `tinymachine machine run python:3.12-slim`
stops because there is no `owner-build.toml`. Making one takes a checkout,
developer tools and `just builder`, which also builds a Nix builder that running
an image never uses.

## Goals

- One command on a fresh machine: the image run sets up what it needs, then runs.
- Fail closed: nothing unverified is used, and a failed setup leaves no config.
- A kernel or init fix reaches machines that this setup configured. A machine
  configured by hand or by `just builder` stays the owner's to update; a run there
  says when its bases come from older sources than the program's pins.
- Apple Silicon (HVF), and Linux on x86_64 and arm64 (Firecracker).

Not goals: the Nix builder (`build` of a Nix project still needs `just builder`), a new
command or option, offline setup (`just builder` still works), and new signing
keys.

Planned together with this, in its own design: a signed, downloadable release of
`tinymachine`. Today everyone who has the program built it from a checkout and can
already run `just builder`, so without that release setup saves tools and time but
brings in no new user.

## Approaches

1. **Download the guest files and check them against digests built into
   `tinymachine`; sign the bases on this machine.** No release key is needed. A
   new kernel needs a new `tinymachine`. **Chosen.**
2. Download bases signed by a `tinylabscom` base key. Kernels could change
   without a release, but that key does not exist yet
   ([release keys](release-keys.md)) and would have to be guarded.
3. Put the guest files inside the program. No download, but the program grows by
   about 10 MB and every build of it needs the kernels first.

## What is published

For each of arm64 and x86_64: the workload kernel, the image kernel and the
initramfs with PID 1, each with its provenance. About 10 MB for one machine.

- A GitHub Actions workflow builds them from the sources and pins in this
  repository, attaches a build attestation and publishes a release. Nothing
  built on a laptop is published.
- The same release carries the kernel source, as
  `.github/workflows/kernel-source.yml` does for the demo kernel (GPL-2.0).
- `tools/pins.txt` has one line per file, `guest/<name>-<arch>`, giving the
  release tag, digest and length. The program embeds only these lines and the
  Firecracker ones, and a reviewed pull request is the only way to change them.
  Other tools' pins do not affect setup.
- CI fails when a pinned file's provenance no longer matches the tree: the init
  sources, the kernel pin and the build scripts. So a program cannot ship with an
  init older than its host side.
- Linux also needs Firecracker. The release carries the program from the archive
  already pinned in `tools/pins.txt`, so setup unpacks nothing.

- Releases are immutable and never deleted. A program pinned to a deleted
  release could not set up.

## Before the first release is published

- The first pass of the [security review](security-review-brief.md) is done and
  its serious findings are fixed, as [release keys](release-keys.md) asks before
  anything is public.
- PID 1 and the publisher names are no longer development ones.
  `build-initramfs.sh` builds a "development PID 1" and trust names `boot-fixture`. Setup would put them on every user's machine, so what is left to
  make them fit for that is listed and done, or accepted in writing by the owner.
  The publisher names are part of trust files that exist now, so renaming them
  needs a way across for machines already set up.
  **Publisher names accepted by the owner, 2027-01-01:** `fixture` and
  `boot-fixture` stay for the first release. They label trust in a user's own
  files, over that user's own key. The "development PID 1" wording is not
  covered by this.

## When setup runs

On `machine run` of a public image, or of command words with `--pack`, when no
`--config` is given and `owner-build.toml` under the home folder either:

- does not exist, or
- was written by this setup for pins other than the ones this program carries.

A file written by hand or by `just builder` is never changed, and a run warns
when `just builder` or an earlier setup made it from older guest files. A file
written wholly by hand cannot be judged. Nothing else
triggers setup. A file that setup wrote and someone then edited counts as written
by hand. A project folder does not: building one needs the `[builder]`
table, which setup does not write.

The first line of a file setup wrote says so and names the digest of the pins it
was made from. `just builder` may replace such a file; today it refuses any file
it did not write, so `builder-install.sh` has to learn this second marker.

## What setup does

1. Checks that this program can start a VM here, as `doctor` does, before
   downloading anything, and otherwise says what is missing.
2. Takes a setup lock, and the lock on `owner-build.toml` that `package install`
   takes if the file exists, then reads it again. `package install` learns to
   reopen the file if it was replaced while it waited.
3. Prints what it is about to download and from where.
4. Downloads each file over HTTPS into memory, reading no more than its pinned
   length, and checks its digest before anything reads it.
5. Makes `builder/boot.der` and `builder/boot-trust.toml` (publisher
   `boot-fixture`) if missing, where `just builder` keeps them, so either can
   follow the other. An existing key is kept: a new key at an accepted trust
   generation is refused. Applications are signed with the machine's own key, so
   setup makes no other.
6. Signs three bases, the ones `just builder` makes apart from the builder: the
   default base, `disk-packs` and `image`. They go in a new folder named by the
   digest of the pins, so no file the current config names is overwritten.
7. Writes `owner-build.toml` last, naming that folder, keeping any
   `[pack_sources.*]` sections that `package install` added. On Linux it includes
   the `[firecracker]` table.

A run in progress and an interrupted setup both keep the old config and the old
files it names.

8. Records the setup in the audit log: the files and digests it used, the config
   it wrote and any key it made. A setup that cannot be recorded fails, and a
   failed download or digest is recorded too.
9. Keeps the folder it replaced, for runs in progress, and removes older ones.

Everything is under the home folder (`TINYMACHINES_HOME`). No program on the host
is run: downloading, unpacking and signing are done in-process.

If a download fails or a digest differs, the run stops with that reason and an
existing config stays as it was. Setup never falls back to old pins silently.

## Security

- The trust anchor for the guest files is the program itself. Setup adds no
  trust beyond running it.
- The signing keys are private files in the home folder, so anything running as
  the user can use them. This is also true of `just builder` today.
- An older `tinymachine` puts its older kernels back. That is no weaker than
  running the older program, which is already possible.
- There is no signed release of `tinymachine` yet, so users trust the source they
  built. The release job is what closes this.
- Publishing a release is the owner's step, like every other publication.

## Speed and experience

The first image run adds one download of about 10 MB (more on Linux, for
Firecracker) and some signing. This has not been measured; the implementation
records it. Later runs only compare the marker's digest, and kept image machines
are rebuilt by themselves after a setup changes their base.

`--output json` stays machine-readable: progress goes to standard error.

## Proof

- Unit tests: wrong digest, over-long download, interrupted setup, a config
  written by hand or by `just builder` left untouched, pack sections kept (also
  with `package install` running at the same time), keys kept across a change of
  pins, a project folder not triggering setup, the audit entries, and an old pins
  folder removed only once nothing uses it.
- A passing and a refusing scenario for the first run, listed in the README.
- A run from an empty home folder on HVF and on Firecracker x86_64 and arm64,
  with its first and second run times.

## Settled

The initramfs built by `build-initramfs.sh` boots under HVF: the Mac coverage
fixtures are built with it (`tools/seed/jobs/boot.sh`).

## To settle in the implementation plan

- How much of the signing in `tm-runtime`'s development bases the program can use
  as it is, without the marks that call those bases development fixtures.
