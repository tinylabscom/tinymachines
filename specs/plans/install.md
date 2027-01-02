# Installing `tinymachine`

Status: proposed. There is no released program and no installer.

## Why

Installing today means a checkout, `just`, Rust, CMake, system packages and, on a
Mac, about 20 minutes of first build. [Set up on the first image
run](image-setup.md) saves nothing for a new user until the program itself can be
downloaded.

## Goals

```sh
curl -fsSL https://tinymachines.sh/install.sh | sh
tinymachine machine run python:3.12-slim
```

- One command installs and one runs a program. No account, toolchain, package or
  service.
- Apple Silicon, Linux x86_64 and Linux arm64.
- Fail closed: a file that is not the released one is never installed.

Not goals: Homebrew and distribution packages (later channels for the same
files), `cargo install`, Intel Macs, Windows, installing offline, a self-update
command, and setting up the Nix builder that `build` of a Nix project needs.

`https://tinymachines.sh/install.sh` only redirects, over HTTPS, to
`install.sh` on the latest GitHub release. The domain holds no file of its own,
so publishing a release is all that changes what it serves.

## What a release holds

| File | What it is |
| --- | --- |
| `tinymachine-aarch64-macos` | Signed with Developer ID, hardened runtime and the hypervisor entitlement, and notarized |
| `tinymachine-x86_64-linux` | Built by the release workflow |
| `tinymachine-aarch64-linux` | Built by the release workflow |
| `tinymachine-x86_64-linux-fips`, `tinymachine-aarch64-linux-fips` | The same with the [FIPS-validated module](../../docs/operators.md#the-fips-build) |
| `install.sh` | The installer, carrying the version and the SHA-256 digest of each program |
| `SHA256SUMS` | The same digests, for installing by hand |
| `LICENSES` | The licences of the program and what is linked into it |

Each file is the program itself, so nothing is unpacked. The tag is `v<version>`
from `Cargo.toml`, it is the only kind of release marked latest, and releases are
immutable.

## Making a release

1. The owner runs a release workflow on `main`. It builds the programs,
   attests them and leaves a draft release, as the guest files workflow does.
2. On their own Mac, the owner runs one script. It takes the Mac program from the
   draft, checks its attestation, signs and notarizes it, writes `install.sh`
   and `SHA256SUMS` from the final files, and uploads them to the draft.
3. The owner publishes the draft.

The Developer ID key stays with the owner, as [release keys](release-keys.md)
requires. CI never holds it. The Mac file therefore differs from the one CI
attested; Apple's signature is what vouches for the released one.

## What the installer does

1. Picks the file from `uname`, and refuses any other system by name.
2. Downloads it over HTTPS from the release the script came from into a new
   temporary directory, and checks its digest.
3. Installs it as `/usr/local/bin/tinymachine`, using `sudo` only if that
   directory is not writable, and saying so first. One path on every system, no
   `PATH` edits, and the path the AppArmor profile names.
4. Runs `tinymachine doctor` and shows its result.
5. Prints the command to run next.

It installs no package, starts no service and writes nothing else. It needs
`curl` and `sha256sum` or `shasum`. The whole script is one function called on
its last line, so a cut-off download runs nothing.

### The FIPS build

```sh
curl -fsSL https://tinymachines.sh/install.sh | sh -s -- --fips
```

`--fips` installs the FIPS program at the same path, and its `--version` ends in
`(fips)`. Without `--fips` the installer refuses to replace such a program, so an
upgrade cannot leave FIPS by accident; leaving it means uninstalling first. On a
Mac `--fips` is refused. It selects the validated crypto module and claims no
more than that: see the
[release requirements](../plan.md#release-requirements-fips-and-post-quantum-encryption).

### Linux hosts that restrict user namespaces

On Ubuntu 24.04 and later, `doctor` fails until
[`tools/apparmor/tinymachine`](../../tools/apparmor/tinymachine) is installed.
The installer carries that profile, says that it lets any local user create user
namespaces through this program, and asks before installing it. With no terminal
to ask on, or on "no", it prints the two commands and changes nothing. It does
not offer the profile where
`kernel.apparmor_restrict_unprivileged_unconfined` is 1.

### Anything else `doctor` refuses

The program stays installed and the script exits non-zero with the `doctor`
advice. Each refusal has to name its next step; a missing or unreadable
`/dev/kvm` is the usual one.

## After installing

- **First run:** an image run downloads the pinned guest files and signs the
  bases ([image setup](image-setup.md)). There is no separate setup command.
- **Upgrade:** run the install command again. The next run refreshes a
  configuration that setup wrote.
- **Uninstall:** remove `/usr/local/bin/tinymachine`, and
  `/etc/apparmor.d/tinymachine` if installed. `~/.config/tinymachines` holds keys
  and receipts, so removing it is a separate, deliberate step.

## Security

- The first install trusts the domain, GitHub and this repository: whoever can
  change the redirect or replace the script chooses what runs. Immutable releases
  protect a published script, not the redirect, so the domain's registrar and DNS
  accounts need two-factor sign-in. `gh attestation verify` checks a Linux file against the workflow,
  and `codesign --verify` checks the Mac file against our Developer ID.
- The guest files are trusted because the program carries their digests.
- `curl` does not set the quarantine attribute, so Gatekeeper's first-launch
  check does not run on this path. A browser download is not supported: a
  quarantined, notarized copy hung on a headless Mac
  ([plan](../plan.md), "First launch").

## Proof

- The release workflow runs the installer against the draft files on clean Linux
  runners of both architectures, then `tinymachine --version`, which the program
  does not have yet.
- A changed file, a cut-off script and an unsupported system are each refused,
  with nothing installed.
- Before the first release, on a clean Apple Silicon Mac, a clean x86_64 host
  and a clean arm64 host, including one Ubuntu 24.04: install, run
  `python:3.12-slim` twice, upgrade, and record the times.

## Settled in the plan

[Tasks](install-tasks.md).

- Linux programs are dynamically linked and built on Ubuntu 22.04, so glibc 2.35
  is the oldest supported.
- The default programs are built without `fips`, which makes each launch start
  slower. Linux also gets a FIPS program, installed only on request.
- The domain's DNS is at Porkbun; its URL forwarding is tried first. The domain
  served a parking page and no HTTPS on 2027-01-01.
- The README's Quick start and "no official release yet" change with the first
  release.
