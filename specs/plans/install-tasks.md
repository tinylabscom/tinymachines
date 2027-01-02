# Installer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `curl -fsSL https://tinymachines.sh/install.sh | sh` installs a released `tinymachine`.

**Architecture:** One POSIX shell template, stamped with a version and each program's digest, is a release asset. A workflow builds the programs into a draft release; the owner signs the Mac one locally and publishes. The domain only redirects.

**Tech Stack:** POSIX `sh`, GitHub Actions, Rust integration tests, `codesign` and `notarytool`.

**Spec:** [install.md](install.md)

## Global Constraints

- Targets: `aarch64-macos`, `x86_64-linux`, `aarch64-linux`. Files are named `tinymachine-<target>`, and on Linux also `tinymachine-<target>-fips`.
- Install path: `/usr/local/bin/tinymachine` on every system.
- The installer needs only `curl`, `sha256sum` or `shasum`, and the base system tools; it installs no package and starts no service.
- The installer body is one function, called on the last line.
- A digest that does not match installs nothing.
- The Developer ID key never reaches CI.
- Linux programs are built on Ubuntu 22.04 (glibc 2.35). Only the `-fips` files have the `fips` feature.
- No new runtime dependency. Actions are pinned by commit, as in `.github/workflows/guest-files.yml`.

## Review Focus

- A download that fails part way, or an HTTP error page: nothing is installed and any existing program is left as it was (Task 2).
- `sudo` is needed but refused, or there is no `sudo`: a plain error, nothing half-installed (Task 2).
- Piped from `curl`, so stdin is the script: the question reads `/dev/tty`, never stdin (Task 3).
- `/usr/local/bin` does not exist, as on a fresh Mac: it is created (Task 2).
- An older program is running during an upgrade: the file is renamed into place, not overwritten (Task 2).

---

### Task 1: `tinymachine --version`

**Files:** Modify `src/commands/mod.rs` (the `#[command(...)]` on `Cli`). Test `tests/doctor_cli.rs`.

**Produces:** `tinymachine --version` prints `tinymachine <CARGO_PKG_VERSION>`, followed by ` (fips)` in a build with that feature, and exits 0.

- [ ] Add test `version_is_the_package_version`: run the binary with `--version`; assert success and stdout equal to `tinymachine <version>\n`, with ` (fips)` before the newline when `cfg!(feature = "fips")`.
- [ ] `cargo test --locked --test doctor_cli version_is` fails with an unexpected-argument error.
- [ ] Add `version` to the `#[command(...)]` attribute. The test passes, and so does `cargo test --locked --test bdd` (the README command check).
- [ ] Commit `Add tinymachine --version`.

### Task 2: The installer

**Files:** Create `tools/install/install.sh`, `tools/install/stamp.sh`, `tests/install_script.rs`.

**Produces:**
- `stamp.sh VERSION DIR` writes the installer to stdout, replacing `@VERSION@`, `@SHA_AARCH64_MACOS@`, `@SHA_X86_64_LINUX@`, `@SHA_AARCH64_LINUX@`, `@SHA_X86_64_LINUX_FIPS@`, `@SHA_AARCH64_LINUX_FIPS@` with the SHA-256 of the five files in `DIR`. It refuses a missing file.
- `install.sh` downloads `https://github.com/tinylabscom/tinymachines/releases/download/v@VERSION@/tinymachine-<target>`, and sets `bin_dir=/usr/local/bin` on a line of its own.

The test stamps the template over five fake programs (shell scripts that log their arguments), rewrites the `bin_dir=` line to a temporary directory, and puts fake `uname`, `curl` and `sudo` first in `PATH`. The script has no test switch.

- [ ] Write these tests:
  - `installs_the_file_for_each_system`: for `Darwin arm64`, `Linux x86_64`, `Linux aarch64`, the installed bytes equal that target's fake, mode `755`, the fake was run with `doctor`, and the output ends with `tinymachine machine run python:3.12-slim`.
  - `refuses_another_system`: `Darwin x86_64` exits non-zero, names the system, `curl` was not called.
  - `refuses_a_changed_file` and `refuses_a_failed_download` (`curl` writes half and exits 22): non-zero, and a previously installed file is unchanged.
  - `a_cut_off_script_does_nothing`: the script without its last line installs nothing.
  - `creates_the_directory`, and `says_so_before_sudo` for an unwritable directory; a `sudo` that fails leaves nothing behind.
  - `a_doctor_refusal_keeps_the_program`: the fake's `doctor` exits 1; the script exits 1 and the file stays.
  - `stamp_refuses_a_missing_file`.
  - `fips_installs_the_fips_file` on both Linux systems; `fips_is_refused_on_macos` and `an_unknown_argument_is_refused` before any `curl`; `a_fips_install_is_not_replaced_without_fips` (the installed fake prints `(fips)`: non-zero, unchanged, `curl` not called).
- [ ] `cargo test --locked --test install_script` fails because the scripts are missing.
- [ ] Write both scripts. Use `curl -fsSL --proto '=https' --tlsv1.2`, download into `mktemp -d` removed by a `trap`, copy to `$bin_dir/.tinymachine.new` and `mv` it into place.
- [ ] The tests pass on the Mac and in Linux CI, and `shellcheck tools/install/*.sh` is clean.
- [ ] Commit `Add the installer`.

### Task 3: The AppArmor profile

**Files:** Modify `tools/install/install.sh`, `tools/install/stamp.sh`, `tests/install_script.rs`.

**Consumes:** `tools/apparmor/tinymachine`, which `stamp.sh` inlines at `@APPARMOR_PROFILE@`, so the profile keeps one source.

**Produces:** on Linux, when `doctor` fails and `/proc/sys/kernel/apparmor_restrict_unprivileged_userns` is `1`, the installer offers the profile, then runs `doctor` again. The test rewrites the `/proc` and `/etc/apparmor.d` paths and gives the answer through a file in place of `/dev/tty`.

- [ ] Write these tests: `offers_the_profile_and_installs_it_on_yes` (profile bytes equal the repository file, `apparmor_parser -r` called, output says any local user can create user namespaces through this program); `no_answer_changes_nothing` (answer `n`, and no terminal: prints the `install` and `apparmor_parser` commands); `no_offer_when_unconfined_is_restricted` (`.../apparmor_restrict_unprivileged_unconfined` is `1`); `no_offer_on_macos`.
- [ ] They fail; implement; they pass.
- [ ] Commit `Offer the AppArmor profile during install`.

### Task 4: The release workflow

**Files:** Create `.github/workflows/release.yml`, `tools/install/about.toml`, `tools/install/about.hbs`.

**Consumes:** `stamp.sh VERSION DIR`.

**Produces:** a draft release `v<version>` holding the five programs (the Mac one unsigned), `LICENSES`, each program attested.

- [ ] `workflow_dispatch` only, `if: github.ref == 'refs/heads/main'`. Build with `cargo build --locked --release --bin tinymachine` on `ubuntu-22.04`, `ubuntu-22.04-arm` and `macos-15`. Each Linux job builds again with `--features fips`, with cmake, Go and clang installed, for its `-fips` file. Attest all five.
- [ ] Each Linux job stamps the installer over its own program (the others are placeholders), runs it with a `curl` that serves the local directory, and checks `/usr/local/bin/tinymachine --version`, once plain and once with `--fips`. A `doctor` refusal on the runner is allowed here.
- [ ] Write `LICENSES` with `cargo about` at a pinned version, from `LICENSE` plus the linked crates; its accepted list matches `deny.toml`.
- [ ] Draft job: refuse if tag `v<version>` exists; `gh release create "v<version>" --draft --target "$GITHUB_SHA"`. It is the one release kind without `--latest=false`.
- [ ] Verify: a manual run on `main` leaves a draft with six files and all jobs green. This needs the workflow merged first.
- [ ] Commit `Draft program releases`.

### Task 5: Sign and finish on the owner's Mac

**Files:** Create `tools/install/finish-release.sh`; test in `tests/install_script.rs`.

**Consumes:** the draft from Task 4, `stamp.sh`, `crates/tm-vmm/examples/hvf.entitlements`, and `TM_SIGN_IDENTITY` and `TM_NOTARY_PROFILE` from the environment.

**Produces:** `finish-release.sh vX.Y.Z` uploads the signed Mac file, `install.sh` and `SHA256SUMS` to the draft. It never publishes.

- [ ] Test with fake `gh`, `codesign`, `xcrun`, `ditto`: `finishes_a_draft` (digests in `SHA256SUMS` and `install.sh` are those of the signed file); `refuses_a_published_release`; `refuses_a_bad_attestation`; `a_failed_notarization_uploads_nothing`.
- [ ] Implement: `gh release download`; `gh attestation verify` for all five with `--signer-workflow tinylabscom/tinymachines/.github/workflows/release.yml --source-ref refs/heads/main` (so Task 4 attests the Mac file too); `codesign --force --options runtime --timestamp --entitlements ... --sign "$TM_SIGN_IDENTITY"`; `ditto -c -k`; `xcrun notarytool submit --keychain-profile "$TM_NOTARY_PROFILE" --wait` and require `status: Accepted`; `stamp.sh`; `gh release upload --clobber`.
- [ ] The tests pass; commit `Sign and finish a program release`.

### Task 6: Domain, first release, witness (owner steps)

**Files:** Modify `README.md` (Quick start, "no official release yet"), `specs/plans/install.md`.

- [ ] Owner: in Porkbun, forward `tinymachines.sh` to `https://github.com/tinylabscom/tinymachines/releases/latest/download`, keeping the path, with SSL on and two-factor sign-in on the account. The bare domain then leads nowhere useful until there is a home page.
- [ ] Owner: turn on immutable releases, run the workflow, run `finish-release.sh`, publish.
- [ ] `curl -fsSL https://tinymachines.sh/install.sh` returns the released script. If Porkbun cannot serve HTTPS or keep the path, choose another redirect host before going on.
- [ ] From clean hosts (Apple Silicon Mac, x86_64, arm64, one of them Ubuntu 24.04): install, run `echo 'print(6 * 7)' | tinymachine machine run python:3.12-slim` twice, reinstall, and record output and times in `install.md`.
- [ ] Update the README with the two commands, with the scenarios `tests/features/readme.feature` requires for them.
- [ ] Commit `Document the installer`.
