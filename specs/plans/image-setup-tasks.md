# Set up on the first image run: tasks

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** `tinymachine machine run python:3.12-slim` works on a machine that was never set up.

**Architecture:** `tm-client` gains a `setup` module that owns the whole rule: whether setup is needed, fetching the pinned guest files, signing three bases and writing `owner-build.toml`. The CLI only calls it from the two triggers. A workflow publishes the guest files. Until `tools/pins.txt` carries `guest/` lines, setup is unavailable and runs behave as today, so the code can merge before the first release.

**Tech Stack:** Rust; `tm_runtime::fetch::download`, `tm_runtime::boot::seal_fixture_for` / `seal_fixture_with_software_mount`, `tm_keys`, `aws-lc-rs` SHA-256. No new dependency.

**Spec:** [image-setup.md](image-setup.md)

## Global Constraints

- No program on the host is run. No new dependency, command or option.
- Fail closed: a digest is checked before the bytes are read by anything; a failed setup leaves the previous config as it was.
- Progress goes to standard error; `--output json` keeps standard output to results.
- No invented caps or timeouts: a download is limited to its pinned length.
- Coverage stays at or above 98% lines and 94% regions on the Mac gate.
- Nothing is published, pushed or merged without the owner.

## Review Focus

- A network that needs a proxy: the downloader reads no proxy settings. Expect an error naming the URL and pointing to `just builder`, with nothing written. (Task 4 test.)
- A disk that fills during setup: expect the old config intact and a rerun that succeeds. (Task 4 test.)
- `builder/boot.der` present without `boot-trust.toml` (an interrupted `just builder`): expect the key kept and the trust written. (Task 4 test.)
- A setup-written config that was edited: expect it left alone. (Task 3 test.)
- Two program versions used in turn: each run reconfigures; expect both to work and only one older folder kept. (Task 4 test.)

---

### Task 1: Pins

**Files:**
- Create: `crates/tm-client/src/setup/mod.rs`, `crates/tm-client/src/setup/pins.rs`
- Modify: `crates/tm-client/src/lib.rs` (`#[cfg(unix)] mod setup;`)

**Interfaces:**
- Produces:
  - `struct Pin { file: &'static str, url: String, sha256: [u8; 32], len: u64 }`
  - `struct GuestPins { files: Vec<Pin>, digest: PackageDigest }`
  - `fn guest_pins(pins: &str, arch: GuestArch, linux: bool) -> io::Result<Option<GuestPins>>`
- Pin line: `guest/<file>-<arch> <release tag> sha256:<64 hex> <length>`; URL `https://github.com/tinylabscom/tinymachines/releases/download/<tag>/<file>-<arch>`.
- Files: `kernel`, `initramfs.cpio`, `boot.provenance`, `image-kernel`, `image-initramfs.cpio`, `image-boot.provenance`, and on Linux `firecracker`.

- [x] **Step 1: Write the failing tests** in `pins.rs`

```rust
// no guest lines at all
assert!(guest_pins("linux 6.1 sha256:aa x\n", GuestArch::Aarch64, false).unwrap().is_none());
// a complete set: six files, the URL as above, the length parsed
assert_eq!(pins.files.len(), 6);
// Linux adds firecracker
assert_eq!(linux_pins.files.len(), 7);
// an unrelated line changing leaves the digest; a guest line changing alters it
assert_eq!(a.digest, b.digest);
assert_ne!(a.digest, c.digest);
// a partial set, a short digest and a missing length are errors, not `None`
assert!(guest_pins(partial, GuestArch::Aarch64, false).is_err());
```

- [x] **Step 2:** `cargo test -p tm-client --lib setup::` — expect a compile failure.
- [x] **Step 3:** Implement `guest_pins`. The digest is `PackageDigest::of` over the selected lines in file order.
- [x] **Step 4:** Same command — expect PASS.
- [x] **Step 5:** Commit `Read the pins of the published guest files`.

### Task 2: `package install` survives a replaced config

**Files:**
- Modify: `crates/tm-client/src/packs.rs` (`add`, at the `config.lock()?` near line 398)

**Interfaces:**
- Produces: `fn locked_config(path: &Path) -> io::Result<File>` in `packs.rs`, `pub(crate)`: opens for read and append, locks, and reopens until the locked file is still the one at `path` (compare device and inode).

- [x] **Step 1: Failing test** `an_install_that_waited_reads_the_config_that_replaced_it`: lock the config, start `locked_config` on a thread, rename a new file over the path, unlock; assert the returned file reads the new contents.
- [x] **Step 2:** `cargo test -p tm-client --lib packs::` — expect FAIL.
- [x] **Step 3:** Implement and use it in `add`.
- [x] **Step 4:** Same command — expect PASS, including the existing concurrent-install tests.
- [x] **Step 5:** Commit `Reopen the build configuration replaced while waiting for it`.

### Task 3: Whether setup is needed

**Files:**
- Modify: `crates/tm-client/src/setup/mod.rs`

**Interfaces:**
- Produces:
  - `enum State { Current, Needed, Theirs { builder_is_old: bool } }`
  - `fn state(config: &Path, pins: &GuestPins, sources: PackageDigest) -> io::Result<State>`
  - `fn marker(pins: PackageDigest, body: &str) -> String` giving `# Written by tinymachine setup from sha384:<pins>, contents sha384:<body>.`; `body` is everything after that line up to the first `[pack_sources.` line.
  - `fn guest_sources() -> PackageDigest`: over `include_str!` of `tools/boot-bundle/guest-init.c`, `mailbox-app.h`, `build-kernel.sh`, `build-initramfs.sh` and the `linux ` pin line, concatenated in that order.

- [x] **Step 1: Failing tests**

```rust
assert!(matches!(state(missing), State::Needed));
assert!(matches!(state(own_current), State::Current));
assert!(matches!(state(own_other_pins), State::Needed));
assert!(matches!(state(own_with_pack_sections_added), State::Current));
assert!(matches!(state(own_then_edited), State::Theirs { .. }));
assert!(matches!(state(hand_written), State::Theirs { builder_is_old: false }));
assert!(matches!(state(just_builder_with_this_sources_line), State::Theirs { builder_is_old: false }));
assert!(matches!(state(just_builder_without_it), State::Theirs { builder_is_old: true }));
```

`just builder`'s first line stays `` # Written by `just builder`. It is replaced on the next run. ``; its second becomes `# guest sources sha384:<digest>`.

- [x] **Step 2:** `cargo test -p tm-client --lib setup::` — expect FAIL.
- [x] **Step 3:** Implement the three functions.
- [x] **Step 4:** Expect PASS.
- [x] **Step 5:** Commit `Tell which build configurations setup may replace`.

### Task 4: Set up

**Files:**
- Modify: `crates/tm-client/src/setup/mod.rs`, `crates/tm-audit/src/operations.rs`, `crates/tm-client/src/lib.rs`
- Reuse, do not copy: `local::enroll_own`, `local::publish_with`, `local::private_dir`, `local::record_in`, `packs::locked_config`

**Interfaces:**
- Produces:
  - `Operation::HostSetUp { pins: String, config: Option<String>, refused: Option<String> }` in `tm-audit` (`config` is the digest of the file written; the pins digest names the files used). Each key made is also recorded as `KeyCreated`, and each base as `BootSealed`.
  - `type Download<'a> = &'a dyn Fn(&str, u64, &mut dyn Write) -> io::Result<()>`
  - `fn set_up(home: &Path, config: &Path, pins: &GuestPins, download: Download, announce: &mut dyn FnMut(&str, u64)) -> io::Result<()>`
- Layout: `<home>/builder/boot.der`, `app.der` (from `tm_keys::generate`), `boot-trust.toml` (publisher `boot-fixture`), `app-trust.toml` (publisher `fixture`), `builder/<pins digest>/{fixture,disk-packs,image}.boot`, and on Linux `builder/<pins digest>/firecracker` (mode 0700).
- Config text: the tables `tools/seed/seal-lib.sh` `owner_config` writes, without `[builder]`, plus `boot_signing_key`, `[prepared_base_trust]`, the two `[custom_bases.*]` as `builder-install.sh` writes them, and on Linux `[firecracker]` with `program` and the program's SHA-384.

- [x] **Step 1: Failing tests**, with a fake download serving generated bytes whose pins are computed in the test

```rust
// fresh home: config written, three bases verify under boot-trust.toml
set_up(..).unwrap(); tm_build::check_image_base(&config).unwrap();
assert_eq!(operations.last(), HostSetUp { pins, config: Some(_), refused: None });
// wrong digest, short file, over-long file, download error, write error:
assert!(set_up(..).is_err()); assert_eq!(fs::read(&config).ok(), before);
assert!(matches!(operations.last(), HostSetUp { refused: Some(_), .. }));
// rerun after a failure succeeds
// existing boot.der without trust: key bytes unchanged, trust written
// new pins: keys unchanged, pack sections kept, previous folder kept, the one before removed
// audit log unwritable: set_up fails and no config is written
// two threads setting up at once: one downloads, both succeed
```

- [x] **Step 2:** `cargo test -p tm-client --lib setup::` — expect FAIL.
- [x] **Step 3:** Implement. Order: lock `builder/setup.lock`, then the config lock if present; check `state` again; download each file into a private temporary folder with `publish_with`; check digest and length; keys and trust; seal; write the folder; write a temporary config and rename it over `owner-build.toml`; record; remove folders older than the replaced one. A download error message names the URL and ends `; \`just builder\` in a checkout sets up without it`.
- [x] **Step 4:** Expect PASS; then `cargo test -p tm-audit` for the new variant.
- [x] **Step 5:** Commit `Set a host up from the pinned guest files`.

### Task 5: Trigger it from a run

**Files:**
- Modify: `crates/tm-client/src/lib.rs`, `src/commands/project.rs` (`run_image` before `owner_config`; `run_words` before `packs.fetch`, only when `packs` is not empty)
- Test: `src/commands/project.rs` tests, `tests/bdd` features, `README.md`

**Interfaces:**
- Produces: `pub fn ensure_set_up(config: &Path, announce: &mut dyn FnMut(&str, u64)) -> io::Result<Option<&'static str>>` in `tm-client`: the returned text is the warning for an old `just builder` configuration. Does nothing when there are no guest pins. Before the first download it calls `Client::local().doctor(None)` on macOS, or opens `/dev/kvm` on Linux; on Linux it calls `doctor_with_sandbox` with the fetched Firecracker before writing the config.

- [x] **Step 1: Failing tests**: a `--config` run never sets up; a project folder never sets up; a failed backend check downloads nothing; without pins the error is today's text.
- [x] **Step 2:** `cargo test` — expect FAIL.
- [x] **Step 3:** Implement and call it from the two triggers, only when `--config` is absent.
- [x] **Step 4:** Add the passing scenario (empty home, image run prints the downloads and the program's output) and the refusing one (a pinned digest that does not match: non-zero exit, no `owner-build.toml`), and list both in the README. Describe setup under "Run a public image".
- [x] **Step 5:** `just check && just coverage-check` — expect exit 0. Commit `Set up on the first image run`.

### Task 6: `just builder` and setup follow each other

**Files:**
- Modify: `tools/seed/builder-install.sh`, `tools/seed/seal-lib.sh`

- [x] **Step 1:** Failing test `the_builder_script_and_the_program_agree_on_the_sources` in `setup/mod.rs`: source `tools/seed/seal-lib.sh`, run `guest_sources_digest <repo>` and compare with `guest_sources()`. `cargo test -p tm-client --lib setup::` — expect FAIL.
- [x] **Step 2:** Add `guest_sources_digest` to `seal-lib.sh` (`openssl dgst -sha384` over the files and pin line of Task 3, in that order). `builder-install.sh` writes it as the config's second line and accepts a config whose first line starts `# Written by tinymachine setup`. Test passes.
- [x] **Step 3:** `just builder` in a temporary `TINYMACHINES_HOME` holding a setup-written config — expect "Nix builder installed" and the same `boot.der` bytes as before.
- [x] **Step 4:** Commit `Let just builder replace what setup wrote`.

### Task 7: Publish the guest files

**Files:**
- Create: `.github/workflows/guest-files.yml`, `tools/guest/aarch64/`, `tools/guest/x86_64/` (provenance files only)
- Modify: `tools/boot-bundle/build-initramfs.sh` (add to the provenance a `sha256sum` line each for `build-kernel.sh` and `build-initramfs.sh`), `crates/tm-client/src/setup/pins.rs` tests

- [x] **Step 1:** Failing test `pinned_guest_files_were_built_from_this_tree`: for each arch with pins, the committed provenance has the pinned digest, its source hashes equal the files in the tree, and its `source_sha256` equals the `linux ` pin. It passes trivially while there are no pins, so prove it first with a fixture provenance that names a wrong hash.
- [x] **Step 2:** Add the provenance lines and implement the check.
- [x] **Step 3:** Write the workflow: `workflow_dispatch` only; matrix `ubuntu-24.04` and `ubuntu-24.04-arm`; run `tools/seed/linux-fixtures.sh`; rename its outputs to the pin names; attest (the attestation action pinned by commit, as other actions here are); attach kernel source as `kernel-source.yml` does; create a draft release `guest-<first 12 of the pins digest>`; print the pin lines.
- [x] **Step 4:** `actionlint .github/workflows/guest-files.yml` if available, and `just check`. Commit `Publish the guest files that setup downloads`.

### Task 8: First release and proof (owner steps)

- [ ] **Step 1:** Owner: confirm the security review's first pass is done; decide on the "development PID 1" and `fixture` names, in writing; turn on immutable releases.
- [ ] **Step 2:** Owner: run the workflow and publish the draft release.
- [ ] **Step 2a:** Before pinning: `gh attestation verify` each file with `--signer-workflow tinylabscom/tinymachines/.github/workflows/guest-files.yml --source-ref refs/heads/main`; check that `firecracker-<arch>` is the program in the pinned upstream archive; read `NOTICE.md` and the licence files the workflow attaches (Linux, glibc, zlib, Firecracker) and confirm they are enough.
- [ ] **Step 3:** Add the printed `guest/` lines, and `boot.provenance` and `image-boot.provenance` and `firecracker.provenance` under `tools/guest/<arch>/`; `just check`.
- [ ] **Step 3a:** With the pins in: a passing scenario (empty home, image run prints the downloads and the program's output) and a refusing one (a failed download: non-zero exit, no `owner-build.toml`), both listed in the README, and setup described under "Run a public image". Neither could run, or be true, before something was published.
- [ ] **Step 4:** On HVF, and on Firecracker x86_64 and arm64, from an empty `TINYMACHINES_HOME`: run `echo 'print(6 * 7)' | tinymachine machine run python:3.12-slim` twice. Expect `42` both times; record both times in the pull request.
- [ ] **Step 5:** Commit `Pin the first published guest files`.

## Not in this plan

The signed, downloadable release of `tinymachine` gets its own design. Renaming
the development publisher names, if the owner asks for it in Task 8, changes
Tasks 4 and 6 and needs a way across for existing machines.

## What changed while building

- No `app.der` or `app-trust.toml`: `just builder` no longer makes them.
- Downloads are held in memory, not in a temporary folder.
- One backend check, before the download, on both systems.
- A successful setup is recorded before the configuration is renamed into place,
  so a setup that cannot be recorded leaves none.
- The release is tagged from the files' own digests; a tag from the pins digest
  would have to contain itself.
- The workflow runs `linux-fixtures.sh` with `TM_GUESTS_ONLY`, as GitHub's ARM64
  runners have no KVM.
