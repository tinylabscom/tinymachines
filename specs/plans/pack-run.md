# Run a script with a pack Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `tinymachine machine run --pack ./python.tinypack -- main.py` builds, trusts, seals and runs in one command.

**Architecture:** A `#!` script is sealed by the existing `seal_program` path, which needs no builder and works on every host, then launched like a project build. `--pack FILE` wraps the existing `package install`. The signed pack manifest gains its publisher's public key, so there is something to trust on first use.

**Tech Stack:** Rust workspace (`tm-package`, `tm-build`, `tm-client`, CLI), cucumber scenarios in `tests/`.

**Spec:** [plan.md, Slice 6b](../plan.md#6b-packs-declared-applications-and-boot-time-choice)

## Before starting

- [ ] The script-entrypoint pull request (#227, with #225 folded in) is merged. Without it no script boots. This plan changes no guest code.
- [ ] A Python pack disk whose `python3` runs directly (packs repository pull request #9), sealed with `package seal-pack`. Needed only for the last task's manual witness.

## Not in this milestone

Arguments (`-- …`), declared pack applications, names and versions, fetching, services, ports, signed boot requests. A fresh machine still needs `owner-build.toml` (`just builder`, or the Linux seed script) before the one command works.

## Global Constraints

- "One command wherever possible"; a separate command is never a required step.
- "An unknown publisher's key fingerprint is shown and trusted only on a yes"; "Without a terminal, refuse unless the key is supplied."
- "It applies when building; a sealed `.tinymachine` refuses it."
- "The official publisher name is reserved, and the prompt shows publisher, pack and full fingerprint." The official publisher is `tinylabscom`, trusted only under the key ID built into the binary (owner, 2026-12-29); `tinymachines` stays reserved.
- `install_pack` stays the one owner of the trust rule.
- No host tool commands. No new dependencies. No compatibility path for older packs.
- A passing and a refusing scenario per new behaviour; HVF and Firecracker (x86_64, arm64).

## Status

Tasks 1 to 5 are done. Witnesses and timings are under Slice 6b in [the plan](../plan.md).

Differences from the tasks as written:

- A disk pack with no usable base fails with `BuildEvidenceError::DiskPackBase`. Without a `disk-packs` entry, a default base that mounts software is still used.
- `add_pack` installs only the bytes it asked about, and finding the same pack already installed is success.

Open minor issues from review:

- `add` and `install` each build the trust snapshot path and compare its key.
- A trust file deleted during an add is enrolled again without asking, including for `tinymachines`.
- "New publisher" ignores trust entries that use other snapshot paths.
- The `DiskPackBase` message does not say the base must mount disks.
- `pack_is_disk` and `pack_claims` repeat the same claims parse.

## Review Focus

- A pack rebuilt under the same name: refused, saying which entry to remove (Task 3).
- "n", an empty line or end of input at the prompt: nothing installed, config unchanged (Task 3).
- Two `--pack` files with one name: refused before anything launches (Task 4).
- A disk pack on a host with no `disk-packs` base: the error names that base (Task 2).
- A disk-pack machine launched under the 128 MiB default: must get 512 MiB (Task 4).

---

### Task 1: A pack carries its publisher's public key

**Files:** Modify `crates/tm-package/src/pack.rs`, `crates/tm-package/src/error.rs`. Test in `pack.rs`.

**Interfaces — Produces:** signed manifest field `public_key` (lowercase hex of `tm_keys::PUBLIC_KEY_LEN` bytes); `PackClaims::public_key: Vec<u8>`; `Error::PackWithoutKey`, message `this pack was sealed by an older tinymachine; seal it again`.

- [ ] Write tests: `claims_carry_the_publisher_key` (`PackageDigest::of(&claims.public_key) == claims.publisher.key_id`); `a_key_that_is_not_the_signers_is_refused` (another key's hex, re-signed by the first signer → `Error::Manifest`); `a_pack_without_a_key_says_to_seal_it_again` (→ `Error::PackWithoutKey`).
- [ ] Run `cargo test --locked -p tm-package`; expect the new tests to fail to compile.
- [ ] `PackDeclaration::sign` writes the field; the one manifest parser used by `claims` and `verify` checks it against `publisher.key_id`.
- [ ] Run `cargo test --locked -p tm-package`; expect PASS.
- [ ] Commit: `Carry the publisher's public key in a signed pack`.

### Task 2: A disk pack picks its base by itself

One command cannot ask for `--base disk-packs`.

**Files:** Modify `crates/tm-build/src/project.rs` (`select`), `crates/tm-runtime/src/input/software_pack.rs`. Test in `project.rs`.

**Interfaces — Produces:** `tm_runtime::input::pack_is_disk(path: &Path) -> io::Result<bool>`, which reads the manifest only, not the disk.

- [ ] Write tests: `a_disk_pack_with_no_base_named_uses_disk_packs`; `a_rootfs_pack_keeps_the_default_base`; `a_disk_pack_without_that_base_names_it` (error `BaseUnavailable`, message contains `disk-packs`); `an_explicit_base_is_never_replaced`.
- [ ] Run `cargo test --locked -p tm-build`; expect FAIL.
- [ ] In `select`, when `selection` is `None` and any selected pack is a disk, use `custom_bases["disk-packs"]`.
- [ ] Run `cargo test --locked -p tm-build`; expect PASS.
- [ ] Commit: `Use the disk-packs base when a selected pack holds a disk`.

### Task 3: Add a pack file, asking about a new publisher

**Files:** Modify `crates/tm-client/src/packs.rs`, `crates/tm-client/src/lib.rs`, `crates/tm-build/src/project.rs` (replace `names_pack`). Test in `packs.rs`.

**Interfaces — Consumes:** `PackClaims::public_key`. **Produces:**

```rust
pub struct PackPublisher { pub pack: String, pub publisher: String, pub key_id: PackageDigest }

/// Make `pack` selectable and return its name.
pub fn add_pack(
    pack: &Path,
    owner_config: &Path,
    keys: &[Vec<u8>],
    confirm: &mut dyn FnMut(&PackPublisher) -> io::Result<bool>,
) -> io::Result<String>;

// tm-build, replaces names_pack
pub fn pack_pin(config: &str, name: &str) -> Result<Option<PackageDigest>, BuildEvidenceError>;
```

Order of decisions: the same name with the same pin returns at once; with another pin, refuse; a publisher already trusted under this key installs without asking; the name `tinymachines` not already trusted refuses; a key in `keys` equal to the pack's installs; otherwise `confirm`. Every install goes through `install_pack`.

- [ ] Write tests: `a_yes_installs_and_the_second_time_asks_nothing`; `a_no_installs_nothing_and_leaves_the_config_unchanged`; `a_supplied_key_needs_no_answer`; `a_supplied_key_that_did_not_sign_is_not_enough` (`confirm` still called); `the_same_name_with_other_bytes_is_refused` (message contains `[pack_sources.tools]`); `the_official_name_is_not_trusted_on_first_use`; `a_trusted_publisher_under_another_key_is_refused`.
- [ ] Run `cargo test --locked -p tm-client`; expect FAIL.
- [ ] Implement, reusing `tm_runtime::input::pack_claims`.
- [ ] Run `cargo test --locked -p tm-client`; expect PASS.
- [ ] Commit: `Add a pack file, asking before trusting a new publisher`.

### Task 4: `machine run --pack … -- SCRIPT`

**Files:** Modify `src/commands/run.rs`, `src/commands/project.rs`, `src/commands/package.rs` (new field), `crates/tm-build/src/project.rs`. Test in `tests/features/artifacts.feature`, `tests/features/typed.feature`.

**Interfaces — Consumes:** `add_pack`. **Produces:**

```rust
// tm-build
pub struct ProgramSelection<'a> { /* existing */ pub app_signing_key: Option<&'a [u8]> }
impl SealedMachine { pub fn launch_memory_mib(&self) -> u32 } // request, else 512 with a disk, else 128

// src/commands/project.rs: the tail of `run`, now shared
pub(super) fn launch_built(built: SealedMachine, model: Option<PathBuf>, config: &Path,
                           input: Option<Vec<u8>>, output: Output) -> Result<(), Error>;
```

CLI: `--pack <FILE or NAME>` (repeatable; a value ending `.tinypack` is a file), `--key <FILE>` (repeatable, requires `--pack`). The script is named after `--` (`#[arg(last = true)]`): one file starting `#!`. Further words refuse until arguments exist, and so does `--` with a `.tinymachine` or folder target. Without `--`, a folder passes pack names through `BuildOverrides::packs`.

The prompt goes to stderr, only when stdin and stderr are terminals and output is text:

```
New publisher "acme", pack tools
key SHA-384: <all 96 hex digits>
Trust it? [y/N]
```

Without a terminal the refusal says to pass `--key`. A sealed file given `--pack` refuses with: `a .tinymachine already holds its packs; build it again: tinymachine machine run --pack … -- <script>`.

- [ ] Write scenarios: a script with `--pack tools.tinypack --key …` seals and reaches launch; the same without `--key` is refused naming `--key` and leaves `audit operations` without the publisher; `--pack` on a `.tinymachine` is refused; two files named `tools` are refused; a second word after `--` is refused. Add `@linux`: the script's interpreter comes from the pack file and its output matches.
- [ ] Run `just bdd`; expect the new scenarios to FAIL.
- [ ] Write the unit test `a_machine_with_a_disk_launches_with_512_mib`; implement `launch_memory_mib` and use it in `launch_built`.
- [ ] Extract `launch_built`; add the script branch and both options in `run.rs`.
- [ ] Run `just check && just bdd`; expect PASS. Run the `@linux` scenario on a KVM host.
- [ ] Commit: `Run a script with a pack in one command`.

### Task 5: Documentation and witnesses

**Files:** Modify `README.md` (command list and packs section), `docs/developers.md` (Make a pack), `specs/plan.md` (Slice 6b).

- [ ] Document the one command, the prompt, `--key` for CI, and that `owner-build.toml` is still needed.
- [ ] With the Python pack, run `tinymachine machine run --pack ./python.tinypack -- main.py` on HVF, Firecracker x86_64 and arm64; record versions, timings and both refusals under Slice 6b. Time a launch before and after on real disks: an unsigned launch gets no slower.
- [ ] Tick only what was witnessed; the manifest and `--pack` items stay open, since names, versions and applications are not done.
- [ ] Run `just check && just coverage-check && just deps`; commit: `Document and record running a script with a pack`.
- A script file name is printed unescaped in the "Sealing" line.
- `MAX_SCRIPT_BYTES` is defined twice.
