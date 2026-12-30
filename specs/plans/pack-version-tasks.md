# Signed pack version Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every pack carries a version signed by its publisher.

**Architecture:** One required manifest field, `pack_version`, checked in `tm-package` beside the other declarations. `seal-pack` takes it; the trust prompt, `seal-pack` and `package install` print it.

**Tech Stack:** Rust, serde/toml, clap, cucumber scenarios. No new dependency.

**Spec:** [pack-version.md](pack-version.md)

## Global Constraints

- `pack_version` is 1 to 64 of `a-z 0-9 . _ -`, starting with a letter or digit. Compared only for equality.
- Required of every pack, software disk or rootfs. No compatibility path.
- A pack without it is refused with: `this pack was sealed by an older tinymachine; seal it again`.
- `version` stays the manifest format number, still `1`.
- No component list, no run-time needs, no version comparison or fetching.

## Review Focus

- A `.tinymachine` built earlier with a pack carries the old evidence: it must refuse with the "older tinymachine" message, not a generic one.
- A pack installed earlier is still named in `owner-build.toml`: building refuses it with that message, and the operator removes the entry before adding the new file.
- A downloaded pack whose unverified version holds a newline or escape sequence: refused before anything is printed.
- A version such as `3.14.11-R2`, `.1` or 65 characters: refused at sealing, and no output file is left.
- An older `tinymachine` reading a new pack says `invalid package manifest`. Accepted: nothing outside the project has published packs.

---

### Task 1: The signed field and `--pack-version`

The field breaks every constructor, so the library, the command and the callers land together.

**Files:**
- Modify: `crates/tm-package/src/pack.rs`, `crates/tm-package/src/error.rs`
- Modify: `crates/tm-build/src/seal_pack.rs`, `src/commands/package.rs`
- Modify, as the compiler and tests report: `crates/tm-client/src/packs.rs`, `crates/tm-build/tests/seal_pack.rs`, `crates/tm-package/tests/pack.rs` (including its hand-written manifests), `tests/bdd.rs`, `tests/package_cli.rs`, `tests/firecracker_cli.rs`, `tests/features/artifacts.feature`

**Interfaces produced:**
- `PackDeclaration.version: &'a str`, `PackSeal.version: &'a str`
- `Manifest.pack_version: Option<String>` (optional only so that an older pack gets its own message, as `public_key` is)
- `Error::OlderPack`, replacing `Error::PackWithoutKey`, same text
- `seal-pack --pack-version VERSION`, required

- [ ] **Step 1: Write failing tests** in `crates/tm-package/tests/pack.rs`:
  - `a_version_is_signed_and_verified`: declare `"3.14.11-r2"`; the manifest text holds `pack_version = "3.14.11-r2"` and the pack verifies.
  - `unusable_versions_are_refused`: `""`, `".1"`, `"-r1"`, `"R2"`, `"1 2"`, `"1/2"`, `"1\n2"`, and 65 `a`s give `Error::Manifest` from `sign`; 64 `a`s sign.
  - `a_pack_without_a_version_asks_to_be_sealed_again`: strip the line from a signed manifest, re-sign; `verify` and `claims` both give `Error::OlderPack`.
  - `claims_refuse_an_unprintable_version`: a manifest with `pack_version = "1\u001b"` gives `Error::Manifest` from `claims`.
- [ ] **Step 2:** `cargo test -p tm-package --test pack` fails to compile.
- [ ] **Step 3: Implement.** `Manifest::parse` owns the presence and character rules, so `verify` and `claims` share them; `Manifest::check`, which `sign` calls, must refuse the same values. Write the character rule once.
- [ ] **Step 4:** add the field to `PackSeal` and the required argument to `SealPackArgs`; give every existing caller a version of `"1"`.
- [ ] **Step 5: Scenarios** in `artifacts.feature`, in "a pack is signed once": add `--pack-version 1` to each `seal-pack` that should succeed or be refused for another reason; add one with no `--pack-version` and one with `--pack-version R2`, each `Then it is refused`.
- [ ] **Step 6:** in `tests/launch_verification.rs`, or beside the existing sealed-machine refusals in `crates/tm-runtime/tests/refusals.rs`, add `a_machine_with_an_unversioned_pack_says_to_seal_again`: the refusal shown to the user contains `sealed by an older tinymachine`. If it is generic today, carry `Error::OlderPack` through.
- [ ] **Step 7:** `cargo test --workspace --locked` and `just lint` pass.
- [ ] **Step 8:** commit "Require a signed pack version".

### Task 2: Show the version, and document it

**Files:**
- Modify: `crates/tm-package/src/pack.rs` (`PackClaims`, `VerifiedPack`), `crates/tm-client/src/packs.rs` (`PackPublisher`, `InstalledPack`), `src/commands/package.rs`, `src/commands/project.rs` (`ask`)
- Modify: `README.md`, `docs/developers.md`, `tools/boot-bundle/REFERENCE.md`, `specs/plan.md`, `specs/plans/pack-version.md`
- Test: `tests/package_cli.rs`, the existing tests in `crates/tm-client/src/packs.rs`

**Interfaces:**
- Consumes: Task 1's `Manifest.pack_version`
- Produces: `PackClaims.version: String`, `PackPublisher.version: String`, `InstalledPack.version: String`

- [ ] **Step 1: Failing tests:** `seal-pack` text output includes `version: 1` and its JSON `"version": "1"`; `package install` reports the same; the existing `add_pack` confirmation test asserts `asked.version`.
- [ ] **Step 2:** run them; they fail.
- [ ] **Step 3: Implement.** The prompt reads pack, version, publisher, key ID. The JSON field is `version`.
- [ ] **Step 4:** add `--pack-version` to every `seal-pack` example in the three documents, and one sentence in the README: another version of an installed pack is refused until its entry is removed.
- [ ] **Step 5:** `cargo test --workspace --locked`, `just lint` and `just coverage-check` pass. Before pushing, lint in a Linux container too.
- [ ] **Step 6:** tick the version item in `specs/plan.md` with what the tests cover, change the design's "nothing is implemented" line, and commit "Show a pack's version".

### Task 3: The Python pack (`tinylabscom/tinymachines-packs`; after Task 2 merges)

**Files:**
- Modify: `python/release.sh`, `python/tinymachines.rev`, and any other `seal-pack` call that `git grep seal-pack` finds there

- [ ] **Step 1:** in `release.sh`, pass `--pack-version "$(cat "$here/VERSION")"`, and move `VERSION` to `3.14.11-r3`: `r2` is already published without a signed version.
- [ ] **Step 2:** set `python/tinymachines.rev` to the merged TinyMachines commit.
- [ ] **Step 3:** the repository's `Check` workflow passes; commit "Sign the pack's version" and open a pull request.
- [ ] **Step 4 (owner):** approve the Release disks run that publishes `r3`.
- [ ] **Step 5:** in TinyMachines, move the pinned download URLs, digests and sizes in `crates/tm-client/src/packs.rs` (`PUBLISHED`) to `r3`. Until then `--pack python` downloads `r2`, which is refused.
