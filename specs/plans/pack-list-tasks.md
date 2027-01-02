# Official Pack List and Packs by URL Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Official packs are listed in `tinymachines-packs` and update themselves; any other pack can be named by its URL.

**Architecture:** `tinymachines` reads `index-v1.toml`, checks each download against it and the built-in official key, and records which installs came from the list. A URL pack is an ordinary `[pack_sources]` entry whose name is derived from the URL, so `owner-build.toml` keeps its format.

**Tech Stack:** Rust, existing `toml`, `serde` and `tm_runtime::fetch`. No new dependencies.

**Spec:** `specs/plans/pack-list.md`

## Global Constraints

- No new dependencies, directories in the repository, or `owner-build.toml` fields (`PackConfig` denies unknown fields).
- List: `https://raw.githubusercontent.com/tinylabscom/tinymachines-packs/main/index-v1.toml`, read up to 64 KiB.
- Checked at most once in 24 hours when there is something to fall back on; that check gives up after 2 seconds in all.
- Only a higher signed version replaces an installed pack.
- Every command has a passing and a refusing BDD scenario and is listed in the README.
- No attribution in commits or pull requests. No names of other products in the repository.
- Pull request 1 is Tasks 1–4 (Task 1 merges first, in the packs repository). Pull request 2 is Tasks 5–6.

## Review Focus

- The list is an HTML error page, truncated or over 64 KiB: the installed pack runs.
- Two runs update at once: `owner-build.toml` ends with one entry and parses.
- A first run with no network: an error naming the list URL, and the next run tries again.
- Versions `3.14.11-r10` against `-r9`: `r10` is higher.
- `http://`, or a key ID in a URL that is short or not hex: refused before any download.

---

### Task 1: The list, in `tinymachines-packs`

**Files:** Create `index-v1.toml`, `python/index.sh`; modify `Justfile`, `.github/workflows/check.yml`, `README.md`.

**Produces:** the file at the list URL, `[[pack]]` tables with `name`, `version`, `arch`, `url`, `size`, `sha384`.

- [ ] Write `python/index.sh [--check]`. Without a flag: download both packs of release `python/$(cat python/VERSION)` and rewrite `index-v1.toml` from their sizes and SHA-384. With `--check`: download every `url` in the file and fail unless size and SHA-384 match.
- [ ] Run `python/index.sh`. Expected: two entries for `3.14.11-r3`, with the sizes and pins now in `PUBLISHED` (`crates/tm-client/src/packs.rs`).
- [ ] Add `just index` (runs the script) and a `check.yml` job running `python/index.sh --check`.
- [ ] Change one digit of a `sha384`, run `--check`, expect failure; restore, expect success.
- [ ] Update the README: the list, `just index` after each release, and that `disk-packs` is set up automatically by `machine run --pack`. Commit.

### Task 2: Reading the list

**Files:** Create `crates/tm-client/src/pack_list.rs`; modify `crates/tm-client/src/lib.rs`, `crates/tm-runtime/src/fetch.rs`.

**Produces:**
- `tm_runtime::fetch::download_within(url: &str, size: u64, within: Duration) -> io::Result<Vec<u8>>`
- `pack_list::Listed { name, version, arch, url, size: u64, sha384: String }`
- `pack_list::parse(bytes: &[u8]) -> io::Result<Vec<Listed>>`
- `pack_list::newer(candidate: &str, installed: &str) -> bool`
- `pack_list::current(cache: &Path, installed: bool, now: SystemTime, get: &dyn Fn(Option<Duration>) -> io::Result<Vec<u8>>) -> io::Result<(Vec<Listed>, bool)>`; the `bool` says the list was fetched by this call.

- [ ] Tests: `newer("3.14.11-r10", "3.14.11-r9")` and `newer("3.15.0-r0", "3.14.11-r9")` are true; equal and lower are false. `a_silent_server_is_given_up_on` (`download_within` returns within the bound). For `current`: not installed fetches with `None`; installed and cache younger than 24 hours does not call `get`; older calls it with `Some(2s)`; a failed or unparsable fetch returns the kept copy, moves the cache's modification time to `now` and keeps its bytes; not installed and failing is an error and writes nothing.
- [ ] Run `cargo test -p tm-client pack_list -p tm-runtime fetch`; expect compile failure.
- [ ] Implement. `download_within` runs `download` on a thread and waits on a channel, which bounds name lookup and connecting too. Compare versions as digit runs (strip leading zeros, then length, then text, so nothing overflows). The cache is `pack-index.toml` under `local_root(LocalTree::State)`; replace it by writing a temporary file and renaming.
- [ ] Run again; expect pass. Commit.

### Task 3: Install and update from the list

**Files:** Modify `crates/tm-client/src/packs.rs`.

**Consumes:** Task 2.

**Produces:**
- `add_published_pack(name, owner_config, announce) -> io::Result<Option<(String, String)>>`: the old and new version when it replaced one.
- `search_packs(query: &str) -> io::Result<Vec<(String, String)>>`

Delete `Published`, `PUBLISHED` and `published`. `pack_names` accepts a name that is not installed if it is a valid selector; `add_published_pack` refuses one the list lacks.

- [ ] Tests, on the existing `Scratch`: `a_listed_pack_is_installed_and_recorded`; `a_higher_version_replaces_it`; `a_lower_or_equal_version_does_not`; `a_pack_installed_by_hand_is_never_replaced`; `a_download_not_signed_officially_is_refused`; `a_listed_name_version_or_arch_that_differs_is_refused`; `a_failed_update_runs_the_installed_pack`; `two_updates_at_once_leave_one_entry`.
- [ ] Run `cargo test -p tm-client packs`; expect failure.
- [ ] Implement:
  - A list install writes `packs/NAME.listed` holding the archive pin. A pack is "from the list" only while that equals the configured pin. An installed official pack whose pin equals the current entry's `sha384` gets the marker (this adopts earlier installs of `r3`).
  - Update only when `current` reported a fresh fetch, so a failed download waits 24 hours.
  - Replace under `locked_config`: swap the exact entry text this program writes for the new one, in a temporary file renamed over the config. If that text is not there, the owner edited it: leave it.
  - Keep the previous `packs/NAME-*.tinypack` for runs in progress; delete older ones.
- [ ] Run again; expect pass. Commit.

### Task 4: Every command, and the documents

**Files:** Modify `src/commands/project.rs`, `src/commands/package.rs`, `src/commands/build.rs`, `crates/tm-build/src/project.rs`, `tests/features/artifacts.feature`, `README.md`.

**Produces:** `tm_build::project_packs(project: &Path) -> Result<Vec<String>, BuildEvidenceError>`; `Packs::fetch` usable by `build` and `package seal`.

- [ ] Add a scenario: `package seal --pack no-such-pack` and `build --pack no-such-pack` are refused naming the pack. Keep the `package search` scenarios; they now reach GitHub.
- [ ] Test `project_packs` returns a project's `packs`, and an empty list without the key.
- [ ] Call `Packs::fetch` from `build` and `package seal`, and for the project's packs when no `--pack` is given. Print `Updated pack NAME from OLD to NEW` on standard error. Update the `package search` help, which says it works offline.
- [ ] Update the README: where the list lives, when it is checked, and that only higher versions replace.
- [ ] Run `just check` and `just coverage-check`; expect success. Commit, then open pull request 1.

### Task 5: Installing from a URL

**Files:** Modify `crates/tm-client/src/packs.rs`, `crates/tm-client/src/lib.rs`.

**Produces:**
- `parse_url(spec: &str) -> io::Result<Option<(&str, Option<PackageDigest>)>>`: `None` for a name or file.
- `url_name(url: &str) -> String`: `url-` and the first 16 hex digits of the URL's SHA-384.
- `add_url_pack(spec, owner_config, keys, confirm, announce) -> io::Result<String>`: the entry's name.

An installed URL is never downloaded again; a new release has a new URL. The download is bounded by `MAX_PACK_BYTES - MAX_CONTRIBUTION_BYTES + MAX_SOFTWARE_DISK_BYTES` (`tm_package::pack`).

- [ ] Tests: `a_url_pack_installs_once_and_is_not_fetched_again`; `a_matching_id_in_the_url_asks_nothing`; `a_wrong_id_installs_nothing`, also when already installed; `a_url_pack_named_python_leaves_the_official_name_alone`; `a_trusted_publisher_needs_no_question`; the `parse_url` refusals in Review Focus.
- [ ] Run `cargo test -p tm-client url`; expect failure.
- [ ] Implement: let `add` and `install` take the entry's name separately from the manifest's; a matching URL ID counts as the publisher's key being supplied. `pack_names` accepts URLs. Run tests; expect pass. Commit.

### Task 6: URLs on the command line

**Files:** Modify `src/commands/project.rs`, `src/commands/package.rs`, `src/commands/build.rs`, `crates/tm-build/src/project.rs`, `tests/features/artifacts.feature`, `README.md`.

- [ ] Scenarios: `package seal --pack http://example.invalid/x.tinypack` is refused; a project whose `packs` holds a URL is refused. Passing: `--pack` with an already installed URL seals without network.
- [ ] `ask` reads and writes `/dev/tty` so piped input still works; with `--json` or no terminal it refuses with `pass --key with its public key file, or add #<key ID> to the URL`.
- [ ] Route URL values through `add_url_pack` in all three commands.
- [ ] README: URLs, the `#<key ID>` form (quoted in the shell), and that one yes trusts that publisher's packs.
- [ ] Run `just check` and `just coverage-check`; expect success. Commit, then open pull request 2.
