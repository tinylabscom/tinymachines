# Pack-declared applications Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `machine run --pack P -- NAME ARGS…` runs an application that the pack declares.

**Architecture:** The signed pack manifest lists applications. The host resolves the word after `--` while sealing and puts a small record where the program's bytes go; `guest-init.c` recognizes it and calls `execve`. The boot protocol, receipts and launch path do not change.

**Tech Stack:** Rust workspace (`tm-package`, `tm-build`, `tm-client`, CLI), C guest init, cucumber scenarios in `tests/`.

**Spec:** [pack-applications.md](pack-applications.md)

## Global Constraints

- The guest never reads a manifest. The boot protocol does not change.
- A run that names no application behaves as today.
- A pack without applications encodes byte for byte as today; published packs keep verifying.
- Record: `TMRUN01\0`, argument count and environment count (u16 big endian), then that many NUL-terminated strings. `argv[0]` is `/software/PACK/PROGRAM`. Limit 4 MiB (`MAX_APPLICATION_BYTES`).
- No new dependency. No launch gets slower.
- Help text says arguments and environment are readable by anyone who holds the built file.
- Each new command form gets a passing and a refusing scenario (HVF, Firecracker x86_64 and arm64).
- Signing bases or packs is the owner's step. Ask before push, PR and merge.

## Review Focus

- Arguments with spaces, an empty string or non-UTF-8 bytes arrive unchanged (Task 2).
- A single argument of 128 KiB or more is refused when sealing, not at exit 126; that is Linux's per-argument limit (Task 2).
- A script file whose name equals a declared application runs the application; `./NAME` runs the script (Task 3).
- `--env` with a script, or with no `--`, is refused rather than ignored (Task 4).
- A declared program that is missing or not executable on the disk exits 126 and nothing else starts (Task 2).

---

### Task 1: Applications in the pack manifest

**Files:**
- Modify: `crates/tm-package/src/pack.rs` (`Manifest`, `PackDeclaration`, `PackClaims`, `VerifiedPack`, `check`), `crates/tm-build/src/seal_pack.rs` (`PackSeal`), `src/commands/package.rs` (`SealPackArgs`)
- Test: `crates/tm-package/tests/pack.rs`, `tests/features/artifacts.feature`

**Interfaces (produces):**

```rust
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Application {
    pub name: String,
    pub program: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub takes_args: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub set: BTreeMap<String, String>,
}
// Manifest: #[serde(default, rename = "application", skip_serializing_if = "Vec::is_empty")]
//           applications: Vec<Application>
// PackDeclaration<'a> and PackSeal<'a>: applications: &'a [Application]
// VerifiedPack::applications(&self) -> &[Application]
// PackClaims::applications: Vec<Application>   (unverified)
```

- [ ] **Step 1: Write failing tests** in `pack.rs` tests: `applications_round_trip_under_the_signature` (sign with one application, `verify`, assert `applications()` equals it); `a_pack_without_applications_encodes_as_before` (manifest text has no `application`); `unusable_applications_are_refused` asserting `Error::Manifest` from `sign` for: name failing `identifier`, two equal names, program `""`, `"/bin/x"`, `"a/../b"`, `"./a"`, a NUL in program or args, env `""`, `"A=B"`, `"LD_PRELOAD"`, and any application on a rootfs contribution; also `set` with an empty name, `=` in a name, a NUL in a value, or a name that is in `env` too. `set = { LD_LIBRARY_PATH = "x" }` is accepted.
- [ ] **Step 2:** `cargo test -p tm-package --test pack` fails to compile.
- [ ] **Step 3: Implement.** The refusals live in `Manifest::check`, so signing, verifying and claims share them; `claims` must call the application check too, because names are printed. Fix every `PackDeclaration`/`PackSeal` constructor the compiler reports with `applications: &[]`.
- [ ] **Step 4:** `seal-pack --applications FILE`: a TOML file of `[[application]]` tables, read with `read_bounded` (64 KiB, the manifest limit if smaller) into `struct { application: Vec<Application> }` with `deny_unknown_fields`.
- [ ] **Step 5: Scenarios** in `artifacts.feature`: sealing a disk pack with a valid file succeeds; with `env = ["LD_PRELOAD"]` it is refused.
- [ ] **Step 6:** `cargo test --workspace --locked` passes; commit "Let a software-disk pack declare applications".

### Task 2: The record, on both sides

**Files:**
- Create: `crates/tm-package/src/record.rs` (`pub mod record;` in `lib.rs`)
- Modify: `tools/boot-bundle/guest-init.c` (`exec_app`)
- Test: in `record.rs`; `tests/boot_bundle.rs`

**Interfaces (produces):**

```rust
pub const RECORD_MAGIC: &[u8; 8] = b"TMRUN01\0";
/// argv[0] is the program. Refuses an empty argv, more than u16::MAX entries,
/// a NUL inside a string, a string of 128 KiB or more, and a record over `limit`.
pub fn encode(argv: &[&[u8]], env: &[&[u8]], limit: usize) -> Result<Vec<u8>, Error>
```

- [ ] **Step 1: Failing Rust tests:** `the_record_is_exact` (`encode(&[b"/software/p/bin/x", b"", b"a b", b"\xff"], &[b"K=v"], 1024)` equals the literal bytes); `unusable_records_are_refused` for each refusal above.
- [ ] **Step 2: Failing guest test** `guest_runs_an_application_record` in `tests/boot_bundle.rs`, built like `guest_runs_a_script_or_a_binary_program` (`-DSOFTWARE_ROOT`), records written as C bytes: a program symlinked to `/bin/sh` with args `-c 'exit $#' x "a b" ""` exits 2; `-c 'test "$K" = v && test -z "$HOME"'` with env `K=v` exits 0. Each of these exits 126: truncated header, one string short, one extra byte, missing final NUL, argc 0, `argv[0]` of `/bin/sh`, a missing program.
- [ ] **Step 3: Implement** `static void exec_record(int fd)` in `guest-init.c`: `fstat` for the size, `mmap` private read-only, `calloc` two NULL-terminated pointer arrays, walk the strings with `memchr`, require the walk to end exactly at the size and `argv[0]` to start with `SOFTWARE_ROOT "/"`, `execve`. `exec_app` checks the magic with `pread` after `deny_vsock` and, on a match, calls it and `_exit(126)`: never fall through to the other ways of starting.
- [ ] **Step 4:** `cargo test -p tm-package record` and, on Linux, `cargo test -p tinymachine --test boot_bundle` pass, the latter also under `-fsanitize=address,undefined` (add the flags to this harness where `tools/boot-bundle/test-mailbox-relay.py` would use them).
- [ ] **Step 5:** commit "Start an application record in the guest".

### Task 3: Resolve the word while sealing

**Files:**
- Modify: `crates/tm-build/src/project.rs` (`seal_program`, `PreparedPack`, `select`), `crates/tm-build/src/error.rs`, `crates/tm-client/src/lib.rs`, `crates/tm-client/src/packs.rs`
- Test: `crates/tm-build/tests/provisioning.rs`

**Interfaces:**
- Consumes: `VerifiedPack::applications`, `record::encode`.
- Produces:

```rust
pub enum Program<'a> {
    /// A compiled program or `#!` script, as today.
    File(&'a Path),
    /// The words after `--`: an application name (`NAME` or `PACK:NAME`) or a
    /// script path, then the application's arguments.
    Words { words: &'a [OsString], env: &'a [String] },
}
pub fn seal_program(program: Program<'_>, owner_config: &Path, selection: ProgramSelection<'_>)
    -> Result<SealedMachine, BuildEvidenceError>   // Client::seal_program matches
/// Whether `word` names an application some pack claims; unverified, for refusing early.
/// Each pack's claimed application names; unverified, for refusing early.
pub fn claimed_applications(owner_config: &Path, packs: &[String])
    -> io::Result<Vec<(String, Vec<String>)>>  // tm-client
```

New `BuildEvidenceError` variants, each with a message naming the value: `AmbiguousApplication(String)`, `ApplicationArguments(String)`, `ApplicationEnvironment(String)`, `NotAScript { word: String, offered: Vec<(String, Vec<String>)> }`, whose message lists `PACK offers: a, b` for each pack that declares any.

- [ ] **Step 1: Failing tests** in `provisioning.rs`, using a disk pack that declares `show` (takes_args, env `["K"]`) and `fixed` (neither): words `["show","a"]` seal a machine whose entrypoint is `PackageDigest::of(record)` for `["/software/<signed pack name>/show","a"]`, declared `args` coming before the user's; `PACK:show` seals the same; two packs declaring `show` give `AmbiguousApplication` and `PACK:show` succeeds; `["fixed","a"]`, undeclared env, repeated env name and env without `=` are refused; a `#!` file named `show` in the working directory still yields the record, and `./show` seals the file; a word that is neither gives `NotAScript` naming the declared applications; the record holds the `set` values in name order, then the user's; a script with arguments or env is refused.
- [ ] **Step 2:** `cargo test -p tm-build --test provisioning` fails.
- [ ] **Step 3: Implement.** Keep each verified pack's signed name and applications in `PreparedPack`. After `select`, one function in `project.rs` turns `Program` into bytes; it is the only owner of the matching and refusal rules. A word is looked up only if it is UTF-8.
- [ ] **Step 4:** tests pass; commit "Seal a declared application into a machine".

### Task 4: The command line

**Files:**
- Modify: `src/commands/run.rs`, `src/commands/project.rs` (`run_script` becomes `run_words`), `src/commands/package.rs` (`SealArgs`)
- Test: `tests/features/artifacts.feature`, `README.md`

**Interfaces:** Consumes `Program`, `claimed_applications`.

`run.rs`: `script: Vec<PathBuf>` becomes `words: Vec<OsString>` (`last = true`, `value_name = "APPLICATION or SCRIPT"`); add `#[arg(long = "env", value_name = "NAME=VALUE")] env: Vec<String>`. `SealArgs`: `--program` becomes optional and conflicts with the trailing words; one of the two is required; add `--env`.

- [ ] **Step 1: Failing scenarios** (no VM) in `artifacts.feature`: `package seal --pack typed --config … app.tinymachine -- show a` succeeds; `-- absent` is refused and no trust file appears for a new publisher; `--env K=v` with `--program` is refused; `--program` together with `--` is refused; neither is refused.
- [ ] **Step 2:** run `cargo test --test bdd`; they fail.
- [ ] **Step 3: Implement.** Before any pack is installed or trusted, refuse a word that is neither a `#!` file (`read_bounded`, as `run_script` does now) nor in `claimed_applications`, with the same `NotAScript` error. Refuse `--env` without words, and words with a folder or built file. Keep the existing refusal for `--detach`.
- [ ] **Step 4:** help text on the words and `--env` carries the readability sentence; add both command forms to the README's command list.
- [ ] **Step 5:** `cargo test --workspace --locked` and `cargo clippy --workspace --all-targets -- -D warnings` pass; commit "Run a pack's application from the command line".

### Task 5: Run it in a machine

**Files:**
- Modify: `tests/features/projects/script/show.c`, `tests/bdd.rs` (disk fixture, pack step), `tests/features/run.feature`, `specs/plan.md`

- [ ] **Step 1:** `show.c`: when `argv[1]` is not a readable file, print each argument after `argv[0]` on its own line, then `K=$K` if `K` is set. The script behaviour is unchanged.
- [ ] **Step 2:** the script pack fixture passes `--applications` declaring `show`.
- [ ] **Step 3: Scenarios:** `machine run --pack typed --env K=v -- show one "two words"` prints `one`, `two words`, `K=v`; `-- show` with `--env OTHER=v` is refused; a machine made by `package seal … -- show x` runs from the file and prints `x`.
- [ ] **Step 4:** rebuild the local builder and base so they hold the new init, then run the VM scenarios on HVF. Expected: the new scenarios pass.
- [ ] **Step 5:** commit "Witness pack applications in a machine".

### Task 6: Qualify (needs the owner)

- [ ] Run the scenarios on Firecracker x86_64 and arm64, without Rust on the Pi.
- [ ] Cold and warm launch of a sealed machine, `main` against this branch, on real disks.
- [ ] Security review of the `guest-init.c` change.
- [ ] Owner signs new bases and a `python` pack release declaring `python` (program `usr/bin/python3`, `takes_args = true`) in `tinylabscom/tinymachines-packs`; then witness the command in the design's example.
- [ ] Record the results under Slice 6b in `specs/plan.md`. Tick only what the evidence covers.
