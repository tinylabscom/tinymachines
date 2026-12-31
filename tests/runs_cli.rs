//! Managed-run commands against fabricated run directories and a scripted owner.
//! No VM: these witness what the CLI claims from each recorded or wire state.

#![cfg(unix)]

use std::fs::{self, DirBuilder, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use aws_lc_rs::signature::{ML_DSA_87_SIGNING, PqdsaKeyPair};
use serde_json::{Value, json};
use tm_contract::mailbox::{SIGNED_HEADER_LEN, SignedHeader};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const STOPPED: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const FAILED: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const LOST: &str = "cccccccccccccccccccccccccccccccc";
const RUNNING: &str = "dddddddddddddddddddddddddddddddd";
const ATTEMPT: &[u8; 32] = b"00112233445566778899aabbccddeeff";

/// A scratch home and the sender key its commands sign with.
struct Scratch(PathBuf, String);

impl Scratch {
    fn new(name: &str) -> TestResult<Self> {
        // Short, so the fake owner's socket path fits a Unix socket address.
        let root = std::env::temp_dir().join(format!("tmr-{}-{name}", std::process::id()));
        for dir in [
            "",
            "home",
            "home/state",
            "home/state/runs",
            "home/state/keys",
        ] {
            DirBuilder::new().mode(0o700).create(root.join(dir))?;
        }
        // A software key in place of the one the first command would create.
        let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
            .and_then(|pair| pair.to_pkcs8v1())
            .map_err(|_| "test key unavailable")?;
        let signer = tm_client::Signer::load(key.as_ref())?;
        for (name, bytes) in [
            ("client.pkcs8", key.as_ref()),
            ("client.public", &signer.public_key()[..]),
        ] {
            let path = root.join("home/state/keys").join(name);
            fs::write(&path, bytes)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        }
        let owner = tm_client::PackageDigest::of(signer.public_key()).to_string();
        Ok(Self(root, owner))
    }

    fn runs(&self) -> PathBuf {
        self.0.join("home/state/runs")
    }

    fn run(&self, id: &str, started: u64, result: Option<Value>) -> TestResult<PathBuf> {
        let dir = self.runs().join(id);
        DirBuilder::new().mode(0o700).create(&dir)?;
        fs::write(
            dir.join("run.json"),
            serde_json::to_vec(&json!({
                "application": "ab".repeat(48), "started_unix_secs": started,
                "socket": self.0.join("s"), "evidence": self.0.join("evidence"),
                "signing": {"host": "cd".repeat(48), "owner": self.1},
            }))?,
        )?;
        fs::write(dir.join("lock"), [])?;
        fs::write(dir.join("output.log"), [])?;
        if let Some(result) = result {
            fs::write(dir.join("result.json"), serde_json::to_vec(&result)?)?;
        }
        Ok(dir)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tinymachine"));
        command
            .current_dir(&self.0)
            .env("TINYMACHINES_HOME", self.0.join("home"))
            .env_remove("RUST_LOG")
            .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
            .args(args);
        command
    }

    /// Run one command; return its success and both streams as text.
    fn cli(&self, args: &[&str]) -> TestResult<(bool, String, String)> {
        Ok(text(self.command(args).output()?)?)
    }

    /// Run one command that must fail with `expected` on standard error.
    fn refused(&self, args: &[&str], expected: &str) -> TestResult {
        let (ok, stdout, stderr) = self.cli(args)?;
        assert!(!ok, "{args:?}: {stdout}");
        assert!(stderr.contains(expected), "{args:?}: {stderr}");
        Ok(())
    }

    /// Run one command while a scripted owner answers its single connection.
    fn with_owner(
        &self,
        args: &[&str],
        operation: u8,
        respond: impl FnOnce(&mut UnixStream) -> TestResult + Send,
    ) -> TestResult<(bool, String, String)> {
        self.with_owner_and_stdin(args, Stdio::null(), operation, respond)
    }

    fn with_owner_and_stdin(
        &self,
        args: &[&str],
        stdin: Stdio,
        operation: u8,
        respond: impl FnOnce(&mut UnixStream) -> TestResult + Send,
    ) -> TestResult<(bool, String, String)> {
        let socket = self.0.join("s");
        let _ = fs::remove_file(&socket);
        let server = UnixListener::bind(&socket)?;
        std::thread::scope(|scope| {
            let owner = scope.spawn(move || -> Result<(), String> {
                (|| -> TestResult {
                    let (mut peer, _) = server.accept()?;
                    peer.set_read_timeout(Some(Duration::from_secs(5)))?;
                    // Key ID, signed header and ML-DSA-87 signature.
                    let mut preamble = vec![0; 48 + SIGNED_HEADER_LEN + 4627];
                    peer.read_exact(&mut preamble)?;
                    let header = SignedHeader::decode(&preamble[48..][..SIGNED_HEADER_LEN])
                        .ok_or("not a signed header")?;
                    assert_eq!(header.operation as u8, operation);
                    // A stop's empty body follows without being asked for.
                    if operation == 5 {
                        assert_eq!(read_body(&mut peer)?, b"");
                    }
                    // The command may refuse a reply and hang up before the
                    // last of it is written; its output is what is asserted.
                    respond(&mut peer).or_else(|error| {
                        match error.downcast_ref::<std::io::Error>() {
                            Some(io) if io.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
                            _ => Err(error),
                        }
                    })
                })()
                .map_err(|error| error.to_string())
            });
            let output = self
                .command(args)
                .stdin(stdin)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()?;
            // A command that never connected must not leave the owner waiting.
            if !owner.is_finished() {
                let _ = UnixStream::connect(&socket);
            }
            owner.join().map_err(|_| "owner panicked")??;
            Ok(text(output)?)
        })
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn text(output: Output) -> Result<(bool, String, String), std::string::FromUtf8Error> {
    Ok((
        output.status.success(),
        String::from_utf8(output.stdout)?,
        String::from_utf8(output.stderr)?,
    ))
}

fn field(peer: &mut impl Write, bytes: &[u8]) -> TestResult {
    peer.write_all(&u32::try_from(bytes.len())?.to_be_bytes())?;
    Ok(peer.write_all(bytes)?)
}

fn meta(peer: &mut impl Write, outcome: &str) -> TestResult {
    peer.write_all(&[2])?;
    outcome_field(peer, outcome)
}

fn outcome_field(peer: &mut impl Write, outcome: &str) -> TestResult {
    let id = std::str::from_utf8(ATTEMPT)?;
    field(
        peer,
        format!("attempt_id = '{id}'\n[outcome]\n{outcome}\n").as_bytes(),
    )
}

/// The submitted body, without the salt that precedes it.
fn read_body(peer: &mut UnixStream) -> TestResult<Vec<u8>> {
    let mut length = [0; 4];
    peer.read_exact(&mut length)?;
    let mut field = vec![0; u32::from_be_bytes(length) as usize];
    peer.read_exact(&mut field)?;
    Ok(field.split_off(32))
}

/// Ask for the body a submission committed to, and take it.
fn take_body(peer: &mut UnixStream) -> TestResult {
    peer.write_all(&[1])?;
    read_body(peer)?;
    Ok(())
}

#[test]
fn recorded_runs_report_only_what_their_records_witness() -> TestResult {
    let scratch = Scratch::new("records")?;
    let (ok, listed, _) = scratch.cli(&["machine", "ps"])?;
    assert!(ok && listed == "no runs\n", "{listed}");

    let stopped = scratch.run(STOPPED, 2, Some(json!({"state": "stopped"})))?;
    scratch.run(
        FAILED,
        1,
        Some(json!({"state": "failed", "error": "guest fault"})),
    )?;
    scratch.run(LOST, 3, None)?;
    let live = scratch.run(RUNNING, 3, None)?;
    let held = File::open(live.join("lock"))?;
    held.lock()?;
    // Neither an unpublished staging directory nor a stray file is a run.
    DirBuilder::new().create(scratch.runs().join(".starting-0"))?;
    fs::write(scratch.runs().join("note"), [])?;

    // Oldest first, then by ID. A dead owner without a result is never "stopped".
    let (ok, listed, _) = scratch.cli(&["machine", "ps", "--all"])?;
    assert!(ok);
    let digest = "ab".repeat(48);
    let line = |id: &str, state: &str, started: u64| {
        let receipt = scratch.0.join("evidence").join(id);
        format!(
            "{id}  -  {state}  {digest}  started {started}  receipt {}",
            receipt.join("audit/execution.receipt").display()
        )
    };
    assert_eq!(
        listed,
        format!(
            "{}  error guest fault\n{}\n{}\n{}\n",
            line(FAILED, "failed", 1),
            line(STOPPED, "stopped", 2),
            line(LOST, "lost: VM stop not confirmed", 3),
            line(RUNNING, "running", 3)
        )
    );

    let (ok, waited, _) = scratch.cli(&["machine", "wait", STOPPED])?;
    assert!(ok && waited.contains("confirmed VM stop"), "{waited}");
    assert!(waited.contains("audit/execution.receipt"), "{waited}");
    let (ok, waited, _) = scratch.cli(&["--json", "machine", "wait", STOPPED])?;
    let waited: Value = serde_json::from_str(&waited)?;
    assert!(ok && waited["state"] == "stopped", "{waited}");
    scratch.refused(
        &["machine", "wait", FAILED],
        &format!("run {FAILED} failed: guest fault\nexecution receipt: "),
    )?;
    scratch.refused(&["machine", "wait", LOST], "lost: VM stop not confirmed")?;
    // A failed wait keeps the success report's fields.
    for (id, state, error) in [
        (FAILED, "failed", "guest fault"),
        (LOST, "lost", "lost: VM stop not confirmed"),
    ] {
        let (ok, waited, _) = scratch.cli(&["--json", "machine", "wait", id])?;
        let waited: Value = serde_json::from_str(&waited)?;
        assert!(!ok && waited["status"] == "error", "{waited}");
        assert_eq!(waited["run_id"], id);
        assert_eq!(waited["state"], state);
        assert!(
            waited["error"].as_str().is_some_and(|e| e.ends_with(error)),
            "{waited}"
        );
        assert!(
            waited["execution_receipt"]
                .as_str()
                .is_some_and(|path| path.ends_with("audit/execution.receipt")),
            "{waited}"
        );
    }
    for (id, state) in [(STOPPED, "stopped"), (FAILED, "failed")] {
        let not_running = format!("is not running ({state})");
        scratch.refused(&["machine", "stop", id], &not_running)?;
        scratch.refused(&["machine", "call", id, "--input", "none"], &not_running)?;
        scratch.refused(&["machine", "send", id, "--input", "none"], &not_running)?;
        for command in ["stop", "call", "send"] {
            let (ok, report, _) = scratch.cli(&["--json", "machine", command, id])?;
            let report: Value = serde_json::from_str(&report)?;
            assert!(
                !ok && report["status"] == "error"
                    && report["error"]
                        .as_str()
                        .is_some_and(|e| e.ends_with(&not_running)),
                "{command}: {report}"
            );
        }
    }

    // Only complete chunks are shown, and guest controls are escaped.
    fs::write(
        stopped.join("output.log"),
        "{\"source\":\"stdout\",\"text\":\"a\\u001b\\n\"}\n{\"source\":\"stderr\",\"text\":\"b\\n\"}\n{\"sour",
    )?;
    let (ok, logs, _) = scratch.cli(&["machine", "logs", STOPPED])?;
    assert!(ok);
    assert_eq!(logs, "stdout: a\\u{1b}\nstderr: b\n");
    let (ok, logs, _) = scratch.cli(&["--json", "machine", "logs", STOPPED])?;
    let logs: Value = serde_json::from_str(&logs)?;
    assert!(
        ok && logs["output"].as_array().map(Vec::len) == Some(2),
        "{logs}"
    );

    // Only the key a run was started with may watch it.
    let record = fs::read_to_string(stopped.join("run.json"))?;
    fs::write(
        stopped.join("run.json"),
        record.replace(&scratch.1, &"ef".repeat(48)),
    )?;
    for command in ["logs", "wait"] {
        scratch.refused(
            &["machine", command, STOPPED],
            "that key may not observe this run",
        )?;
    }
    // A sender listed in senders.toml may watch it too, and no other name may.
    let list = scratch.0.join("home/senders.toml");
    fs::write(&list, "[[sender]]\nname = 'ci'\nkey = 'ci.key'\n")?;
    fs::set_permissions(&list, fs::Permissions::from_mode(0o600))?;
    let logs = ["machine", "logs", STOPPED];
    let sent = scratch
        .command(&logs)
        .env("TINYMACHINES_SENDER", "ci")
        .output()?;
    assert!(sent.status.success(), "{sent:?}");
    let denied = scratch
        .command(&logs)
        .env("TINYMACHINES_SENDER", "deploy")
        .output()?;
    let (ok, _, why) = text(denied)?;
    assert!(!ok && why.contains("lists no sender deploy"), "{why}");
    // A run from a version that did not sign messages takes none.
    let mut old: Value = serde_json::from_str(&record)?;
    old.as_object_mut().ok_or("record")?.remove("signing");
    fs::write(stopped.join("run.json"), serde_json::to_vec(&old)?)?;
    scratch.refused(
        &["machine", "logs", STOPPED],
        "started by an earlier version",
    )?;
    fs::write(stopped.join("run.json"), record)?;

    // A log that turns unreadable partway still yields one JSON document.
    fs::write(
        stopped.join("output.log"),
        "{\"source\":\"stdout\",\"text\":\"a\"}\nnot a chunk\n",
    )?;
    let (ok, logs, stderr) = scratch.cli(&["--json", "machine", "logs", STOPPED])?;
    assert!(!ok && stderr.is_empty(), "{logs}{stderr}");
    let logs: Value = serde_json::from_str(&logs)?;
    assert_eq!(logs["status"], "error", "{logs}");
    assert_eq!(logs["output"][0]["text"], "a", "{logs}");
    assert!(logs["error"].is_string(), "{logs}");

    // Without `--all`, ended runs are left out; a lost one is not known to have ended.
    let (ok, listed, _) = scratch.cli(&["machine", "ps"])?;
    assert!(
        ok && listed.contains(RUNNING) && listed.contains(LOST),
        "{listed}"
    );
    assert!(
        !listed.contains(STOPPED) && !listed.contains(FAILED),
        "{listed}"
    );

    // Another command probing the same run does not make it look alive.
    let probe = File::open(scratch.runs().join(LOST).join("lock"))?;
    probe.lock_shared()?;
    let (ok, listed, _) = scratch.cli(&["machine", "ps"])?;
    assert!(
        ok && listed.contains(&format!("{LOST}  -  lost")),
        "{listed}"
    );
    drop(held);
    Ok(())
}

#[test]
fn a_name_stands_for_its_run() -> TestResult {
    let scratch = Scratch::new("names")?;
    let fault = json!({"state": "failed", "error": "guest fault"});
    let older = scratch.run(FAILED, 1, Some(fault))?;
    fs::write(older.join("name"), "builder")?;
    std::thread::sleep(Duration::from_millis(20));
    let newer = scratch.run(STOPPED, 2, Some(json!({"state": "stopped"})))?;
    fs::write(newer.join("name"), "builder")?;

    let (ok, listed, _) = scratch.cli(&["machine", "ps"])?;
    assert!(ok && listed.starts_with("no running machines"), "{listed}");
    let (ok, listed, _) = scratch.cli(&["machine", "ps", "-a"])?;
    assert!(
        ok && listed.contains(&format!("{STOPPED}  builder  stopped")),
        "{listed}"
    );
    let (ok, listed, _) = scratch.cli(&["--json", "machine", "ps", "--all"])?;
    let listed: Value = serde_json::from_str(&listed)?;
    assert!(ok && listed["runs"][0]["name"] == "builder", "{listed}");

    // The name is its latest run, and every answer still says which run.
    let (ok, waited, _) = scratch.cli(&["--json", "machine", "wait", "builder"])?;
    let waited: Value = serde_json::from_str(&waited)?;
    assert!(ok && waited["run_id"] == STOPPED, "{waited}");
    assert_eq!(waited["name"], "builder");
    let (ok, logs, _) = scratch.cli(&["--json", "machine", "logs", "builder"])?;
    let logs: Value = serde_json::from_str(&logs)?;
    assert!(ok && logs["run_id"] == STOPPED, "{logs}");
    scratch.refused(&["machine", "stop", "builder"], "is not running (stopped)")?;

    for command in ["call", "send", "logs", "wait", "stop", "inspect"] {
        scratch.refused(&["machine", command, "nobody"], "no run nobody")?;
    }
    // A name is only for a machine that stays.
    scratch.refused(
        &["machine", "run", "app.tinymachine", "--name", "builder"],
        "--detach",
    )?;
    Ok(())
}

#[test]
fn unreadable_records_are_errors_not_states() -> TestResult {
    let scratch = Scratch::new("broken")?;
    scratch.refused(&["machine", "logs", LOST], &format!("no run {LOST}"))?;
    scratch.refused(&["machine", "logs", "../escape"], "a run ID or a name")?;
    let dir = scratch.run(LOST, 1, None)?;
    fs::create_dir(dir.join("result.json"))?;
    scratch.refused(&["machine", "ps"], "directory")?;
    fs::remove_dir(dir.join("result.json"))?;
    fs::remove_file(dir.join("lock"))?;
    scratch.refused(&["machine", "ps"], "No such file")?;
    fs::remove_file(dir.join("run.json"))?;
    fs::create_dir(dir.join("run.json"))?;
    scratch.refused(&["machine", "logs", LOST], "directory")?;

    let client = tm_client::Client::local();
    assert!(client.list_runs(&scratch.0.join("absent"))?.is_empty());
    assert!(
        client
            .list_runs(&scratch.runs().join(LOST).join("output.log"))
            .is_err()
    );
    Ok(())
}

#[test]
fn a_live_run_reports_exactly_what_its_owner_answered() -> TestResult {
    let scratch = Scratch::new("owner")?;
    let dir = scratch.run(RUNNING, 1, None)?;
    let held = File::open(dir.join("lock"))?;
    held.lock()?;
    fs::write(scratch.0.join("input"), b"body")?;
    let call = ["machine", "call", RUNNING, "--input", "input"];
    let stream = ["machine", "call", RUNNING, "--input", "input", "--stream"];

    // The stream ends before naming an invocation: no outcome is invented.
    let (ok, _, error) = scratch.with_owner(&stream, 4, take_body)?;
    assert!(!ok);
    assert!(
        error.contains("output incomplete before the invocation ID was received"),
        "{error}"
    );
    // A terminal answer instead of a stream marks the live output incomplete.
    let (ok, reply, error) = scratch.with_owner(&stream, 4, |peer| {
        meta(peer, "kind = 'replied'")?;
        field(peer, b"done")
    })?;
    assert!(ok, "{error}");
    assert_eq!(reply, "done\nLive output incomplete\n");
    // Live output is shown as it arrives, controls escaped, then the reply.
    let live = |peer: &mut UnixStream| -> TestResult {
        take_body(peer)?;
        peer.write_all(&[4])?;
        peer.write_all(ATTEMPT)?;
        peer.write_all(&[0; 16])?;
        for (tag, text) in [(5, "out\x1b\n"), (6, "err\n")] {
            peer.write_all(&[tag])?;
            peer.write_all(&0_u64.to_be_bytes())?;
            field(peer, text.as_bytes())?;
        }
        peer.write_all(&[7, 1])?;
        outcome_field(peer, "kind = 'replied'")?;
        field(peer, b"done")
    };
    let (ok, text, error) = scratch.with_owner(&stream, 4, live)?;
    assert!(ok, "{error}");
    assert_eq!(
        text,
        "attached at stdout 0, stderr 0\nstdout: out\\u{1b}\nstderr: err\ndone\n"
    );
    let json = [&["--json"], &stream[..]].concat();
    let (ok, text, error) = scratch.with_owner(&json, 4, live)?;
    assert!(ok, "{error}");
    let lines: Vec<Value> = text
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    let statuses: Vec<_> = lines.iter().map(|line| line["status"].clone()).collect();
    assert_eq!(statuses, ["attached", "output", "output", "replied"]);
    assert_eq!(lines[2]["source"], "stderr", "{text}");
    let (ok, report, _) = scratch.with_owner(&json, 4, take_body)?;
    let report: Value = serde_json::from_str(&report)?;
    assert!(!ok && report["status"] == "incomplete", "{report}");
    // A stream that breaks off claims no outcome, and names the invocation once it
    // has one; a stream that contradicts itself is refused.
    type Answer = fn(&mut UnixStream) -> TestResult;
    let broken: [(Answer, &str); 5] = [
        (|peer| Ok(peer.write_all(&[2])?), "output incomplete before"),
        (|peer| Ok(peer.write_all(&[4])?), "output incomplete before"),
        (
            |peer| {
                peer.write_all(&[4])?;
                peer.write_all(ATTEMPT)?;
                Ok(peer.write_all(&[0; 16])?)
            },
            "mailbox attempt 00112233445566778899aabbccddeeff: output incomplete",
        ),
        (
            |peer| Ok(peer.write_all(&[9])?),
            "invalid attachment handshake",
        ),
        (
            |peer| {
                peer.write_all(&[4])?;
                peer.write_all(ATTEMPT)?;
                peer.write_all(&[0; 16])?;
                peer.write_all(&[7, 1])?;
                field(
                    peer,
                    format!(
                        "attempt_id = '{}'\n[outcome]\nkind = 'replied'\n",
                        "f".repeat(32)
                    )
                    .as_bytes(),
                )
            },
            "attachment result mismatch",
        ),
    ];
    for (answer, expected) in broken {
        let (ok, _, error) = scratch.with_owner(&stream, 4, |peer| {
            take_body(peer)?;
            answer(peer)
        })?;
        assert!(!ok && error.contains(expected), "{expected}: {error}");
    }
    let (ok, _, error) = scratch.with_owner(&stream, 4, |peer| Ok(peer.write_all(&[9])?))?;
    assert!(
        !ok && error.contains("invalid streaming call handshake"),
        "{error}"
    );
    // An answer cut off before its reply is incomplete, not a success.
    let (ok, _, error) = scratch.with_owner(&stream, 4, |peer| {
        take_body(peer)?;
        peer.write_all(&[4])?;
        peer.write_all(ATTEMPT)?;
        peer.write_all(&[0; 16])?;
        peer.write_all(&[7, 1])?;
        outcome_field(peer, "kind = 'replied'")
    })?;
    assert!(!ok && error.contains("output incomplete"), "{error}");
    // A machine that wrote nothing still answers with a list.
    let (ok, logs, error) = scratch.cli(&["--json", "machine", "logs", RUNNING])?;
    let logs: Value = serde_json::from_str(&logs)?;
    assert!(ok && logs["output"] == json!([]), "{logs}{error}");
    // An answer in place of a stream keeps its outcome.
    let (ok, report, _) = scratch.with_owner(&json, 4, |peer| {
        take_body(peer)?;
        meta(peer, "kind = 'cancelled'")?;
        field(peer, b"")
    })?;
    let report: Value = serde_json::from_str(&report)?;
    assert!(!ok && report["status"] == "cancelled", "{report}");
    // A refusal is reported as one, with its own attempt.
    let (ok, _, error) = scratch.with_owner(&call, 1, |peer| {
        take_body(peer)?;
        meta(peer, "kind = 'refused'\nreason = 'conflict'")?;
        field(peer, b"")
    })?;
    assert!(!ok);
    assert!(
        error.contains("mailbox attempt 00112233445566778899aabbccddeeff: Refused(Conflict)"),
        "{error}"
    );

    let stop = ["machine", "stop", RUNNING];
    let (ok, _, error) = scratch.with_owner(&stop, 5, |peer| {
        meta(peer, "kind = 'refused'\nreason = 'wrong_caller'")
    })?;
    let refused = "mailbox attempt 00112233445566778899aabbccddeeff: Refused(WrongCaller)";
    assert!(!ok && error.contains(refused), "{error}");
    let (ok, _, error) = scratch.with_owner(&stop, 5, |_| Ok(()))?;
    assert!(
        !ok && error.contains("native VM stop was not confirmed"),
        "{error}"
    );
    let (ok, stopped, error) = scratch.with_owner(&stop, 5, |peer| {
        fs::write(dir.join("result.json"), br#"{"state":"stopped"}"#)?;
        peer.write_all(&[8])?;
        field(peer, ATTEMPT)
    })?;
    assert!(
        ok && stopped.contains("confirmed VM stop"),
        "{stopped}{error}"
    );
    // A listing that cannot be written is a failure.
    let (reader, writer) = io::pipe()?;
    drop(reader);
    let listing = scratch
        .command(&["machine", "ps"])
        .stdout(Stdio::from(writer))
        .output()?;
    assert_eq!(listing.status.code(), Some(1), "{listing:?}");
    drop(held);
    Ok(())
}

/// `call`, `send` and `stop` repeat their owner's answer and add nothing.
#[test]
fn background_commands_report_exactly_what_their_owner_answered() -> TestResult {
    let scratch = Scratch::new("answer")?;
    let dir = scratch.run(RUNNING, 1, None)?;
    let held = File::open(dir.join("lock"))?;
    held.lock()?;
    fs::write(scratch.0.join("input"), b"body")?;
    let id = std::str::from_utf8(ATTEMPT)?;
    let take_input = |peer: &mut UnixStream| -> TestResult {
        peer.write_all(&[1])?;
        assert_eq!(read_body(peer)?, b"body");
        Ok(())
    };

    let cast = ["machine", "send", RUNNING, "--input", "input"];
    let (ok, text, error) = scratch.with_owner(&cast, 2, |peer| {
        take_input(peer)?;
        peer.write_all(&[3])?;
        Ok(peer.write_all(ATTEMPT)?)
    })?;
    assert!(ok, "{error}");
    assert_eq!(text, format!("message {id}: accepted\n"));
    // Without --input, piped data is the message, as for `run`.
    for command in ["send", "call"] {
        let stdin = Stdio::from(File::open(scratch.0.join("input"))?);
        let operation = if command == "send" { 2 } else { 1 };
        let (ok, _, error) = scratch.with_owner_and_stdin(
            &["machine", command, RUNNING],
            stdin,
            operation,
            |peer| {
                take_input(peer)?;
                if command == "send" {
                    peer.write_all(&[3])?;
                    Ok(peer.write_all(ATTEMPT)?)
                } else {
                    meta(peer, "kind = 'replied'")?;
                    field(peer, b"done")
                }
            },
        )?;
        assert!(ok, "{command}: {error}");
    }
    let (ok, _, error) = scratch.with_owner(&cast, 2, |peer| {
        take_input(peer)?;
        meta(peer, "kind = 'refused'\nreason = 'conflict'")?;
        field(peer, b"")
    })?;
    let refused = format!("mailbox attempt {id}: Refused(Conflict)");
    assert!(!ok && error.contains(&refused), "{error}");

    let (ok, report, error) =
        scratch.with_owner(&[&["--json"], &cast[..]].concat(), 2, |peer| {
            take_input(peer)?;
            peer.write_all(&[3])?;
            Ok(peer.write_all(ATTEMPT)?)
        })?;
    let report: Value = serde_json::from_str(&report)?;
    assert!(ok && report["durable"] == true, "{report}{error}");

    let call = ["machine", "call", RUNNING, "--input", "input"];
    let (ok, text, error) = scratch.with_owner(&call, 1, |peer| {
        take_input(peer)?;
        meta(peer, "kind = 'replied'")?;
        field(peer, "α\nβ\t\x1b[2J\r".as_bytes())
    })?;
    assert!(ok, "{error}");
    assert_eq!(
        text, "α\nβ\t\\u{1b}[2J\\r\n",
        "guest controls reach a terminal"
    );
    // An unknown outcome is a failure with no application reply.
    let json = [&["--json"], &call[..]].concat();
    let (ok, report, _) = scratch.with_owner(&json, 1, |peer| {
        take_input(peer)?;
        meta(peer, "kind = 'unknown'\nreason = 'delivery_unknown'")?;
        field(peer, b"")
    })?;
    let report: Value = serde_json::from_str(&report)?;
    assert!(!ok && report["status"] == "unknown", "{report}");
    assert!(report.get("reply").is_none(), "{report}");

    // `send` and `stop` refusals carry the reason as `call` does.
    let send = [&["--json"], &cast[..]].concat();
    let (ok, sent, _) = scratch.with_owner(&send, 2, |peer| {
        take_input(peer)?;
        meta(peer, "kind = 'refused'\nreason = 'conflict'")?;
        field(peer, b"")
    })?;
    let stop = ["--json", "machine", "stop", RUNNING];
    let (stop_ok, stopped, _) = scratch.with_owner(&stop, 5, |peer| {
        meta(peer, "kind = 'refused'\nreason = 'wrong_caller'")
    })?;
    for (ok, report, reason) in [(ok, sent, "conflict"), (stop_ok, stopped, "wrong_caller")] {
        let report: Value = serde_json::from_str(&report)?;
        assert!(!ok && report["status"] == "refused", "{report}");
        assert_eq!(report["attempt_id"], id);
        assert!(report["outcome"].to_string().contains(reason), "{report}");
    }

    // A lost stop answer never claims teardown.
    let (ok, report, _) =
        scratch.with_owner(&["--json", "machine", "stop", RUNNING], 5, |_| Ok(()))?;
    let report: Value = serde_json::from_str(&report)?;
    assert!(!ok && report["status"] == "unconfirmed_stop", "{report}");
    assert!(report.get("attempt_id").is_none(), "{report}");
    drop(held);
    Ok(())
}

#[test]
fn an_owner_that_cannot_serve_reports_why_and_publishes_no_run() -> TestResult {
    let scratch = Scratch::new("start")?;
    let start = ["--json", "machine", "run", "--detach", "app.tinymachine"];
    // Without a file, a profile or this machine's own trust there is nothing to run.
    let (ok, report, _) = scratch.cli(&start)?;
    let report: Value = serde_json::from_str(&report)?;
    assert!(!ok && report["status"] == "error", "{report}");
    let (ok, _, error) = scratch.cli(&["machine", "run", "--detach", "app.tinymachine"])?;
    assert!(!ok && !error.is_empty(), "{error}");

    // An unusable evidence location fails before anything is admitted.
    fs::copy(
        scratch.0.join("home/state/keys/client.pkcs8"),
        scratch.0.join("evidence.key"),
    )?;
    fs::write(
        scratch.0.join("owner.toml"),
        format!(
            "expected_application = \"{}\"\napp_trust = \"t\"\napp_publisher = \"p\"\n\
             app_minimum_generation = 1\nboot_trust = \"t\"\nboot_publisher = \"p\"\n\
             boot_minimum_generation = 1\nmax_vcpus = 1\nmax_memory_mib = 128\n\
             evidence = \"\"\nevidence_key = \"evidence.key\"\n",
            "ab".repeat(48)
        ),
    )?;
    let (ok, report, _) = scratch.cli(&[
        "--json",
        "machine",
        "run",
        "--detach",
        "app.tinymachine",
        "--config",
        "owner.toml",
    ])?;
    let report: Value = serde_json::from_str(&report)?;
    assert!(!ok && report["status"] == "error", "{report}");
    assert!(
        report["error"]
            .as_str()
            .is_some_and(|e| e.contains("empty")),
        "{report}"
    );
    assert_eq!(fs::read_dir(scratch.runs())?.count(), 0);

    // `run --detach` is the same command, and takes no foreground call.
    let detach = [
        "machine",
        "run",
        "-d",
        "app.tinymachine",
        "--config",
        "owner.toml",
    ];
    scratch.refused(&detach, "empty")?;
    let both = [&detach[..], &["--input", "owner.toml"]].concat();
    scratch.refused(&both, "cannot be used with")?;
    Ok(())
}

/// `ps` and its `ls` alias read the same machine records.
#[test]
fn background_machines_are_managed_by_machine_commands() -> TestResult {
    let scratch = Scratch::new("short")?;
    let dir = scratch.run(RUNNING, 1, None)?;
    let held = File::open(dir.join("lock"))?;
    held.lock()?;
    scratch.run(STOPPED, 2, Some(json!({"state": "stopped"})))?;
    fs::write(
        dir.join("output.log"),
        "{\"source\":\"stdout\",\"text\":\"up\\n\"}\n",
    )?;

    for args in [
        &["machine", "ps"][..],
        &["machine", "ls"][..],
        &["machine", "logs", RUNNING][..],
        &["machine", "wait", STOPPED][..],
    ] {
        let (ok, text, error) = scratch.cli(args)?;
        assert!(ok && !text.is_empty(), "{args:?}: {error}");
    }

    let answer = |expected: &'static [u8]| {
        move |peer: &mut UnixStream| -> TestResult {
            peer.write_all(&[1])?;
            assert_eq!(read_body(peer)?, expected);
            meta(peer, "kind = 'replied'")?;
            field(peer, b"done")
        }
    };
    let (ok, reply, error) = scratch.with_owner(&["machine", "call", RUNNING], 1, answer(b""))?;
    assert!(ok && reply == "done\n", "{reply}{error}");
    // `-` sends standard input, still within the byte limit.
    let call = ["machine", "call", RUNNING, "--input", "-"];
    fs::write(scratch.0.join("body"), b"piped")?;
    let stdin = || File::open(scratch.0.join("body")).map(Stdio::from);
    let (ok, reply, error) = scratch.with_owner_and_stdin(&call, stdin()?, 1, answer(b"piped"))?;
    assert!(ok && reply == "done\n", "{reply}{error}");
    fs::write(scratch.0.join("body"), vec![0; tm_client::MAX_BODY_LEN + 1])?;
    let (ok, _, error) = text(scratch.command(&call).stdin(stdin()?).output()?)?;
    assert!(!ok && error.contains("exceeds its byte limit"), "{error}");

    let (ok, stopped, error) = scratch.with_owner(&["machine", "stop", RUNNING], 5, |peer| {
        fs::write(dir.join("result.json"), br#"{"state":"stopped"}"#)?;
        peer.write_all(&[8])?;
        field(peer, ATTEMPT)
    })?;
    assert!(
        ok && stopped.contains("confirmed VM stop"),
        "{stopped}{error}"
    );
    drop(held);
    Ok(())
}
