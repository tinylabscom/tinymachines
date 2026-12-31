//! Native client and CLI witness for the foreground mailbox owner.

#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

#[path = "support/native_input.rs"]
mod native_input;
#[allow(unused_imports)]
use native_input::native_input;
use std::fs::{self, DirBuilder};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use tm_audit::{Event, MailboxEvent, MailboxOutcome, MailboxReason, Outcome};
use tm_client::{CastResult, Client, GuestArch, LocalEndpoint, PackageDigest, Signer};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct Owner(Option<Child>);
impl Drop for Owner {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            if let Ok(output) = child.wait_with_output() {
                eprintln!("unfinished foreground owner: {output:?}");
            }
        }
    }
}

/// A fresh sender key, as the driver reads it from a file.
fn new_key() -> TestResult<Vec<u8>> {
    Ok(PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
        .and_then(|key| key.to_pkcs8v1())
        .map_err(|_| "key unavailable")?
        .as_ref()
        .to_vec())
}

/// What the driver serving a socket published for signed messages.
#[derive(serde::Deserialize)]
struct Address {
    run_id: String,
    host: PackageDigest,
    application: PackageDigest,
}

impl Address {
    fn of(socket: &Path) -> TestResult<Self> {
        let path = socket.with_extension("endpoint");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !path.exists() {
            if Instant::now() > deadline {
                return Err("the driver never published its address".into());
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        Ok(serde_json::from_slice(&fs::read(path)?)?)
    }

    fn to<'a>(&'a self, socket: &'a Path, signer: &'a Signer) -> LocalEndpoint<'a> {
        LocalEndpoint {
            socket,
            signer,
            host: self.host,
            run_id: &self.run_id,
            application: self.application,
        }
    }
}

#[test]
fn signed_mailbox_cli_and_client_on_native_hvf() -> TestResult {
    let qualify = std::env::var_os("TM_MAILBOX_PERF_GATE").is_some();
    let Some(fixture) = native_input("TM_SLICE5_MAILBOX_PROBE_DIR") else {
        return if qualify {
            Err("native mailbox fixture required for qualification".into())
        } else {
            Ok(())
        };
    };
    let fixture = PathBuf::from(fixture);
    let rng = SystemRandom::new();
    let (scratch, cli) = signed_cli(&rng)?;

    private_worker_rejects_bad_commands_and_closes_on_eof(&cli, &fixture)?;
    let client = Client::local();
    let trust = prepare(&scratch.0, &fixture)?;
    let secret = &new_key()?[..];
    fs::write(scratch.0.join("token"), secret)?;
    fs::write(scratch.0.join("input"), [1])?;
    worker_start_without_entitlement_is_unconfirmed(&cli, &scratch.0, &client, &trust)?;
    let denied = Signer::load(&new_key()?)?;
    for (mode, name) in [
        ("text", "t"),
        ("json", "j"),
        ("client", "c"),
        ("failure", "f"),
    ] {
        let json = mode != "text";
        let socket = scratch.0.join(name);
        let boot_started = Instant::now();
        let mut serve = driver(&cli, &scratch.0);
        let timings = std::env::var_os("TM_MAILBOX_TIMINGS").is_some();
        if timings {
            serve.env("RUST_LOG", "debug");
        }
        let mut owner = Owner(Some(
            serve
                .args([
                    "serve",
                    "fixture.tinymachine",
                    "--config",
                    "owner.toml",
                    "--credential",
                    "token",
                    "--socket",
                ])
                .arg(&socket)
                .arg("--json")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?,
        ));
        let ready = Instant::now() + Duration::from_secs(10);
        while !socket.exists() {
            if let Some(status) = owner.0.as_mut().expect("owner child").try_wait()? {
                panic!("owner exited before readiness: {status}");
            }
            assert!(
                Instant::now() < ready,
                "foreground mailbox startup timed out"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        let boot_elapsed = boot_started.elapsed();
        let at = Address::of(&socket)?;
        let denied = loop {
            let result =
                client.call_mailbox(&at.to(&socket, &denied), b"bad caller never sends body");
            // A Unix socket pathname can become visible just before listen.
            match result {
                Err(ref err)
                    if err.kind() == std::io::ErrorKind::ConnectionRefused
                        && Instant::now() < ready =>
                {
                    std::thread::sleep(Duration::from_millis(1));
                }
                other => break other?,
            }
        };
        assert_eq!(
            denied.outcome(),
            MailboxOutcome::Refused(MailboxReason::WrongCaller)
        );
        assert!(denied.reply().is_none());
        let refusal = receipt(&client, &scratch.0, denied.attempt_id(), &trust)?;
        assert_eq!(refusal.outcome(), Outcome::Mailbox(denied.outcome()));
        assert!(
            !refusal
                .events()
                .contains(&Event::Mailbox(MailboxEvent::DispatchFenced))
        );
        if mode == "json" {
            fs::write(scratch.0.join("wrong"), new_key()?)?;
            let refused = driver(&cli, &scratch.0)
                .args([
                    "call",
                    "--input",
                    "input",
                    "--credential",
                    "wrong",
                    "--socket",
                ])
                .arg(&socket)
                .arg("--json")
                .output()?;
            assert!(!refused.status.success());
            let refusal: serde_json::Value = serde_json::from_slice(&refused.stdout)?;
            assert_eq!(refusal["status"], "refused");
        }
        let call_started = Instant::now();
        if mode == "client" {
            let signer = Signer::load(secret)?;
            let call = client.call_mailbox(&at.to(&socket, &signer), &[1])?;
            assert_eq!(call.outcome(), MailboxOutcome::Replied);
            assert!(
                call.reply()
                    .is_some_and(|reply| reply.starts_with("listing /\n"))
            );
        } else {
            let input = if mode == "failure" {
                fs::write(scratch.0.join("invalid-input"), [0xff])?;
                "invalid-input"
            } else {
                "input"
            };
            let mut call = driver(&cli, &scratch.0);
            call.args([
                "call",
                "--input",
                input,
                "--credential",
                "token",
                "--socket",
            ])
            .arg(&socket);
            if json {
                call.arg("--json");
            }
            let called = call.output()?;
            if mode == "failure" {
                assert!(!called.status.success());
                let frame: serde_json::Value = serde_json::from_slice(&called.stdout)?;
                assert_eq!(frame["status"], "failed");
                let failure = receipt(
                    &client,
                    &scratch.0,
                    frame["attempt_id"].as_str().ok_or("missing attempt ID")?,
                    &trust,
                )?;
                assert_eq!(
                    failure.outcome(),
                    Outcome::Mailbox(MailboxOutcome::Failed(MailboxReason::GuestFailed))
                );
            } else {
                assert!(called.status.success(), "{called:?}");
                if json {
                    let response: serde_json::Value = serde_json::from_slice(&called.stdout)?;
                    assert_eq!(response["status"], "replied");
                    assert!(response["reply"].as_str().is_some_and(|text| {
                        text.starts_with("listing /\n") && text.contains("init")
                    }));
                    assert!(response.get("execution_receipt").is_none());
                    let call = receipt(
                        &client,
                        &scratch.0,
                        response["attempt_id"]
                            .as_str()
                            .ok_or("missing attempt ID")?,
                        &trust,
                    )?;
                    assert_eq!(call.outcome(), Outcome::Mailbox(MailboxOutcome::Replied));
                    assert!(
                        call.events()
                            .contains(&Event::Mailbox(MailboxEvent::ReplyObserved))
                    );
                } else {
                    let reply = String::from_utf8(called.stdout)?;
                    assert!(reply.starts_with("listing /\n") && reply.contains("init"));
                }
            }
        }
        let call_elapsed = call_started.elapsed();
        let stopped = owner.0.take().expect("owner child").wait_with_output()?;
        assert!(stopped.status.success(), "{stopped:?}");
        if timings {
            for line in String::from_utf8(stopped.stderr)?
                .lines()
                .filter(|line| line.contains("phase=\"mailbox."))
            {
                eprintln!("{line}");
            }
        }
        let response: serde_json::Value = serde_json::from_slice(&stopped.stdout)?;
        assert_eq!(response["status"], "confirmed_stop");
        let stop = receipt(
            &client,
            &scratch.0,
            response["attempt_id"]
                .as_str()
                .ok_or("missing run attempt ID")?,
            &trust,
        )?;
        assert_eq!(stop.outcome(), Outcome::ConfirmedStop);
        assert!(!socket.exists());
        eprintln!(
            "native mailbox {mode}: owner-to-socket {boot_elapsed:?}, Call and validation {call_elapsed:?}"
        );
    }
    resident_casts(&cli, &scratch.0, &client, secret, &trust)?;
    saturated_mailbox_refuses_before_dispatch(&cli, &scratch.0, &client, secret, &trust)?;
    resident_live_attach(&cli, &scratch.0, &client, secret, &trust)?;
    stop_during_live_call(&cli, &scratch.0, &client, secret, &trust)?;
    crash_across_dispatch_fence(&cli, &scratch.0, &client, secret, &trust)?;
    worker_loss_keeps_stop_unconfirmed(&cli, &scratch.0, &client, &trust)?;
    cancellation_at_dispatch_fence(&cli, &scratch.0, &client, secret, &trust)?;
    foreground_stream_calls(&cli, &scratch.0, &client, secret, &trust)?;
    native_output_filter_and_slow_viewer(&cli, &scratch.0, &client, &trust)?;
    refuses_nonprivate_socket(&cli, &scratch.0, &client, &trust)?;
    broker_owns_two_admitted_workers(&cli, &scratch.0, &fixture, &client, secret)?;
    let resident = if qualify {
        Some(sample_resident_calls(
            &cli, &scratch.0, &client, secret, 1000,
        )?)
    } else if let Ok(samples) = std::env::var("TM_MAILBOX_LATENCY_SAMPLES") {
        Some(sample_resident_calls(
            &cli,
            &scratch.0,
            &client,
            secret,
            samples.parse()?,
        )?)
    } else {
        None
    };
    let long_live = qualify || std::env::var_os("TM_MAILBOX_LIVE_TIMING").is_some();
    let live = sample_live_output(&cli, &scratch.0, &client, if long_live { 1000 } else { 6 })?;
    if let Some([call, cast]) = resident.filter(|_| qualify) {
        assert!(
            call <= 100_000_000 && cast <= 100_000_000 && live <= 20_000_000,
            "native mailbox p95 budget missed (ns): Call {call}, Cast {cast}, live output {live}"
        );
    }
    Ok(())
}

#[test]
fn domain_events_on_native_hvf() -> TestResult {
    const MEDLOG_SCHEMA: &[u8] = b"medlog.inference-start";
    const MEDLOG_BODY: &[u8] = br#"{"event_id":"551b1676-1837-4278-988d-59ba3166b83e","timestamp":"2026-01-10T05:31:19Z","medlog_version":"0.1","system_metadata":{"app_name":"tm-synthetic-witness"},"model_instance":{"model_id":"synthetic-model"},"user_identity":{"caller_type":"service","caller_id":"synthetic-fixture"},"target_identity":{"target_type":"none"},"inputs":{"prompt":"Synthetic inference only"}}"#;
    const OPAQUE_SCHEMA: &[u8] = b"example.unregistered";
    const OPAQUE_BODY: &[u8] = b"opaque-unregistered-witness\0\xff";

    let Some(fixture) = native_input("TM_SLICE9_MAILBOX_PROBE_DIR") else {
        return Ok(());
    };
    let fixture = PathBuf::from(fixture);
    let rng = SystemRandom::new();
    let (scratch, cli) = signed_cli(&rng)?;
    let root = &scratch.0;
    let client = Client::local();
    let trust = prepare(root, &fixture)?;
    let secret = new_key()?;
    fs::write(root.join("token"), &secret)?;
    let collector_path = root.join("evt");
    let collector = UnixDatagram::bind(&collector_path)?;
    collector.set_read_timeout(Some(Duration::from_secs(3)))?;
    let socket = root.join("mb");
    let mut owner = start_resident_with(
        &cli,
        root,
        &socket,
        1,
        &[
            "--domain-event-socket",
            collector_path.to_str().ok_or("non-UTF-8 collector path")?,
        ],
    )?;
    let signer = Signer::load(&secret)?;
    let at = Address::of(&socket)?;
    let call = client.call_mailbox(&at.to(&socket, &signer), &[11])?;
    let stopped = owner.0.take().ok_or("no owner")?.wait_with_output()?;
    assert!(stopped.status.success(), "{stopped:?}");
    let stop: serde_json::Value = serde_json::from_slice(&stopped.stdout)?;
    assert_eq!(stop["status"], "confirmed_stop");

    let task = call.attempt_id();
    assert_eq!(call.outcome(), MailboxOutcome::Replied, "{call:?}");
    assert_eq!(call.reply(), Some(format!("{task}\n0 0 1\n").as_str()));
    let verified = receipt(&client, root, task, &trust)?;
    assert_eq!(verified.attempt_id(), task);
    assert_eq!(
        verified.outcome(),
        Outcome::Mailbox(MailboxOutcome::Replied)
    );
    assert!(
        verified
            .events()
            .contains(&Event::Mailbox(MailboxEvent::ReplyObserved))
    );

    // The app reply echoes the FD5 task ref; both datagrams must match it and
    // the signed receipt, with exact, unmodified schema/body bytes.
    let mut frame = [0; 4 + 32 + 2 + 4096 + 1];
    for (schema, body) in [(MEDLOG_SCHEMA, MEDLOG_BODY), (OPAQUE_SCHEMA, OPAQUE_BODY)] {
        let n = collector.recv(&mut frame)?;
        let schema_len = u16::try_from(schema.len())?.to_be_bytes();
        let expected = [b"TME1", task.as_bytes(), &schema_len, schema, body].concat();
        assert_eq!(
            &frame[..n],
            expected,
            "wrong datagram for schema {schema:?}"
        );
    }
    collector.set_nonblocking(true)?;
    assert!(
        matches!(
            collector.recv(&mut frame),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
        ),
        "the denied route must not emit a datagram"
    );

    let mut domain_decisions = Vec::new();
    for record in verified.structured_records() {
        let record = record?;
        if let Some(kind) = record
            .get("event")
            .and_then(|event| event.get("detail"))
            .and_then(|detail| detail.get("kind"))
            .and_then(toml::Value::as_str)
            .filter(|kind| kind.starts_with("domain_export_"))
        {
            domain_decisions.push(kind.to_owned());
        }
    }
    assert_eq!(
        domain_decisions,
        [
            "domain_export_fenced",
            "domain_export_queued",
            "domain_export_fenced",
            "domain_export_queued",
            "domain_export_denied",
        ]
    );
    let path = receipt_path(root, task);
    for entry in fs::read_dir(path.parent().ok_or("receipt has no audit dir")?)? {
        let path = entry?.path();
        let bytes = fs::read(&path)?;
        for marker in [
            MEDLOG_SCHEMA,
            b"551b1676-1837-4278-988d-59ba3166b83e",
            b"Synthetic inference only",
            OPAQUE_SCHEMA,
            b"opaque-unregistered-witness",
            b"example.denied",
            b"opaque-denied-witness",
        ] {
            assert!(
                !bytes.windows(marker.len()).any(|window| window == marker),
                "domain data leaked into {}",
                path.display()
            );
        }
    }
    Ok(())
}

fn broker_owns_two_admitted_workers(
    cli: &Path,
    root: &Path,
    fixture: &Path,
    client: &Client,
    secret: &[u8],
) -> TestResult {
    let root = root.join("pair");
    DirBuilder::new().mode(0o700).create(&root)?;
    let trust = prepare(&root, fixture)?;
    let peer = root.join("peer");
    fs::create_dir(&peer)?;
    prepare(&peer, fixture)?;
    fs::write(root.join("token"), secret)?;
    let stopper = new_key()?;
    fs::write(root.join("stopper"), &stopper)?;
    let socket = root.join("p");
    let peer_args = [
        "--peer-application",
        "peer/fixture.tinymachine",
        "--peer-config",
        "peer/owner.toml",
    ];
    let refused = |args: &[&str], reason: &str| -> TestResult {
        let output = driver(cli, &root)
            .args([
                "serve",
                "fixture.tinymachine",
                "--config",
                "owner.toml",
                "--credential",
                "token",
                "--socket",
            ])
            .arg(&socket)
            .args(args)
            .arg("--json")
            .output()?;
        assert!(!output.status.success(), "{output:?}");
        assert!(!socket.exists());
        let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(report["reason"], reason);
        let id = report["attempt_id"]
            .as_str()
            .ok_or("missing pair refusal receipt")?;
        assert!(matches!(
            receipt(client, &root, id, &trust)?.outcome(),
            Outcome::Refused(_)
        ));
        Ok(())
    };
    refused(&peer_args, "resource_ceiling")?;
    let config = root.join("owner.toml");
    let owner = fs::read_to_string(&config)?
        .replace("max_vcpus = 1", "max_vcpus = 2")
        .replace("max_memory_mib = 128", "max_memory_mib = 256");
    fs::write(&config, owner)?;
    refused(
        &[
            "--peer-application",
            "fixture.tinymachine",
            "--peer-config",
            "owner.toml",
        ],
        "unsupported_requirements",
    )?;

    let peer_config = peer.join("owner.toml");
    let configured = fs::read_to_string(&peer_config)?;
    fs::write(
        &peer_config,
        configured.replace("max_memory_mib = 128", "max_memory_mib = 64"),
    )?;
    refused(&peer_args, "resource_ceiling")?;
    // A peer is never given a model, so a configured key is refused, not dropped.
    fs::write(
        &peer_config,
        format!("model_credential = \"model-key\"\n{configured}"),
    )?;
    let key = peer.join("model-key");
    fs::write(&key, "fixture-model-key")?;
    fs::set_permissions(&key, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    let output = driver(cli, &root)
        .args(["serve", "fixture.tinymachine", "--config"])
        .args(["owner.toml", "--credential", "token", "--socket"])
        .arg(&socket)
        .args(peer_args)
        .output()?;
    assert!(!output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("a peer cannot use a model"),
        "{output:?}"
    );
    assert!(!socket.exists());
    fs::write(peer_config, configured)?;

    let evidence = root.join("evidence");
    let existing = evidence_paths(&evidence)?;
    let mut owner = start_resident_with(cli, &root, &socket, 4, &peer_args)?;
    let pid = owner.0.as_ref().ok_or("no pair broker")?.id().to_string();
    let workers = Command::new("/usr/bin/pgrep").args(["-P", &pid]).output()?;
    assert!(workers.status.success(), "{workers:?}");
    assert_eq!(
        String::from_utf8(workers.stdout)?
            .split_whitespace()
            .count(),
        2
    );
    let submitter = Signer::load(secret)?;
    let at = Address::of(&socket)?;
    let call = client.call_mailbox(&at.to(&socket, &submitter), &[1])?;
    assert_eq!(call.outcome(), MailboxOutcome::Replied);
    let expected_peer = PackageDigest::of(&fs::read(peer.join("fixture.tinymachine"))?);
    let epoch = live_peer_epoch(&evidence, &existing, expected_peer, &trust)?;
    let endpoint = at.to(&socket, &submitter);
    for opcode in [7, 8] {
        let input = [
            &[opcode],
            &expected_peer.as_bytes()[..16],
            &epoch.to_be_bytes()[..],
        ]
        .concat();
        let source = client.call_mailbox(&endpoint, &input)?;
        assert_eq!(source.reply(), Some("peer route denied\n"));
        let audit =
            client.read_mailbox_receipt(&receipt_path(&root, source.attempt_id()), &trust)?;
        assert!(
            audit
                .events()
                .contains(&Event::Mailbox(MailboxEvent::PeerDenied))
        );
    }
    let stopper = Signer::load(&stopper)?;
    let stopped = client.stop_mailbox(&at.to(&socket, &stopper))?;
    let tm_client::StopResult::Confirmed { attempt_id } = stopped else {
        return Err("explicit pair stop was not confirmed".into());
    };
    let output = owner.0.take().ok_or("no pair broker")?.wait_with_output()?;
    assert!(output.status.success(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report["attempt_id"], attempt_id);
    let peer_id = report["peer"]["attempt_id"]
        .as_str()
        .ok_or("missing peer launch ID")?;
    assert_ne!(peer_id, attempt_id);
    let primary = receipt(client, &root, &attempt_id, &trust)?;
    let peer = receipt(client, &root, peer_id, &trust)?;
    for closed in [&primary, &peer] {
        assert_eq!(closed.outcome(), Outcome::ConfirmedStop);
        assert!(closed.events().contains(&Event::Ready));
        assert_eq!(closed.events().last(), Some(&Event::HostStopped));
    }
    assert_ne!(
        primary.scope().expected_application,
        peer.scope().expected_application
    );
    for entry in fs::read_dir(&evidence)? {
        let dir = entry?.path();
        if dir.is_dir()
            && let tm_audit::Recovery::Closed(closed) = tm_audit::inspect_journal(&dir, &trust)?
            && closed.scope().expected_application == expected_peer
        {
            assert!(
                closed.mailbox_request().is_none(),
                "a denied proposal reached peer admission"
            );
        }
    }
    let call = client.read_mailbox_receipt(&receipt_path(&root, call.attempt_id()), &trust)?;
    assert_eq!(call.scope(), primary.scope());

    let existing = evidence_paths(&evidence)?;
    let granted = [peer_args.as_slice(), &["--allow-peer-messages"]].concat();
    let mut owner = start_resident_with(cli, &root, &socket, 8, &granted)?;
    let new_epoch = live_peer_epoch(&evidence, &existing, expected_peer, &trust)?;
    assert_ne!(new_epoch, epoch);
    let at = Address::of(&socket)?;
    let endpoint = at.to(&socket, &submitter);
    let submit = |opcode, incarnation: u64| {
        let input = [
            &[opcode],
            &expected_peer.as_bytes()[..16],
            &incarnation.to_be_bytes()[..],
        ]
        .concat();
        client.call_mailbox(&endpoint, &input)
    };
    let stale = submit(7, epoch)?;
    assert_eq!(stale.reply(), Some("peer epoch stale\n"));
    let stale = client.read_mailbox_receipt(&receipt_path(&root, stale.attempt_id()), &trust)?;
    assert!(
        stale
            .events()
            .contains(&Event::Mailbox(MailboxEvent::PeerStaleEpoch))
    );
    let source = submit(7, new_epoch)?;
    assert!(
        source
            .reply()
            .is_some_and(|text| text.starts_with("listing /\n"))
    );
    let target = routed_attempt(client, &root, source.attempt_id(), &trust)?;
    let received = client.read_mailbox_receipt(&receipt_path(&root, &target), &trust)?;
    let request = received.mailbox_request().ok_or("peer Call not admitted")?;
    assert_eq!(
        request.origin_attempt,
        Some(u128::from_str_radix(source.attempt_id(), 16)?.to_be_bytes())
    );
    assert_eq!(request.current_epoch, new_epoch);
    // The broker routed this itself; no one signed it.
    assert!(request.sender.is_none());
    assert_eq!(received.scope().expected_application, expected_peer);
    assert_eq!(
        received.outcome(),
        Outcome::Mailbox(MailboxOutcome::Replied)
    );

    let source = submit(8, new_epoch)?;
    assert_eq!(source.reply(), Some("peer cast durably accepted\n"));
    let target = routed_attempt(client, &root, source.attempt_id(), &trust)?;
    let target_receipt = receipt_path(&root, &target);
    assert!(
        !target_receipt.exists(),
        "acceptance waited for peer execution"
    );
    wait_for_receipt(&root, &target)?;
    let received = client.read_mailbox_receipt(&target_receipt, &trust)?;
    assert_eq!(received.outcome(), Outcome::Mailbox(MailboxOutcome::Exited));
    assert!(
        !received
            .events()
            .contains(&Event::Mailbox(MailboxEvent::ReplyObserved))
    );
    let third = submit(9, new_epoch)?;
    routed_attempt(client, &root, third.attempt_id(), &trust)?;

    // The eighth admission is the source itself. The peer shares the same
    // residency budget and must not accept a ninth invocation.
    let full = submit(8, new_epoch)?;
    assert_eq!(full.reply(), Some("peer queue full\n"));
    let full_audit =
        client.read_mailbox_receipt(&receipt_path(&root, full.attempt_id()), &trust)?;
    assert!(
        full_audit
            .events()
            .contains(&Event::Mailbox(MailboxEvent::PeerQueueFull))
    );
    assert!(
        owner
            .0
            .take()
            .ok_or("no routed broker")?
            .wait_with_output()?
            .status
            .success()
    );
    Ok(())
}

fn evidence_paths(evidence: &Path) -> std::io::Result<Vec<PathBuf>> {
    fs::read_dir(evidence)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect()
}

fn live_peer_epoch(
    evidence: &Path,
    existing: &[PathBuf],
    expected: PackageDigest,
    trust: &[u8],
) -> TestResult<u64> {
    #[derive(serde::Deserialize)]
    struct FirstRecord {
        scope: tm_audit::Scope,
    }
    for dir in evidence_paths(evidence)? {
        if existing.contains(&dir) || !dir.is_dir() {
            continue;
        }
        // The first commit: its length, then the root and the first record, each
        // after its own length.
        let log = fs::read(dir.join("audit/journal.audit"))?;
        let mut rest = log.get(4..).ok_or("first commit")?;
        let mut first: &[u8] = &[];
        for _ in ["root", "record"] {
            let (size, after) = rest.split_first_chunk::<4>().ok_or("framing")?;
            (first, rest) = after
                .split_at_checked(u32::from_be_bytes(*size) as usize)
                .ok_or("framing")?;
        }
        let record: FirstRecord = toml::from_str(std::str::from_utf8(
            tm_keys::split_evidence(first).ok_or("signature")?.1,
        )?)?;
        if record.scope.expected_application == expected {
            assert!(matches!(
                tm_audit::inspect_journal(&dir, trust)?,
                tm_audit::Recovery::Incomplete
            ));
            let name = dir
                .file_name()
                .and_then(|id| id.to_str())
                .ok_or("peer attempt ID")?;
            return Ok(u64::from_str_radix(name.get(..16).ok_or("peer epoch")?, 16)?.max(1));
        }
    }
    Err("no live peer attempt".into())
}

fn routed_attempt(client: &Client, root: &Path, source: &str, trust: &[u8]) -> TestResult<String> {
    let receipt = client.read_mailbox_receipt(&receipt_path(root, source), trust)?;
    for event in receipt.events() {
        if let Event::Mailbox(MailboxEvent::PeerAdmitted { attempt }) = event {
            return Ok(format!("{:032x}", u128::from_be_bytes(*attempt)));
        }
    }
    Err("source receipt lacks a peer admission".into())
}

fn private_worker_rejects_bad_commands_and_closes_on_eof(cli: &Path, fixture: &Path) -> TestResult {
    use aws_lc_rs::digest::{SHA384, digest};

    let stray = Command::new(cli)
        .arg(tm_client::NATIVE_WORKER_ARG)
        .output()?;
    assert!(
        !stray.status.success(),
        "worker entry without inherited socket"
    );

    let app = fs::read(fixture.join("fixture-app"))?;
    let app_digest = digest(&SHA384, &app);
    let kernel = fs::read(fixture.join("Image"))?;
    let initramfs = fs::read(fixture.join("initramfs.cpio"))?;
    // Also refuse a mailbox transition before observed boot readiness.
    for operation in [None, Some(2), Some(255)] {
        let (mut host, guest) = UnixStream::pair()?;
        host.set_read_timeout(Some(Duration::from_secs(10)))?;
        host.set_write_timeout(Some(Duration::from_secs(10)))?;
        let input: OwnedFd = guest.try_clone()?.into();
        let output: OwnedFd = guest.into();
        let mut child = Owner(Some(
            Command::new(cli)
                .arg(tm_client::NATIVE_WORKER_ARG)
                .stdin(Stdio::from(input))
                .stdout(Stdio::from(output))
                .spawn()?,
        ));
        // Mailbox protocol, no software disk, 128 MiB.
        host.write_all(b"TMWORK07\x01\0\0\0\0\x80")?;
        host.write_all(app_digest.as_ref())?;
        for (image, bytes) in [(true, &kernel), (true, &initramfs), (false, &app)] {
            if image {
                host.write_all(digest(&SHA384, bytes).as_ref())?;
            }
            host.write_all(&u32::try_from(bytes.len())?.to_be_bytes())?;
            host.write_all(bytes)?;
        }
        let mut status = [255];
        host.read_exact(&mut status)?;
        assert_eq!(status, [0], "worker did not start natively");
        if let Some(operation) = operation {
            host.write_all(&[operation])?;
        }
        host.shutdown(std::net::Shutdown::Write)?;
        assert_eq!(host.read(&mut status)?, 0, "unexpected teardown claim");
        let exit = child.0.take().ok_or("missing native worker")?.wait()?;
        assert_eq!(exit.success(), operation.is_none());
    }
    Ok(())
}

fn worker_start_without_entitlement_is_unconfirmed(
    cli: &Path,
    root: &Path,
    client: &Client,
    trust: &[u8],
) -> TestResult {
    let unentitled = root.join("no-hvf");
    fs::copy(cli, &unentitled)?;
    let signing = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-"])
        .arg(&unentitled)
        .output()?;
    assert!(signing.status.success(), "{signing:?}");
    // Only the CLI is its own worker, so only it can see this before starting.
    let denied = command(&unentitled, root)
        .env("TINYMACHINES_HOME", root.join("home"))
        .args([
            "machine",
            "run",
            "--detach",
            "fixture.tinymachine",
            "--config",
        ])
        .args(["owner.toml", "--json"])
        .output()?;
    assert!(!denied.status.success(), "{denied:?}");
    let report: serde_json::Value = serde_json::from_slice(&denied.stdout)?;
    assert_eq!(report["reason"], "backend_preflight");
    let launch = receipt(
        client,
        root,
        report["attempt_id"].as_str().ok_or("missing launch ID")?,
        trust,
    )?;
    assert_eq!(
        launch.outcome(),
        Outcome::Refused(tm_audit::Reason::BackendPreflight)
    );
    assert!(!launch.events().contains(&Event::Ready));
    Ok(())
}

fn refuses_nonprivate_socket(cli: &Path, root: &Path, client: &Client, trust: &[u8]) -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let parent = root.join("public");
    fs::create_dir(&parent)?;
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o755))?;
    let socket = parent.join("s");
    let bad = driver(cli, root)
        .args([
            "serve",
            "fixture.tinymachine",
            "--config",
            "owner.toml",
            "--credential",
            "token",
            "--socket",
        ])
        .arg(&socket)
        .arg("--json")
        .output()?;
    assert!(!bad.status.success(), "{bad:?}");
    assert!(!socket.exists());
    let outcome: serde_json::Value = serde_json::from_slice(&bad.stdout)?;
    let id = outcome["attempt_id"]
        .as_str()
        .ok_or("missing refusal attempt")?;
    let stopped = receipt(client, root, id, trust)?;
    assert_eq!(
        stopped.outcome(),
        Outcome::Failed(tm_audit::Reason::MailboxUnavailable)
    );
    Ok(())
}

fn resident_casts(
    cli: &Path,
    root: &Path,
    client: &Client,
    secret: &[u8],
    trust: &[u8],
) -> TestResult {
    let socket = root.join("r");
    let credential = Signer::load(secret)?;
    let mut owner = start_resident(cli, root, &socket, 3)?;
    let at = Address::of(&socket)?;
    let endpoint = at.to(&socket, &credential);
    let denied = Signer::load(&new_key()?)?;
    let refused = client
        .cast_mailbox(&at.to(&socket, &denied), &[1])
        .map_err(|error| format!("refused resident Cast: {error}"))?;
    let CastResult::Refused {
        attempt_id,
        reason: MailboxReason::WrongCaller,
    } = refused
    else {
        panic!("expected a Cast refusal: {refused:?}")
    };
    let rejected = client.read_mailbox_receipt(&receipt_path(root, &attempt_id), trust)?;
    assert_eq!(
        rejected.outcome(),
        Outcome::Mailbox(MailboxOutcome::Refused(MailboxReason::WrongCaller))
    );
    assert!(
        !rejected
            .events()
            .contains(&Event::Mailbox(MailboxEvent::DispatchFenced))
    );

    let first = client
        .cast_mailbox(&endpoint, &[2])
        .map_err(|e| format!("first resident Cast: {e}"))?;
    let CastResult::Accepted {
        attempt_id: first_id,
    } = first
    else {
        panic!("expected durable Cast acceptance: {first:?}")
    };
    let command_refusal = driver(cli, root)
        .args([
            "cast",
            "--input",
            "input",
            "--credential",
            "wrong",
            "--socket",
        ])
        .arg(&socket)
        .arg("--json")
        .output()?;
    assert!(!command_refusal.status.success());
    let response: serde_json::Value = serde_json::from_slice(&command_refusal.stdout)?;
    assert_eq!(response["status"], "refused");
    assert!(response.get("reply").is_none());
    let call = client.call_mailbox(&endpoint, &[1]).map_err(|error| {
        let prior = client.read_mailbox_receipt(&receipt_path(root, &first_id), trust);
        format!("resident Call after Cast: {error}; prior receipt: {prior:?}")
    })?;
    assert_eq!(call.outcome(), MailboxOutcome::Replied);
    assert!(
        call.reply()
            .is_some_and(|text| text.starts_with("listing /\n"))
    );
    let cli_cast = driver(cli, root)
        .args([
            "cast",
            "--input",
            "input",
            "--credential",
            "token",
            "--socket",
        ])
        .arg(&socket)
        .arg("--json")
        .output()?;
    assert!(cli_cast.status.success(), "{cli_cast:?}");
    let response: serde_json::Value = serde_json::from_slice(&cli_cast.stdout)?;
    assert_eq!(response["status"], "accepted");
    assert_eq!(response["durable"], true);
    assert!(response.get("reply").is_none());
    let last_id = response["attempt_id"]
        .as_str()
        .ok_or("no Cast attempt ID")?;
    let stopped = owner.0.take().expect("owner child").wait_with_output()?;
    assert!(stopped.status.success(), "{stopped:?}");
    let launch: serde_json::Value = serde_json::from_slice(&stopped.stdout)?;
    let stop_id = launch["attempt_id"]
        .as_str()
        .ok_or("missing stop attempt")?;
    assert_eq!(
        receipt(client, root, stop_id, trust)?.outcome(),
        Outcome::ConfirmedStop
    );
    assert!(matches!(
        client.read_mailbox_receipt(&receipt_path(root, stop_id), trust),
        Err(tm_audit::Error::Format),
    ));

    let call_record = client.read_mailbox_receipt(&receipt_path(root, call.attempt_id()), trust)?;
    let path = receipt_path(root, call.attempt_id());
    fs::write(root.join("evidence.public"), trust)?;
    for (format, expected) in [
        (None, "signed by token"),
        (Some("--json"), "\"sender\":\"token\""),
    ] {
        let verified = command(cli, root)
            .args(["audit", "verify", "--trust-key", "evidence.public"])
            .args(format)
            .arg(&path)
            .output()?;
        assert!(verified.status.success(), "{verified:?}");
        assert!(String::from_utf8(verified.stdout)?.contains(expected));
    }
    let call_identity = call_record
        .mailbox_request()
        .ok_or("missing Call identity")?;
    for id in [&first_id, last_id] {
        let cast = client.read_mailbox_receipt(&receipt_path(root, id), trust)?;
        assert_eq!(cast.outcome(), Outcome::Mailbox(MailboxOutcome::Exited));
        let cast_identity = cast.mailbox_request().ok_or("missing Cast identity")?;
        assert_eq!(cast_identity.current_epoch, call_identity.current_epoch);
        assert_eq!(cast_identity.workload_id, call_identity.workload_id);
        assert_ne!(cast_identity.message_id, call_identity.message_id);
        assert!(
            cast.events()
                .contains(&Event::Mailbox(MailboxEvent::Committed))
        );
        assert!(
            cast.events()
                .contains(&Event::Mailbox(MailboxEvent::ChildExited(0)))
        );
        assert!(
            !cast
                .events()
                .contains(&Event::Mailbox(MailboxEvent::ReplyObserved))
        );
    }
    Ok(())
}

fn saturated_mailbox_refuses_before_dispatch(
    cli: &Path,
    root: &Path,
    client: &Client,
    secret: &[u8],
    trust: &[u8],
) -> TestResult {
    let socket = root.join("q");
    let credential = Signer::load(secret)?;
    let mut owner = start_resident(cli, root, &socket, 5)?;
    let at = Address::of(&socket)?;
    let endpoint = at.to(&socket, &credential);
    let mut accepted = Vec::new();
    for _ in 0..4 {
        let cast = client.cast_mailbox(&endpoint, &[2])?;
        let CastResult::Accepted { attempt_id } = cast else {
            panic!("slot should be available: {cast:?}")
        };
        accepted.push(attempt_id);
    }
    let overflow = client.cast_mailbox(&endpoint, &[1])?;
    let CastResult::Refused {
        attempt_id,
        reason: MailboxReason::QueueFull,
    } = overflow
    else {
        panic!("active and queued work should fill the four slots: {overflow:?}");
    };
    let refused = client.read_mailbox_receipt(&receipt_path(root, &attempt_id), trust)?;
    assert_eq!(
        refused.outcome(),
        Outcome::Mailbox(MailboxOutcome::Refused(MailboxReason::QueueFull))
    );
    assert!(
        !refused
            .events()
            .contains(&Event::Mailbox(MailboxEvent::Committed))
    );
    assert!(
        !refused
            .events()
            .contains(&Event::Mailbox(MailboxEvent::DispatchFenced))
    );
    wait_for_receipt(root, &accepted[0])?;
    // The receipt pathname can become visible before the directory barrier
    // and slot release. Retry only an explicit, recorded capacity refusal.
    let mut final_acceptance = None;
    for _ in 0..5 {
        match client.cast_mailbox(&endpoint, &[1])? {
            CastResult::Accepted { attempt_id } => {
                final_acceptance = Some(attempt_id);
                break;
            }
            CastResult::Refused {
                reason: MailboxReason::QueueFull,
                ..
            } => (),
            other => panic!("unexpected Cast response after slot release: {other:?}"),
        }
    }
    accepted.push(final_acceptance.ok_or("no slot became available after completion")?);
    let stopped = owner.0.take().expect("owner child").wait_with_output()?;
    assert!(stopped.status.success(), "{stopped:?}");
    for id in accepted {
        let cast = client.read_mailbox_receipt(&receipt_path(root, &id), trust)?;
        assert_eq!(cast.outcome(), Outcome::Mailbox(MailboxOutcome::Exited));
    }
    Ok(())
}

fn wait_for_receipt(root: &Path, attempt: &str) -> TestResult {
    let receipt = receipt_path(root, attempt);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !receipt.exists() {
        if Instant::now() >= deadline {
            return Err("native mailbox terminal receipt did not appear".into());
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    Ok(())
}

fn resident_live_attach(
    cli: &Path,
    root: &Path,
    client: &Client,
    secret: &[u8],
    trust: &[u8],
) -> TestResult {
    use tm_client::{AttachResult, LiveEvent, OutputSource};
    let watcher = new_key()?;
    fs::write(root.join("observer"), &watcher)?;
    fs::write(root.join("streamer"), new_key()?)?;
    let observer = Signer::load(&watcher)?;
    let submitter = Signer::load(secret)?;
    let socket = root.join("v");
    let mut owner = start_resident(cli, root, &socket, 1)?;
    let at = Address::of(&socket)?;
    let submit = at.to(&socket, &submitter);
    let watch = at.to(&socket, &observer);
    let CastResult::Accepted { attempt_id } = client.cast_mailbox(&submit, &[3])? else {
        panic!("expected a tracked Cast with live output");
    };
    let wrong = client.attach_mailbox(&submit, &attempt_id, |_| {
        panic!("submit grant exposed output")
    })?;
    let AttachResult::Refused {
        attempt_id: rejection,
        reason: MailboxReason::WrongCaller,
    } = wrong
    else {
        panic!("wrong observer must be refused")
    };
    let refused = receipt(client, root, &rejection, trust)?;
    assert_eq!(
        refused.outcome(),
        Outcome::MailboxObservation(tm_audit::ObservationDecision::Refused(
            MailboxReason::WrongCaller
        ))
    );

    let absent = client.attach_mailbox(&watch, &"0".repeat(32), |_| {
        panic!("wrong invocation exposed output")
    })?;
    assert!(matches!(
        absent,
        AttachResult::Refused {
            reason: MailboxReason::Unavailable,
            ..
        }
    ));
    let mut departed_at = None;
    let detached = client
        .attach_mailbox(&watch, &attempt_id, |event| {
            if let LiveEvent::Chunk {
                source: OutputSource::Stdout,
                sequence,
                text,
            } = event
            {
                assert!(text.starts_with("fixture-log:"));
                let second = client
                    .attach_mailbox(&watch, &attempt_id, |_| panic!("second viewer got output"))?;
                assert!(matches!(
                    second,
                    AttachResult::Refused {
                        reason: MailboxReason::QueueFull,
                        ..
                    }
                ));
                departed_at = Some(sequence);
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            Ok(())
        })
        .expect_err("the first viewer detaches while the guest is active");
    assert_eq!(detached.kind(), std::io::ErrorKind::Interrupted);
    let departed_at = departed_at.ok_or("no live stdout before detaching")?;
    assert!(
        !receipt_path(root, &attempt_id).exists(),
        "output must precede completion"
    );

    let attached = driver(cli, root)
        .args([
            "attach",
            &attempt_id,
            "--credential",
            "observer",
            "--socket",
        ])
        .arg(&socket)
        .arg("--json")
        .output()?;
    assert!(attached.status.success(), "{attached:?}");
    let events: Vec<serde_json::Value> = String::from_utf8(attached.stdout)?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(events[0]["status"], "attached");
    let start = events[0]["stdout_next"]
        .as_u64()
        .ok_or("missing stdout start position")?;
    assert!(
        start > departed_at,
        "attachment must not replay earlier output"
    );
    assert!(events.iter().any(|event| event["source"] == "stdout"
        && event["sequence"].as_u64().is_some_and(|seq| seq >= start)));
    let terminal = events.last().ok_or("missing attachment end")?;
    assert_eq!(terminal["status"], "ended");
    assert_eq!(terminal["output_complete"], true);
    assert!(terminal.get("reply").is_none());
    let stopped = owner.0.take().expect("owner child").wait_with_output()?;
    assert!(stopped.status.success(), "{stopped:?}");
    let cast = client.read_mailbox_receipt(&receipt_path(root, &attempt_id), trust)?;
    assert_eq!(cast.outcome(), Outcome::Mailbox(MailboxOutcome::Exited));
    invalid_guest_output_is_withheld(cli, root, client, secret, trust)
}

fn invalid_guest_output_is_withheld(
    cli: &Path,
    root: &Path,
    client: &Client,
    secret: &[u8],
    trust: &[u8],
) -> TestResult {
    let submit = Signer::load(secret)?;
    let socket = root.join("i");
    let mut owner = start_resident(cli, root, &socket, 1)?;
    let at = Address::of(&socket)?;
    let CastResult::Accepted { attempt_id } =
        client.cast_mailbox(&at.to(&socket, &submit), &[4])?
    else {
        panic!("expected a live invalid-encoding fixture Cast");
    };
    let watched = driver(cli, root)
        .args([
            "attach",
            &attempt_id,
            "--credential",
            "observer",
            "--socket",
        ])
        .arg(&socket)
        .output()?;
    assert!(watched.status.success(), "{watched:?}");
    let display = String::from_utf8(watched.stdout)?;
    assert!(
        display.contains("stderr: fixture: safe stderr"),
        "{display}"
    );
    assert!(
        !display.contains("stdout:"),
        "uninspectable stdout was exposed"
    );
    assert!(display.contains("output incomplete"));
    let stopped = owner.0.take().expect("owner child").wait_with_output()?;
    assert!(stopped.status.success(), "{stopped:?}");
    let cast = client.read_mailbox_receipt(&receipt_path(root, &attempt_id), trust)?;
    assert!(cast.events().contains(&Event::Mailbox(MailboxEvent::Output(
        tm_audit::MailboxOutput::Incomplete
    ))));
    Ok(())
}

fn foreground_stream_calls(
    cli: &Path,
    root: &Path,
    client: &Client,
    secret: &[u8],
    trust: &[u8],
) -> TestResult {
    use tm_client::{LiveEvent, StreamCallResult};
    let socket = root.join("l");
    let submit = Signer::load(secret)?;
    let observer = Signer::load(&fs::read(root.join("streamer"))?)?;
    let mut owner = start_resident(cli, root, &socket, 3)?;
    let at = Address::of(&socket)?;
    let endpoint = at.to(&socket, &submit);
    let watching = at.to(&socket, &observer);
    let rejected =
        client.stream_mailbox_call(&endpoint, &[2], |_| panic!("unauthorized call got output"))?;
    let StreamCallResult::Ended { result, .. } = rejected else {
        panic!("expected an audited refusal")
    };
    assert_eq!(
        result.outcome(),
        MailboxOutcome::Refused(MailboxReason::WrongCaller)
    );
    let refused = client.read_mailbox_receipt(&receipt_path(root, result.attempt_id()), trust)?;
    assert!(
        !refused
            .events()
            .contains(&Event::Mailbox(MailboxEvent::DispatchFenced))
    );

    let mut id = None;
    let mut chunks = 0;
    let called = client.stream_mailbox_call(&watching, &[2], |event| {
        match event {
            LiveEvent::Started {
                attempt_id,
                stdout,
                stderr,
            } => {
                assert_eq!((stdout, stderr), (0, 0));
                id = Some(attempt_id);
            }
            LiveEvent::Chunk { .. } => {
                if chunks == 0 {
                    assert!(
                        !receipt_path(root, id.as_deref().expect("start before chunk")).exists(),
                        "output must precede terminal receipt"
                    );
                }
                chunks += 1;
            }
        }
        Ok(())
    })?;
    let StreamCallResult::Ended {
        complete: true,
        result,
    } = called
    else {
        panic!("expected complete Call output")
    };
    assert!(chunks > 0);
    assert_eq!(Some(result.attempt_id()), id.as_deref());
    assert_eq!(result.reply(), Some("follow complete\n"));

    fs::write(root.join("follow-input"), [2])?;
    let foreground = driver(cli, root)
        .args([
            "call",
            "-it",
            "--input",
            "follow-input",
            "--credential",
            "streamer",
            "--socket",
        ])
        .arg(&socket)
        .arg("--json")
        .stdin(Stdio::null())
        .output()?;
    assert!(foreground.status.success(), "{foreground:?}");
    let events: Vec<serde_json::Value> = String::from_utf8(foreground.stdout)?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(events[0]["status"], "attached");
    assert!(events.iter().any(|event| event["source"] == "stdout"));
    assert!(events.iter().any(|event| event["source"] == "stderr"));
    let last = events.last().ok_or("missing streamed reply")?;
    assert_eq!(last["status"], "replied");
    assert_eq!(last["reply"], "follow complete\n");
    assert_eq!(last["output_complete"], true);
    let receipt = client.read_mailbox_receipt(
        &receipt_path(
            root,
            last["attempt_id"]
                .as_str()
                .ok_or("missing reply receipt id")?,
        ),
        trust,
    )?;
    assert_eq!(receipt.outcome(), Outcome::Mailbox(MailboxOutcome::Replied));
    fs::write(root.join("bad-output"), [4])?;
    let display = driver(cli, root)
        .args([
            "call",
            "--stream",
            "--input",
            "bad-output",
            "--credential",
            "streamer",
            "--socket",
        ])
        .arg(&socket)
        .output()?;
    assert!(display.status.success(), "{display:?}");
    let text = String::from_utf8(display.stdout)?;
    assert!(
        text.contains("stderr: fixture: safe stderr")
            && text.contains("follow complete")
            && text.contains("Live output incomplete")
    );
    assert!(!text.contains("stdout:"));
    let stopped = owner.0.take().expect("owner child").wait_with_output()?;
    assert!(stopped.status.success(), "{stopped:?}");
    Ok(())
}

fn native_output_filter_and_slow_viewer(
    cli: &Path,
    root: &Path,
    client: &Client,
    trust: &[u8],
) -> TestResult {
    use tm_audit::MailboxOutput;
    use tm_client::{LiveEvent, StreamCallResult};

    let socket = root.join("sv");
    let observer = Signer::load(&fs::read(root.join("streamer"))?)?;
    let mut owner = start_resident(cli, root, &socket, 1)?;
    let at = Address::of(&socket)?;
    let endpoint = at.to(&socket, &observer);
    let mut id = None;
    let slow = client.stream_mailbox_call(&endpoint, &[6], |event| {
        if let LiveEvent::Started { attempt_id, .. } = event {
            // Keep the socket open without draining any guest output until
            // the worker has independently committed its terminal receipt.
            wait_for_receipt(root, &attempt_id)
                .map_err(|_| std::io::Error::other("slow viewer held up native completion"))?;
            id = Some(attempt_id);
        }
        Ok(())
    })?;
    assert!(matches!(slow, StreamCallResult::Incomplete));
    let done = client.read_mailbox_receipt(
        &receipt_path(root, &id.ok_or("slow viewer never attached")?),
        trust,
    )?;
    assert_eq!(done.outcome(), Outcome::Mailbox(MailboxOutcome::Replied));
    assert!(done.events().contains(&Event::Mailbox(MailboxEvent::Output(
        MailboxOutput::Complete
    ))));
    let stopped = owner.0.take().ok_or("no owner")?.wait_with_output()?;
    assert!(stopped.status.success(), "{stopped:?}");
    Ok(())
}

fn stop_during_live_call(
    cli: &Path,
    root: &Path,
    client: &Client,
    submit_secret: &[u8],
    trust: &[u8],
) -> TestResult {
    use tm_client::{LiveEvent, OutputSource, StopResult, StreamCallResult};
    fs::write(root.join("stopper"), new_key()?)?;
    let submit = Signer::load(submit_secret)?;
    let observer = Signer::load(&fs::read(root.join("streamer"))?)?;
    let socket = root.join("x");
    let mut owner = start_resident(cli, root, &socket, 2)?;
    let at = Address::of(&socket)?;
    let endpoint = at.to(&socket, &submit);
    let mut stop_id = None;
    let mut refusals = Vec::new();
    let mut queued_id = None;
    let watching = at.to(&socket, &observer);
    let interrupted = client.stream_mailbox_call(&watching, &[3], |event| {
        if stop_id.is_none()
            && matches!(
                event,
                LiveEvent::Chunk {
                    source: OutputSource::Stdout,
                    ..
                }
            )
        {
            let denied = client.stop_mailbox(&endpoint)?;
            let StopResult::Refused {
                attempt_id,
                reason: MailboxReason::WrongCaller,
            } = denied
            else {
                panic!("submit credential must not grant stop: {denied:?}");
            };
            refusals.push(attempt_id);
            let denied = driver(cli, root)
                .args(["stop", "--credential", "observer", "--socket"])
                .arg(&socket)
                .arg("--json")
                .output()?;
            assert!(
                !denied.status.success(),
                "observer credential must not grant stop"
            );
            let denied: serde_json::Value = serde_json::from_slice(&denied.stdout)?;
            assert_eq!(denied["status"], "refused");
            refusals.push(
                denied["attempt_id"]
                    .as_str()
                    .ok_or_else(|| std::io::Error::other("missing stop refusal id"))?
                    .to_owned(),
            );
            let CastResult::Accepted { attempt_id } = client.cast_mailbox(&endpoint, &[1])? else {
                panic!("expected an accepted Cast waiting behind the live Call");
            };
            queued_id = Some(attempt_id);
            let stopped = driver(cli, root)
                .args(["stop", "--credential", "stopper", "--socket"])
                .arg(&socket)
                .arg("--json")
                .output()?;
            assert!(stopped.status.success(), "{stopped:?}");
            let response: serde_json::Value = serde_json::from_slice(&stopped.stdout)?;
            assert_eq!(response["status"], "confirmed_stop");
            stop_id = response["attempt_id"].as_str().map(str::to_owned);
        }
        Ok(())
    })?;
    let StreamCallResult::Ended {
        complete: false,
        result,
    } = interrupted
    else {
        panic!("expected an interrupted Call and incomplete stream")
    };
    assert!(result.reply().is_none());
    assert_eq!(
        result.outcome(),
        MailboxOutcome::Unknown(MailboxReason::Interrupted)
    );
    let call = client.read_mailbox_receipt(&receipt_path(root, result.attempt_id()), trust)?;
    assert_eq!(
        call.outcome(),
        Outcome::Mailbox(MailboxOutcome::Unknown(MailboxReason::Interrupted))
    );
    assert!(
        !call
            .events()
            .contains(&Event::Mailbox(MailboxEvent::ReplyObserved))
    );
    let stop_id = stop_id.ok_or("stop was never confirmed")?;
    let stopped = receipt(client, root, &stop_id, trust)?;
    assert_eq!(stopped.outcome(), Outcome::ConfirmedStop);
    assert_eq!(stopped.events().last(), Some(&Event::HostStopped));
    assert_ne!(stop_id, result.attempt_id());
    let queued = client.read_mailbox_receipt(
        &receipt_path(root, &queued_id.ok_or("missing queued Cast")?),
        trust,
    )?;
    assert_eq!(
        queued.outcome(),
        Outcome::Mailbox(MailboxOutcome::Failed(MailboxReason::Unavailable))
    );
    assert!(
        !queued
            .events()
            .contains(&Event::Mailbox(MailboxEvent::DispatchFenced))
    );
    assert_eq!(refusals.len(), 2);
    for id in refusals {
        let rejected = receipt(client, root, &id, trust)?;
        assert_eq!(
            rejected.outcome(),
            Outcome::MailboxStop(tm_audit::MailboxControlDecision::Refused(
                MailboxReason::WrongCaller
            ))
        );
    }
    let owner = owner.0.take().expect("owner child").wait_with_output()?;
    assert!(owner.status.success(), "{owner:?}");
    Ok(())
}

fn crash_across_dispatch_fence(
    cli: &Path,
    root: &Path,
    client: &Client,
    secret: &[u8],
    trust: &[u8],
) -> TestResult {
    use std::os::unix::process::ExitStatusExt;
    use tm_audit::{MailboxPhase, Recovery, inspect_journal, inspect_open_mailbox};
    use tm_client::{LiveEvent, OutputSource, StreamCallResult};

    let socket = root.join("cr");
    let submit = Signer::load(secret)?;
    let observer = Signer::load(&fs::read(root.join("streamer"))?)?;
    let mut owner = start_resident(cli, root, &socket, 2)?;
    let at = Address::of(&socket)?;
    let endpoint = at.to(&socket, &submit);
    let mut call = None;
    let mut cast = None;
    let watching = at.to(&socket, &observer);
    let result = client.stream_mailbox_call(&watching, &[3], |event| {
        match event {
            LiveEvent::Started { attempt_id, .. } => call = Some(attempt_id),
            LiveEvent::Chunk {
                source: OutputSource::Stdout,
                ..
            } if cast.is_none() => {
                // The running guest has produced output, but the long Call has
                // not replied. The sole VM worker cannot yet fence this Cast.
                let CastResult::Accepted { attempt_id } = client.cast_mailbox(&endpoint, &[1])?
                else {
                    return Err(std::io::Error::other("queued Cast was not accepted"));
                };
                cast = Some(attempt_id);
                let child = owner
                    .0
                    .as_mut()
                    .ok_or_else(|| std::io::Error::other("no owner"))?;
                child.kill()?;
            }
            _ => {}
        }
        Ok(())
    })?;
    assert!(matches!(result, StreamCallResult::Incomplete));
    let status = owner.0.take().ok_or("no owner")?.wait_with_output()?.status;
    assert_eq!(status.signal(), Some(9));
    let call = call.ok_or("no active Call")?;
    let cast = cast.ok_or("no committed Cast")?;
    for (id, phase) in [
        (&call, MailboxPhase::DispatchFenced),
        (&cast, MailboxPhase::CommittedBeforeDispatch),
    ] {
        let dir = root.join("evidence").join(id);
        assert!(matches!(
            inspect_journal(&dir, trust)?,
            Recovery::Incomplete
        ));
        assert_eq!(
            inspect_open_mailbox(&dir, trust)?
                .ok_or("missing signed prefix")?
                .phase,
            phase
        );
    }
    // A fresh broker acquires the same evidence slot, not the old socket.
    let socket = root.join("rr");
    let mut restarted = start_resident_with(cli, root, &socket, 1, &["--reconcile-fenced", &call])?;
    let recovered = client.read_mailbox_receipt(&receipt_path(root, &call), trust)?;
    assert_eq!(
        recovered.events().last(),
        Some(&Event::Mailbox(MailboxEvent::Terminal(
            MailboxOutcome::Unknown(MailboxReason::Interrupted)
        )))
    );
    assert!(
        !recovered
            .events()
            .contains(&Event::Mailbox(MailboxEvent::ReplyObserved))
    );
    let evidence = root.join("evidence");
    assert!(!evidence.join(&call).join("mailbox-input").exists());
    assert!(matches!(
        inspect_journal(&evidence.join(&call), trust)?,
        Recovery::Closed(verified) if verified.outcome() == recovered.outcome()
    ));
    assert_eq!(
        inspect_open_mailbox(&evidence.join(&cast), trust)?
            .ok_or("lost queued Cast")?
            .phase,
        MailboxPhase::CommittedBeforeDispatch
    );
    let at = Address::of(&socket)?;
    let fresh = client.call_mailbox(&at.to(&socket, &submit), &[1])?;
    assert_eq!(fresh.outcome(), MailboxOutcome::Replied);
    let stopped = restarted
        .0
        .take()
        .ok_or("no restarted owner")?
        .wait_with_output()?;
    assert!(stopped.status.success(), "{stopped:?}");
    assert!(matches!(
        inspect_journal(&evidence.join(&cast), trust)?,
        Recovery::Incomplete
    ));
    let dir = evidence.join(&cast);
    let prior = inspect_open_mailbox(&dir, trust)?.ok_or("no pending admission")?;
    let input = dir.join("mailbox-input");
    let staged = fs::read(&input)?;
    assert_resume_refused(cli, root, &cast, "observer")?;
    for invalid in [vec![0; 31], vec![0; 33 + tm_client::MAX_BODY_LEN]] {
        fs::write(&input, invalid)?;
        assert_resume_refused(cli, root, &cast, "token")?;
    }
    let mut altered = staged.clone();
    *altered.last_mut().ok_or("missing staged input")? ^= 1;
    fs::write(&input, altered)?;
    assert_resume_refused(cli, root, &cast, "token")?;
    fs::write(&input, staged)?;
    assert_eq!(inspect_open_mailbox(&dir, trust)?, Some(prior.clone()));

    let output = resume_pending(cli, root, &cast, "token")?;
    assert!(output.status.success(), "{output:?}");
    assert!(!input.exists());
    let Recovery::Closed(receipt) = inspect_journal(&dir, trust)? else {
        return Err("resumed Cast did not seal its audit log".into());
    };
    assert_eq!(receipt.mailbox_request(), Some(&prior.request));
    assert_eq!(receipt.outcome(), Outcome::Mailbox(MailboxOutcome::Exited));
    let [
        Event::Mailbox(MailboxEvent::Requested(_)),
        Event::Mailbox(MailboxEvent::SenderVerified(_)),
        Event::Mailbox(MailboxEvent::Committed),
        Event::Mailbox(MailboxEvent::Reauthorized { epoch }),
        Event::Mailbox(MailboxEvent::DispatchFenced),
        ..,
    ] = receipt.events()
    else {
        return Err("resume did not reauthorize before dispatch".into());
    };
    assert_ne!(*epoch, prior.request.original_epoch);
    assert_resume_refused(cli, root, &cast, "token")?;
    Ok(())
}

fn resume_pending(
    cli: &Path,
    root: &Path,
    id: &str,
    credential: &str,
) -> TestResult<std::process::Output> {
    Ok(driver(cli, root)
        .args([
            "serve",
            "fixture.tinymachine",
            "--config",
            "owner.toml",
            "--credential",
            credential,
            "--resume-pending",
            id,
            "--socket",
        ])
        .arg(root.join("rs"))
        .arg("--json")
        .output()?)
}

fn assert_resume_refused(cli: &Path, root: &Path, id: &str, credential: &str) -> TestResult {
    let output = resume_pending(cli, root, id, credential)?;
    assert!(
        !output.status.success(),
        "resume must not dispatch: {output:?}"
    );
    let result: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(result["reason"], "evidence_unavailable");
    Ok(())
}

fn worker_loss_keeps_stop_unconfirmed(
    cli: &Path,
    root: &Path,
    client: &Client,
    trust: &[u8],
) -> TestResult {
    use tm_client::{LiveEvent, OutputSource, StreamCallResult};

    let socket = root.join("wk");
    let observer = Signer::load(&fs::read(root.join("streamer"))?)?;
    let mut broker = start_resident(cli, root, &socket, 1)?;
    let broker_pid = broker.0.as_ref().ok_or("no fixture broker")?.id();
    let children = Command::new("/usr/bin/pgrep")
        .args(["-P", &broker_pid.to_string()])
        .output()?;
    assert!(
        children.status.success(),
        "no native VM worker under fixture broker"
    );
    let output = String::from_utf8(children.stdout)?;
    let mut children = output.split_whitespace();
    let worker_pid: u32 = children.next().ok_or("no native VM worker")?.parse()?;
    assert!(
        children.next().is_none(),
        "expected exactly one native VM worker"
    );

    let at = Address::of(&socket)?;
    let watching = at.to(&socket, &observer);
    let mut interrupted = false;
    let result = client.stream_mailbox_call(&watching, &[3], |event| {
        if !interrupted
            && matches!(
                event,
                LiveEvent::Chunk {
                    source: OutputSource::Stdout,
                    ..
                }
            )
        {
            let signal = Command::new("/bin/kill")
                .args(["-KILL", &worker_pid.to_string()])
                .status()?;
            assert!(signal.success(), "failed to interrupt the fixture worker");
            interrupted = true;
        }
        Ok(())
    })?;
    assert!(interrupted);
    let StreamCallResult::Ended {
        complete: false,
        result,
    } = result
    else {
        return Err("broker did not report the interrupted invocation".into());
    };
    assert_eq!(
        result.outcome(),
        MailboxOutcome::Unknown(MailboxReason::DeliveryUnknown)
    );
    let call = client.read_mailbox_receipt(&receipt_path(root, result.attempt_id()), trust)?;
    assert_eq!(call.outcome(), Outcome::Mailbox(result.outcome()));
    assert!(
        !call
            .events()
            .contains(&Event::Mailbox(MailboxEvent::ReplyObserved))
    );

    let stopped = broker
        .0
        .take()
        .ok_or("no fixture broker")?
        .wait_with_output()?;
    assert!(!stopped.status.success(), "{stopped:?}");
    let report: serde_json::Value = serde_json::from_slice(&stopped.stdout)?;
    assert_ne!(report["status"], "confirmed_stop");
    let id = report["attempt_id"]
        .as_str()
        .ok_or("no launch attempt ID")?;
    let launch = receipt(client, root, id, trust)?;
    assert_eq!(
        launch.outcome(),
        Outcome::Unknown(tm_audit::Reason::StopUnconfirmed)
    );
    Ok(())
}

fn cancellation_at_dispatch_fence(
    cli: &Path,
    root: &Path,
    client: &Client,
    secret: &[u8],
    trust: &[u8],
) -> TestResult {
    use tm_client::{CancelResult, LiveEvent, OutputSource, StreamCallResult};
    let socket = root.join("cn");
    let submit = Signer::load(secret)?;
    let observer = Signer::load(&fs::read(root.join("streamer"))?)?;
    let mut owner = start_resident(cli, root, &socket, 2)?;
    let at = Address::of(&socket)?;
    let endpoint = at.to(&socket, &submit);
    let mut active = None;
    let mut cancelled = None;
    let mut cancelled_staging = None;
    let mut refusals = Vec::new();
    let watching = at.to(&socket, &observer);
    let result = client.stream_mailbox_call(&watching, &[3], |event| {
        match event {
            LiveEvent::Started { attempt_id, .. } => active = Some(attempt_id),
            LiveEvent::Chunk {
                source: OutputSource::Stdout,
                ..
            } if cancelled.is_none() => {
                let id = active
                    .as_deref()
                    .ok_or_else(|| std::io::Error::other("no active Call"))?;
                let CancelResult::Refused {
                    attempt_id,
                    reason: MailboxReason::Conflict,
                } = client.cancel_mailbox(&endpoint, id)?
                else {
                    return Err(std::io::Error::other(
                        "cancellation crossed a committed fence",
                    ));
                };
                refusals.push((attempt_id, MailboxReason::Conflict));
                let CastResult::Accepted { attempt_id } = client.cast_mailbox(&endpoint, &[1])?
                else {
                    return Err(std::io::Error::other("queued Cast was not accepted"));
                };
                let watcher =
                    Signer::load(&fs::read(root.join("observer")).map_err(std::io::Error::other)?)
                        .map_err(std::io::Error::other)?;
                let viewing = at.to(&socket, &watcher);
                let CancelResult::Refused {
                    attempt_id: refusal,
                    reason: MailboxReason::WrongCaller,
                } = client.cancel_mailbox(&viewing, &attempt_id)?
                else {
                    return Err(std::io::Error::other(
                        "view credential was allowed to cancel",
                    ));
                };
                refusals.push((refusal, MailboxReason::WrongCaller));
                cancelled_staging = Some(fs::read(
                    root.join("evidence")
                        .join(&attempt_id)
                        .join("mailbox-input"),
                )?);
                let output = driver(cli, root)
                    .args(["cancel", &attempt_id, "--credential", "token", "--socket"])
                    .arg(&socket)
                    .arg("--json")
                    .output()?;
                assert!(output.status.success(), "{output:?}");
                let result: serde_json::Value = serde_json::from_slice(&output.stdout)?;
                assert_eq!(result["status"], "cancelled");
                assert_eq!(result["attempt_id"], attempt_id);
                cancelled = Some(attempt_id);
            }
            _ => {}
        }
        Ok(())
    })?;
    let StreamCallResult::Ended { result, .. } = result else {
        panic!("fenced Call did not finish");
    };
    assert_eq!(result.outcome(), MailboxOutcome::Replied);
    let id = cancelled.ok_or("no cancellation")?;
    let cancelled = client.read_mailbox_receipt(&receipt_path(root, &id), trust)?;
    assert_eq!(
        cancelled.outcome(),
        Outcome::Mailbox(MailboxOutcome::Cancelled)
    );
    assert!(
        !cancelled
            .events()
            .contains(&Event::Mailbox(MailboxEvent::DispatchFenced))
    );
    assert!(matches!(
        tm_audit::inspect_journal(&root.join("evidence").join(&id), trust)?,
        tm_audit::Recovery::Closed(verified) if verified.outcome() == cancelled.outcome()
    ));
    for (id, reason) in refusals {
        let denied = receipt(client, root, &id, trust)?;
        assert_eq!(
            denied.outcome(),
            Outcome::MailboxCancel(tm_audit::MailboxControlDecision::Refused(reason))
        );
    }
    let stopped = owner.0.take().ok_or("no owner")?.wait_with_output()?;
    assert!(stopped.status.success(), "{stopped:?}");
    let dir = root.join("evidence").join(&id);
    let input = dir.join("mailbox-input");
    assert!(!input.exists());
    // Even a retained, correctly authenticated staging file is not authority.
    fs::write(&input, cancelled_staging.ok_or("no saved staging file")?)?;
    assert_resume_refused(cli, root, &id, "token")?;
    fs::remove_file(input)?;
    assert!(matches!(
        tm_audit::inspect_journal(&dir, trust)?,
        tm_audit::Recovery::Closed(verified) if verified.outcome() == cancelled.outcome()
    ));
    Ok(())
}

fn start_resident(cli: &Path, root: &Path, socket: &Path, submissions: u16) -> TestResult<Owner> {
    start_resident_with(cli, root, socket, submissions, &[])
}

fn start_resident_with(
    cli: &Path,
    root: &Path,
    socket: &Path,
    submissions: u16,
    options: &[&str],
) -> TestResult<Owner> {
    start_resident_command(driver(cli, root), root, socket, submissions, options)
}

fn start_resident_command(
    mut serve: Command,
    root: &Path,
    socket: &Path,
    submissions: u16,
    options: &[&str],
) -> TestResult<Owner> {
    serve.args(["serve"]);
    serve.args(options);
    if root.join("observer").exists() {
        serve.args(["--observe-credential", "observer"]);
    }
    if root.join("streamer").exists() {
        serve.args(["--stream-credential", "streamer"]);
    }
    if root.join("stopper").exists() {
        serve.args(["--stop-credential", "stopper"]);
    }
    let mut owner = Owner(Some(
        serve
            .args([
                "fixture.tinymachine",
                "--config",
                "owner.toml",
                "--credential",
                "token",
                "--submissions",
            ])
            .arg(submissions.to_string())
            .arg("--socket")
            .arg(socket)
            .arg("--json")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    ));
    let deadline = Instant::now() + Duration::from_secs(10);
    let probe = Signer::load(&new_key()?)?;
    loop {
        if let Some(status) = owner.0.as_mut().expect("owner child").try_wait()? {
            panic!("resident mailbox exited before ready: {status}");
        }
        if socket.exists() && socket.with_extension("endpoint").exists() {
            let at = Address::of(socket)?;
            // Only retry connect-level refusal before sending anything. The
            // readiness probe itself is a refused, unauthorized operation.
            match Client::local().call_mailbox(&at.to(socket, &probe), b"") {
                Ok(refused) => {
                    assert_eq!(
                        refused.outcome(),
                        MailboxOutcome::Refused(MailboxReason::WrongCaller)
                    );
                    return Ok(owner);
                }
                Err(err) if err.kind() == std::io::ErrorKind::ConnectionRefused => (),
                Err(err) => return Err(err.into()),
            }
        }
        assert!(
            Instant::now() < deadline,
            "resident owner startup timed out"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn receipt_path(root: &Path, attempt: &str) -> PathBuf {
    root.join("evidence")
        .join(attempt)
        .join("audit/execution.receipt")
}

fn sample_live_output(cli: &Path, root: &Path, client: &Client, count: usize) -> TestResult<u128> {
    use tm_client::{LiveEvent, OutputSource, StreamCallResult};
    use tm_vmm::backends::{host_ticks, ticks_to_nanos};

    let long_run = count == 1000;
    let socket = root.join("bt");
    let observer = Signer::load(&fs::read(root.join("streamer"))?)?;
    let mut cmd = driver(cli, root);
    cmd.env("RUST_LOG", "tm_runtime::mailbox_clock=debug");
    let mut owner = start_resident_command(cmd, root, &socket, 1, &[])?;
    let at = Address::of(&socket)?;
    let watching = at.to(&socket, &observer);
    let mut partial = String::new();
    let mut samples = Vec::with_capacity(count);
    let start = host_ticks();
    let result = client.stream_mailbox_call(&watching, &[10, u8::from(long_run)], |event| {
        let received = host_ticks();
        if let LiveEvent::Chunk {
            source: OutputSource::Stdout,
            text,
            ..
        } = event
        {
            partial.push_str(&text);
            while let Some(end) = partial.find('\n') {
                if end != 16 || samples.len() == count {
                    return Err(std::io::Error::other("invalid guest timing stream"));
                }
                let ticks =
                    u64::from_str_radix(&partial[..end], 16).map_err(std::io::Error::other)?;
                samples.push((ticks, received));
                partial.drain(..=end);
            }
            if partial.len() > 16 {
                return Err(std::io::Error::other("unbounded guest timing record"));
            }
        }
        Ok(())
    })?;
    let StreamCallResult::Ended {
        complete: true,
        result,
    } = result
    else {
        return Err("incomplete live timing stream".into());
    };
    assert_eq!(result.outcome(), MailboxOutcome::Replied);
    assert_eq!(samples.len(), count);
    assert!(partial.is_empty());
    let output = owner
        .0
        .take()
        .ok_or("no timing owner")?
        .wait_with_output()?;
    assert!(output.status.success(), "{output:?}");
    let stderr = String::from_utf8(output.stderr)?;
    let offset: u64 = stderr
        .lines()
        .find_map(|line| {
            line.split_once("vtimer_offset_ticks=")?
                .1
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
        .ok_or("worker counter alignment unavailable")?;
    assert!(samples.windows(2).all(|pair| pair[0].0 < pair[1].0));
    let first_write = samples[0].0.wrapping_add(offset);
    let last_receive = samples.last().ok_or("missing samples")?.1;
    let mut nanos = Vec::with_capacity(count);
    for (guest, received) in samples {
        let written = guest.wrapping_add(offset);
        assert!((start..=received).contains(&written), "counter not aligned");
        nanos.push(u128::from(ticks_to_nanos(received - written)?));
    }
    let seconds = ticks_to_nanos(last_receive - first_write)? as f64 / 1e9;
    if long_run {
        Ok(report_timings("live_output", 17, &mut nanos, seconds))
    } else {
        Ok(0)
    }
}

fn report_timings(kind: &str, bytes: usize, nanos: &mut [u128], seconds: f64) -> u128 {
    nanos.sort_unstable();
    let percentile = |p: usize| nanos[(nanos.len() * p).div_ceil(100) - 1];
    eprintln!(
        "native mailbox {kind}: n={} payload_bytes={bytes} p50_us={} p95_us={} p99_us={} samples_per_second={:.1}",
        nanos.len(),
        percentile(50) / 1000,
        percentile(95) / 1000,
        percentile(99) / 1000,
        nanos.len() as f64 / seconds
    );
    percentile(95)
}

fn sample_resident_calls(
    cli: &Path,
    root: &Path,
    client: &Client,
    secret: &[u8],
    samples: u16,
) -> TestResult<[u128; 2]> {
    if !(1..=1024).contains(&samples) {
        return Err("latency samples must be between 1 and 1024".into());
    }
    let credential = Signer::load(secret)?;
    let mut p95 = [0; 2];
    for ((kind, name), p95) in [("call_reply", "bc"), ("idle_cast_acceptance", "ba")]
        .into_iter()
        .zip(&mut p95)
    {
        let socket = root.join(name);
        let mut owner = start_resident(cli, root, &socket, samples)?;
        let at = Address::of(&socket)?;
        let endpoint = at.to(&socket, &credential);
        let mut durations = Vec::with_capacity(usize::from(samples));
        let wall = Instant::now();
        for _ in 0..samples {
            let begin = Instant::now();
            if kind == "call_reply" {
                let result = client.call_mailbox(&endpoint, &[1])?;
                durations.push(begin.elapsed().as_nanos());
                assert_eq!(result.outcome(), MailboxOutcome::Replied);
            } else {
                let result = client.cast_mailbox(&endpoint, &[1])?;
                durations.push(begin.elapsed().as_nanos());
                let CastResult::Accepted { attempt_id } = result else {
                    panic!("idle Cast acceptance: {result:?}")
                };
                // Measure an idle submission. Exclude time spent waiting for
                // this Cast to complete before issuing the next one.
                wait_for_receipt(root, &attempt_id)?;
            }
        }
        let stopped = owner.0.take().expect("owner child").wait_with_output()?;
        assert!(stopped.status.success(), "{stopped:?}");
        *p95 = report_timings(kind, 1, &mut durations, wall.elapsed().as_secs_f64());
    }
    Ok(p95)
}

fn command(cli: &Path, root: &Path) -> Command {
    let mut command = Command::new(cli);
    command
        .current_dir(root)
        .env_remove("RUST_LOG")
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT");
    command
}

/// The test driver that serves a machine on a socket and credentials of our own,
/// with `cli` as its VM worker. `cargo test` builds it;
/// `--test mailbox_cli` alone does not.
fn driver(cli: &Path, root: &Path) -> Command {
    let mut command = command(
        &Path::new(env!("CARGO_BIN_EXE_tinymachine"))
            .with_file_name("examples")
            .join("mailbox_driver"),
        root,
    );
    command.env("TM_DRIVER_CLI", cli);
    command
}

fn signed_cli(rng: &SystemRandom) -> TestResult<(Scratch, PathBuf)> {
    let mut nonce = [0; 6];
    rng.fill(&mut nonce).map_err(|_| "nonce unavailable")?;
    let name: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
    let path = std::env::temp_dir().join(format!("tm-{name}"));
    DirBuilder::new().mode(0o700).create(&path)?;
    let scratch = Scratch(path);
    let cli = scratch.0.join("tm");
    fs::copy(env!("CARGO_BIN_EXE_tinymachine"), &cli)?;
    let signing = Command::new("/usr/bin/codesign")
        .args([
            "--force",
            "--sign",
            "-",
            "--entitlements",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/crates/tm-vmm/examples/hvf.entitlements"
            ),
        ])
        .arg(&cli)
        .output()?;
    assert!(signing.status.success(), "{signing:?}");
    Ok((scratch, cli))
}

fn receipt(
    client: &Client,
    root: &Path,
    attempt: &str,
    trust: &[u8],
) -> TestResult<tm_client::VerifiedReceipt> {
    Ok(client.verify_execution_receipt(
        fs::File::open(
            root.join("evidence")
                .join(attempt)
                .join("audit/execution.receipt"),
        )?,
        trust,
        None,
    )?)
}

fn prepare(root: &Path, fixture: &Path) -> TestResult<Vec<u8>> {
    let key = || {
        PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
            .and_then(|key| key.to_pkcs8v1())
            .map_err(|_| "key unavailable")
    };
    let app_key = key()?;
    let base_key = key()?;
    let audit_key = key()?;
    let signer = |bytes: &[u8]| {
        PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, bytes).map_err(|_| "invalid fixture key")
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    for (publisher, key) in [
        ("fixture", app_key.as_ref()),
        ("boot-fixture", base_key.as_ref()),
    ] {
        let signer = signer(key)?;
        let public: String = signer
            .public_key()
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        fs::write(
            root.join(format!("{publisher}.toml")),
            format!(
                "version = 1\nsuite = \"tm-dev-mldsa87-sha384-v1\"\ngeneration = 1\nvalid_from = {now}\nvalid_until = {}\npublisher = \"{publisher}\"\npublic_key = \"{public}\"\nrevoked_keys = []\nrevoked_manifests = []\n",
                now + 600
            ),
        )?;
    }
    let client = Client::at(root.join("sealer"));
    let base = client.seal_boot_bundle_for(
        GuestArch::Aarch64,
        &fs::read(fixture.join("Image"))?,
        &fs::read(fixture.join("initramfs.cpio"))?,
        PackageDigest::of(&fs::read(fixture.join("boot.provenance"))?),
        base_key.as_ref(),
    )?;
    let archive = client.seal_application_for(
        GuestArch::Aarch64,
        &fs::read(fixture.join("fixture-app"))?,
        tm_client::boot_digest(&base)?,
        app_key.as_ref(),
    )?;
    let expected = PackageDigest::of(&archive);
    fs::write(root.join("fixture.boot"), base)?;
    fs::write(root.join("fixture.tinymachine"), archive)?;
    fs::write(root.join("evidence.key"), audit_key.as_ref())?;
    DirBuilder::new()
        .mode(0o700)
        .create(root.join("evidence"))?;
    fs::write(
        root.join("owner.toml"),
        format!(
            r#"expected_application = "{expected}"
app_trust = "fixture.toml"
app_publisher = "fixture"
app_minimum_generation = 1
boot_bundle = "fixture.boot"
boot_trust = "boot-fixture.toml"
boot_publisher = "boot-fixture"
boot_minimum_generation = 1
max_vcpus = 1
max_memory_mib = 128
evidence = "evidence"
evidence_key = "evidence.key"
"#
        ),
    )?;
    Ok(signer(audit_key.as_ref())?.public_key().as_ref().to_vec())
}

/// Stops a background owner that a failed assertion would otherwise leave behind.
struct Managed<'a> {
    cli: &'a Path,
    root: &'a Path,
    id: String,
}

impl Drop for Managed<'_> {
    fn drop(&mut self) {
        let _ = runs(self.cli, self.root, &["machine", "stop", &self.id]);
    }
}

/// Read one attempt both ways; a diagnosed failure must read the same in each.
fn inspect(cli: &Path, root: &Path, attempt: &str) -> TestResult<serde_json::Value> {
    let read = |format: &[&str]| -> TestResult<Vec<u8>> {
        let output = command(cli, root)
            .args(["machine", "inspect", attempt])
            .args(["--evidence-root", "evidence", "--trust", "evidence.public"])
            .args(format)
            .output()?;
        assert!(output.status.success(), "{output:?}");
        Ok(output.stdout)
    };
    let evidence: serde_json::Value = serde_json::from_slice(&read(&["--json"])?)?;
    let text = String::from_utf8(read(&[])?)?;
    let why = &evidence["diagnosis"];
    assert_eq!(text.contains("failed at: "), !why.is_null(), "{text}");
    if let Some(ran) = why["guest_may_have_run"].as_bool() {
        let ran = if ran { "yes" } else { "no" };
        assert!(
            text.contains(&format!("guest work may have run: {ran}")),
            "{text}"
        );
    }
    if let Some(next) = why["next"].as_str() {
        assert!(text.contains(&format!("next: {next}")), "{text}");
    }
    Ok(evidence)
}

fn runs_text(cli: &Path, root: &Path, args: &[&str]) -> TestResult<(bool, String)> {
    let output = command(cli, root)
        .env("TINYMACHINES_HOME", root.join("home"))
        .args(args)
        .output()?;
    let text = [output.stdout, output.stderr].concat();
    Ok((output.status.success(), String::from_utf8(text)?))
}

fn runs(cli: &Path, root: &Path, args: &[&str]) -> TestResult<(bool, serde_json::Value)> {
    let output = command(cli, root)
        .env("TINYMACHINES_HOME", root.join("home"))
        .args(["--json"])
        .args(args)
        .output()?;
    let last = output
        .stdout
        .split(|byte| *byte == b'\n')
        .rfind(|line| !line.is_empty())
        .ok_or_else(|| format!("no JSON from runs {args:?}: {output:?}"))?;
    Ok((output.status.success(), serde_json::from_slice(last)?))
}

#[test]
fn managed_runs_outlive_each_command_on_native_hvf() -> TestResult {
    let Some(fixture) = native_input("TM_SLICE5_MAILBOX_PROBE_DIR") else {
        return Ok(());
    };
    let rng = SystemRandom::new();
    let (scratch, cli) = signed_cli(&rng)?;
    let root = scratch.0.as_path();
    let client = Client::local();
    let trust = prepare(root, Path::new(&fixture))?;
    DirBuilder::new().mode(0o700).create(root.join("home"))?;
    fs::write(root.join("listing"), [1])?;
    fs::write(root.join("follow"), [2])?;
    fs::write(root.join("wrong"), [b'0'; 64])?;
    let start = [
        "machine",
        "run",
        "--detach",
        "fixture.tinymachine",
        "--config",
        "owner.toml",
    ];

    let (ok, empty) = runs_text(&cli, root, &["machine", "ps"])?;
    assert!(ok && empty.contains("no runs"), "{empty}");
    // A refused admission reaches the caller with its receipt, and records no run.
    let pinned = PackageDigest::of(&fs::read(root.join("fixture.tinymachine"))?);
    let refused = fs::read_to_string(root.join("owner.toml"))?.replace(
        &pinned.to_string(),
        &PackageDigest::of(b"another application").to_string(),
    );
    fs::write(root.join("refused.toml"), refused)?;
    let refuse = [
        "machine",
        "run",
        "--detach",
        "fixture.tinymachine",
        "--config",
        "refused.toml",
    ];
    let (ok, report) = runs(&cli, root, &refuse)?;
    assert!(!ok);
    assert_eq!(report["status"], "refused", "{report}");
    fs::write(root.join("evidence.public"), &trust)?;
    let refused_attempt = report["attempt_id"].as_str().ok_or("attempt ID")?;
    let evidence = inspect(&cli, root, refused_attempt)?;
    assert_eq!(evidence["status"], "closed", "{evidence}");
    assert_eq!(evidence["diagnosis"]["stage"], "admission", "{evidence}");
    assert_eq!(evidence["diagnosis"]["guest_may_have_run"], false);
    let (ok, report) = runs_text(&cli, root, &refuse)?;
    assert!(!ok && report.contains("execution receipt:"), "{report}");
    for unknown in ["not-a-run", "00000000000000000000000000000000"] {
        let (ok, report) = runs_text(&cli, root, &["machine", "logs", unknown])?;
        assert!(!ok, "{report}");
    }

    let (ok, started) = runs(&cli, root, &start)?;
    assert!(ok, "{started}");
    assert_eq!(started["status"], "running");
    let id = started["run_id"].as_str().ok_or("run ID")?.to_owned();
    let managed = Managed {
        cli: &cli,
        root,
        id: id.clone(),
    };

    // The starting command has exited; later ones find the run by its ID.
    let (ok, listed) = runs(&cli, root, &["machine", "ps"])?;
    assert!(ok);
    assert_eq!(listed["runs"][0]["run_id"], id.as_str());
    assert_eq!(listed["runs"][0]["state"], "running");
    let (ok, second) = runs(&cli, root, &start)?;
    assert!(!ok);
    assert_eq!(second["reason"], "slot_unavailable", "{second}");

    // Set this user's key aside: each command then signs with a new one, which
    // the run was not started with.
    let keys = root.join("home/state/keys");
    let kept = ["client.pkcs8", "client.public"]
        .map(|name| (keys.join(name), keys.join(format!("{name}.kept"))));
    for (key, aside) in &kept {
        fs::rename(key, aside)?;
    }
    for args in [
        vec!["machine", "call", &id, "--input", "listing"],
        vec!["machine", "stop", &id],
        vec!["machine", "logs", &id],
        vec!["machine", "wait", &id],
    ] {
        let (ok, denied) = runs(&cli, root, &args)?;
        assert!(!ok, "{args:?}: {denied}");
        // A caller the broker turned away leaves its own explained record.
        if args[1] == "call" {
            let attempt = denied["attempt_id"].as_str().ok_or("attempt ID")?;
            let why = inspect(&cli, root, attempt)?;
            assert_eq!(why["diagnosis"]["stage"], "submission", "{why}");
            assert_eq!(why["diagnosis"]["guest_may_have_run"], false);
        }
    }
    for (key, aside) in &kept {
        fs::rename(aside, key)?;
    }
    for input in ["listing", "follow"] {
        let (ok, reply) = runs(&cli, root, &["machine", "call", &id, "--input", input])?;
        assert!(ok, "{reply}");
        assert_eq!(reply["status"], "replied");
    }
    let (ok, streamed) = runs(
        &cli,
        root,
        &["machine", "call", &id, "--input", "follow", "--stream"],
    )?;
    assert!(ok, "{streamed}");
    assert_eq!(streamed["output_complete"], true);
    let (ok, listed) = runs_text(&cli, root, &["machine", "ps"])?;
    assert!(ok && listed.contains("running"), "{listed}");
    let ps = command(&cli, root)
        .env("TINYMACHINES_HOME", root.join("home"))
        .args(["machine", "ps"])
        .output()?;
    assert_eq!(String::from_utf8(ps.stdout)?.trim(), listed.trim());

    // An application failure, then an invocation interrupted by the stop below.
    fs::write(root.join("invalid"), [0xff])?;
    let (ok, failed) = runs(&cli, root, &["machine", "call", &id, "--input", "invalid"])?;
    assert!(!ok, "{failed}");
    let attempt = failed["attempt_id"].as_str().ok_or("attempt ID")?;
    let evidence = inspect(&cli, root, attempt)?;
    assert_eq!(evidence["diagnosis"]["stage"], "execution", "{evidence}");
    let (ok, printed) = runs_text(&cli, root, &["machine", "logs", &id])?;
    assert!(ok && printed.contains("stdout: "), "{printed}");
    let (ok, logs) = runs(&cli, root, &["machine", "logs", &id])?;
    assert!(ok, "{logs}");
    assert!(
        logs["output"].as_array().is_some_and(|out| !out.is_empty()),
        "{logs}"
    );

    let waiting = command(&cli, root)
        .env("TINYMACHINES_HOME", root.join("home"))
        .args(["--json", "machine", "wait", &id])
        .stdout(Stdio::piped())
        .spawn()?;
    fs::write(root.join("long"), [3])?;
    let mut calling = command(&cli, root)
        .env("TINYMACHINES_HOME", root.join("home"))
        .args([
            "--json", "machine", "call", &id, "--input", "long", "--stream",
        ])
        .stdout(Stdio::piped())
        .spawn()?;
    let mut lines = BufReader::new(calling.stdout.take().ok_or("call output")?).lines();
    // The first line means the invocation is dispatched and being watched.
    let attached: serde_json::Value = serde_json::from_str(&lines.next().ok_or("no output")??)?;
    let (ok, stopped) = runs(&cli, root, &["machine", "stop", &id])?;
    assert!(ok, "{stopped}");
    assert_eq!(stopped["state"], "stopped");
    let waited = waiting.wait_with_output()?;
    assert!(waited.status.success(), "{waited:?}");
    let receipt = client.verify_execution_receipt(
        fs::File::open(stopped["execution_receipt"].as_str().ok_or("receipt")?)?,
        &trust,
        None,
    )?;
    assert!(
        matches!(receipt.outcome(), Outcome::ConfirmedStop),
        "{:?}",
        receipt.outcome()
    );
    for line in lines {
        line?;
    }
    calling.wait()?;
    let attempt = attached["attempt_id"].as_str().ok_or("attempt ID")?;
    let unknown = inspect(&cli, root, attempt)?;
    assert_eq!(unknown["outcome"]["kind"], "mailbox", "{unknown}");
    assert_eq!(unknown["outcome"]["reason"]["kind"], "unknown", "{unknown}");
    assert_eq!(unknown["diagnosis"]["guest_may_have_run"], true);
    let evidence = inspect(&cli, root, &id)?;
    assert_eq!(evidence["status"], "closed", "{evidence}");
    assert!(evidence["diagnosis"].is_null(), "{evidence}");
    let (ok, after) = runs(&cli, root, &["machine", "call", &id, "--input", "listing"])?;
    assert!(!ok, "{after}");
    let (ok, logs_after) = runs(&cli, root, &["machine", "logs", &id])?;
    assert!(ok);
    // The interrupted invocation's output is appended after what was already there.
    let before = logs["output"].as_array().ok_or("logs")?;
    let after = logs_after["output"].as_array().ok_or("logs")?;
    assert!(after.starts_with(before), "{logs_after}");
    let (ok, summary) = runs_text(&cli, root, &["machine", "wait", &id])?;
    assert!(ok && summary.contains("confirmed VM stop"), "{summary}");
    let (ok, summary) = runs_text(&cli, root, &["machine", "stop", &id])?;
    assert!(!ok && summary.contains("not running"), "{summary}");
    drop(managed);

    // An owner that dies without recording a result is never reported stopped.
    let (ok, started) = runs(&cli, root, &start)?;
    assert!(ok, "{started}");
    let lost = started["run_id"].as_str().ok_or("run ID")?.to_owned();
    let killed = Command::new("/usr/bin/pkill")
        .args(["-KILL", "-f"])
        .arg(format!("{} --json machine supervise", cli.display()))
        .status()?;
    assert!(killed.success());
    let (ok, waited) = runs(&cli, root, &["machine", "wait", &lost])?;
    assert!(!ok);
    assert!(
        waited["error"]
            .as_str()
            .is_some_and(|error| error.contains("not confirmed")),
        "{waited}"
    );
    Ok(())
}
