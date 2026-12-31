//! Offline product-client receipt verification without a backend or collector.

use std::fs::{self, DirBuilder};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use aws_lc_rs::digest::{SHA384, digest};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use tm_audit::{
    AuditJournal, Chunk, Direction, Event, InvocationKind, MailboxEvent, MailboxRequest, Reason,
    Scope,
};
use tm_package::PackageDigest;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let rng = SystemRandom::new();
        let mut nonce = [0; 16];
        rng.fill(&mut nonce)
            .map_err(|_| "audit CLI test entropy unavailable")?;
        let path =
            std::env::temp_dir().join(format!("tm-audit-cli-{:032x}", u128::from_ne_bytes(nonce)));
        let mut builder = DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path)?;
        Ok(Scratch(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn verify(
    key: &Path,
    receipt: &Path,
    prior: &Path,
    show_log: bool,
    json: bool,
) -> std::io::Result<Output> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tinymachine"));
    command
        .args(["audit", "verify", "--trust-key"])
        .arg(key)
        .arg("--prior-checkpoint")
        .arg(prior)
        .arg(receipt)
        .env_remove("RUST_LOG")
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT");
    if show_log {
        command.arg("--show-log");
    }
    if json {
        command.arg("--json");
    }
    command.output()
}

#[test]
fn offline_cli_verifies_complete_scope_and_rejects_tampering()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let pair =
        PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).map_err(|_| "test key generation failed")?;
    let key = pair.to_pkcs8v1().map_err(|_| "test key export failed")?;
    let mut audit =
        AuditJournal::create(&scratch.0, "f9459c62e6fa602bdfce97707573d9ed", key.as_ref())?;
    audit.append(Event::Requested, Scope::default())?;
    audit.append(
        Event::Refused(Reason::ApplicationUnavailable),
        Scope::default(),
    )?;
    let receipt = audit.finish()?;
    let trust = scratch.0.join("enrolled-key");
    let file = scratch.0.join("audit/execution.receipt");
    let prior = scratch.0.join("audit/initial.root");
    fs::write(&trust, pair.public_key().as_ref())?;
    let accepted = verify(&trust, &file, &prior, false, false)?;
    assert!(accepted.status.success(), "{accepted:?}");
    let stdout = std::str::from_utf8(&accepted.stdout)?;
    assert!(stdout.contains("Refused(ApplicationUnavailable)"));
    assert!(stdout.contains("2 scoped audit records verified"));
    assert!(!stdout.contains("--- audit record"));

    let shown = verify(&trust, &file, &prior, true, false)?;
    assert!(shown.status.success(), "{shown:?}");
    let stdout = std::str::from_utf8(&shown.stdout)?;
    // The first commit holds the root, then the record, each after its length.
    let root = fs::read(&prior)?.len();
    let log = fs::read(scratch.0.join("audit/journal.audit"))?;
    let (size, rest) = log[4 + 4 + root..]
        .split_first_chunk::<4>()
        .ok_or("no record")?;
    let first = &rest[..u32::from_be_bytes(*size) as usize];
    let predecessor: String = digest(&SHA384, first)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert!(stdout.contains("--- audit record 0 ---"));
    assert!(stdout.contains("--- audit record 1 ---"));
    assert!(stdout.contains(&format!("predecessor = \"sha384:{predecessor}\"")));
    assert!(stdout.contains(&format!(
        "expected_application = \"sha384:{}\"",
        "0".repeat(96)
    )));
    assert!(!stdout.contains("predecessor = ["));
    assert_eq!(fs::read(&file)?, receipt.bytes()?);

    let json = verify(&trust, &file, &prior, true, true)?;
    assert!(json.status.success() && json.stderr.is_empty(), "{json:?}");
    let result: serde_json::Value = serde_json::from_slice(&json.stdout)?;
    assert_eq!(result["status"], "verified");
    assert_eq!(result["outcome"]["kind"], "refused");
    assert_eq!(result["outcome"]["reason"], "application_unavailable");
    assert_eq!(result["record_count"], 2);
    assert_eq!(result["unsigned_tail"], 0);
    assert_eq!(result["records"][0]["position"], 0);
    assert_eq!(result["records"][1]["event"]["kind"], "refused");
    assert_eq!(
        result["records"][1]["predecessor"],
        format!("sha384:{predecessor}")
    );
    let summary = verify(&trust, &file, &prior, false, true)?;
    assert!(summary.status.success(), "{summary:?}");
    let summary: serde_json::Value = serde_json::from_slice(&summary.stdout)?;
    assert!(summary.get("records").is_none());

    let mut bytes = receipt.bytes()?;
    bytes.pop();
    let tampered = scratch.0.join("truncated.receipt");
    fs::write(&tampered, bytes)?;
    let denied = verify(&trust, &tampered, &prior, true, false)?;
    assert!(!denied.status.success());
    assert!(denied.stdout.is_empty());
    fs::write(&trust, b"not a public key")?;
    let denied = verify(&trust, &file, &prior, false, false)?;
    assert!(!denied.status.success());
    assert!(
        String::from_utf8_lossy(&denied.stderr).contains("expected a raw ML-DSA-87 public key")
    );
    Ok(())
}

#[test]
fn offline_cli_says_which_chunks_a_crash_left_unsigned() -> Result<(), Box<dyn std::error::Error>> {
    let id = "f9459c62e6fa602bdfce97707573d9ed";
    let scratch = Scratch::new()?;
    let dir = scratch.0.join(id);
    fs::create_dir(&dir)?;
    let pair =
        PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).map_err(|_| "test key generation failed")?;
    let key = pair.to_pkcs8v1().map_err(|_| "test key export failed")?;
    let digest = PackageDigest::of(b"fixture");
    let scope = Scope {
        expected_application: digest,
        application: Some(digest),
        expected_boot_bundle: Some(digest),
        boot_bundle: Some(digest),
        policy: Some(digest),
    };
    let request = MailboxRequest {
        workload_id: [4; 16],
        original_epoch: 1,
        current_epoch: 1,
        message_id: [5; 16],
        sender: None,
        kind: InvocationKind::Run,
        verified_run: Some(digest),
        origin_attempt: None,
    };
    let mut audit = AuditJournal::create(&dir, id, key.as_ref())?;
    audit.commit_mailbox(request, None, scope)?;
    audit.append(Event::Mailbox(MailboxEvent::DispatchFenced), scope)?;
    for number in 0..3 {
        audit.chunk(Chunk {
            direction: Direction::Input,
            sender: 0,
            number,
            length: 5,
            digest,
        })?;
        if number == 0 {
            audit.sign_chain()?;
        }
    }
    audit.sync()?;
    drop(audit);
    AuditJournal::close_interrupted_mailbox(&dir, id, key.as_ref(), scope)?;

    let trust = scratch.0.join("enrolled-key");
    fs::write(&trust, pair.public_key().as_ref())?;
    let file = dir.join("audit/execution.receipt");
    let prior = dir.join("audit/chain.root");
    let shown = verify(&trust, &file, &prior, false, false)?;
    assert!(shown.status.success(), "{shown:?}");
    assert!(std::str::from_utf8(&shown.stdout)?.contains("last 2 stream chunks were never signed"));
    let json = verify(&trust, &file, &prior, false, true)?;
    let result: serde_json::Value = serde_json::from_slice(&json.stdout)?;
    assert_eq!(result["unsigned_tail"], 2);
    Ok(())
}
