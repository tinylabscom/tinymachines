//! Default local inspection cannot initialize evidence or invent closure.
#![cfg(unix)]

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};
use tm_audit::{AuditJournal, Event, Scope};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn installed_inspection_reads_an_open_attempt_without_creating_evidence()
-> Result<(), Box<dyn std::error::Error>> {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root = Scratch(
        PathBuf::from("/tmp").join(format!("tm-inspect-cli-{}-{stamp}", std::process::id())),
    );
    fs::DirBuilder::new().mode(0o700).create(&root.0)?;
    let state = root.0.join("state");
    let id = "0123456789abcdef0123456789abcdef";
    let invoke = |id: &str, json| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tinymachine"));
        command
            .env("TINYMACHINES_HOME", &root.0)
            .args(["machine", "inspect", id]);
        if json {
            command.arg("--json");
        }
        command.output()
    };
    let absent = invoke(id, true)?;
    assert!(!absent.status.success());
    assert!(!state.exists());
    let attempt = state.join("evidence").join(id);
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&attempt)?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(state.join("keys"))?;
    let signer = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).map_err(|_| "test signer")?;
    let key = signer.to_pkcs8v1().map_err(|_| "test signer")?;
    fs::write(
        state.join("keys/evidence.public"),
        signer.public_key().as_ref(),
    )?;
    let mut journal = AuditJournal::create(&attempt, id, key.as_ref())?;
    journal.append(Event::Requested, Scope::default())?;
    let text = invoke(id, false)?;
    assert!(text.status.success(), "{text:?}");
    assert!(std::str::from_utf8(&text.stdout)?.contains("no verified terminal outcome"));
    let json = invoke(id, true)?;
    assert!(json.status.success(), "{json:?}");
    let json: serde_json::Value = serde_json::from_slice(&json.stdout)?;
    assert_eq!(json["attempt_id"], id);
    assert_eq!(json["status"], "incomplete");
    assert!(json["outcome"].is_null());
    assert!(!attempt.join("audit/execution.receipt").exists());
    assert!(!state.join("keys/evidence.pkcs8").exists());
    assert!(!invoke("../escape", true)?.status.success());
    Ok(())
}
