//! Every seal and new key lands in the signed operation log.

#![cfg(unix)]

use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::process::{Command, Output};

fn tinymachine(home: &Path, args: &[&str]) -> std::io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_tinymachine"))
        .args(args)
        .current_dir(home)
        .env("TINYMACHINES_HOME", home.join("home"))
        .env_remove("RUST_LOG")
        .output()
}

#[test]
fn sealing_and_key_creation_are_recorded_and_tampering_is_refused()
-> Result<(), Box<dyn std::error::Error>> {
    let root = std::env::temp_dir().join(format!("tm-operations-cli-{}", std::process::id()));
    DirBuilder::new().mode(0o700).create(&root)?;
    let log = || -> Result<(bool, serde_json::Value), Box<dyn std::error::Error>> {
        let output = tinymachine(&root, &["audit", "operations", "--json"])?;
        Ok((
            output.status.success(),
            serde_json::from_slice(&output.stdout)?,
        ))
    };
    fs::write(root.join("app"), b"application")?;
    let base = "11".repeat(48);
    let sealed = tinymachine(
        &root,
        &[
            "package",
            "seal-fixture",
            "--app",
            "app",
            "--base-digest",
            &base,
            "sealed",
        ],
    )?;
    assert!(sealed.status.success(), "{sealed:?}");
    let (ok, report) = log()?;
    assert!(ok, "{report}");
    let kinds: Vec<_> = report["operations"]
        .as_array()
        .ok_or("operations")?
        .iter()
        .map(|entry| entry["operation"]["kind"].as_str().unwrap_or_default())
        .collect();
    // The evidence signer, then the app signer, then what it signed.
    assert_eq!(kinds, ["key_created", "key_created", "application_sealed"]);
    assert_eq!(report["operations"][2]["operation"]["base"], base);
    let text = tinymachine(&root, &["audit", "operations"])?;
    let text = String::from_utf8(text.stdout)?;
    assert!(text.contains("3 operations verified"), "{text}");

    // The same log, read from named paths, and only with the key that signed it.
    let named = |key| {
        let args = ["audit", "operations", "--evidence-root"];
        let paths = ["home/state/evidence", "--trust-key", key];
        tinymachine(&root, &[&args[..], &paths].concat())
    };
    let explicit = named("home/state/keys/evidence.public")?;
    assert!(explicit.status.success(), "{explicit:?}");
    assert_eq!(String::from_utf8(explicit.stdout)?, text);
    let other = named("home/state/keys/app.public")?;
    assert!(!other.status.success(), "{other:?}");

    let path = root.join("home/state/evidence/operations.log");
    let mut bytes = fs::read(&path)?;
    *bytes.last_mut().ok_or("empty log")? ^= 1;
    fs::write(&path, bytes)?;
    let (ok, refused) = log()?;
    assert!(!ok, "{refused}");
    // A damaged log stops further sealing before a signature is published.
    let blocked = tinymachine(
        &root,
        &[
            "package",
            "seal-fixture",
            "--app",
            "app",
            "--base-digest",
            &base,
            "again",
        ],
    )?;
    assert!(!blocked.status.success(), "{blocked:?}");
    assert!(!root.join("again").exists());
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn a_key_whose_record_fails_is_recorded_before_it_is_used() -> Result<(), Box<dyn std::error::Error>>
{
    let root = std::env::temp_dir().join(format!("tm-unrecorded-{}", std::process::id()));
    DirBuilder::new().mode(0o700).create(&root)?;
    fs::write(root.join("app"), b"application")?;
    let base = "11".repeat(48);
    let seal = |out: &str| {
        let args = ["package", "seal-fixture", "--app", "app", "--base-digest"];
        tinymachine(&root, &[&args[..], &[&base, out]].concat())
    };
    // A directory where the log belongs, so nothing can be recorded.
    let log = root.join("home/state/evidence/operations.log");
    let mut private = DirBuilder::new();
    private.mode(0o700).recursive(true).create(&log)?;
    let refused = seal("first")?;
    assert!(!refused.status.success(), "{refused:?}");
    assert!(!root.join("first").exists());
    fs::remove_dir(&log)?;
    let sealed = seal("second")?;
    assert!(sealed.status.success(), "{sealed:?}");
    let report = tinymachine(&root, &["audit", "operations", "--json"])?;
    let report: serde_json::Value = serde_json::from_slice(&report.stdout)?;
    let kinds: Vec<_> = report["operations"]
        .as_array()
        .ok_or("operations")?
        .iter()
        .map(|entry| entry["operation"]["kind"].as_str().unwrap_or_default())
        .collect();
    assert_eq!(kinds, ["key_created", "key_created", "application_sealed"]);
    fs::remove_dir_all(root)?;
    Ok(())
}
