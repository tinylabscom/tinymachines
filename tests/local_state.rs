//! Exercise private initialization through the CLI without loading release trust.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let mut nonce = [0; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| "test nonce")?;
        let root =
            std::env::temp_dir().join(format!("tm-state-{:032x}", u128::from_be_bytes(nonce)));
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        Ok(Self(root))
    }

    fn init(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tinymachine"));
        command
            .args(["init", "--json"])
            .env("HOME", &self.0)
            .env("TINYMACHINES_HOME", self.0.join("home"))
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT");
        command
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn mode(path: &Path) -> std::io::Result<u32> {
    Ok(fs::symlink_metadata(path)?.permissions().mode() & 0o7777)
}

#[test]
fn local_packaging_lazily_uses_a_distinct_app_signer() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    assert!(scratch.init().output()?.status.success());
    let keys = scratch.0.join("home/state/keys");
    let evidence = fs::read(keys.join("evidence.pkcs8"))?;
    let secret = keys.join("app.pkcs8");
    let public = keys.join("app.public");
    assert!(!secret.exists());
    let app = scratch.0.join("fixture-app");
    fs::write(&app, b"development app fixture")?;
    let seal = |name| {
        Command::new(env!("CARGO_BIN_EXE_tinymachine"))
            .args([
                "package",
                "seal-fixture",
                "--base-digest",
                &"ab".repeat(48),
                "--app",
            ])
            .arg(&app)
            .arg(scratch.0.join(name))
            .env("TINYMACHINES_HOME", scratch.0.join("home"))
            .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
            .output()
    };
    let first = seal("first.tinymachine")?;
    assert!(first.status.success(), "{first:?}");
    let app_key = fs::read(&secret)?;
    assert_ne!(evidence, app_key);
    assert_eq!(mode(&secret)?, 0o600);
    assert_eq!(mode(&public)?, 0o600);
    assert!(seal("second.tinymachine")?.status.success());
    assert_eq!(fs::read(&secret)?, app_key);
    fs::remove_file(&secret)?;
    assert!(!seal("third.tinymachine")?.status.success());
    assert!(!secret.exists(), "a pinned signer must not be replaced");
    assert_eq!(fs::read(keys.join("evidence.pkcs8"))?, evidence);
    Ok(())
}

#[test]
fn concurrent_init_reuses_exact_signer_with_private_permissions()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let mut children = Vec::new();
    for _ in 0..4 {
        children.push(scratch.init().stdout(Stdio::piped()).spawn()?);
    }
    let root = scratch.0.join("home/state");
    let secret = root.join("keys/evidence.pkcs8");
    let public = root.join("keys/evidence.public");
    for child in children {
        let result = child.wait_with_output()?;
        assert!(result.status.success(), "{result:?}");
        let json: serde_json::Value = serde_json::from_slice(&result.stdout)?;
        assert_eq!(json["evidence_public_key"], public.to_str().unwrap());
    }
    let bytes = fs::read(&secret)?;
    // A key file, or one the host's security hardware holds.
    let signer = tm_client::Signer::load(&bytes)?;
    assert_eq!(fs::read(&public)?, signer.public_key());
    for dir in [&root, &root.join("evidence"), &root.join("keys")] {
        assert_eq!(mode(dir)?, 0o700, "{dir:?}");
    }
    assert_eq!(mode(&secret)?, 0o600);
    assert_eq!(mode(&public)?, 0o600);
    assert_eq!(fs::read_dir(root.join("keys"))?.count(), 2);
    assert!(!scratch.0.join(".config").exists());
    assert!(scratch.init().output()?.status.success());
    assert_eq!(fs::read(&secret)?, bytes);
    Ok(())
}

#[test]
fn init_refuses_insecure_or_invalid_signer_instead_of_replacing_it()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    assert!(scratch.init().output()?.status.success());
    let secret = scratch.0.join("home/state/keys/evidence.pkcs8");
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o644))?;
    let bytes = fs::read(&secret)?;
    assert!(!scratch.init().output()?.status.success());
    assert_eq!(fs::read(&secret)?, bytes);
    assert_eq!(mode(&secret)?, 0o644);

    let shared = scratch.0.join("untouched");
    fs::rename(&secret, &shared)?;
    symlink(&shared, &secret)?;
    assert!(!scratch.init().output()?.status.success());
    assert_eq!(fs::read(&shared)?, bytes);
    fs::remove_file(&secret)?;
    fs::rename(&shared, &secret)?;
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o600))?;
    fs::write(&secret, b"broken signer")?;
    assert!(!scratch.init().output()?.status.success());
    assert_eq!(fs::read(&secret)?, b"broken signer");
    Ok(())
}

#[test]
fn init_refuses_a_mismatched_public_key_and_unconfigured_state()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let unset = scratch
        .init()
        .env_remove("HOME")
        .env_remove("TINYMACHINES_HOME")
        .output()?;
    assert!(!unset.status.success());
    let report: serde_json::Value = serde_json::from_slice(&unset.stdout)?;
    assert_eq!(
        report["error"],
        "set TINYMACHINES_HOME or HOME to an absolute path"
    );

    assert!(scratch.init().output()?.status.success());
    let keys = scratch.0.join("home/state/keys");
    let secret = keys.join("evidence.pkcs8");
    let public = keys.join("evidence.public");
    let original = fs::read(&secret)?;
    fs::write(&public, b"wrong public key")?;
    let mismatch = scratch.init().output()?;
    assert!(!mismatch.status.success());
    let report: serde_json::Value = serde_json::from_slice(&mismatch.stdout)?;
    assert_eq!(
        report["error"],
        "local evidence public key does not match its signer"
    );
    assert_eq!(fs::read(&secret)?, original);
    assert_eq!(fs::read(&public)?, b"wrong public key");
    Ok(())
}

#[test]
fn init_refuses_a_relative_root_and_defaults_an_empty_one() -> Result<(), Box<dyn std::error::Error>>
{
    let scratch = Scratch::new()?;
    let relative = scratch
        .init()
        .current_dir(&scratch.0)
        .env("TINYMACHINES_HOME", "relative")
        .output()?;
    assert!(!relative.status.success());
    let report: serde_json::Value = serde_json::from_slice(&relative.stdout)?;
    assert_eq!(
        report["error"],
        "TINYMACHINES_HOME must be an absolute path"
    );
    assert!(fs::read_dir(&scratch.0)?.next().is_none());
    let empty = scratch.init().env("TINYMACHINES_HOME", "").output()?;
    assert!(empty.status.success(), "{empty:?}");
    assert!(
        scratch
            .0
            .join(".config/tinymachines/state/keys/evidence.pkcs8")
            .is_file()
    );
    Ok(())
}

#[test]
fn xdg_state_variables_cannot_split_the_root() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let elsewhere = scratch.0.join("elsewhere");
    let result = scratch.init().env("XDG_STATE_HOME", &elsewhere).output()?;
    assert!(result.status.success(), "{result:?}");
    assert!(scratch.0.join("home/state/keys/evidence.pkcs8").is_file());
    assert!(!elsewhere.exists());
    assert!(!scratch.0.join(".config").exists());
    Ok(())
}

#[test]
fn init_refuses_a_shared_root() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let root = scratch.0.join("home");
    fs::create_dir(&root)?;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o777))?;
    assert!(!scratch.init().output()?.status.success());
    assert!(!root.join("state").exists());
    Ok(())
}

#[test]
fn default_state_shares_one_home_directory_with_operator_files()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let root = scratch.0.join(".config/tinymachines");
    fs::create_dir_all(&root)?;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755))?;
    let init = || scratch.init().env_remove("TINYMACHINES_HOME").output();
    let result = init()?;
    assert!(result.status.success(), "{result:?}");
    assert_eq!(mode(&root.join("state"))?, 0o700);
    assert!(root.join("state/keys/evidence.pkcs8").is_file());
    let entries = fs::read_dir(&scratch.0)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(entries, [".config"]);

    fs::set_permissions(&root, fs::Permissions::from_mode(0o777))?;
    assert!(!init()?.status.success());
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
    let elsewhere = scratch.0.join("elsewhere");
    fs::rename(&root, &elsewhere)?;
    symlink(&elsewhere, &root)?;
    assert!(!init()?.status.success());
    Ok(())
}

#[test]
fn init_refuses_to_replace_an_identity_in_an_old_location() -> Result<(), Box<dyn std::error::Error>>
{
    let scratch = Scratch::new()?;
    assert!(scratch.init().output()?.status.success());
    let state = scratch.0.join("home/state");
    let signer = fs::read(state.join("keys/evidence.pkcs8"))?;
    let new = scratch.0.join(".config/tinymachines/state");
    for (base, variable) in [(".local/state", None), ("xdg", Some("XDG_STATE_HOME"))] {
        let base = scratch.0.join(base);
        let old = base.join("tinymachines");
        fs::create_dir_all(&base)?;
        fs::rename(&state, &old)?;
        let init = || {
            let mut command = scratch.init();
            command
                .env_remove("TINYMACHINES_HOME")
                .env_remove("XDG_STATE_HOME");
            if let Some(variable) = variable {
                command.env(variable, &base);
            }
            command.output()
        };
        let refused = init()?;
        assert!(!refused.status.success());
        let report: serde_json::Value = serde_json::from_slice(&refused.stdout)?;
        let message = report["error"].as_str().unwrap();
        assert!(message.contains(old.to_str().unwrap()), "{message}");
        assert!(message.contains(new.to_str().unwrap()), "{message}");
        assert!(!new.exists());

        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(new.parent().unwrap())?;
        fs::rename(&old, &new)?;
        let moved = init()?;
        assert!(moved.status.success(), "{moved:?}");
        assert_eq!(fs::read(new.join("keys/evidence.pkcs8"))?, signer);
        fs::rename(&new, &state)?;
    }
    Ok(())
}

#[test]
fn a_clock_reset_is_explicit_and_says_when_it_changed_nothing()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    assert!(scratch.init().output()?.status.success());
    let state = scratch.0.join("home/state");
    let reset = |json: bool, explicit: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tinymachine"));
        command
            .args(["trust", "reset-clock"])
            .env("TINYMACHINES_HOME", scratch.0.join("home"))
            .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT");
        if json {
            command.arg("--json");
        }
        if explicit {
            command
                .arg("--evidence-root")
                .arg(state.join("evidence"))
                .arg("--evidence-key")
                .arg(state.join("keys/evidence.pkcs8"));
        }
        command.output()
    };
    let unchanged = reset(true, false)?;
    assert!(unchanged.status.success(), "{unchanged:?}");
    assert!(String::from_utf8(unchanged.stdout)?.contains("\"unchanged\""));

    let record = state.join("evidence/accepted-trust.toml");
    fs::write(&record, format!("latest_unix_seconds = {}\n", i64::MAX))?;
    let done = reset(false, true)?;
    assert!(done.status.success(), "{done:?}");
    assert!(String::from_utf8(done.stdout)?.contains(&i64::MAX.to_string()));
    assert!(!fs::read_to_string(&record)?.contains(&i64::MAX.to_string()));
    let again = reset(false, true)?;
    assert!(String::from_utf8(again.stdout)?.starts_with("unchanged"));
    fs::write(&record, format!("latest_unix_seconds = {}\n", i64::MAX))?;
    let json = reset(true, true)?;
    assert!(String::from_utf8(json.stdout)?.contains("\"reset\""));
    Ok(())
}

#[test]
fn an_enrollment_that_cannot_repeat_every_revocation_changes_nothing()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    assert!(scratch.init().output()?.status.success());
    let state = scratch.0.join("home/state");
    let cli = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_tinymachine"))
            .args(args)
            .env("TINYMACHINES_HOME", scratch.0.join("home"))
            .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
            .output()
    };
    let revoked: Vec<_> = (0..100).map(|n| format!("\"{n:096x}\"")).collect();
    let held = format!(
        "latest_unix_seconds = 1\n\n[publishers.fixture]\ngeneration = 1\nrevoked = [{}]\n",
        revoked.join(", ")
    );
    let record = state.join("evidence/accepted-trust.toml");
    fs::write(&record, &held)?;
    let refused = cli(&["trust", "enroll"])?;
    assert!(!refused.status.success());
    let shown = String::from_utf8([refused.stdout, refused.stderr].concat())?;
    assert!(shown.contains("too many accepted revocations"), "{shown}");
    assert!(!fs::read_to_string(&record)?.contains("app.trust"));
    assert!(!state.join("keys/app.trust").exists());
    let log = cli(&["audit", "operations", "--json"])?;
    assert!(log.status.success(), "{log:?}");
    assert!(!String::from_utf8(log.stdout)?.contains("developer_enrolled"));
    Ok(())
}
