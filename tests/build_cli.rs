//! The build command is a client adapter and does not fall back from a selection.

use std::{
    fs,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
fn init_creates_a_buildable_definition_without_overwriting_or_enrolling_trust()
-> Result<(), Box<dyn std::error::Error>> {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root = std::env::temp_dir().join(format!("tm-init-{}-{stamp}", std::process::id()));
    fs::create_dir(&root)?;
    let result = (|| -> Result<(), Box<dyn std::error::Error>> {
        let client = tm_client::Client::local();
        let project = root.join("client");
        client.init_project(&project)?;
        let loaded = client.load_workload(&project)?;
        assert_eq!(loaded.spec().entrypoint, "/bin/app");
        assert_eq!(
            client.init_project(&project).unwrap_err().kind(),
            std::io::ErrorKind::AlreadyExists
        );
        let cli_project = root.join("cli");
        let home = root.join("no-trust-yet");
        let run = || {
            Command::new(env!("CARGO_BIN_EXE_tinymachine"))
                .env("TINYMACHINES_HOME", &home)
                .arg("init")
                .arg(&cli_project)
                .output()
        };
        let output = run()?;
        assert!(output.status.success(), "{output:?}");
        assert!(std::str::from_utf8(&output.stdout)?.contains("created project"));
        assert_eq!(
            fs::read(project.join("app.c"))?,
            fs::read(cli_project.join("app.c"))?
        );
        let edited = cli_project.join("app.c");
        fs::write(&edited, b"existing edits")?;
        assert!(!run()?.status.success());
        assert_eq!(fs::read(&edited)?, b"existing edits");
        assert!(!home.exists());
        Ok(())
    })();
    fs::remove_dir_all(&root)?;
    result
}

#[test]
fn explicit_unavailable_builder_refuses_without_creating_an_archive()
-> Result<(), Box<dyn std::error::Error>> {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root =
        std::path::Path::new("/tmp").join(format!("tm-build-cli-{}-{stamp}", std::process::id()));
    fs::create_dir(&root)?;
    let definition = root.join("tinymachine.toml");
    fs::write(
        &definition,
        "entrypoint = '/bin/app'\n[source]\nproject = '.'\nbuilder = 'buildroot'\n",
    )?;
    let config = root.join("absent-owner.toml");
    let app = root.join("must-not-exist.tinymachine");
    let result = (|| -> Result<(), Box<dyn std::error::Error>> {
        for json in [false, true] {
            let mut command = Command::new(env!("CARGO_BIN_EXE_tinymachine"));
            command
                .arg("build")
                .arg(&definition)
                .arg("--config")
                .arg(&config)
                .arg("--output")
                .arg(&app);
            if json {
                command.arg("--json");
            }
            let output = command.output()?;
            assert_eq!(output.status.code(), Some(1));
            if json {
                let body: serde_json::Value = serde_json::from_slice(&output.stdout)?;
                assert_eq!(body["status"], "error");
                assert_eq!(
                    body["error"],
                    "selected builder is unavailable for this guest target"
                );
            } else {
                assert!(
                    std::str::from_utf8(&output.stderr)?
                        .contains("selected builder is unavailable for this guest target")
                );
            }
            assert!(!app.exists());
        }
        Ok(())
    })();
    fs::remove_dir_all(&root)?;
    result
}

#[cfg(unix)]
#[test]
fn enrolling_a_developer_is_explicit_idempotent_and_recorded()
-> Result<(), Box<dyn std::error::Error>> {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let home =
        std::path::Path::new("/tmp").join(format!("tm-dev-enroll-{}-{stamp}", std::process::id()));
    let cli = |args: &[&str]| -> Result<(bool, serde_json::Value), Box<dyn std::error::Error>> {
        let output = Command::new(env!("CARGO_BIN_EXE_tinymachine"))
            .env("TINYMACHINES_HOME", &home)
            .args(args)
            .arg("--json")
            .output()?;
        Ok((
            output.status.success(),
            serde_json::from_slice(&output.stdout)?,
        ))
    };
    let result = (|| -> Result<(), Box<dyn std::error::Error>> {
        // A folder that cannot be built leaves nothing trusted.
        let (ok, refused) = cli(&["machine", "run", "."])?;
        assert!(
            !ok && refused["error"]
                .as_str()
                .is_some_and(|e| e.contains("operator profile")),
            "{refused}"
        );
        assert!(!home.join("state/keys/app.trust").exists());
        // A directory named like a signed file is not built in its place.
        let posing = home.join("posing.tinymachine");
        fs::create_dir_all(&posing)?;
        let (ok, refused) = cli(&["machine", "run", posing.to_str().ok_or("path")?])?;
        // The refusal is the signed-file path's: it wants a publisher to trust,
        // or a host that can launch an installed machine at all.
        let file_refusal = if cfg!(any(
            all(target_os = "macos", target_arch = "aarch64"),
            all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )
        )) {
            "signed no application"
        } else {
            "installed launch requires"
        };
        assert!(
            !ok && refused["error"]
                .as_str()
                .is_some_and(|e| e.contains(file_refusal)),
            "{refused}"
        );
        assert!(!home.join("state/keys/app.trust").exists());
        let (ok, refused) = cli(&["machine", "run", "--detach", "."])?;
        assert!(
            !ok && refused["error"]
                .as_str()
                .is_some_and(|e| e.contains("tinymachine build")),
            "{refused}"
        );
        assert_eq!(cli(&["trust", "enroll"])?.1["status"], "enrolled");
        assert_eq!(cli(&["trust", "enroll"])?.1["status"], "already_enrolled");
        let trust = home.join("state/keys/app.trust");
        assert!(fs::read_to_string(&trust)?.contains("publisher = 'fixture'"));
        let (ok, log) = cli(&["audit", "operations"])?;
        assert!(ok, "{log}");
        let enrolled = log["operations"]
            .as_array()
            .ok_or("operations")?
            .iter()
            .filter(|entry| entry["operation"]["kind"] == "developer_enrolled")
            .count();
        assert_eq!(enrolled, 1, "{log}");
        // Withdrawing the enrollment is deleting the file.
        fs::remove_file(&trust)?;
        assert!(!trust.exists());
        Ok(())
    })();
    let _ = fs::remove_dir_all(&home);
    result
}

#[cfg(unix)]
#[test]
fn sealing_a_builder_writes_a_signed_manifest_once_and_records_it()
-> Result<(), Box<dyn std::error::Error>> {
    use aws_lc_rs::signature::{ML_DSA_87_SIGNING, PqdsaKeyPair};

    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root =
        std::path::Path::new("/tmp").join(format!("tm-seal-cli-{}-{stamp}", std::process::id()));
    fs::create_dir(&root)?;
    let result = (|| -> Result<(), Box<dyn std::error::Error>> {
        for part in ["kernel", "payload", "base", "lock"] {
            fs::write(root.join(part), part)?;
        }
        let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)?.to_pkcs8v1()?;
        fs::write(root.join("builder.der"), key.as_ref())?;
        let cli = |output: &str| -> Result<(bool, serde_json::Value), Box<dyn std::error::Error>> {
            let run = Command::new(env!("CARGO_BIN_EXE_tinymachine"))
                .env("TINYMACHINES_HOME", root.join("home"))
                .args([
                    "base",
                    "seal-builder",
                    "--toolchain",
                    "nix",
                    "--publisher",
                    "builder",
                ])
                .args([
                    "--kernel",
                    "kernel",
                    "--payload",
                    "payload",
                    "--base",
                    "base",
                ])
                .args(["--lock", "lock", "--key", "builder.der", output, "--json"])
                .current_dir(&root)
                .output()?;
            Ok((run.status.success(), serde_json::from_slice(&run.stdout)?))
        };
        let (ok, sealed) = cli("sealed")?;
        assert!(ok, "{sealed}");
        let manifest = fs::read(root.join("sealed/builder.toml"))?;
        assert_eq!(
            sealed["manifest_pin"],
            tm_package::PackageDigest::of(&manifest).to_string()
        );
        assert_eq!(fs::read(root.join("sealed/builder.sig"))?.len(), 4627);
        // A second seal never replaces the first.
        assert!(!cli("sealed")?.0);
        assert_eq!(fs::read(root.join("sealed/builder.toml"))?, manifest);
        Ok(())
    })();
    fs::remove_dir_all(&root)?;
    result
}
