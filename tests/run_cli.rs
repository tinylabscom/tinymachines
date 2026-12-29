//! One-invocation `run` against the native mailbox guest: a stopped VM is never
//! reported as a successful invocation.

#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

#[path = "support/native_input.rs"]
mod native_input;
#[allow(unused_imports)]
use native_input::native_input;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use serde_json::Value;
use tm_client::{
    Client, GuestArch, LaunchRequest, LaunchTrust, LocalPolicy, LocalRun, PackageDigest,
    TransientMailboxError, TrustSource,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        // A failed assertion must not leave a background owner running.
        let _ = Command::new("/usr/bin/pkill")
            .arg("-f")
            .arg(self.0.join("tm"))
            .status();
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Sign a CLI copy with the HVF entitlement and seal the fixture under new keys.
/// Returns the application pin and the evidence key.
fn prepare(root: &Path, fixture: &Path) -> TestResult<(PackageDigest, Vec<u8>)> {
    fs::copy(env!("CARGO_BIN_EXE_tinymachine"), root.join("tm"))?;
    let signing = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-", "--entitlements"])
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/crates/tm-vmm/examples/hvf.entitlements"
        ))
        .arg(root.join("tm"))
        .output()?;
    assert!(signing.status.success(), "{signing:?}");
    let key = || {
        PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
            .and_then(|pair| pair.to_pkcs8v1())
            .map_err(|_| "keygen")
    };
    let (app_key, boot_key, evidence_key) = (key()?, key()?, key()?);
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    for (publisher, key) in [("fixture", &app_key), ("boot-fixture", &boot_key)] {
        let pair =
            PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, key.as_ref()).map_err(|_| "key import")?;
        let public: String = pair
            .public_key()
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        fs::write(
            root.join(format!("{publisher}.toml")),
            format!(
                "version = 1\nsuite = 'tm-dev-mldsa87-sha384-v1'\ngeneration = 1\n\
                 valid_from = {now}\nvalid_until = {}\npublisher = '{publisher}'\n\
                 public_key = '{public}'\nrevoked_keys = []\nrevoked_manifests = []\n",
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
        boot_key.as_ref(),
    )?;
    let application = client.seal_application_for(
        GuestArch::Aarch64,
        &fs::read(fixture.join("fixture-app"))?,
        tm_client::boot_digest(&base)?,
        app_key.as_ref(),
    )?;
    let pin = PackageDigest::of(&application);
    fs::write(root.join("fixture.boot"), base)?;
    fs::write(root.join("fixture.tinymachine"), application)?;
    fs::write(root.join("evidence.key"), evidence_key.as_ref())?;
    DirBuilder::new()
        .mode(0o700)
        .create(root.join("evidence"))?;
    fs::write(
        root.join("owner.toml"),
        format!(
            "expected_application = '{pin}'\napp_trust = 'fixture.toml'\napp_publisher = 'fixture'\n\
             app_minimum_generation = 1\nboot_bundle = 'fixture.boot'\n\
             boot_trust = 'boot-fixture.toml'\nboot_publisher = 'boot-fixture'\n\
             boot_minimum_generation = 1\nmax_vcpus = 1\nmax_memory_mib = 128\n\
             evidence = 'evidence'\nevidence_key = 'evidence.key'\n"
        ),
    )?;
    Ok((pin, evidence_key.as_ref().to_vec()))
}

#[test]
fn run_reports_the_invocation_separately_from_the_confirmed_stop() -> TestResult {
    let Some(fixture) = native_input("TM_SLICE5_MAILBOX_PROBE_DIR") else {
        return Ok(());
    };
    // Short, so private socket paths stay within the Unix address bound.
    let scratch = Scratch(std::env::temp_dir().join(format!("tmn-{}", std::process::id())));
    DirBuilder::new().mode(0o700).create(&scratch.0)?;
    let root = scratch.0.as_path();
    let (pin, evidence_key) = prepare(root, Path::new(&fixture))?;
    // The fixture's first input byte selects its behavior.
    for (name, opcode) in [("list", 1), ("follow", 2), ("badout", 4), ("fail", 0xff)] {
        fs::write(root.join(name), [opcode])?;
    }
    let command = |input: &str, extra: &[&str]| {
        let mut command = Command::new(root.join("tm"));
        command
            .current_dir(root)
            .env_remove("RUST_LOG")
            .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
            .args([
                "machine",
                "run",
                "fixture.tinymachine",
                "--config",
                "owner.toml",
            ])
            .args(["--input", input])
            .args(extra);
        command
    };
    let report = |output: &Output| -> TestResult<Value> {
        let line = output
            .stdout
            .split(|byte| *byte == b'\n')
            .rfind(|line| !line.is_empty())
            .ok_or("no report")?;
        Ok(serde_json::from_slice(line)?)
    };

    // The program's streams are the command's own, and TinyMachines speaks on stderr.
    let output = command("list", &[]).output()?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stdout.starts_with(b"listing /\n"), "{output:?}");
    let text = String::from_utf8(output.stderr)?;
    assert!(text.contains("VM stopped; execution receipt: "), "{text}");

    // `--json` keeps the two streams apart.
    let output = command("follow", &["--json"]).output()?;
    assert!(output.status.success(), "{output:?}");
    let followed = report(&output)?;
    assert_eq!(
        followed["stdout"],
        "fixture-log: first\nfixture-log: second\nfixture-log: third\n"
    );
    assert_eq!(followed["stderr"], "follow: watching fixture.log\n");

    // Output that is not text is withheld, and the command says so.
    let output = command("badout", &[]).output()?;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let text = String::from_utf8(output.stderr)?;
    assert!(text.contains("output withheld"), "{text}");

    // `--json` says the same, keeping the status and marking the output as partial.
    let output = command("badout", &["--json"]).output()?;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let withheld = report(&output)?;
    assert_eq!(withheld["output_complete"], false, "{withheld}");
    assert!(withheld["exit_status"].is_number(), "{withheld}");

    // A launch that is refused delivered nothing, and reports no output fields.
    let config = fs::read_to_string(root.join("owner.toml"))?;
    let unpinned = config.replace(&pin.to_string(), &"0".repeat(96));
    assert_ne!(unpinned, config);
    fs::write(root.join("owner.toml"), unpinned)?;
    let output = command("list", &["--json"]).output()?;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let refused = report(&output)?;
    assert!(refused.get("output_complete").is_none(), "{refused}");
    fs::write(root.join("owner.toml"), config)?;

    // A failing program's status is the command's, with the VM stop still confirmed.
    let output = command("fail", &["--json"]).output()?;
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let failed = report(&output)?;
    assert_eq!(failed["status"], "confirmed_stop");
    assert_eq!(failed["exit_status"], 2);
    let receipt = failed["execution_receipt"].as_str().ok_or("receipt")?;
    assert!(root.join(receipt).is_file(), "{failed}");

    // A reader that left ends the run quietly, as for any writer in a pipe.
    let (reader, writer) = std::io::pipe()?;
    drop(reader);
    let output = command("list", &[]).stdout(Stdio::from(writer)).output()?;
    assert_eq!(output.status.code(), Some(141), "{output:?}");

    let trust = |publisher| root.join(format!("{publisher}.toml"));
    let (app_trust, boot_trust) = (trust("fixture"), trust("boot-fixture"));
    let source = |snapshot, publisher| TrustSource {
        snapshot,
        publisher,
        minimum_generation: 1,
    };
    let owner = LocalRun {
        trust: LaunchTrust {
            packs: &[],
            expected_application: pin,
            expected_boot_bundle: None,
            application: source(&app_trust, "fixture"),
            boot_bundle: source(&boot_trust, "boot-fixture"),
        },
        policy: LocalPolicy {
            digest: PackageDigest::of(b"library"),
            max_vcpus: 1,
            max_memory_mib: 128,
            backend: Default::default(),
        },
        evidence_root: &root.join("evidence"),
        evidence_key: &evidence_key,
        worker: &root.join("tm"),
        model: None,
        warm: Default::default(),
        ahead: Default::default(),
    };
    let mut viewer = |_, _: &str| Err(std::io::Error::other("viewer left"));
    let incomplete = Client::local()
        .run(
            &LaunchRequest {
                application: &root.join("fixture.tinymachine"),
                boot_bundle: Some(&root.join("fixture.boot")),
            },
            &owner,
            || {
                tm_client::generate_key()
                    .and_then(|key| tm_client::Signer::load(&key))
                    .map_err(std::io::Error::other)
            },
            &[1],
            &mut viewer,
        )
        .expect_err("a lost viewer is not success");
    let TransientMailboxError::Exchange { stopped, .. } = &incomplete else {
        return Err(format!("expected an incomplete exchange, got {incomplete}").into());
    };
    assert_eq!(
        incomplete.to_string(),
        format!(
            "mailbox call incomplete; VM stop confirmed for {}: viewer left",
            stopped.attempt_id
        )
    );
    let cause = std::error::Error::source(&incomplete).ok_or("cause")?;
    assert_eq!(cause.to_string(), "viewer left");
    Ok(())
}

/// A managed owner that loses its VM worker records a failure, never "stopped".
#[test]
fn a_managed_run_that_loses_its_worker_is_recorded_as_failed() -> TestResult {
    let Some(fixture) = native_input("TM_SLICE5_MAILBOX_PROBE_DIR") else {
        return Ok(());
    };
    let scratch = Scratch(std::env::temp_dir().join(format!("tmw-{}", std::process::id())));
    DirBuilder::new().mode(0o700).create(&scratch.0)?;
    let root = scratch.0.as_path();
    prepare(root, Path::new(&fixture))?;
    fs::write(root.join("list"), [1])?;
    DirBuilder::new().mode(0o700).create(root.join("home"))?;
    let runs = |args: &[&str]| -> TestResult<(bool, Value)> {
        let output = Command::new(root.join("tm"))
            .current_dir(root)
            .env("TINYMACHINES_HOME", root.join("home"))
            .env_remove("RUST_LOG")
            .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
            .args(["--json"])
            .args(args)
            .output()?;
        Ok((
            output.status.success(),
            serde_json::from_slice(&output.stdout)?,
        ))
    };
    let (ok, started) = runs(&[
        "machine",
        "run",
        "--detach",
        "fixture.tinymachine",
        "--config",
        "owner.toml",
    ])?;
    assert!(ok, "{started}");
    let id = started["run_id"].as_str().ok_or("run ID")?;
    // The owner runs `tm --json machine supervise`; its only child is the VM worker.
    let find = |args: &[&str]| -> TestResult<String> {
        let output = Command::new("/usr/bin/pgrep").args(args).output()?;
        let found = String::from_utf8(output.stdout)?;
        Ok(found.split_whitespace().next().ok_or("no process")?.into())
    };
    let owner = find(&[
        "-f",
        &format!("{} --json machine supervise", root.join("tm").display()),
    ])?;
    let worker = find(&["-P", &owner])?;
    assert!(
        Command::new("/bin/kill")
            .args(["-KILL", &worker])
            .status()?
            .success()
    );
    // The idle owner notices on the next invocation, which cannot be answered.
    let (ok, call) = runs(&["machine", "call", id, "--input", "list"])?;
    assert!(!ok, "{call}");
    let (ok, waited) = runs(&["machine", "wait", id])?;
    assert!(!ok, "{waited}");
    assert!(
        waited["run_id"] == id && waited["state"] == "failed",
        "{waited}"
    );
    assert!(waited["error"].is_string(), "{waited}");
    let (ok, listed) = runs(&["machine", "ps", "--all"])?;
    assert!(ok && listed["runs"][0]["state"] == "failed", "{listed}");
    Ok(())
}
