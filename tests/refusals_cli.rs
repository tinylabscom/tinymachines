//! Refusals at the executable's file and process boundaries. No VM is started.

#![cfg(unix)]

use std::fs::{self, DirBuilder, Permissions};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use aws_lc_rs::signature::{ML_DSA_87_SIGNING, PqdsaKeyPair};
use serde_json::Value;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> TestResult<Self> {
        let root = std::env::temp_dir().join(format!("tmx-{}-{name}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&root)?;
        Ok(Self(root))
    }

    fn dir(&self, name: &str, mode: u32) -> TestResult<PathBuf> {
        let path = self.0.join(name);
        fs::create_dir_all(&path)?;
        fs::set_permissions(&path, Permissions::from_mode(mode))?;
        Ok(path)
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

    fn json(&self, args: &[&str]) -> TestResult<(bool, Value)> {
        let output = self.command(args).arg("--json").output()?;
        Ok((
            output.status.success(),
            serde_json::from_slice(&output.stdout)?,
        ))
    }

    /// The command must fail, naming `expected`.
    fn refused(&self, args: &[&str], expected: &str) -> TestResult {
        let (ok, report) = self.json(args)?;
        assert!(!ok, "{args:?}: {report}");
        assert!(
            report["error"]
                .as_str()
                .is_some_and(|error| error.contains(expected)),
            "{args:?}: wanted {expected:?} in {report}"
        );
        Ok(())
    }

    fn entries(&self) -> TestResult<usize> {
        Ok(fs::read_dir(&self.0)?.count())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn key() -> TestResult<Vec<u8>> {
    Ok(PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
        .and_then(|pair| pair.to_pkcs8v1())
        .map_err(|_| "keygen")?
        .as_ref()
        .to_vec())
}

#[test]
fn missing_or_invalid_inputs_publish_nothing() -> TestResult {
    let scratch = Scratch::new("inputs")?;
    for file in ["kernel", "initramfs", "provenance", "app"] {
        fs::write(scratch.0.join(file), file)?;
    }
    fs::write(scratch.0.join("key"), key()?)?;
    fs::write(scratch.0.join("bad-key"), b"not a key")?;
    scratch.dir("shared", 0o777)?;
    let before = scratch.entries()?;
    let digest = "ab".repeat(48);
    let missing = "No such file";

    let boot = |kernel, initramfs, provenance, key, output| {
        [
            "base",
            "seal-fixture",
            "--kernel",
            kernel,
            "--initramfs",
            initramfs,
            "--provenance",
            provenance,
            "--key",
            key,
            output,
        ]
    };
    for args in [
        boot("none", "initramfs", "provenance", "key", "out"),
        boot("kernel", "none", "provenance", "key", "out"),
        boot("kernel", "initramfs", "none", "key", "out"),
        boot("kernel", "initramfs", "provenance", "none", "out"),
    ] {
        scratch.refused(&args, missing)?;
    }
    let args = boot("kernel", "initramfs", "provenance", "bad-key", "out");
    scratch.refused(&args, "signing failed")?;
    for (output, reason) in [
        ("app", "output already exists"),
        ("/", "output has no parent directory"),
        ("app/out", "output parent is not a directory"),
        ("shared/out", "must not be writable by other users"),
        ("none/out", missing),
    ] {
        let args = boot("kernel", "initramfs", "provenance", "key", output);
        scratch.refused(&args, reason)?;
    }

    let seal = |app, key, output| {
        [
            "package",
            "seal-fixture",
            "--app",
            app,
            "--base-digest",
            &digest,
            "--key",
            key,
            output,
        ]
    };
    // An output that cannot be looked up is not treated as free to write.
    let long = "n".repeat(300);
    scratch.refused(&seal("app", "key", &long), "name too long")?;
    scratch.refused(&seal("none", "key", "out"), missing)?;
    scratch.refused(&seal("app", "none", "out"), missing)?;
    scratch.refused(&seal("app", "bad-key", "out"), "signing failed")?;
    scratch.refused(&seal("app", "key", "app"), "output already exists")?;
    let args = ["package", "seal", "--program", "app", "out"];
    scratch.refused(&args, "operator profile")?;

    let rootfs = |rootfs, base, key| {
        [
            "base",
            "prepare-rootfs",
            "--rootfs",
            rootfs,
            "--rootfs-digest",
            &digest,
            "--base",
            base,
            "--base-digest",
            &digest,
            "--base-trust",
            "none",
            "--base-publisher",
            "p",
            "--key",
            key,
            "out",
        ]
    };
    scratch.refused(&rootfs("app", "none", "key"), missing)?;
    scratch.refused(&rootfs("none", "app", "key"), missing)?;
    scratch.refused(&rootfs("app", "app", "none"), missing)?;
    scratch.refused(&rootfs("app", "app", "key"), "trust")?;
    scratch.refused(
        &["base", "build-template", "--config", "none", "out"],
        // Builders exist only where machines can run.
        if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            "cannot read none: entity not found"
        } else {
            "selected builder is unavailable"
        },
    )?;

    // A build refuses an unpublishable output before looking for a builder.
    for (output, reason) in [
        ("app", "output already exists"),
        ("app/out", "output parent is not a directory"),
        ("shared/out", "must not be writable by other users"),
    ] {
        scratch.refused(&["build", ".", "--output", output], reason)?;
    }
    scratch.refused(&["build", ".", "--output", "out"], "operator profile")?;
    // Without --output, the archive takes the project directory's name.
    scratch.dir("hello", 0o700)?;
    fs::write(scratch.0.join("hello/tinymachine.toml"), "")?;
    for project in ["hello", "hello/tinymachine.toml"] {
        scratch.refused(&["build", project], "operator profile")?;
        fs::write(scratch.0.join("hello.tinymachine"), b"kept")?;
        scratch.refused(&["build", project], "output already exists")?;
        fs::remove_file(scratch.0.join("hello.tinymachine"))?;
    }
    scratch.refused(&["build", "/"], "has no name; pass --output")?;
    fs::remove_dir_all(scratch.0.join("hello"))?;

    let audit = |trust, receipt| ["audit", "verify", "--trust-key", trust, receipt];
    scratch.refused(&audit("none", "app"), missing)?;
    scratch.refused(&audit("app", "app"), "raw ML-DSA-87 public key")?;
    let point = [7_u8; tm_keys::PUBLIC_KEY_LEN];
    fs::write(scratch.0.join("point"), point)?;
    scratch.refused(&audit("point", "none"), missing)?;
    scratch.refused(&audit("point", "app"), "audit encoding")?;
    for (checkpoint, reason) in [("none", missing), ("app", "audit encoding")] {
        let args = [
            "audit",
            "verify",
            "--trust-key",
            "point",
            "--prior-checkpoint",
            checkpoint,
            "app",
        ];
        scratch.refused(&args, reason)?;
    }
    fs::remove_file(scratch.0.join("point"))?;
    assert_eq!(scratch.entries()?, before, "a refusal created files");
    Ok(())
}

#[test]
fn a_refused_launch_names_its_receipt_on_every_launching_command() -> TestResult {
    let scratch = Scratch::new("launch")?;
    fs::write(scratch.0.join("input"), b"body")?;
    fs::write(scratch.0.join("evidence.key"), key()?)?;
    scratch.dir("evidence", 0o700)?;
    let config = format!(
        "expected_application = \"{}\"\napp_trust = \"none\"\napp_publisher = \"p\"\n\
         app_minimum_generation = 1\nboot_trust = \"none\"\nboot_publisher = \"p\"\n\
         boot_minimum_generation = 1\nmax_vcpus = 1\nmax_memory_mib = 128\n\
         evidence = \"evidence\"\nevidence_key = \"evidence.key\"\n",
        "ab".repeat(48)
    );
    fs::write(scratch.0.join("owner.toml"), &config)?;
    let run = [
        "machine",
        "run",
        "app.tinymachine",
        "--config",
        "owner.toml",
    ];
    let detach = [
        "machine",
        "run",
        "--detach",
        "app.tinymachine",
        "--config",
        "owner.toml",
    ];
    let input = [&run[..], &["--input", "input"]].concat();
    for args in [&run[..], &input, &detach] {
        let (ok, report) = scratch.json(args)?;
        assert!(!ok && report["status"] == "refused", "{args:?}: {report}");
        let receipt = report["execution_receipt"].as_str().ok_or("receipt")?;
        assert!(fs::metadata(scratch.0.join(receipt))?.is_file(), "{report}");
        let text = scratch.command(args).output()?;
        assert!(!text.status.success() && text.stdout.is_empty(), "{text:?}");
        assert!(
            String::from_utf8(text.stderr)?.starts_with("execution receipt: "),
            "{args:?}"
        );
    }
    // The new sender key is recorded in this run's own log: a second audit identity
    // would cost a new setup its disk flushes and be used by nothing.
    assert!(!scratch.0.join("home/state/keys/evidence.pkcs8").exists());
    let trust = tm_client::Signer::load(&fs::read(scratch.0.join("evidence.key"))?)?;
    let log = tm_audit::read_operations(&scratch.0.join("evidence"), trust.public_key())?;
    let client = fs::read(scratch.0.join("home/state/keys/client.public"))?;
    let client = tm_client::PackageDigest::of(&client).to_string();
    assert!(log.entries.iter().any(|(_, operation)| matches!(
        operation,
        tm_audit::Operation::KeyCreated { public_key, .. } if *public_key == client
    )));
    // A broken sender key refuses the launch before it starts, and is not replaced.
    let keys = scratch.0.join("home/state/keys");
    let (public, wrong) = (keys.join("client.public"), b"wrong public key");
    fs::write(&public, wrong)?;
    let attempts = fs::read_dir(scratch.0.join("evidence"))?.count();
    scratch.refused(&run, "local client public key does not match its signer")?;
    assert_eq!(fs::read(&public)?, wrong);
    assert_eq!(
        fs::read_dir(scratch.0.join("evidence"))?.count(),
        attempts,
        "refused before admission"
    );
    // One that cannot be made says so, beside the launch it could not serve.
    fs::remove_file(&public)?;
    fs::write(keys.join("client.pkcs8"), wrong)?;
    let unsigned = scratch.command(&run).output()?;
    let text = String::from_utf8(unsigned.stderr)?;
    assert!(!unsigned.status.success() && unsigned.stdout.is_empty());
    assert!(
        text.contains("invalid local client signer; refusing to replace it; then "),
        "{text}"
    );
    let unread = [&run[..], &["--input", "none"]].concat();
    scratch.refused(&unread, "No such file")?;
    let unconfigured = [&detach[..detach.len() - 1], &["none"]].concat();
    scratch.refused(&unconfigured, "run configuration unavailable")?;
    fs::write(scratch.0.join("owner.toml"), "unknown = 1")?;
    scratch.refused(&run, "invalid run configuration")?;
    fs::write(
        scratch.0.join("owner.toml"),
        config.replace("evidence.key", "none"),
    )?;
    scratch.refused(&run, "evidence signer unavailable")?;
    Ok(())
}

/// A waiting VM is not a substitute for the foreground caller's authority.
#[test]
fn waiting_peer_cannot_supply_the_callers_missing_evidence_key() -> TestResult {
    use std::io::Read as _;
    use std::os::unix::{ffi::OsStrExt as _, fs::symlink, net::UnixListener};
    use std::time::Duration;

    let scratch = Scratch::new("authority")?;
    let machine = scratch.0.join("app.tinymachine");
    fs::write(&machine, b"not an admitted application")?;
    scratch.dir("evidence", 0o700)?;
    let configured_key = scratch.0.join("evidence.key");
    fs::write(&configured_key, key()?)?;
    let mut peer_key = fs::File::open(&configured_key)?;
    // Unlink rather than chmod: even a root test runner cannot reopen this path.
    // The waiting peer's open descriptor still has access to the original bytes.
    fs::remove_file(&configured_key)?;
    let config = include_str!("../examples/config/run.toml")
        .replace(
            "<SHA-384 of the application that `build` reports>",
            &"ab".repeat(48),
        )
        .replace("../state/evidence", "evidence")
        .replace("../state/keys/evidence.pkcs8", "evidence.key");
    fs::write(scratch.0.join("owner.toml"), config)?;
    let run = [
        "machine",
        "run",
        "app.tinymachine",
        "--config",
        "owner.toml",
    ];
    scratch.refused(&run, "evidence signer unavailable")?;

    let socket = scratch.0.join("w");
    let listener = UnixListener::bind(&socket)?;
    let (claims, claimed) = std::sync::mpsc::channel();
    std::thread::spawn(move || -> std::io::Result<()> {
        loop {
            // Lend nothing, and report whatever the caller sent.
            let (mut caller, _) = listener.accept()?;
            caller.shutdown(std::net::Shutdown::Write)?;
            let mut sent = Vec::new();
            caller.read_to_end(&mut sent)?;
            let _ = claims.send(sent);
        }
    });
    // The caller signs its input with a key kept here, so the state is private.
    scratch.dir("home", 0o700)?;
    scratch.dir("home/state", 0o700)?;
    let warm = scratch.dir("home/state/warm", 0o700)?;
    let name = tm_client::PackageDigest::of(machine.canonicalize()?.as_os_str().as_bytes());
    symlink(&socket, warm.join(name.to_string()))?;
    for args in [run.to_vec(), [&run[..], &["--require-warm"]].concat()] {
        scratch.refused(&args, "evidence signer unavailable")?;
        // A run claims a waiting VM before it loads its configuration, but only asks.
        assert_eq!(claimed.recv_timeout(Duration::from_secs(5))?, [1]);
    }
    assert_eq!(fs::read_dir(scratch.0.join("evidence"))?.count(), 0);

    // Positive control: restore only the caller's access, and the same run gets past its key.
    let mut bytes = Vec::new();
    peer_key.read_to_end(&mut bytes)?;
    fs::write(&configured_key, bytes)?;
    let (ok, _) = scratch.json(&run)?;
    assert!(!ok, "there is no valid application");
    assert_eq!(claimed.recv_timeout(Duration::from_secs(5))?, [1]);
    assert_ne!(fs::read_dir(scratch.0.join("evidence"))?.count(), 0);
    Ok(())
}

/// The installed profile is operator authority: refuse anything others could steer.
#[test]
fn only_a_built_machine_is_kept_warm() -> TestResult {
    let scratch = Scratch::new("warm")?;
    scratch.dir("project", 0o700)?;
    scratch.refused(
        &["machine", "run", "project", "--require-warm"],
        "takes a built file",
    )?;
    // Nor do a folder's settings come from flags.
    scratch.refused(
        &["machine", "run", ".", "--max-vcpus", "1"],
        "take a built .tinymachine file",
    )?;
    scratch.refused(&["machine", "warm", "missing.tinymachine"], "no machine at")
}

#[test]
fn installed_profile_refuses_shared_or_escaping_inputs() -> TestResult {
    let scratch = Scratch::new("profile")?;
    let inspect = ["package", "inspect", "app.tinymachine"];
    scratch.refused(&inspect, "signed no application")?;
    let config = scratch.dir("home", 0o777)?;
    scratch.refused(&inspect, "not a symlink, and not writable by group/others")?;
    fs::set_permissions(&config, Permissions::from_mode(0o700))?;
    scratch.refused(&inspect, "signed no application")?;

    let publisher =
        |trust: &str| format!("trust = \"{trust}\"\npublisher = \"p\"\nminimum_generation = 1\n");
    let profile = |trust: &str| {
        format!(
            "expected_application = \"{digest}\"\nexpected_boot_bundle = \"{digest}\"\n\
             max_vcpus = 1\nmax_memory_mib = 128\n[app]\n{}[base]\n{}",
            publisher(trust),
            publisher("trust.toml"),
            digest = "ab".repeat(48),
        )
    };
    let write = |name: &str, text: &str, mode| -> TestResult {
        fs::write(config.join(name), text)?;
        Ok(fs::set_permissions(
            config.join(name),
            Permissions::from_mode(mode),
        )?)
    };
    write("trust.toml", "", 0o600)?;
    write("installed.toml", "unknown = 1", 0o600)?;
    scratch.refused(&inspect, "invalid installed launch configuration")?;
    write("installed.toml", &profile("../trust.toml"), 0o600)?;
    scratch.refused(&inspect, "must be filenames alongside installed.toml")?;
    write("installed.toml", &profile("trust.toml"), 0o666)?;
    scratch.refused(&inspect, "not writable by other users")?;
    // A missing input is named, so the operator knows which one to provision.
    write("installed.toml", &profile("absent.toml"), 0o600)?;
    scratch.refused(&inspect, "absent.toml: No such file")?;
    // `run` takes only an archive path when it uses this profile.
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        scratch.refused(
            &["machine", "run", "./app.bin"],
            "takes a .tinymachine archive path",
        )?;
    }
    // With no profile, this machine's own trust is held to the same rule.
    fs::remove_file(config.join("installed.toml"))?;
    assert!(scratch.json(&["trust", "enroll"])?.0);
    scratch.refused(&inspect, "No such file")?;
    for shared in ["home", "home/state/keys"] {
        let path = scratch.0.join(shared);
        fs::set_permissions(&path, Permissions::from_mode(0o777))?;
        for args in [
            &inspect[..],
            &["machine", "run", "app.tinymachine", "--config", "own.toml"],
        ] {
            fs::write(scratch.0.join("own.toml"), "")?;
            let (ok, report) = scratch.json(args)?;
            assert!(!ok, "{report}");
            assert!(
                report["error"]
                    .as_str()
                    .is_some_and(|e| e.contains("must be a")),
                "{report}"
            );
        }
        fs::set_permissions(&path, Permissions::from_mode(0o700))?;
    }
    let relative = scratch
        .command(&inspect)
        .env("TINYMACHINES_HOME", "relative")
        .output()?;
    assert!(
        String::from_utf8(relative.stderr)?.contains("TINYMACHINES_HOME must be an absolute path")
    );
    Ok(())
}

#[test]
fn local_state_that_cannot_be_private_is_refused() -> TestResult {
    let scratch = Scratch::new("state")?;
    let home = scratch.dir("home", 0o500)?;
    scratch.refused(&["init"], "Permission denied")?;
    fs::set_permissions(&home, Permissions::from_mode(0o700))?;
    scratch.dir("home/state", 0o700)?;
    fs::write(home.join("state/keys"), b"")?;
    scratch.refused(&["init"], "must be a private 0700 directory")?;
    assert!(!home.join("state/evidence").exists());
    Ok(())
}

/// A closed output pipe is a failure, never a panic or a silent success.
#[test]
fn closed_output_streams_fail_cleanly() -> TestResult {
    let scratch = Scratch::new("pipes")?;
    fs::write(scratch.0.join("tinymachine.toml"), "")?;
    // Shut, not just closed: a copy of a pipe's read end, held for a moment by a
    // process another test is starting, would let the write succeed.
    let closed = || -> std::io::Result<Stdio> {
        let (writer, _reader) = std::os::unix::net::UnixStream::pair()?;
        writer.shutdown(std::net::Shutdown::Write)?;
        Ok(std::os::fd::OwnedFd::from(writer).into())
    };
    let failed = |output: Output| {
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(!String::from_utf8_lossy(&output.stderr).contains("panicked"));
    };
    for args in [
        &["package", "list"][..],
        &["package", "list", "--json"],
        &["machine", "ps"],
        &["init"],
    ] {
        failed(scratch.command(args).stdout(closed()?).output()?);
    }
    // The failure report itself cannot be written either.
    failed(
        scratch
            .command(&["config", "check", "--json", "none"])
            .stdout(closed()?)
            .output()?,
    );
    failed(
        scratch
            .command(&["config", "check", "none"])
            .stderr(closed()?)
            .output()?,
    );
    Ok(())
}

#[test]
fn a_state_root_below_a_file_is_refused() -> TestResult {
    let scratch = Scratch::new("below")?;
    fs::write(scratch.0.join("home"), b"a file")?;
    let output = scratch.command(&["trust", "enroll"]).output()?;
    assert!(!output.status.success(), "{output:?}");
    assert_eq!(fs::read(scratch.0.join("home"))?, b"a file");
    Ok(())
}

/// A lost private signer whose public half is known is not a first use.
#[test]
fn a_missing_local_signer_is_not_silently_replaced() -> TestResult {
    let scratch = Scratch::new("signer")?;
    scratch.dir("home", 0o700)?;
    let (ok, report) = scratch.json(&["trust", "enroll"])?;
    assert!(ok, "{report}");
    let keys = scratch.0.join("home/state/keys");
    let public = fs::read(keys.join("app.public"))?;
    fs::remove_file(keys.join("app.pkcs8"))?;
    scratch.refused(&["trust", "enroll"], "refusing to replace it")?;
    assert!(!keys.join("app.pkcs8").exists());
    assert_eq!(fs::read(keys.join("app.public"))?, public);
    Ok(())
}
