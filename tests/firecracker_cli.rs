//! Launches with an operator-pinned Firecracker executable, which only Linux runs.
#![cfg(unix)]

#[path = "support/native_input.rs"]
mod native_input;
#[allow(unused_imports)]
use native_input::native_input;
use std::error::Error;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use serde_json::Value;
use tm_client::{Client, GuestArch, PackageDigest};

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[path = "support/firecracker_mailbox.rs"]
mod mailbox;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const NATIVE: GuestArch = if cfg!(target_arch = "x86_64") {
    GuestArch::X86_64
} else {
    GuestArch::Aarch64
};
#[cfg(target_os = "linux")]
const FOREIGN: GuestArch = if cfg!(target_arch = "x86_64") {
    GuestArch::Aarch64
} else {
    GuestArch::X86_64
};

/// The publisher's evidence and the disk bytes of a `.tinypack`.
fn split_disk_pack(bytes: &[u8]) -> TestResult<(tm_package::pack::PackEvidence<'_>, &[u8])> {
    use tm_package::pack::{PackEvidence, SIGNATURE_BYTES, manifest_length};
    let (header, rest) = bytes.split_first_chunk().ok_or("short pack")?;
    let (manifest, rest) = rest
        .split_at_checked(manifest_length(header)?)
        .ok_or("short pack")?;
    let (signature, disk) = rest.split_at_checked(SIGNATURE_BYTES).ok_or("short pack")?;
    Ok((
        PackEvidence {
            manifest,
            signature,
        },
        disk,
    ))
}

/// Private directory holding a signed app, base, trust, and evidence store.
struct Operator(PathBuf, Sandbox);

#[derive(Clone, Copy)]
enum Sandbox {
    Default,
    #[cfg(target_os = "linux")]
    Builtin,
}

impl Sandbox {
    fn config(self) -> &'static str {
        match self {
            Self::Default => "",
            #[cfg(target_os = "linux")]
            Self::Builtin => "sandbox = 'builtin'\n",
        }
    }

    #[cfg(target_os = "linux")]
    fn backend(self) -> tm_audit::Backend {
        match self {
            Self::Default => tm_audit::Backend::LinuxFirecrackerNamespaces,
            Self::Builtin => tm_audit::Backend::LinuxFirecrackerBuiltin,
        }
    }
}

impl Drop for Operator {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Operator {
    fn new(name: &str, arch: GuestArch, guest: [&[u8]; 3]) -> TestResult<Self> {
        Self::signed(name, arch, guest, None)
    }

    fn signed(
        name: &str,
        arch: GuestArch,
        guest: [&[u8]; 3],
        software: Option<(&str, &[u8])>,
    ) -> TestResult<Self> {
        Self::sealed(name, arch, guest, software, false)
    }

    /// With `packed`, the disk is first signed as a `.tinypack` by the CLI and
    /// the machine takes its evidence and bytes from there, as `build --pack`
    /// does. `build` itself needs Apple silicon.
    fn sealed(
        name: &str,
        arch: GuestArch,
        guest: [&[u8]; 3],
        software: Option<(&str, &[u8])>,
        packed: bool,
    ) -> TestResult<Self> {
        let root = std::env::temp_dir().join(format!("tm-run-{}-{name}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&root)?;
        let this = Self(root, Sandbox::Default);
        let root = &this.0;
        DirBuilder::new()
            .mode(0o700)
            .create(root.join("evidence"))?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let key = |publisher: &str| -> TestResult<Vec<u8>> {
            let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).map_err(|_| "keygen")?;
            let key = pair.to_pkcs8v1().map_err(|_| "key export")?;
            let public: String = pair
                .public_key()
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            fs::write(root.join(format!("{publisher}.pub")), pair.public_key())?;
            fs::write(root.join(format!("{publisher}.key")), &key)?;
            fs::write(
                root.join(format!("{publisher}.toml")),
                format!(
                    "version = 1\nsuite = \"tm-dev-mldsa87-sha384-v1\"\ngeneration = 1\n\
                     valid_from = {now}\nvalid_until = {}\npublisher = \"{publisher}\"\n\
                     public_key = \"{public}\"\nrevoked_keys = []\nrevoked_manifests = []\n",
                    now + 600
                ),
            )?;
            Ok(key.as_ref().to_vec())
        };
        let [kernel, initramfs, app] = guest;
        let client = Client::at(root.join("sealer"));
        let provenance = PackageDigest::of(b"test provenance");
        let signer = key("boot-fixture")?;
        let pack = match software {
            Some((name, bytes)) if packed => {
                fs::write(root.join("disk.img"), bytes)?;
                key("pack-publisher")?;
                let arch = arch.to_string();
                let mut args = vec!["package", "seal-pack", "--name", name];
                args.extend(["--pack-version", "1"]);
                args.extend(["--publisher", "pack-publisher", "--arch", &arch]);
                args.extend([
                    "--disk",
                    "disk.img",
                    "--key",
                    "pack-publisher.key",
                    "software.tinypack",
                ]);
                let (ok, output) = this.cli(&args)?;
                assert!(ok, "{}", String::from_utf8_lossy(&output));
                Some(fs::read(root.join("software.tinypack"))?)
            }
            _ => None,
        };
        // A disk pack is header, manifest, signature, disk. `PackMembers::read`
        // only takes rootfs packs, which are small enough to hold whole.
        let pack = pack.as_deref().map(split_disk_pack).transpose()?;
        // From the pack on, the disk bytes are the ones its publisher signed.
        let software = software.map(|(name, bytes)| (name, pack.map_or(bytes, |(_, disk)| disk)));
        let disk = software
            .map(|(name, bytes)| {
                tm_runtime::disk::Tree::of(bytes, bytes.len() as u64)
                    .map(|tree| (name, bytes, tree))
            })
            .transpose()?;
        let base = if let Some((name, bytes, tree)) = &disk {
            tm_runtime::boot::seal_fixture_with_software(
                arch,
                kernel,
                initramfs,
                provenance,
                &signer,
                &[tm_runtime::boot::PackDisk {
                    name: (*name).into(),
                    len: (bytes.len() as u64).try_into()?,
                    digest: tree.root(),
                }],
            )?
        } else {
            client.seal_boot_bundle_for(arch, kernel, initramfs, provenance, &signer)?
        };
        let base_digest = tm_client::boot_digest(&base)?;
        let app = match pack {
            Some((evidence, _)) => tm_package::seal_fixture_with_packs(
                arch,
                app,
                base_digest,
                &key("fixture")?,
                &[evidence],
                None,
            )?,
            None => client.seal_application_for(arch, app, base_digest, &key("fixture")?)?,
        };
        let path = root.join("app.tinymachine");
        let sidecar = if let Some((_, mut bytes, tree)) = disk {
            let len = bytes.len() as u64;
            tm_runtime::machine::MachineMembers {
                application: &app,
                boot_base: &base,
            }
            .write_with_software(
                fs::File::create(path)?,
                &mut [tm_runtime::machine::DiskSource {
                    bytes: &mut bytes,
                    len,
                    tree: &tree,
                }],
            )?;
            ""
        } else {
            fs::write(root.join("app.boot"), base)?;
            fs::write(path, &app)?;
            "boot_bundle = \"app.boot\"\n"
        };
        key("evidence")?;
        let pack_trust = if packed {
            "\n[[packs]]\ntrust = \"pack-publisher.toml\"\npublisher = \"pack-publisher\"\n\
             minimum_generation = 1\n"
        } else {
            ""
        };
        fs::write(
            root.join("base.toml"),
            format!(
                "expected_application = \"{}\"\napp_trust = \"fixture.toml\"\n\
                 app_publisher = \"fixture\"\napp_minimum_generation = 1\n\
                 {sidecar}boot_trust = \"boot-fixture.toml\"\n\
                 boot_publisher = \"boot-fixture\"\nboot_minimum_generation = 1\n\
                 max_vcpus = 1\nmax_memory_mib = 128\nevidence = \"evidence\"\n\
                 evidence_key = \"evidence.key\"\n{pack_trust}",
                PackageDigest::of(&app)
            ),
        )?;
        Ok(this)
    }

    /// Run with the given Firecracker selection, returning success and the JSON result.
    fn run(&self, firecracker: Option<(&Path, PackageDigest)>) -> TestResult<(bool, Value)> {
        self.launch(&["machine", "run"], firecracker)
    }

    fn allow_pair(&self) -> TestResult {
        let config = self.0.join("base.toml");
        fs::write(
            &config,
            fs::read_to_string(&config)?
                .replace("max_vcpus = 1", "max_vcpus = 2")
                .replace("max_memory_mib = 128", "max_memory_mib = 256"),
        )?;
        Ok(())
    }

    fn launch(
        &self,
        command: &[&str],
        firecracker: Option<(&Path, PackageDigest)>,
    ) -> TestResult<(bool, Value)> {
        self.configure(firecracker)?;
        let args = ["app.tinymachine", "--config", "run.toml", "--json"];
        let output = self.cli(&[command, &args].concat())?;
        Ok((output.0, serde_json::from_slice(&output.1)?))
    }

    fn configure(&self, firecracker: Option<(&Path, PackageDigest)>) -> TestResult {
        let mut config = fs::read_to_string(self.0.join("base.toml"))?;
        if let Some((program, digest)) = firecracker {
            config += &format!(
                "\n[firecracker]\nprogram = \"{}\"\nsha384 = \"{digest}\"\n",
                program.display()
            );
            config += self.1.config();
        }
        fs::write(self.0.join("run.toml"), config)?;
        Ok(())
    }

    fn command(&self) -> Command {
        // Lets a prebuilt test and executable run together on a separate KVM host.
        let program = std::env::var_os("TM_TINYMACHINE")
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_tinymachine").into());
        let mut command = Command::new(program);
        command
            .current_dir(&self.0)
            .env("TINYMACHINES_HOME", self.0.join("home"))
            .env_remove("RUST_LOG");
        command
    }

    /// The test driver serves a machine on our own socket and credentials, with
    /// the CLI as its VM worker. It sits beside the CLI;
    /// `--test firecracker_cli` alone does not build it.
    fn driver(&self) -> Command {
        let cli = PathBuf::from(self.command().get_program());
        let mut command = Command::new(cli.with_file_name("examples").join("mailbox_driver"));
        command
            .current_dir(&self.0)
            .env("TM_DRIVER_CLI", cli)
            .env("TINYMACHINES_HOME", self.0.join("home"))
            .env_remove("RUST_LOG");
        command
    }

    /// Arguments that start with `mailbox` go to the driver, the rest to the CLI.
    fn invoke(&self, args: &[&str]) -> Command {
        let (mut command, args) = match args {
            ["mailbox", rest @ ..] => (self.driver(), rest),
            ["--json", "mailbox", rest @ ..] => {
                let mut driver = self.driver();
                driver.arg("--json");
                (driver, rest)
            }
            _ => (self.command(), args),
        };
        command.args(args);
        command
    }

    fn cli(&self, args: &[&str]) -> TestResult<(bool, Vec<u8>)> {
        let output = self.invoke(args).output()?;
        Ok((output.status.success(), output.stdout))
    }

    /// Verify the signed receipt and return its complete event log as text.
    fn audit(&self, result: &Value) -> TestResult<String> {
        let receipt = result["execution_receipt"].as_str().ok_or("no receipt")?;
        let (ok, log) = self.cli(&[
            "audit",
            "verify",
            receipt,
            "--trust-key",
            "evidence.pub",
            "--json",
            "--show-log",
        ])?;
        assert!(ok, "{}", String::from_utf8_lossy(&log));
        Ok(String::from_utf8(log)?)
    }
}

#[test]
#[cfg(not(target_os = "linux"))]
fn refuses_firecracker_on_a_host_that_cannot_run_it() -> TestResult {
    let operator = Operator::new("host", NATIVE, [b"kernel", b"initramfs", b"app"])?;
    let program = operator.0.join("firecracker");
    fs::write(&program, "#!/bin/sh\ntouch ran\n")?;
    let pin = PackageDigest::of(&fs::read(&program)?);
    // The pin matches, so the host alone is why. It must not fall back to HVF.
    let (ok, result) = operator.run(Some((&program, pin)))?;
    assert!(!ok);
    assert_eq!(result["reason"], "unsupported_host", "{result}");
    let log = operator.audit(&result)?;
    assert!(log.contains("unsupported_host") && !log.contains("admitted"));
    assert!(!operator.0.join("ran").exists());
    Ok(())
}

#[test]
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
fn refuses_a_mailbox_without_the_pinned_firecracker_and_records_it() -> TestResult {
    let guest: [&[u8]; 3] = [b"kernel", b"initramfs", b"app"];
    let operator = Operator::new("mailbox", NATIVE, guest)?;
    fs::write(operator.0.join("grant"), tm_client::generate_key()?)?;
    let serve = ["mailbox", "serve", "--socket", "s", "--credential", "grant"];
    let program = Path::new("/nonexistent");
    let (ok, result) = operator.launch(&serve, Some((program, PackageDigest::of(b"unused"))))?;
    assert!(!ok);
    // Linux checks the executable pin; macOS cannot run this backend at all.
    let reason = if cfg!(target_os = "linux") {
        "backend_preflight"
    } else {
        "unsupported_host"
    };
    assert_eq!(result["reason"], reason, "{result}");
    let log = operator.audit(&result)?;
    assert!(log.contains(reason) && !log.contains("admitted"));
    assert!(!operator.0.join("s").exists());
    Ok(())
}

/// With no VM waiting, a run that needs one is refused before it is admitted.
#[test]
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
fn refuses_to_boot_a_vm_for_a_run_that_needs_a_waiting_one() -> TestResult {
    let guest: [&[u8]; 3] = [b"kernel", b"initramfs", b"app"];
    for (name, input) in [
        ("needs-no-input", &[][..]),
        ("needs-input", &["--input", "fixture.toml"]),
    ] {
        let operator = Operator::new(name, NATIVE, guest)?;
        let program = (Path::new("/nonexistent"), PackageDigest::of(b"unused"));
        let run = [&["machine", "run", "--require-warm"], input].concat();
        let (ok, result) = operator.launch(&run, Some(program))?;
        assert!(!ok);
        assert_eq!(result["reason"], "no_warm_vm", "{result}");
        let log = operator.audit(&result)?;
        assert!(log.contains("no_warm_vm") && !log.contains("admitted"));
    }
    Ok(())
}

/// Nothing is kept warm that a run would refuse, and the refusal is recorded.
#[test]
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
fn refuses_to_keep_warm_what_it_would_not_run() -> TestResult {
    let guest: [&[u8]; 3] = [b"kernel", b"initramfs", b"app"];
    let backend = if cfg!(target_os = "linux") {
        "backend_preflight"
    } else {
        "unsupported_host"
    };
    for (name, trusted, reason) in [
        ("warm", true, backend),
        ("warm-foreign", false, "application_unverified"),
    ] {
        let operator = Operator::new(name, NATIVE, guest)?;
        if !trusted {
            let foreign = fs::read_to_string(operator.0.join("boot-fixture.toml"))?;
            let foreign = foreign.replace("boot-fixture", "fixture");
            fs::write(operator.0.join("fixture.toml"), foreign)?;
        }
        // The pin matches, but this is no VMM, so there is no VM to save.
        let program = operator.0.join("firecracker");
        fs::write(&program, "#!/bin/sh\ntouch ran\n")?;
        let pin = PackageDigest::of(&fs::read(&program)?);
        let (ok, result) = operator.launch(&["machine", "warm"], Some((&program, pin)))?;
        assert!(!ok && !operator.0.join("ran").exists());
        assert_eq!(result["reason"], reason, "{result}");
        let log = operator.audit(&result)?;
        assert!(log.contains(reason) && !log.contains("admitted"));
        // Without a place for evidence there is no receipt, and still no VM.
        fs::remove_dir_all(operator.0.join("evidence"))?;
        let (ok, result) = operator.launch(&["machine", "warm"], Some((&program, pin)))?;
        assert!(!ok && result["execution_receipt"].is_null(), "{result}");
        fs::write(operator.0.join("evidence.key"), b"not a key")?;
        let (ok, result) = operator.launch(&["machine", "warm"], Some((&program, pin)))?;
        assert!(!ok && result["execution_receipt"].is_null(), "{result}");
    }
    Ok(())
}

/// An installed machine needs the VMM its own profile pins, whatever the caller has.
#[test]
#[cfg(target_os = "linux")]
fn an_installed_machine_is_refused_without_its_pinned_firecracker() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let guest: [&[u8]; 3] = [b"kernel", b"initramfs", b"app"];
    let operator = Operator::new("installed", NATIVE, guest)?;
    let home = operator.0.join("home");
    DirBuilder::new().mode(0o700).create(&home)?;
    for name in ["fixture.toml", "boot-fixture.toml"] {
        fs::copy(operator.0.join(name), home.join(name))?;
    }
    let machine = operator.0.join("app.tinymachine");
    let (application, base) = (fs::read(&machine)?, fs::read(operator.0.join("app.boot"))?);
    let members = tm_runtime::machine::MachineMembers {
        application: &application,
        boot_base: &base,
    };
    fs::write(&machine, members.encode()?)?;
    let (application, base) = (
        PackageDigest::of(&application),
        tm_client::boot_digest(&base)?,
    );
    let profile = home.join("installed.toml");
    fs::write(
        &profile,
        format!(
            "expected_application = \"{application}\"\nexpected_boot_bundle = \"{base}\"\n\
             max_vcpus = 1\nmax_memory_mib = 128\n\
             [app]\ntrust = \"fixture.toml\"\npublisher = \"fixture\"\nminimum_generation = 1\n\
             [base]\ntrust = \"boot-fixture.toml\"\npublisher = \"boot-fixture\"\nminimum_generation = 1\n\
             [firecracker]\nprogram = \"/nonexistent\"\nsha384 = \"{base}\"\n"
        ),
    )?;
    fs::set_permissions(&profile, fs::Permissions::from_mode(0o600))?;
    assert!(operator.cli(&["init"])?.0);
    for command in ["run", "warm"] {
        let (ok, result) = operator.cli(&["--json", "machine", command, "app.tinymachine"])?;
        let result: Value = serde_json::from_slice(&result)?;
        assert!(!ok);
        assert_eq!(result["reason"], "backend_preflight", "{result}");
    }
    Ok(())
}

/// The private worker takes a VM only from a parent that speaks its protocol.
#[test]
#[cfg(target_os = "linux")]
fn the_worker_refuses_any_other_caller() -> TestResult {
    use std::io::Read;
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::net::UnixStream;

    let spawn = |stdin: OwnedFd, stdout: OwnedFd| {
        Command::new(env!("CARGO_BIN_EXE_tinymachine"))
            .arg(tm_client::NATIVE_WORKER_ARG)
            .stdin(stdin)
            .stdout(stdout)
            .spawn()
    };
    let null = fs::File::options()
        .read(true)
        .write(true)
        .open("/dev/null")?;
    assert!(
        !spawn(null.try_clone()?.into(), null.try_clone()?.into())?
            .wait()?
            .success()
    );
    // A stranger's greeting, then the right one with nothing after it.
    for greeting in [b"TMWORK00", b"TMWORK07"] {
        let (mut parent, stdio) = UnixStream::pair()?;
        let mut worker = spawn(stdio.try_clone()?.into(), stdio.into())?;
        tm_vmm::local_peer::send_with_files(&mut parent, greeting, &[null.as_fd()])?;
        parent.shutdown(std::net::Shutdown::Write)?;
        assert!(!worker.wait()?.success());
        assert_eq!(parent.read(&mut [0])?, 0, "the worker answered");
    }
    Ok(())
}

/// The peer has its own configuration, so its backend choice needs its own check.
#[test]
fn refuses_mixed_mailbox_backends_before_starting_either() -> TestResult {
    let guest: [&[u8]; 3] = [b"kernel", b"initramfs", b"app"];
    let operator = Operator::new("peer", GuestArch::Aarch64, guest)?;
    fs::write(operator.0.join("grant"), tm_client::generate_key()?)?;
    // Distinct applications and enough resources: neither is the reason for refusal.
    let peer = Operator::new("mixed-peer", NATIVE, guest)?;
    operator.allow_pair()?;
    let pin = PackageDigest::of(b"unused");
    peer.configure(Some((Path::new("/nonexistent"), pin)))?;
    let app = peer.0.join("app.tinymachine");
    let config = peer.0.join("run.toml");
    let serve = [
        "mailbox",
        "serve",
        "--socket",
        "s",
        "--credential",
        "grant",
        "--peer-application",
        app.to_str().ok_or("peer app path")?,
        "--peer-config",
        config.to_str().ok_or("peer config path")?,
    ];
    let (ok, result) = operator.launch(&serve, None)?;
    assert!(!ok);
    assert_eq!(result["reason"], "unsupported_requirements", "{result}");
    let log = operator.audit(&result)?;
    assert!(log.contains("unsupported_requirements") && !log.contains("admitted"));
    assert!(!operator.0.join("s").exists());
    Ok(())
}

#[test]
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
fn mailbox_peer_verification_and_resource_refusals_close_both_attempts() -> TestResult {
    use tm_audit::Reason::{ApplicationUnverified, ResourceCeiling, UnsupportedRequirements};

    for (primary_reason, peer_reason) in [
        (UnsupportedRequirements, ApplicationUnverified),
        (ResourceCeiling, ResourceCeiling),
    ] {
        let guest: [&[u8]; 3] = [b"kernel", b"initramfs", b"app"];
        let primary = Operator::new("pair-primary", NATIVE, guest)?;
        let peer = Operator::new("pair-peer", NATIVE, guest)?;
        primary.allow_pair()?;
        fs::write(primary.0.join("grant"), tm_client::generate_key()?)?;
        let app = peer.0.join("app.tinymachine");
        let peer_pin = PackageDigest::of(&fs::read(&app)?);
        let config = peer.0.join("run.toml");
        // Select the local mailbox backend, but never require an executable VM.
        let program = primary.0.join("firecracker");
        let selection = if cfg!(target_os = "linux") {
            fs::write(&program, b"not executable")?;
            Some((program.as_path(), PackageDigest::of(b"not executable")))
        } else {
            None
        };
        peer.configure(selection)?;
        if peer_reason == ApplicationUnverified {
            fs::write(&app, b"not a signed application")?;
        } else {
            fs::write(
                &config,
                fs::read_to_string(&config)?.replace("max_memory_mib = 128", "max_memory_mib = 1"),
            )?;
        }
        let (ok, result) = primary.launch(
            &[
                "mailbox",
                "serve",
                "--socket",
                "s",
                "--credential",
                "grant",
                "--peer-application",
                app.to_str().ok_or("peer application")?,
                "--peer-config",
                config.to_str().ok_or("peer config")?,
            ],
            selection,
        )?;
        assert!(!ok);
        assert_eq!(
            result["reason"],
            serde_json::to_value(peer_reason)?,
            "{result}"
        );
        assert!(!primary.0.join("s").exists());

        let primary_pin = PackageDigest::of(&fs::read(primary.0.join("app.tinymachine"))?);
        let receipts = closed_pair(&primary)?;
        for (pin, reason) in [(primary_pin, primary_reason), (peer_pin, peer_reason)] {
            let receipt = receipts
                .iter()
                .find(|receipt| receipt.scope().expected_application == pin)
                .ok_or("missing receipt for pinned application")?;
            assert_eq!(receipt.outcome(), tm_audit::Outcome::Refused(reason));
            assert_eq!(
                receipt
                    .events()
                    .contains(&tm_audit::Event::BootBundlePinned),
                reason != ApplicationUnverified
            );
        }
    }
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
fn a_bad_peer_pin_closes_both_verified_attempts_without_admission() -> TestResult {
    let guest: [&[u8]; 3] = [b"kernel", b"initramfs", b"app"];
    let primary = Operator::new("primary-pin", NATIVE, guest)?;
    let peer = Operator::new("peer-pin", NATIVE, guest)?;
    primary.allow_pair()?;
    let program = primary.0.join("firecracker");
    fs::write(&program, b"not executable")?;
    peer.configure(Some((&program, PackageDigest::of(b"wrong pin"))))?;
    fs::write(primary.0.join("grant"), tm_client::generate_key()?)?;
    let app = peer.0.join("app.tinymachine");
    let config = peer.0.join("run.toml");
    let (ok, result) = primary.launch(
        &[
            "mailbox",
            "serve",
            "--socket",
            "s",
            "--credential",
            "grant",
            "--peer-application",
            app.to_str().ok_or("peer application")?,
            "--peer-config",
            config.to_str().ok_or("peer config")?,
        ],
        Some((&program, PackageDigest::of(b"not executable"))),
    )?;
    assert!(!ok);
    assert_eq!(result["reason"], "backend_preflight", "{result}");
    let receipts = closed_pair(&primary)?;
    for owner in [&primary, &peer] {
        let pin = PackageDigest::of(&fs::read(owner.0.join("app.tinymachine"))?);
        let policy = PackageDigest::of(&fs::read(owner.0.join("run.toml"))?);
        assert!(receipts.iter().any(|receipt| {
            receipt.scope().expected_application == pin
                && receipt.scope().policy == Some(policy)
                && receipt.outcome()
                    == tm_audit::Outcome::Refused(tm_audit::Reason::BackendPreflight)
        }));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
fn closed_pair(primary: &Operator) -> TestResult<Vec<tm_audit::VerifiedReceipt>> {
    let key = fs::read(primary.0.join("evidence.pub"))?;
    let mut receipts = Vec::new();
    for dir in fs::read_dir(primary.0.join("evidence"))? {
        let path = dir?.path();
        if !path.join("audit").is_dir() {
            continue;
        }
        let tm_audit::Recovery::Closed(receipt) = tm_audit::inspect_journal(&path, &key)? else {
            return Err("unclosed attempt".into());
        };
        assert!(!receipt.events().iter().any(|e| matches!(
            e,
            tm_audit::Event::Admitted(_) | tm_audit::Event::Started(_)
        )));
        receipts.push(*receipt);
    }
    assert_eq!(receipts.len(), 2);
    Ok(receipts)
}

#[test]
#[cfg(target_os = "linux")]
fn a_signed_disk_needs_the_software_profile_and_is_refused_on_a_peer() -> TestResult {
    let guest: [&[u8]; 3] = [b"kernel", b"initramfs", b"app"];
    let disk = Operator::signed("disk", NATIVE, guest, Some(("tools", &[0xab; 4096])))?;
    let primary = Operator::new("disk-peer", NATIVE, guest)?;
    primary.allow_pair()?;
    // Make selection succeed. A disk of its own asks for the software profile,
    // which is above this owner's ceiling. A peer's disk is not supported.
    let program = primary.0.join("firecracker");
    let sentinel = b"#!/bin/sh\nexit 99\n";
    fs::write(&program, sentinel)?;
    let selection = Some((program.as_path(), PackageDigest::of(sentinel)));
    let serve = ["mailbox", "serve", "--socket", "s", "--credential", "grant"];
    let app = disk.0.join("app.tinymachine");
    let config = disk.0.join("run.toml");
    let peer = [
        "--peer-application",
        app.to_str().ok_or("disk app")?,
        "--peer-config",
        config.to_str().ok_or("disk config")?,
    ];
    for (owner, options, reason) in [
        (&disk, &[][..], "resource_ceiling"),
        (&primary, peer.as_slice(), "unsupported_requirements"),
    ] {
        fs::write(owner.0.join("grant"), tm_client::generate_key()?)?;
        let (ok, result) = owner.launch(&[serve.as_slice(), options].concat(), selection)?;
        assert!(!ok);
        assert_eq!(result["reason"], reason, "{result}");
        let log = owner.audit(&result)?;
        assert!(log.contains("boot_bundle_pinned") && !log.contains("admitted"));
        assert!(!owner.0.join("s").exists());
    }
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
fn refuses_an_executable_that_does_not_match_its_pin() -> TestResult {
    let operator = Operator::new("pin", NATIVE, [b"kernel", b"initramfs", b"app"])?;
    let program = operator.0.join("firecracker");
    fs::write(&program, "#!/bin/sh\ntouch ran\n")?;
    let (ok, result) = operator.run(Some((&program, PackageDigest::of(b"another program"))))?;
    assert!(!ok);
    assert_eq!(result["reason"], "backend_preflight", "{result}");
    let log = operator.audit(&result)?;
    assert!(log.contains("backend_preflight") && !log.contains("admitted"));
    assert!(!operator.0.join("ran").exists());

    // `inspect` explains the same closed attempt from its receipt.
    let id = result["attempt_id"].as_str().ok_or("no attempt")?;
    let args = [
        "machine",
        "inspect",
        id,
        "--evidence-root",
        "evidence",
        "--trust",
        "evidence.pub",
    ];
    let (ok, text) = operator.cli(&args)?;
    let text = String::from_utf8(text)?;
    assert!(ok, "{text}");
    assert!(text.contains("guest work may have run: no"), "{text}");
    let (ok, report) = operator.cli(&[&args[..], &["--json"]].concat())?;
    let report: Value = serde_json::from_slice(&report)?;
    assert!(ok && report["status"] == "closed", "{report}");
    assert_eq!(report["diagnosis"]["guest_may_have_run"], false, "{report}");
    assert!(report["records"].as_array().is_some_and(|r| !r.is_empty()));
    // A receipt is only as good as the key that verifies it.
    let mut wrong = args;
    wrong[5] = "fixture.pub";
    assert!(!operator.cli(&wrong)?.0);
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
fn refuses_other_architectures_and_an_unselected_backend() -> TestResult {
    let guest: [&[u8]; 3] = [b"kernel", b"initramfs", b"app"];
    let program = Path::new("/nonexistent");
    let pin = PackageDigest::of(b"unused");
    let foreign = Operator::new("foreign", FOREIGN, guest)?;
    let (ok, result) = foreign.run(Some((program, pin)))?;
    assert!(!ok);
    assert_eq!(result["reason"], "application_unverified", "{result}");
    // Without a selection, launch still means HVF. It must not try Firecracker.
    let arm64 = Operator::new("unselected", GuestArch::Aarch64, guest)?;
    let (ok, result) = arm64.run(None)?;
    assert!(!ok);
    assert_eq!(result["reason"], "unsupported_host", "{result}");
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
#[ignore = "needs KVM, Firecracker and built guest files"]
fn native_run_records_the_backend_and_a_confirmed_stop() -> TestResult {
    native_run(Sandbox::Default, "native", "bad-app")
}

#[test]
#[cfg(target_os = "linux")]
#[ignore = "needs KVM, Firecracker and built guest files"]
fn native_builtin_run_records_the_backend_and_a_confirmed_stop() -> TestResult {
    native_run(Sandbox::Builtin, "native-builtin", "bad-builtin")
}

/// The same machine from a VM saved by `machine warm`, restored by its worker
/// process in the sandbox the run asked for.
#[cfg(target_os = "linux")]
fn warm_run(operator: &Operator, firecracker: (&Path, PackageDigest), cold: &Value) -> TestResult {
    /// Kills the warm host however the test ends.
    struct Host(std::process::Child);
    impl Drop for Host {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let args = [
        "machine",
        "warm",
        "app.tinymachine",
        "--config",
        "run.toml",
        "--json",
    ];
    let mut host = Host(
        operator
            .invoke(&args)
            .stdout(std::process::Stdio::piped())
            .spawn()?,
    );
    let mut line = String::new();
    let reports = host.0.stdout.take().ok_or("no reports")?;
    std::io::BufRead::read_line(&mut std::io::BufReader::new(reports), &mut line)?;
    let ready: Value = serde_json::from_str(&line)?;
    let (ok, warm) = operator.launch(&["machine", "run", "--require-warm"], Some(firecracker))?;
    assert!(ok, "{line}{warm}");
    assert_eq!(warm["status"], "confirmed_stop", "{warm}");
    assert_eq!(warm["source"], "warm", "{warm}");
    assert_eq!(warm["stdout"], cold["stdout"], "{warm}");
    let id = warm["attempt_id"].as_str().ok_or("no attempt id")?;
    let tm_audit::Recovery::Closed(receipt) = tm_audit::inspect_journal(
        &operator.0.join("evidence").join(id),
        &fs::read(operator.0.join("evidence.pub"))?,
    )?
    else {
        return Err("no closed launch receipt".into());
    };
    let machine = receipt.machine().ok_or("no started machine")?;
    assert_eq!(machine.backend, operator.1.backend());
    let saved = machine.snapshot.ok_or("the receipt names no saved VM")?;
    assert_eq!(ready["snapshot"], saved.to_string());
    Ok(())
}

#[cfg(target_os = "linux")]
fn native_run(sandbox: Sandbox, name: &str, bad_name: &str) -> TestResult {
    let program = PathBuf::from(std::env::var_os("TM_FIRECRACKER").ok_or("set TM_FIRECRACKER")?);
    let dir = PathBuf::from(
        std::env::var_os("TM_FIRECRACKER_GUEST_DIR").ok_or("set TM_FIRECRACKER_GUEST_DIR")?,
    );
    let read = |name| fs::read(dir.join(name));
    let mut operator = Operator::new(
        name,
        NATIVE,
        [
            &read("kernel")?,
            &read("initramfs.cpio")?,
            &read("fixture-app")?,
        ],
    )?;
    operator.1 = sandbox;
    let pin = PackageDigest::of(&fs::read(&program)?);
    let (ok, result) = operator.run(Some((&program, pin)))?;
    assert!(ok, "{result}");
    assert_eq!(result["status"], "confirmed_stop");
    let id = result["attempt_id"].as_str().ok_or("no attempt id")?;
    let tm_audit::Recovery::Closed(receipt) = tm_audit::inspect_journal(
        &operator.0.join("evidence").join(id),
        &fs::read(operator.0.join("evidence.pub"))?,
    )?
    else {
        return Err("no closed launch receipt".into());
    };
    let config = fs::read(operator.0.join("run.toml"))?;
    assert_eq!(receipt.scope().policy, Some(PackageDigest::of(&config)));
    let machine = receipt.machine().ok_or("no started machine")?;
    assert_eq!(machine.backend, sandbox.backend());
    assert!(
        receipt
            .events()
            .contains(&tm_audit::Event::Admitted(machine))
    );
    assert_eq!(
        receipt.events().last(),
        Some(&tm_audit::Event::GuestPoweredOff)
    );
    // The built-in sandbox cannot save a VM.
    if !matches!(sandbox, Sandbox::Builtin) {
        warm_run(&operator, (&program, pin), &result)?;
    }
    // A program the guest cannot run is a failed run, never a success.
    let mut bad = Operator::new(
        bad_name,
        NATIVE,
        [&read("kernel")?, &read("initramfs.cpio")?, b"not an ELF"],
    )?;
    bad.1 = sandbox;
    let (ok, result) = bad.run(Some((&program, pin)))?;
    assert!(!ok);
    // 126: the guest took the program and could not execute it.
    assert_eq!(result["exit_status"], 126, "{result}");
    assert_eq!(result["status"], "confirmed_stop", "{result}");
    Ok(())
}

/// CPython from a signed pack: the publisher's signature over the disk is
/// checked at launch, the guest computes, and without the operator's trust in
/// that publisher nothing is admitted.
///
/// `TM_PYTHON_FIXTURE_DIR` holds the `software.ext4` of
/// `tools/seed/python-fixture.sh` for this architecture.
#[test]
#[cfg(target_os = "linux")]
#[ignore = "needs KVM, Firecracker, a built guest, cc and the Python disk"]
fn native_python_runs_from_a_signed_pack() -> TestResult {
    let Some(fixture) = native_input("TM_PYTHON_FIXTURE_DIR") else {
        return Ok(());
    };
    let var = |name| std::env::var_os(name).ok_or(format!("set {name}"));
    let program = fs::canonicalize(var("TM_FIRECRACKER")?)?;
    let pin = PackageDigest::of(&fs::read(&program)?);
    let guest = PathBuf::from(var("TM_FIRECRACKER_GUEST_DIR")?);

    let built = std::env::temp_dir().join(format!("tm-python-app-{}", std::process::id()));
    let support = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support");
    let compiled = Command::new("cc")
        .args([
            "-static", "-Os", "-s", "-Wall", "-Wextra", "-Werror", "-include",
        ])
        .arg(support.join("python-app.h"))
        .arg("-o")
        .arg(&built)
        .arg(support.join("claude-startup-app.c"))
        .status()?;
    assert!(compiled.success(), "compile the entrypoint");
    let app = fs::read(&built)?;
    fs::remove_file(&built)?;

    let disk = fs::read(Path::new(&fixture).join("software.ext4"))?;
    let operator = Operator::sealed(
        "python-pack",
        NATIVE,
        [
            &fs::read(guest.join("kernel"))?,
            &fs::read(guest.join("initramfs.cpio"))?,
            &app,
        ],
        Some(("python", &disk)),
        true,
    )?;
    let config = operator.0.join("base.toml");
    let wire = fs::read_to_string(&config)?.replace("max_memory_mib = 128", "max_memory_mib = 512");
    fs::write(&config, &wire)?;
    fs::write(operator.0.join("input"), "v")?;
    operator.configure(Some((&program, pin)))?;
    let args = [
        "machine",
        "run",
        "app.tinymachine",
        "--config",
        "run.toml",
        "--input",
        "input",
        "--json",
    ];
    let run = || -> TestResult<(bool, Value)> {
        let (ok, output) = operator.cli(&args)?;
        let last = std::str::from_utf8(&output)?.lines().last();
        Ok((ok, serde_json::from_str(last.ok_or("no result")?)?))
    };

    let (ok, report) = run()?;
    assert!(ok, "{report}");
    assert_eq!(report["status"], "confirmed_stop", "{report}");
    assert_eq!(report["stdout"], "3.14.11 333833500 ab6bf96c28da2d02\n");

    // The same machine, with no trust in the pack's publisher.
    let untrusted = wire.split("\n[[packs]]").next().ok_or("no pack trust")?;
    fs::write(&config, untrusted)?;
    operator.configure(Some((&program, pin)))?;
    let (ok, report) = run()?;
    assert!(!ok, "{report}");
    assert_eq!(report["reason"], "application_unverified", "{report}");
    let log = operator.audit(&report)?;
    assert!(!log.contains("admitted"), "{log}");
    Ok(())
}

/// Commands from an Alpine image, with its disk as their `/`: they run as root on a
/// writable layer that every boot starts afresh, and reading a changed block fails.
///
/// `TM_ALPINE_FIXTURE_DIR` holds the `root.ext4` of `tools/seed/image-fixture.sh` for
/// this architecture; the guest directory's kernel must be the image profile.
#[test]
#[cfg(target_os = "linux")]
#[ignore = "needs KVM, Firecracker, a built guest with the image kernel and the Alpine disk"]
fn native_alpine_runs_as_the_root_filesystem() -> TestResult {
    let Some(fixture) = native_input("TM_ALPINE_FIXTURE_DIR") else {
        return Ok(());
    };
    let var = |name| std::env::var_os(name).ok_or(format!("set {name}"));
    let program = fs::canonicalize(var("TM_FIRECRACKER")?)?;
    let pin = PackageDigest::of(&fs::read(&program)?);
    let guest = PathBuf::from(var("TM_FIRECRACKER_GUEST_DIR")?);
    let kernel = fs::read(guest.join("kernel"))?;
    let initramfs = fs::read(guest.join("initramfs.cpio"))?;
    let disk = fs::read(Path::new(&fixture).join("root.ext4"))?;
    let version = include_str!("../tools/pins.txt")
        .lines()
        .find_map(|pin| pin.strip_prefix(&format!("alpine-minirootfs/{NATIVE} ")))
        .and_then(|pin| pin.split(' ').next())
        .ok_or("no Alpine pin")?;

    // This makes the keys, their trust and the signed pack `root`. The machine it
    // seals is replaced below by what `package seal` makes.
    let operator = Operator::sealed(
        "alpine-image",
        NATIVE,
        [&kernel, &initramfs, b"unused"],
        Some(("root", &disk)),
        true,
    )?;
    let root = &operator.0;
    fs::write(root.join("kernel"), &kernel)?;
    fs::write(root.join("initramfs"), &initramfs)?;
    fs::write(root.join("provenance"), "test provenance")?;
    let (ok, output) = operator.cli(&[
        "base",
        "seal-fixture",
        "--arch",
        &NATIVE.to_string(),
        "--software-mount",
        "--kernel",
        "kernel",
        "--initramfs",
        "initramfs",
        "--provenance",
        "provenance",
        "--key",
        "boot-fixture.key",
        "image.boot",
    ])?;
    assert!(ok, "{}", String::from_utf8_lossy(&output));
    let base = tm_client::boot_digest(&fs::read(root.join("image.boot"))?)?;
    let pack = PackageDigest::of(&fs::read(root.join("software.tinypack"))?);
    let trust =
        "snapshot = 'boot-fixture.toml'\npublisher = 'boot-fixture'\nminimum_generation = 1";
    fs::write(
        root.join("owner-build.toml"),
        format!(
            "app_signing_key = 'fixture.key'\nboot_signing_key = 'boot-fixture.key'\n\
             workload_base = 'image.boot'\nworkload_base_pin = '{base}'\n\
             [workload_base_trust]\n{trust}\n[prepared_base_trust]\n{trust}\n\
             [custom_bases.image]\narchive = 'image.boot'\npin = '{base}'\n\
             [custom_bases.image.trust]\n{trust}\n\
             [pack_sources.root]\narchive = 'software.tinypack'\narchive_pin = '{pack}'\n\
             [pack_sources.root.trust]\nsnapshot = 'pack-publisher.toml'\n\
             publisher = 'pack-publisher'\nminimum_generation = 1\n"
        ),
    )?;
    let config = root.join("base.toml");
    let wire = fs::read_to_string(&config)?.replace("max_memory_mib = 128", "max_memory_mib = 512");
    // The first line pins the application; `seal` writes a new one.
    let (_, wire) = wire.split_once('\n').ok_or("no application pin")?;
    let machine = root.join("app.tinymachine");
    let seal = |argv: &[&str]| -> TestResult {
        let mut launch = b"TMIMAGE1\0\0\0\0\0\0\0\0".to_vec(); // uid 0, gid 0
        launch.extend(u16::try_from(argv.len())?.to_be_bytes());
        launch.extend(1u16.to_be_bytes());
        for text in [&["/"], argv, &["PATH=/usr/sbin:/usr/bin:/sbin:/bin"]].concat() {
            launch.extend(text.as_bytes());
            launch.push(0);
        }
        fs::write(root.join("launch"), launch)?;
        fs::remove_file(&machine)?;
        let (ok, output) = operator.cli(&[
            "package",
            "seal",
            "--program",
            "launch",
            "--config",
            "owner-build.toml",
            "--base",
            "image",
            "--pack",
            "root",
            "--json",
            "app.tinymachine",
        ])?;
        assert!(ok, "{}", String::from_utf8_lossy(&output));
        let sealed: Value = serde_json::from_slice(&output)?;
        let digest = sealed["application"].as_str().ok_or("no digest")?;
        let digest = digest.trim_start_matches("sha384:");
        fs::write(
            &config,
            format!("expected_application = \"{digest}\"\n{wire}"),
        )?;
        Ok(())
    };
    let run = || operator.run(Some((&program, pin)));

    seal(&["id", "-u"])?;
    let (ok, report) = run()?;
    assert!(ok, "{report}");
    assert_eq!(report["stdout"], "0\n", "{report}");

    seal(&["sh", "-c", "echo ok >/x; cat /x; exit 3"])?;
    let (_, report) = run()?;
    assert_eq!(report["exit_status"], 3, "{report}");
    assert_eq!(report["stdout"], "ok\n", "{report}");

    seal(&["sh", "-c", "test ! -e /x && touch /x"])?;
    for boot in 1..=2 {
        let (ok, report) = run()?;
        assert!(ok, "boot {boot}: {report}");
    }

    seal(&["cat", "/etc/alpine-release"])?;
    let (ok, report) = run()?;
    assert!(ok, "{report}");
    assert_eq!(report["stdout"], format!("{version}\n"), "{report}");

    // The same machine, with one bit changed in the disk block it just printed. The
    // guest's dm-verity fails that read, so `cat` starts and reports an I/O error.
    let mut release = format!("{version}\n").into_bytes();
    release.resize(4096, 0);
    let mut bytes = fs::read(&machine)?;
    let at = bytes
        .windows(release.len())
        .position(|window| window == release)
        .ok_or("no such block in the machine")?;
    bytes[at] ^= 1;
    fs::write(&machine, bytes)?;
    let (ok, report) = run()?;
    assert!(!ok, "{report}");
    assert_eq!(report["exit_status"], 1, "{report}");
    assert_eq!(report["stdout"], "", "{report}");
    Ok(())
}

/// Unmodified Claude Code from its software disk, run as a plain program. Without a
/// key it prints its version. With `TM_CLAUDE_KEY_FILE` it completes one real
/// model turn: the host holds the key and the guest has only loopback.
///
/// `TM_CLAUDE_FIXTURE_DIR` holds the `software.ext4` of
/// `tools/seed/claude-fixture.sh`; the mailbox guest directory's kernel must be
/// the builder profile, which has what Claude Code needs.
#[test]
#[cfg(target_os = "linux")]
#[ignore = "needs KVM, Firecracker, a built mailbox guest, cc and the Claude disk"]
fn native_claude_runs_from_a_software_disk() -> TestResult {
    let Some(fixture) = native_input("TM_CLAUDE_FIXTURE_DIR") else {
        return Ok(());
    };
    let var = |name| std::env::var_os(name).ok_or(format!("set {name}"));
    let program = fs::canonicalize(var("TM_FIRECRACKER")?)?;
    let pin = PackageDigest::of(&fs::read(&program)?);
    let guest = PathBuf::from(var("TM_FIRECRACKER_GUEST_DIR")?);
    let key = std::env::var_os("TM_CLAUDE_KEY_FILE").map(PathBuf::from);

    let built = std::env::temp_dir().join(format!("tm-claude-app-{}", std::process::id()));
    let (source, input): (&str, &[u8]) = match key {
        Some(_) => ("tests/support/claude-turn-app.c", b"Reply with exactly: OK"),
        None => ("tests/support/claude-startup-app.c", b"v"),
    };
    let compiled = Command::new("cc")
        .args(["-static", "-Os", "-s", "-Wall", "-Wextra", "-Werror"])
        .arg("-o")
        .arg(&built)
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join(source))
        .status()?;
    assert!(compiled.success(), "compile the entrypoint");
    let app = fs::read(&built)?;
    fs::remove_file(&built)?;

    let disk = fs::read(Path::new(&fixture).join("software.ext4"))?;
    let operator = Operator::signed(
        "claude",
        NATIVE,
        [
            &fs::read(guest.join("kernel"))?,
            &fs::read(guest.join("initramfs.cpio"))?,
            &app,
        ],
        Some(("claude", &disk)),
    )?;
    let config = operator.0.join("base.toml");
    let mut wire =
        fs::read_to_string(&config)?.replace("max_memory_mib = 128", "max_memory_mib = 512");
    if let Some(key) = &key {
        wire.push_str(&format!("model_credential = '{}'\n", key.display()));
    }
    fs::write(&config, wire)?;
    fs::write(operator.0.join("input"), input)?;
    operator.configure(Some((&program, pin)))?;

    let (ok, output) = operator.cli(&[
        "machine",
        "run",
        "app.tinymachine",
        "--config",
        "run.toml",
        "--input",
        "input",
        "--json",
    ])?;
    let report: Value = serde_json::from_str(
        std::str::from_utf8(&output)?
            .lines()
            .last()
            .ok_or("no result")?,
    )?;
    assert!(ok, "{report}");
    assert_eq!(report["status"], "confirmed_stop", "{report}");
    assert_eq!(report["output_complete"], true, "{report}");
    let reply = report["stdout"].as_str().ok_or("no output")?;
    if key.is_none() {
        assert_eq!(reply, "2.1.337 (Claude Code)\n");
        return Ok(());
    }
    assert!(reply.contains("OK"), "unexpected model reply");
    let invocation = report["invocation_id"].as_str().ok_or("no invocation id")?;
    let tm_audit::Recovery::Closed(receipt) = tm_audit::inspect_journal(
        &operator.0.join("evidence").join(invocation),
        &fs::read(operator.0.join("evidence.pub"))?,
    )?
    else {
        return Err("no closed invocation receipt".into());
    };
    use tm_audit::{Event, MailboxEvent};
    let model: Vec<_> = receipt
        .events()
        .iter()
        .filter_map(|event| match event {
            Event::Mailbox(
                event @ (MailboxEvent::ModelDenied
                | MailboxEvent::ModelFenced
                | MailboxEvent::ModelCompleted
                | MailboxEvent::ModelFailed),
            ) => Some(event.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        model,
        [MailboxEvent::ModelFenced, MailboxEvent::ModelCompleted]
    );
    println!(
        "live Claude turn: {} reply bytes, model events {model:?}",
        reply.len()
    );
    Ok(())
}
