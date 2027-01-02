//! Exercise package discovery, sealing and verification without starting a VM.

use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use tm_client::{GuestArch, GuestTarget};
use tm_keys::SIGNATURE_LEN;
use tm_package::{PackageDigest, TrustEvidence, verify};

const APP: &[u8] = include_bytes!("../crates/tm-package/tests/fixtures/app.txt");

fn sign(key: &PqdsaKeyPair, message: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut signature = vec![0; SIGNATURE_LEN];
    let length = key.sign(message, &mut signature).map_err(|_| "signature")?;
    signature.truncate(length);
    Ok(signature)
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> std::io::Result<Self> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock precedes the Unix epoch");
        let path = std::env::temp_dir().join(format!(
            "tm-package-{}-{}-{}",
            std::process::id(),
            time.as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&path)?;
        }
        #[cfg(not(unix))]
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn package_command(dir: &Scratch) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tinymachine"));
    cmd.current_dir(&dir.0)
        .env("TINYMACHINES_HOME", dir.0.join("local"))
        .env_remove("RUST_LOG")
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
        .arg("package");
    cmd
}

fn cli(dir: &Scratch, args: &[&str], traces: bool) -> std::io::Result<Output> {
    let mut cmd = package_command(dir);
    cmd.args(args);
    if traces {
        cmd.env("RUST_LOG", "debug");
    }
    cmd.output()
}

#[test]
fn lists_only_immediate_package_files_in_sorted_order_without_verifying()
-> Result<(), Box<dyn Error>> {
    let scratch = Scratch::new()?;
    let dir = scratch.0.join("candidates");
    fs::create_dir_all(dir.join("nested"))?;
    fs::create_dir(dir.join("directory.tinymachine"))?;
    fs::write(dir.join("nested/hidden.tinymachine"), b"")?;
    fs::write(dir.join("z.tinymachine"), b"not an archive")?;
    fs::write(dir.join("a.tinymachine"), b"also not an archive")?;
    fs::write(dir.join("ignore.TINYMACHINE"), b"")?;
    fs::write(dir.join("ignore.txt"), b"")?;
    #[cfg(unix)]
    std::os::unix::fs::symlink("a.tinymachine", dir.join("link.tinymachine"))?;

    let mut command = package_command(&scratch);
    command
        .env_remove("HOME")
        .env_remove("TINYMACHINES_HOME")
        .env_remove("XDG_CONFIG_HOME")
        .args(["list", "--dir", "candidates"]);
    let text = command.output()?;
    assert!(text.status.success(), "{text:?}");
    let stdout = String::from_utf8(text.stdout)?;
    let mut lines = stdout.lines();
    assert!(lines.next().unwrap().contains("not verified"));
    let expected_paths =
        ["a.tinymachine", "z.tinymachine"].map(|name| PathBuf::from("candidates").join(name));
    assert_eq!(
        lines.collect::<Vec<_>>(),
        expected_paths.each_ref().map(|path| format!("{path:?}"))
    );

    let result = command.arg("--json").output()?;
    assert!(result.status.success(), "{result:?}");
    let value: serde_json::Value = serde_json::from_slice(&result.stdout)?;
    assert_eq!(
        value,
        serde_json::json!({
            "status": "discovered",
            "directory": "candidates",
            "packages": expected_paths,
        })
    );
    Ok(())
}

#[test]
fn lists_the_managed_store_in_the_chosen_or_default_root() -> Result<(), Box<dyn Error>> {
    let scratch = Scratch::new()?;
    let chosen = scratch.0.join("chosen");
    let config = scratch.0.join("config");
    let home = scratch.0.join("home");
    let chosen_store = chosen.join("packages");
    let config_store = config.join("tinymachines/packages");
    let home_store = home.join(".config/tinymachines/packages");
    for store in [&chosen_store, &config_store, &home_store] {
        fs::create_dir_all(store)?;
        fs::write(store.join("app.tinymachine"), b"")?;
    }
    for (root, config, store) in [
        (Some(&chosen), Some(&config), &chosen_store),
        (None, Some(&config), &config_store),
        (None, None, &home_store),
    ] {
        let mut command = package_command(&scratch);
        command
            .env("HOME", &home)
            .env_remove("TINYMACHINES_HOME")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .args(["list", "--json"]);
        if let Some(root) = root {
            command.env("TINYMACHINES_HOME", root);
        }
        if let Some(config) = config {
            command.env("XDG_CONFIG_HOME", config);
        }
        let result = command.output()?;
        assert!(result.status.success(), "{result:?}");
        let value: serde_json::Value = serde_json::from_slice(&result.stdout)?;
        assert_eq!(value["directory"], serde_json::json!(store));
        assert_eq!(
            value["packages"],
            serde_json::json!([store.join("app.tinymachine")])
        );
    }
    Ok(())
}

#[test]
fn missing_managed_store_is_empty_without_creating_directories() -> Result<(), Box<dyn Error>> {
    let scratch = Scratch::new()?;
    let root = scratch.0.join("root");
    let result = package_command(&scratch)
        .env("TINYMACHINES_HOME", &root)
        .env_remove("HOME")
        .args(["list", "--json"])
        .output()?;
    assert!(result.status.success(), "{result:?}");
    let value: serde_json::Value = serde_json::from_slice(&result.stdout)?;
    assert_eq!(value["packages"], serde_json::json!([]));
    assert!(!root.exists(), "list must not create the managed store");
    Ok(())
}

#[test]
fn rejects_invalid_explicit_directories() -> Result<(), Box<dyn Error>> {
    let scratch = Scratch::new()?;
    fs::write(scratch.0.join("file"), b"")?;
    for dir in ["missing", "file"] {
        let result = cli(&scratch, &["list", "--dir", dir, "--json"], false)?;
        assert!(!result.status.success(), "{result:?}");
        let value: serde_json::Value = serde_json::from_slice(&result.stdout)?;
        assert_eq!(value["status"], "error");
        assert!(value["error"].as_str().unwrap().contains(dir));
    }
    Ok(())
}

#[test]
fn verifies_a_trusted_fixture_in_a_separate_invocation_and_keeps_custody()
-> Result<(), Box<dyn Error>> {
    verify_fixture_custody(GuestArch::Aarch64)
}

#[test]
fn seals_and_verifies_x86_64_targets() -> Result<(), Box<dyn Error>> {
    verify_fixture_custody(GuestArch::X86_64)
}

fn verify_fixture_custody(arch: GuestArch) -> Result<(), Box<dyn Error>> {
    let abi = GuestTarget::fixture(arch).abi;
    let time = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let scratch = Scratch::new()?;
    let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("fixture keygen");
    let pkcs8 = key.to_pkcs8v1().expect("fixture key export");
    let public: String = key
        .public_key()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    fs::write(scratch.0.join("signer-private.der"), pkcs8.as_ref())?;
    fs::write(scratch.0.join("fixture-app"), APP)?;
    let base = seal_separate_boot_bundle(&scratch, arch)?;
    let archive = scratch.0.join("fixture.tinymachine");
    let mut seal_args = vec![
        "seal-fixture",
        "--json",
        "--app",
        "fixture-app",
        "--base-digest",
        &base,
        "--key",
        "signer-private.der",
        "fixture.tinymachine",
    ];
    // Omitting the flag must keep selecting arm64.
    if arch != GuestArch::Aarch64 {
        seal_args.extend(["--arch", arch.as_str()]);
    }
    let sealed = cli(&scratch, &seal_args, true)?;
    assert!(sealed.status.success(), "{:?}", sealed);
    assert!(!String::from_utf8_lossy(&sealed.stderr).contains("signer-private.der"));
    fs::remove_file(scratch.0.join("signer-private.der"))?;
    fs::remove_file(scratch.0.join("fixture-app"))?;

    let verify_args = [
        "verify",
        "--trust",
        "trust.toml",
        "--publisher",
        "fixture",
        "--arch",
        arch.as_str(),
        "--abi",
        abi.as_str(),
        "--minimum-generation",
        "2",
        "fixture.tinymachine",
    ];
    let missing = cli(&scratch, &verify_args, false)?;
    assert!(!missing.status.success());
    assert!(
        String::from_utf8_lossy(&missing.stderr)
            .contains("missing or unacceptable offline trust evidence")
    );
    let trust = format!(
        r#"
version = 1
suite = "tm-dev-mldsa87-sha384-v1"
generation = 2
valid_from = {}
valid_until = {}
publisher = "fixture"
public_key = "{public}"
revoked_keys = []
revoked_manifests = []
"#,
        time.as_secs(),
        time.as_secs() + 600
    );
    fs::write(scratch.0.join("trust.toml"), &trust)?;
    let verified = cli(&scratch, &verify_args, true)?;
    assert!(verified.status.success(), "{:?}", verified);
    let stdout = String::from_utf8(verified.stdout)?;
    let sealed_json: serde_json::Value = serde_json::from_slice(&sealed.stdout)?;
    let bytes = fs::read(&archive)?;
    let exact = PackageDigest::of(&bytes).to_string();
    assert!(stdout.contains(&exact));
    assert_eq!(sealed_json["digest"], format!("sha384:{exact}"));
    assert_eq!(sealed_json["arch"], arch.as_str());
    assert_eq!(sealed_json["abi"], abi.as_str());
    assert!(stdout.contains("boot bundle not verified; not admitted"));
    let mut inspect_args = verify_args;
    inspect_args[0] = "inspect";
    let inspected = cli(&scratch, &inspect_args, true)?;
    assert!(inspected.status.success(), "{:?}", inspected);
    let tree = String::from_utf8(inspected.stdout)?;
    for line in [
        format!(".tinymachine sha384:{exact} (verified; not admitted)"),
        format!("│   ├── target: {arch} / {}", abi.as_str()),
        "│   ├── entrypoint: app".into(),
        "│   ├── required capabilities: vsock".into(),
        "├── included members (1)".into(),
        "│   └── app [application, identity]:".into(),
        format!("└── boot bundle pin: sha384:{base} (declared; base not verified)"),
    ] {
        assert!(tree.contains(&line), "missing {line}: {tree}");
    }
    assert!(!tree.contains("fixture application bytes"));
    assert!(!tree.contains(&public));

    // The installed workflow takes the same publisher from installed.toml.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let config = scratch.0.join("home");
        fs::create_dir_all(&config)?;
        for dir in [scratch.0.join("home"), config.clone()] {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        let publisher = "publisher = \"fixture\"\nminimum_generation = 2\n";
        fs::write(config.join("trust.toml"), &trust)?;
        fs::write(
            config.join("installed.toml"),
            format!(
                "expected_application = \"{exact}\"\nexpected_boot_bundle = \"{base}\"\n\
                 max_vcpus = 1\nmax_memory_mib = 128\n\
                 [app]\ntrust = \"trust.toml\"\n{publisher}\
                 [base]\ntrust = \"trust.toml\"\n{publisher}"
            ),
        )?;
        for file in ["trust.toml", "installed.toml"] {
            fs::set_permissions(config.join(file), fs::Permissions::from_mode(0o600))?;
        }
        let installed = package_command(&scratch)
            .env("TINYMACHINES_HOME", scratch.0.join("home"))
            .args(["inspect", "fixture.tinymachine", "--json"])
            .output()?;
        assert!(installed.status.success(), "{installed:?}");
        let installed: serde_json::Value = serde_json::from_slice(&installed.stdout)?;
        assert_eq!(installed["digest"], format!("sha384:{exact}"));
        assert_eq!(installed["manifest"]["target"]["abi"], abi.as_str());
        assert_eq!(installed["packs_verified"], true);
        assert_eq!(installed["admitted"], false);
        assert!(!scratch.0.join("home/state").exists());
    }
    let partial = cli(&scratch, &["inspect", "--arch", "aarch64", "x"], false)?;
    assert!(!partial.status.success());

    let trace = String::from_utf8(verified.stderr)?;
    assert!(trace.contains("operation_id="));
    assert!(trace.contains("package.verify"));
    assert!(trace.contains("package.materialize"));
    for private in [
        "fixture application bytes",
        "trust.toml",
        "fixture.tinymachine",
        &public,
    ] {
        assert!(!trace.contains(private), "trace leaked {private}");
    }

    let retained = verify(
        &bytes,
        &TrustEvidence::parse(trust.as_bytes())?,
        "fixture",
        &GuestTarget::fixture(arch),
        time.as_secs(),
        2,
    )?;
    let old = scratch.0.join("old");
    fs::rename(&archive, old)?;
    let mut tampered = bytes;
    *tampered.last_mut().unwrap() ^= 1;
    fs::write(&archive, tampered)?;
    assert_eq!(retained.artifact("app"), Some(APP));
    let refused = cli(&scratch, &verify_args, true)?;
    assert!(!refused.status.success());
    let trace = String::from_utf8(refused.stderr)?;
    assert!(trace.contains("package.verify"));
    assert!(!trace.contains("package.materialize"));
    assert!(trace.contains("package artifact integrity mismatch"));
    let refused_inspect = cli(&scratch, &inspect_args, false)?;
    assert!(!refused_inspect.status.success());
    assert!(refused_inspect.stdout.is_empty());
    Ok(())
}

fn seal_separate_boot_bundle(scratch: &Scratch, arch: GuestArch) -> Result<String, Box<dyn Error>> {
    let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
        .and_then(|key| key.to_pkcs8v1())
        .expect("separate boot signer keygen");
    fs::write(scratch.0.join("boot-private.der"), key.as_ref())?;
    // Nonbootable stand-ins exercise the file interface and exact pin, not Linux boot.
    fs::write(scratch.0.join("Image"), b"fixture kernel")?;
    fs::write(scratch.0.join("initramfs"), b"fixture initramfs")?;
    fs::write(scratch.0.join("provenance"), b"fixture build")?;
    let path = scratch.0.join("fixture.boot");
    let seal = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tinymachine"));
        command
            .current_dir(&scratch.0)
            .env("TINYMACHINES_HOME", scratch.0.join("local"))
            .env_remove("RUST_LOG")
            .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
            .args([
                "base",
                "seal-fixture",
                "--json",
                "--kernel",
                "Image",
                "--initramfs",
                "initramfs",
                "--provenance",
                "provenance",
                "--key",
                "boot-private.der",
                "fixture.boot",
            ]);
        if arch != GuestArch::Aarch64 {
            command.args(["--arch", arch.as_str()]);
        }
        command.output()
    };
    let result = seal()?;
    assert!(result.status.success(), "{result:?}");
    let original = fs::read(&path)?;
    let digest = tm_client::boot_digest(&original)?.to_string();
    let json: serde_json::Value = serde_json::from_slice(&result.stdout)?;
    assert_eq!(json["arch"], arch.as_str());
    assert_eq!(json["abi"], GuestTarget::fixture(arch).abi);
    assert_eq!(json["digest"], format!("sha384:{digest}"));
    assert!(
        !seal()?.status.success(),
        "must not overwrite the boot bundle"
    );
    assert_eq!(fs::read(&path)?, original);
    fs::remove_file(scratch.0.join("boot-private.der"))?;
    fs::remove_file(path)?;
    // Package verify/inspect must still work without a boot bundle on disk.
    Ok(digest)
}

/// Any manifest the verifier accepts is described as signed, not as the sealer writes it.
#[test]
fn inspect_describes_a_publisher_signed_inventory_it_did_not_seal() -> Result<(), Box<dyn Error>> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let scratch = Scratch::new()?;
    let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).map_err(|_| "keygen")?;
    let pkcs8 = key.to_pkcs8v1().map_err(|_| "key export")?;
    let public: String = key
        .public_key()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    fs::write(
        scratch.0.join("trust.toml"),
        format!(
            "version = 1\nsuite = 'tm-dev-mldsa87-sha384-v1'\ngeneration = 1\n\
             valid_from = {now}\nvalid_until = {}\npublisher = 'fixture'\n\
             public_key = '{public}'\nrevoked_keys = []\nrevoked_manifests = []\n",
            now + 600
        ),
    )?;
    let sealed = tm_package::seal_fixture(APP, PackageDigest::of(b"base"), pkcs8.as_ref())?;
    let length = u32::from_be_bytes(sealed[8..12].try_into()?) as usize;
    let manifest = std::str::from_utf8(&sealed[12..12 + length])?;
    let stored = &sealed[12 + length + SIGNATURE_LEN..];
    // No capabilities, and a second stored member that is only a dependency.
    let (head, member) = manifest.split_once("[[members]]").ok_or("member table")?;
    let dependency = member
        .replace("name = \"app\"", "name = \"library\"")
        .replace("role = \"application\"", "role = \"dependency\"");
    let manifest = format!(
        "{}[[members]]{member}\n[[members]]{dependency}",
        head.replace("[\"vsock\"]", "[]")
    );
    let mut archive = sealed[..8].to_vec();
    archive.extend_from_slice(&u32::try_from(manifest.len())?.to_be_bytes());
    archive.extend_from_slice(manifest.as_bytes());
    let statement = [b"tinymachines/package/manifest\0".as_slice(), &archive].concat();
    archive.extend_from_slice(&sign(&key, &statement)?);
    archive.extend_from_slice(stored);
    archive.extend_from_slice(stored);
    fs::write(scratch.0.join("edited.tinymachine"), archive)?;
    let result = cli(
        &scratch,
        &[
            "inspect",
            "--trust",
            "trust.toml",
            "--publisher",
            "fixture",
            "--arch",
            "aarch64",
            "--abi",
            "linux-mailbox-v1",
            "--minimum-generation",
            "1",
            "edited.tinymachine",
        ],
        false,
    )?;
    assert!(result.status.success(), "{result:?}");
    let tree = String::from_utf8(result.stdout)?;
    for line in [
        "│   ├── required capabilities: none",
        "├── included members (2)",
        "│   └── library [dependency, identity]:",
    ] {
        assert!(tree.contains(line), "missing {line}: {tree}");
    }
    Ok(())
}

/// The inventory says what each declared pack contributes, and what was not checked.
#[cfg(unix)]
#[test]
fn inspect_reports_pack_contracts_only_when_pack_publishers_are_trusted()
-> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;

    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let scratch = Scratch::new()?;
    let config = scratch.0.join("home");
    fs::create_dir_all(&config)?;
    for dir in [scratch.0.join("home"), config.clone()] {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    let signer = |publisher: &str| -> Result<(PqdsaKeyPair, Vec<u8>, String), Box<dyn Error>> {
        let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).map_err(|_| "keygen")?;
        let pkcs8 = key.to_pkcs8v1().map_err(|_| "key export")?;
        let public: String = key
            .public_key()
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let trust = config.join(format!("{publisher}.toml"));
        fs::write(
            &trust,
            format!(
                "version = 1\nsuite = 'tm-dev-mldsa87-sha384-v1'\ngeneration = 1\n\
                 valid_from = {now}\nvalid_until = {}\npublisher = '{publisher}'\n\
                 public_key = '{public}'\nrevoked_keys = []\nrevoked_manifests = []\n",
                now + 600
            ),
        )?;
        fs::set_permissions(trust, fs::Permissions::from_mode(0o600))?;
        Ok((key, pkcs8.as_ref().to_vec(), public))
    };
    let (_, app_key, _) = signer("fixture")?;
    let (pack_key, _, _) = signer("tools")?;
    let public: Vec<u8> = pack_key.public_key().as_ref().to_vec();
    let public_key: String = public.iter().map(|byte| format!("{byte:02x}")).collect();
    let manifest = format!(
        "version = 1\npack_version = '1'\nsuite = 'tm-dev-mldsa87-sha384-v1'\nname = 'tools'\n\
         contribution_len = 1\ncontribution_digest = '{}'\n\
         public_key = '{public_key}'\n[publisher]\nname = 'tools'\nkey_id = '{}'\n\
         [target]\narch = 'aarch64'\nabi = 'linux-mailbox-v1'\n\
         [mailbox]\ninput = 'empty'\nreply = 'utf8'\n",
        PackageDigest::of(b"x"),
        PackageDigest::of(&public),
    );
    let signature = sign(
        &pack_key,
        &[b"tinymachines/pack/manifest/v1\0", manifest.as_bytes()].concat(),
    )?;
    let archive = tm_package::seal_fixture_with_packs(
        GuestArch::Aarch64,
        APP,
        PackageDigest::of(b"base"),
        &app_key,
        &[tm_package::pack::PackEvidence {
            manifest: manifest.as_bytes(),
            signature: signature.as_ref(),
        }],
        std::num::NonZeroU32::new(128),
    )?;
    fs::write(scratch.0.join("packed.tinymachine"), &archive)?;

    let publisher = |name: &str| {
        format!("trust = '{name}.toml'\npublisher = '{name}'\nminimum_generation = 1\n")
    };
    let installed = config.join("installed.toml");
    fs::write(
        &installed,
        format!(
            "expected_application = '{}'\nexpected_boot_bundle = '{}'\n\
             max_vcpus = 1\nmax_memory_mib = 128\n[app]\n{}[base]\n{}[[packs]]\n{}",
            PackageDigest::of(&archive),
            PackageDigest::of(b"base"),
            publisher("fixture"),
            publisher("fixture"),
            publisher("tools"),
        ),
    )?;
    fs::set_permissions(installed, fs::Permissions::from_mode(0o600))?;
    let inspect = |extra: &[&str]| {
        package_command(&scratch)
            .env("TINYMACHINES_HOME", scratch.0.join("home"))
            .args(["inspect", "packed.tinymachine"])
            .args(extra)
            .output()
    };
    let verified = inspect(&[])?;
    assert!(verified.status.success(), "{verified:?}");
    let tree = String::from_utf8(verified.stdout)?;
    for line in [
        "│   ├── memory request: 128 MiB",
        "│   ├── mailbox: empty input, utf8 reply",
        "[pack_manifest, ",
        "[pack_signature, ",
    ] {
        assert!(tree.contains(line), "missing {line}: {tree}");
    }

    // An app publisher alone says nothing about what the packs declare.
    let trust = config.join("fixture.toml");
    let app_only = inspect(&[
        "--trust",
        trust.to_str().ok_or("path")?,
        "--publisher",
        "fixture",
        "--arch",
        "aarch64",
        "--abi",
        "linux-mailbox-v1",
        "--minimum-generation",
        "1",
    ])?;
    assert!(app_only.status.success(), "{app_only:?}");
    let tree = String::from_utf8(app_only.stdout)?;
    assert!(
        tree.contains("│   ├── mailbox: unknown (packs not verified)"),
        "{tree}"
    );
    Ok(())
}

#[test]
fn seals_a_software_disk_as_a_pack() -> Result<(), Box<dyn Error>> {
    let scratch = Scratch::new()?;
    let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).map_err(|_| "keygen")?;
    fs::write(scratch.0.join("key"), key.to_pkcs8v1()?.as_ref())?;
    // The superblock fields `package` asks of a disk: ext4, 4096-byte blocks.
    let mut image = [7; 8192];
    image[1048..1052].copy_from_slice(&[2, 0, 0, 0]);
    image[1080..1082].copy_from_slice(&[0x53, 0xef]);
    fs::write(scratch.0.join("tools.img"), image)?;
    let sealed = cli(
        &scratch,
        &[
            "seal-pack",
            "--pack-version",
            "1",
            "--name",
            "tools",
            "--publisher",
            "tools",
            "--arch",
            std::env::consts::ARCH,
            "--disk",
            "tools.img",
            "--key",
            "key",
            "tools.tinypack",
        ],
        false,
    )?;
    assert!(
        sealed.status.success(),
        "{}",
        String::from_utf8_lossy(&sealed.stderr)
    );
    let pack = fs::read(scratch.0.join("tools.tinypack"))?;
    assert!(pack.ends_with(&image));
    let shown = String::from_utf8(sealed.stdout)?;
    assert!(
        shown.contains(&PackageDigest::of(&pack).to_string()),
        "{shown}"
    );

    // Nobody is at a terminal, so its unknown publisher is refused, not asked about.
    #[cfg(unix)]
    {
        // A base that is not there: the publisher is refused before it is read.
        let base = format!(
            "workload_base = 'base'\nworkload_base_pin = '{}'\n\
             [workload_base_trust]\nsnapshot = 'trust'\npublisher = 'base'\nminimum_generation = 1\n",
            PackageDigest::of(b"base")
        );
        fs::write(scratch.0.join("owner-build.toml"), base)?;
        fs::write(scratch.0.join("script"), "#!/bin/sh\n")?;
        let refused = Command::new(env!("CARGO_BIN_EXE_tinymachine"))
            .current_dir(&scratch.0)
            .env("TINYMACHINES_HOME", scratch.0.join("local"))
            .args(["machine", "run", "--pack", "tools.tinypack"])
            .args(["--config", "owner-build.toml", "--", "script"])
            .output()?;
        let why = String::from_utf8_lossy(&refused.stderr);
        assert!(!refused.status.success(), "{why}");
        assert!(why.contains("is not trusted on this machine"), "{why}");

        // A URL is announced before it is fetched, and one that cannot be is refused.
        let refused = Command::new(env!("CARGO_BIN_EXE_tinymachine"))
            .current_dir(&scratch.0)
            .env("TINYMACHINES_HOME", scratch.0.join("local"))
            .args(["machine", "run", "--pack"])
            .arg("https://example.invalid/tools.tinypack")
            .args(["--config", "owner-build.toml", "--", "script"])
            .output()?;
        let why = String::from_utf8_lossy(&refused.stderr);
        assert!(!refused.status.success(), "{why}");
        assert!(
            why.contains("Downloading a pack from https://example.invalid/tools.tinypack"),
            "{why}"
        );

        // A project file cannot name a URL.
        fs::create_dir(scratch.0.join("project"))?;
        fs::write(
            scratch.0.join("project/tinymachine.toml"),
            "packs = ['https://example.invalid/tools.tinypack']\nentrypoint = '/bin/app'\n\
             [source]\nproject = '.'\n[resources]\nmemory_mib = 96\n",
        )?;
        let refused = Command::new(env!("CARGO_BIN_EXE_tinymachine"))
            .current_dir(&scratch.0)
            .env("TINYMACHINES_HOME", scratch.0.join("local"))
            .args([
                "build",
                "--config",
                "owner-build.toml",
                "--output",
                "out",
                "project",
            ])
            .output()?;
        let why = String::from_utf8_lossy(&refused.stderr);
        assert!(!refused.status.success(), "{why}");
        assert!(
            why.contains("packs must contain build-time selectors"),
            "{why}"
        );
    }
    Ok(())
}

#[test]
fn refuses_partial_disk_blocks_without_publishing_a_pack() -> Result<(), Box<dyn Error>> {
    let scratch = Scratch::new()?;
    let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).map_err(|_| "keygen")?;
    fs::write(scratch.0.join("key"), key.to_pkcs8v1()?.as_ref())?;
    for len in [512, 4095, 4097] {
        fs::write(scratch.0.join("tools.img"), vec![7; len])?;
        let refused = cli(
            &scratch,
            &[
                "seal-pack",
                "--pack-version",
                "1",
                "--name",
                "tools",
                "--publisher",
                "tools",
                "--disk",
                "tools.img",
                "--key",
                "key",
                "tools.tinypack",
            ],
            false,
        )?;
        assert!(
            !refused.status.success(),
            "a {len}-byte disk must be refused: {refused:?}"
        );
        assert!(
            !scratch.0.join("tools.tinypack").exists(),
            "a {len}-byte disk must not produce a pack"
        );
    }
    Ok(())
}
