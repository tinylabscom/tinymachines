//! Machine-readable output stays separate from diagnostics and artifact bytes.

use std::error::Error;
use std::fs::{self, DirBuilder};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use serde_json::Value;
use tm_package::PackageDigest;

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn invoke(dir: &Path, args: &[&str], success: bool) -> Result<Value, Box<dyn Error>> {
    let output = Command::new(env!("CARGO_BIN_EXE_tinymachine"))
        .args(args)
        .current_dir(dir)
        .env("TINYMACHINES_HOME", dir.join("home"))
        .env_remove("RUST_LOG")
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
        .output()?;
    assert_eq!(output.status.success(), success, "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(serde_json::from_slice(&output.stdout)?)
}

#[test]
fn config_check_emits_one_result_or_error_object() -> Result<(), Box<dyn Error>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let valid = invoke(
        root,
        &["--json", "config", "check", "tests/fixtures/composed"],
        true,
    )?;
    assert_eq!(valid["status"], "valid");
    let invalid = invoke(
        root,
        &["config", "check", "absent-fixture.toml", "--json"],
        false,
    )?;
    assert_eq!(invalid["status"], "error");
    assert!(invalid["error"].is_string());
    Ok(())
}

#[test]
fn package_and_boot_commands_report_digests_and_inventory_as_json() -> Result<(), Box<dyn Error>> {
    let rng = SystemRandom::new();
    let mut nonce = [0; 16];
    rng.fill(&mut nonce)
        .map_err(|_| "test entropy unavailable")?;
    let path =
        std::env::temp_dir().join(format!("tm-json-cli-{:032x}", u128::from_ne_bytes(nonce)));
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&path)?;
    let scratch = Scratch(path);
    let root = &scratch.0;
    let pair =
        PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).map_err(|_| "test key generation failed")?;
    let key = pair.to_pkcs8v1().map_err(|_| "test key export failed")?;
    let public: String = pair
        .public_key()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    fs::write(
        root.join("trust.toml"),
        format!(
            "version = 1\nsuite = \"tm-dev-mldsa87-sha384-v1\"\ngeneration = 1\nvalid_from = {}\nvalid_until = {}\npublisher = \"fixture\"\npublic_key = \"{public}\"\nrevoked_keys = []\nrevoked_manifests = []\n",
            now - 60,
            now + 60,
        ),
    )?;
    fs::write(root.join("test-signing.der"), key.as_ref())?;
    fs::write(root.join("kernel"), b"fixture kernel")?;
    fs::write(root.join("initramfs"), b"fixture initramfs")?;
    fs::write(root.join("provenance"), b"fixture provenance")?;
    fs::write(root.join("application"), b"fixture workload bytes")?;
    let boot = invoke(
        root,
        &[
            "base",
            "seal-fixture",
            "--kernel",
            "kernel",
            "--initramfs",
            "initramfs",
            "--provenance",
            "provenance",
            "--key",
            "test-signing.der",
            "fixture.boot",
            "--json",
        ],
        true,
    )?;
    let pin = tm_client::boot_digest(&fs::read(root.join("fixture.boot"))?)?.to_string();
    assert_eq!(boot["artifact"], "boot_bundle");
    assert_eq!(boot["digest"], format!("sha384:{pin}"));
    let app = invoke(
        root,
        &[
            "--json",
            "package",
            "seal-fixture",
            "--app",
            "application",
            "--base-digest",
            &pin,
            "--key",
            "test-signing.der",
            "fixture.tinymachine",
        ],
        true,
    )?;
    assert_eq!(app["artifact"], "application");
    let digest = format!(
        "sha384:{}",
        PackageDigest::of(&fs::read(root.join("fixture.tinymachine"))?)
    );
    assert_eq!(app["digest"], digest);
    for command in ["verify", "inspect"] {
        let result = invoke(
            root,
            &[
                "package",
                command,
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
                "fixture.tinymachine",
                "--json",
            ],
            true,
        )?;
        assert_eq!(result["digest"], digest);
        assert_eq!(result["admitted"], false);
        assert_eq!(result["boot_bundle_verified"], false);
        if command == "inspect" {
            assert_eq!(result["manifest"]["base_digest"], pin);
            assert_eq!(result["manifest"]["members"][0]["name"], "app");
        }
        assert!(!result.to_string().contains("fixture workload bytes"));
    }
    Ok(())
}
