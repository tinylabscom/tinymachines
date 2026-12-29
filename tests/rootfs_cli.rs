//! Acceptance for offline rootfs preparation through the client and CLI.

use aws_lc_rs::{
    rand::{SecureRandom, SystemRandom},
    signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair},
};
use std::{
    fmt::Write,
    fs,
    path::PathBuf,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};
use tm_client::{Client, GuestArch, GuestTarget, PackageDigest, RootfsPreparation, TrustSource};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn newc(entries: &[(&str, u32, u32, &[u8])]) -> Vec<u8> {
    let mut archive = Vec::new();
    for (i, &(name, mode, links, body)) in entries
        .iter()
        .chain([("TRAILER!!!", 0, 1, b"".as_slice())].iter())
        .enumerate()
    {
        let mut header = String::from("070701");
        for value in [
            i as u32,
            mode,
            0,
            0,
            links,
            0,
            body.len() as u32,
            0,
            0,
            0,
            0,
            (name.len() + 1) as u32,
            0,
        ] {
            write!(header, "{value:08x}").unwrap();
        }
        archive.extend_from_slice(header.as_bytes());
        archive.extend_from_slice(name.as_bytes());
        archive.push(0);
        archive.resize(archive.len().next_multiple_of(4), 0);
        archive.extend_from_slice(body);
        archive.resize(archive.len().next_multiple_of(4), 0);
    }
    archive
}

#[test]
fn pinned_rootfs_produces_a_new_boot_identity_and_never_overlays_init()
-> Result<(), Box<dyn std::error::Error>> {
    let rng = SystemRandom::new();
    let mut id = [0; 16];
    rng.fill(&mut id).map_err(|_| "fixture entropy")?;
    let root =
        Scratch(std::env::temp_dir().join(format!("tm-rootfs-{:032x}", u128::from_be_bytes(id))));
    fs::create_dir(&root.0)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let signer = |name| -> Result<_, Box<dyn std::error::Error>> {
        let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).map_err(|_| "fixture key")?;
        let key = pair.to_pkcs8v1().map_err(|_| "fixture signer")?;
        let mut public = String::new();
        for byte in pair.public_key().as_ref() {
            write!(public, "{byte:02x}")?;
        }
        let trust = root.0.join(name);
        fs::write(
            &trust,
            format!(
                r#"version = 1
suite = "tm-dev-mldsa87-sha384-v1"
generation = 1
valid_from = {}
valid_until = {}
publisher = "boot-fixture"
public_key = "{public}"
revoked_keys = []
revoked_manifests = []
"#,
                now - 60,
                now + 600
            ),
        )?;
        Ok((key, trust))
    };
    let (old_key, old_trust) = signer("old.toml")?;
    let (new_key, new_trust) = signer("new.toml")?;
    let client = Client::at(root.0.join("sealer"));
    let initrd = newc(&[("init", 0o100755, 1, b"independent boot init")]);
    let base = client.seal_boot_bundle(
        b"kernel",
        &initrd,
        PackageDigest::of(b"kernel provenance"),
        old_key.as_ref(),
    )?;
    let base_pin = tm_client::boot_digest(&base)?;
    let valid = [
        ("opt", 0o40755, 2, b"".as_slice()),
        ("opt/tinymachine", 0o40755, 2, b"".as_slice()),
        (
            "opt/tinymachine/message",
            0o100644,
            1,
            b"template data".as_slice(),
        ),
    ];
    let payload = newc(&valid);
    let prepare = |rootfs: &[u8], expected| {
        client.prepare_rootfs(RootfsPreparation {
            base: base.clone(),
            base_pin,
            base_trust: TrustSource {
                snapshot: &old_trust,
                publisher: "boot-fixture",
                minimum_generation: 1,
            },
            rootfs,
            rootfs_pin: expected,
            signing_key: new_key.as_ref(),
        })
    };
    let prepared = prepare(&payload, PackageDigest::of(&payload))?;
    assert_ne!(prepared.digest, base_pin);
    assert_eq!(prepared.input_base, base_pin);
    let verified = client.verify_boot_bundle(
        prepared.archive,
        TrustSource {
            snapshot: &new_trust,
            publisher: "boot-fixture",
            minimum_generation: 1,
        },
        &GuestTarget::fixture(GuestArch::Aarch64),
    )?;
    assert_eq!(
        verified.initramfs()[..],
        [initrd.as_slice(), payload.as_slice()].concat()
    );
    assert_eq!(verified.kernel()[..], *b"kernel");
    assert!(prepare(&payload, PackageDigest::of(b"different bytes")).is_err());
    for changed in [
        ("init", 0o100755, 1, b"substitute".as_slice()),
        ("opt/tinymachine/../escape", 0o100644, 1, b"data".as_slice()),
        ("opt/tinymachine/link", 0o120777, 1, b"/init".as_slice()),
        ("opt/tinymachine/hardlink", 0o100644, 2, b"data".as_slice()),
        (
            "opt/tinymachine/privileged",
            0o104755,
            1,
            b"data".as_slice(),
        ),
        (
            "opt/tinymachine/missing/parent",
            0o100644,
            1,
            b"data".as_slice(),
        ),
        valid[2],
    ] {
        let mut items = valid.to_vec();
        items.push(changed);
        let archive = newc(&items);
        assert!(
            prepare(&archive, PackageDigest::of(&archive)).is_err(),
            "accepted {}",
            changed.0
        );
    }
    let base_file = root.0.join("input.boot");
    let cpio = root.0.join("rootfs.cpio");
    let key_file = root.0.join("signing.der");
    let output = root.0.join("result.boot");
    fs::write(&base_file, &base)?;
    fs::write(&cpio, &payload)?;
    fs::write(&key_file, new_key.as_ref())?;
    let invoke = |digest: PackageDigest, json: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tinymachine"));
        command
            .env("TINYMACHINES_HOME", key_file.with_extension("home"))
            .args(["base", "prepare-rootfs", "--base"])
            .arg(&base_file)
            .arg("--base-digest")
            .arg(base_pin.to_string())
            .arg("--base-trust")
            .arg(&old_trust)
            .args(["--base-publisher", "boot-fixture", "--rootfs"])
            .arg(&cpio)
            .arg("--rootfs-digest")
            .arg(digest.to_string())
            .arg("--key")
            .arg(&key_file)
            .arg(&output);
        if json {
            command.arg("--json");
        }
        command.output()
    };
    let refusal = invoke(PackageDigest::of(b"wrong"), false)?;
    assert!(!refusal.status.success());
    assert!(!output.exists());
    let report = invoke(PackageDigest::of(&payload), true)?;
    assert!(report.status.success(), "{report:?}");
    let json: serde_json::Value = serde_json::from_slice(&report.stdout)?;
    assert_eq!(json["input_base"], format!("sha384:{base_pin}"));
    assert_eq!(
        json["digest"],
        format!("sha384:{}", tm_client::boot_digest(&fs::read(output)?)?)
    );
    assert_eq!(fs::read(base_file)?, base);
    Ok(())
}
