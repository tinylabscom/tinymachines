//! How library failures identify their cause. No backend is launched.

#![cfg(unix)]

use std::error::Error;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use tm_client::{
    Client, ColdRunError, GuestArch, GuestTarget, LaunchRequest, LaunchTrust, LocalPolicy,
    LocalRun, MAX_BODY_LEN, ManagedRunError, PackageDigest, RootfsPreparation,
    TransientMailboxError, TrustSource,
};

type TestResult = Result<(), Box<dyn Error>>;

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Result<Self, Box<dyn Error>> {
        let root = std::env::temp_dir().join(format!("tm-fail-{}-{name}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&root)?;
        DirBuilder::new()
            .mode(0o700)
            .create(root.join("evidence"))?;
        Ok(Self(root))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn pkcs8() -> Result<Vec<u8>, Box<dyn Error>> {
    Ok(PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
        .and_then(|pair| pair.to_pkcs8v1())
        .map_err(|_| "keygen")?
        .as_ref()
        .to_vec())
}

fn trust(root: &std::path::Path, key: &[u8], publisher: &str) -> Result<PathBuf, Box<dyn Error>> {
    let pair = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, key).map_err(|_| "key")?;
    let public: String = pair
        .public_key()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let path = root.join("trust.toml");
    fs::write(
        &path,
        format!(
            "version = 1\nsuite = 'tm-dev-mldsa87-sha384-v1'\ngeneration = 1\n\
             valid_from = {}\nvalid_until = {}\npublisher = '{publisher}'\npublic_key = '{public}'\n\
             revoked_keys = []\nrevoked_manifests = []\n",
            now - 10,
            now + 300
        ),
    )?;
    Ok(path)
}

#[test]
fn verification_failures_keep_their_source() -> TestResult {
    let scratch = Scratch::new("source")?;
    let key = pkcs8()?;
    let snapshot = trust(&scratch.0, &key, "boot-fixture")?;
    let source = || TrustSource {
        snapshot: &snapshot,
        publisher: "boot-fixture",
        minimum_generation: 1,
    };
    let client = Client::at(scratch.0.join("home"));

    let unreadable = client
        .verify_application(
            &scratch.0.join("absent"),
            source(),
            &GuestTarget::fixture(GuestArch::Aarch64),
        )
        .expect_err("no archive");
    assert!(matches!(unreadable, tm_client::Error::Io(_)));
    let cause = unreadable.source().ok_or("cause")?;
    assert_eq!(unreadable.to_string(), cause.to_string());

    let base = client.seal_boot_bundle(b"kernel", b"initramfs", PackageDigest::of(b"p"), &key)?;
    let pin = tm_client::boot_digest(&base)?;
    let rootfs = client
        .prepare_rootfs(RootfsPreparation {
            base,
            base_pin: pin,
            base_trust: source(),
            rootfs: b"not newc",
            rootfs_pin: PackageDigest::of(b"another contribution"),
            signing_key: &key,
        })
        .map(|_| ())
        .expect_err("unpinned contribution");
    assert!(matches!(rootfs, tm_client::Error::Rootfs(_)));
    assert_eq!(
        rootfs.to_string(),
        rootfs.source().ok_or("cause")?.to_string()
    );

    // The one failure with nothing underneath it.
    let clock = tm_client::Error::Clock;
    assert!(clock.source().is_none());
    assert_eq!(clock.to_string(), "trusted clock unavailable");
    let disk = tm_client::BuildEvidenceError::DiskFilesystem.to_string();
    assert!(disk.contains("mke2fs"), "{disk}");
    let empty = tm_runtime::boot::seal_fixture_with_software(
        GuestArch::Aarch64,
        b"kernel",
        b"initramfs",
        PackageDigest::of(b"p"),
        &key,
        &[],
    );
    assert!(empty.is_err(), "a software base needs a disk");
    Ok(())
}

#[test]
fn launch_and_setup_failures_are_distinct_and_leave_no_run() -> TestResult {
    let scratch = Scratch::new("launch")?;
    let missing = scratch.0.join("absent");
    let key = pkcs8()?;
    let evidence = scratch.0.join("evidence");
    let source = || TrustSource {
        snapshot: &missing,
        publisher: "p",
        minimum_generation: 1,
    };
    let owner = LocalRun {
        trust: LaunchTrust {
            packs: &[],
            expected_application: PackageDigest::of(b"app"),
            expected_boot_bundle: None,
            application: source(),
            boot_bundle: source(),
        },
        policy: LocalPolicy {
            digest: PackageDigest::of(b"policy"),
            max_vcpus: 1,
            max_memory_mib: 128,
            backend: Default::default(),
        },
        evidence_root: &evidence,
        evidence_key: &key,
        worker: std::path::Path::new("refused-before-any-worker"),
        model: None,
        warm: Default::default(),
        ahead: Default::default(),
    };
    let request = LaunchRequest {
        application: &missing,
        boot_bundle: None,
    };
    let client = Client::local();
    let key_blob = tm_client::generate_key()?;
    let load = || tm_client::Signer::load(&key_blob).map_err(std::io::Error::other);
    let signer = load()?;

    // On a Mac a new key waits until the launch has opened its attempt.
    let beside = || {
        let opened = fs::read_dir(&evidence)?.count() > 0;
        assert!(opened || !cfg!(target_os = "macos"), "ahead of the launch");
        load()
    };
    let once = |input: &[u8]| {
        client
            .run(&request, &owner, beside, input, &mut |_, _| Ok(()))
            .expect_err("nothing to launch")
    };
    let oversized = once(&vec![0; MAX_BODY_LEN + 1]);
    assert!(matches!(oversized, TransientMailboxError::Setup(_)));
    assert_eq!(
        oversized.to_string(),
        "mailbox input exceeds its byte limit"
    );
    assert!(oversized.source().is_some());
    assert_eq!(
        fs::read_dir(&evidence)?.count(),
        0,
        "refused before admission"
    );
    let refused = once(b"");
    let TransientMailboxError::Launch(ColdRunError::Verification(_)) = &refused else {
        return Err(format!("expected a launch refusal, got {refused}").into());
    };
    assert_eq!(
        refused.to_string(),
        refused.source().ok_or("cause")?.to_string()
    );

    let runs = scratch.0.join("runs");
    let serve = || {
        client
            .serve_run(
                &request,
                &owner,
                signer.public_key(),
                &scratch.0,
                &runs,
                None,
                &|_, _| panic!("a refused run must not be announced"),
            )
            .map(|_| ())
            .expect_err("nothing to serve")
    };
    let unprepared = serve();
    assert!(
        matches!(unprepared, ManagedRunError::Setup(_)),
        "{unprepared}"
    );
    assert!(
        unprepared.to_string().contains("No such file"),
        "{unprepared}"
    );
    DirBuilder::new().mode(0o700).create(&runs)?;
    let refused = serve();
    assert!(matches!(refused, ManagedRunError::Launch(_)), "{refused}");
    assert!(refused.to_string().starts_with("attempt "), "{refused}");
    assert_eq!(fs::read_dir(&runs)?.count(), 0);
    Ok(())
}
