//! Stable product API for embedded consumers, without launching a backend.

use std::error::Error;

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use tm_client::{Client, GuestArch, GuestTarget, Operation, PackageDigest, TrustSource};

#[test]
fn missing_definition_and_trust_refuse_through_public_library() {
    let client = Client::local();
    let missing = std::path::Path::new("");
    assert!(client.load_workload(missing).is_err());
    let trust = TrustSource {
        snapshot: missing,
        publisher: "fixture",
        minimum_generation: 1,
    };
    let target = GuestTarget {
        arch: "aarch64".into(),
        abi: "linux-mailbox-v1".into(),
    };
    let failure = client
        .verify_application(missing, trust, &target)
        .expect_err("missing trust");
    assert!(failure.source().is_some());
    assert_eq!(
        failure.to_string(),
        "missing or unacceptable offline trust evidence"
    );
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn fixtures_are_signed_for_the_development_guest() -> Result<(), Box<dyn Error>> {
    use tm_package::TrustEvidence;

    let clock = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let path = std::env::temp_dir().join(format!(
        "tm-client-abi-{}-{}",
        std::process::id(),
        clock.as_nanos()
    ));
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&path)?;
    let scratch = Scratch(path);
    let client = Client::at(scratch.0.join("home"));
    let app_key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
        .and_then(|pair| pair.to_pkcs8v1())
        .expect("app key");
    let boot_key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
        .and_then(|pair| pair.to_pkcs8v1())
        .expect("boot key");
    let write_trust = |key: &[u8], publisher: &str| -> Result<_, Box<dyn Error>> {
        let signer = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, key).expect("fixture signer");
        let public: String = signer
            .public_key()
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let snapshot = format!(
            "version = 1\nsuite = \"tm-dev-mldsa87-sha384-v1\"\ngeneration = 1\nvalid_from = {}\nvalid_until = {}\npublisher = \"{publisher}\"\npublic_key = \"{public}\"\nrevoked_keys = []\nrevoked_manifests = []\n",
            clock.as_secs(),
            clock.as_secs() + 600
        );
        let path = scratch.0.join(publisher);
        fs::write(&path, snapshot)?;
        Ok(path)
    };
    let app_trust = write_trust(app_key.as_ref(), "fixture")?;
    let boot_trust = write_trust(boot_key.as_ref(), "boot-fixture")?;
    let boot = client.seal_boot_bundle_for(
        GuestArch::Aarch64,
        b"kernel",
        b"initramfs",
        PackageDigest::of(b"provenance"),
        boot_key.as_ref(),
    )?;
    let boot_pin = tm_client::boot_digest(&boot)?;
    let app = client.seal_application_for(
        GuestArch::Aarch64,
        b"declared app",
        boot_pin,
        app_key.as_ref(),
    )?;
    let app_file = scratch.0.join("mailbox.tinymachine");
    let boot_file = scratch.0.join("mailbox.boot");
    fs::write(&app_file, app)?;
    fs::write(&boot_file, &boot)?;
    let verified = client.verify_application(
        &app_file,
        TrustSource {
            snapshot: &app_trust,
            publisher: "fixture",
            minimum_generation: 1,
        },
        &GuestTarget::fixture(GuestArch::Aarch64),
    )?;
    assert_eq!(
        verified.manifest().target,
        GuestTarget::fixture(GuestArch::Aarch64)
    );
    assert_eq!(verified.manifest().base_digest, boot_pin);
    let boot_evidence = TrustEvidence::parse(&fs::read(&boot_trust)?)?;
    let boot_verified = tm_runtime::boot::verify(
        &boot,
        &boot_evidence,
        "boot-fixture",
        &GuestTarget::fixture(GuestArch::Aarch64),
        clock.as_secs(),
        1,
    )?;
    assert_eq!(boot_verified.digest(), boot_pin);

    // Sealing through the library records it, whoever the caller is.
    let state = scratch.0.join("home/state");
    let log = tm_client::read_operations(
        &state.join("evidence"),
        &fs::read(state.join("keys/evidence.public"))?,
    )?;
    let recorded: Vec<_> = log.entries.into_iter().map(|(_, entry)| entry).collect();
    assert!(
        matches!(
            recorded.as_slice(),
            [
                Operation::KeyCreated { .. },
                Operation::BootSealed { .. },
                Operation::ApplicationSealed { .. },
            ]
        ),
        "{recorded:?}"
    );
    // Nothing is handed back that could not be recorded.
    let unrecorded = Client::at("relative").seal_boot_bundle_for(
        GuestArch::Aarch64,
        b"kernel",
        b"initramfs",
        PackageDigest::of(b"provenance"),
        boot_key.as_ref(),
    );
    assert!(matches!(unrecorded, Err(tm_client::Error::Io(_))));
    Ok(())
}

#[cfg(unix)]
#[test]
fn inspect_requires_private_authenticated_evidence() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use tm_audit::{AuditJournal, Event, Outcome, Reason, Scope};
    use tm_client::AttemptEvidence;

    let clock = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let root = Scratch(std::path::Path::new("/tmp").join(format!(
        "tm-inspect-{}-{}",
        std::process::id(),
        clock.as_nanos()
    )));
    let id = "0123456789abcdef0123456789abcdef";
    let attempt = root.0.join(id);
    fs::DirBuilder::new().mode(0o700).create(&root.0)?;
    fs::DirBuilder::new().mode(0o700).create(&attempt)?;
    let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
        .and_then(|pair| pair.to_pkcs8v1())
        .expect("fixture key");
    let pair = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, key.as_ref()).expect("fixture signer");
    let trust = pair.public_key().as_ref();
    let scope = Scope::default();
    let client = Client::local();
    for invalid in [
        "../escape".to_owned(),
        id.to_uppercase(),
        "-first".to_owned(),
        "two words".to_owned(),
        format!("../{}", "0".repeat(29)),
    ] {
        assert!(matches!(
            client.inspect_attempt(&root.0, &invalid, trust),
            Err(tm_audit::Error::Format)
        ));
    }
    let mut writer = AuditJournal::create(&attempt, id, key.as_ref())?;
    writer.append(Event::Requested, scope)?;
    assert!(matches!(
        client.inspect_attempt(&root.0, id, trust)?,
        AttemptEvidence::Incomplete
    ));
    writer.append(Event::Refused(Reason::UnsupportedHost), scope)?;
    writer.finish()?;
    let AttemptEvidence::Closed(receipt) = client.inspect_attempt(&root.0, id, trust)? else {
        return Err("missing closed refusal".into());
    };
    assert_eq!(receipt.outcome(), Outcome::Refused(Reason::UnsupportedHost));
    let wrong = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
        .and_then(|pair| pair.to_pkcs8v1())
        .expect("wrong key");
    let wrong = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, wrong.as_ref()).expect("wrong signer");
    assert!(
        client
            .inspect_attempt(&root.0, id, wrong.public_key().as_ref())
            .is_err()
    );
    fs::set_permissions(&root.0, fs::Permissions::from_mode(0o755))?;
    assert!(client.inspect_attempt(&root.0, id, trust).is_err());
    Ok(())
}

#[cfg(unix)]
#[test]
fn run_lookup_refuses_malformed_ids_before_io() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::DirBuilderExt;

    let clock = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let scratch = Scratch(std::env::temp_dir().join(format!(
        "tm-run-lookup-{}-{}",
        std::process::id(),
        clock.as_nanos()
    )));
    fs::DirBuilder::new().mode(0o700).create(&scratch.0)?;
    let client = Client::local();
    let root = scratch.0.join("missing");
    let id = "0123456789abcdef0123456789abcdef";
    for invalid in [
        "../escape".to_owned(),
        id.to_uppercase(),
        "-first".to_owned(),
        "two words".to_owned(),
        format!("../{}", "0".repeat(29)),
    ] {
        assert_eq!(
            client
                .open_run(&root, &invalid)
                .err()
                .expect("invalid ID")
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
    }
    assert_eq!(
        client
            .open_run(&root, id)
            .err()
            .expect("valid syntax reaches the missing root")
            .kind(),
        std::io::ErrorKind::NotFound
    );
    Ok(())
}

#[test]
fn explicit_unavailable_builder_is_refused_before_owner_inputs() -> Result<(), Box<dyn Error>> {
    let clock = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let root = Scratch(std::path::Path::new("/tmp").join(format!(
        "tm-builder-selection-{}-{}",
        std::process::id(),
        clock.as_nanos()
    )));
    fs::create_dir(&root.0)?;
    let definition = root.0.join("tinymachine.toml");
    let absent_owner = root.0.join("absent.toml");
    {
        let builder = "buildroot";
        fs::write(
            &definition,
            format!("entrypoint = '/bin/app'\n[source]\nproject = '.'\nbuilder = '{builder}'\n"),
        )?;
        assert!(matches!(
            Client::local().build(&definition, &absent_owner, &absent_owner),
            Err(tm_client::BuildEvidenceError::Unavailable)
        ));
    }
    fs::write(
        &definition,
        "entrypoint = '/bin/app'\n[source]\nyocto_rootfs = 'rootfs.tar'\n",
    )?;
    assert!(matches!(
        Client::local().build(&definition, &absent_owner, &absent_owner),
        Err(tm_client::BuildEvidenceError::NotManaged)
    ));
    assert!(!absent_owner.exists());
    Ok(())
}

/// Refused before anything is read, made or launched: none of these paths exist.
#[cfg(unix)]
#[test]
fn input_over_the_mailbox_limit_is_refused_before_anything_is_touched() {
    use tm_client::{LaunchRequest, LaunchTrust, LocalPolicy, LocalRun};
    use tm_client::{MAX_BODY_LEN, TransientMailboxError};

    let nowhere = std::path::Path::new("/nonexistent");
    let digest = PackageDigest::of(b"none");
    let trust = || TrustSource {
        snapshot: nowhere,
        publisher: "fixture",
        minimum_generation: 1,
    };
    let error = Client::local()
        .run(
            &LaunchRequest {
                application: nowhere,
                boot_bundle: None,
            },
            &LocalRun {
                trust: LaunchTrust {
                    packs: &[],
                    expected_application: digest,
                    expected_boot_bundle: None,
                    application: trust(),
                    boot_bundle: trust(),
                },
                policy: LocalPolicy {
                    digest,
                    max_vcpus: 1,
                    max_memory_mib: 128,
                    backend: Default::default(),
                },
                evidence_root: nowhere,
                evidence_key: b"",
                worker: nowhere,
                model: None,
                warm: Default::default(),
                ahead: Default::default(),
            },
            || unreachable!("no key is made for refused input"),
            &vec![0; MAX_BODY_LEN + 1],
            &mut |_, _| Ok(()),
        )
        .expect_err("oversized input");
    assert!(matches!(error, TransientMailboxError::Setup(_)), "{error}");
    assert!(!nowhere.exists());
}
