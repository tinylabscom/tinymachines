//! Host verification and refusal evidence scenarios; no backend is loaded.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use tm_audit::{Outcome, Reason, VerifiedReceipt, verify_checkpoint, verify_receipt};
use tm_package::{GuestArch, GuestTarget, PackageDigest, TrustEvidence};
use tm_runtime::boot;
use tm_runtime::launch::{
    LaunchRequest, LaunchTrust, Refusal, TrustSource, VerifyLaunchError, enroll_key,
    verify_for_launch,
};

struct Scratch(PathBuf);

impl Scratch {
    fn create() -> Result<Self, Box<dyn Error>> {
        let mut bytes = [0; 16];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| "fixture entropy unavailable")?;
        let id = u128::from_ne_bytes(bytes);
        let path = std::env::temp_dir().join(format!("tm-launch-{}-{id}", std::process::id()));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

trait SignMsg {
    fn sign_msg(&self, message: &[u8]) -> Result<Vec<u8>, aws_lc_rs::error::Unspecified>;
}

impl SignMsg for PqdsaKeyPair {
    fn sign_msg(&self, message: &[u8]) -> Result<Vec<u8>, aws_lc_rs::error::Unspecified> {
        let mut signature = vec![0; tm_keys::SIGNATURE_LEN];
        let len = self.sign(message, &mut signature)?;
        signature.truncate(len);
        Ok(signature)
    }
}

struct Key {
    secret: Vec<u8>,
    public: Vec<u8>,
}

impl Key {
    fn create() -> Self {
        let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("disposable key generation");
        let secret = pair.to_pkcs8v1().expect("serialize generated key");
        Self {
            secret: secret.as_ref().into(),
            public: pair.public_key().as_ref().into(),
        }
    }

    fn trust(&self, publisher: &str, now: u64) -> String {
        let hex: String = self.public.iter().map(|b| format!("{b:02x}")).collect();
        format!(
            r#"version = 1
suite = "tm-dev-mldsa87-sha384-v1"
generation = 2
valid_from = {}
valid_until = {}
publisher = "{publisher}"
public_key = "{hex}"
revoked_keys = []
revoked_manifests = []
"#,
            now - 10,
            now + 300,
        )
    }
}

struct Fixture {
    dir: Scratch,
    app: PathBuf,
    boot: PathBuf,
    app_trust: PathBuf,
    boot_trust: PathBuf,
    app_pin: PackageDigest,
    boot_pin: PackageDigest,
    app_key: Key,
    boot_key: Key,
    evidence_key: Key,
    now: u64,
}

impl Fixture {
    fn create() -> Result<Self, Box<dyn Error>> {
        let dir = Scratch::create()?;
        let app = dir.0.join("app");
        let boot = dir.0.join("boot");
        let app_trust = dir.0.join("app-trust.toml");
        let boot_trust = dir.0.join("boot-trust.toml");
        let app_key = Key::create();
        let boot_key = Key::create();
        let evidence_key = Key::create();
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let boot_bytes = boot::seal_fixture(
            b"kernel A",
            b"initramfs A",
            PackageDigest::of(b"fixture provenance"),
            &boot_key.secret,
        )?;
        let boot_pin = tm_client::boot_digest(&boot_bytes)?;
        let app_bytes = tm_package::seal_fixture(b"application A", boot_pin, &app_key.secret)?;
        let app_pin = PackageDigest::of(&app_bytes);
        fs::write(&app, app_bytes)?;
        fs::write(&boot, boot_bytes)?;
        fs::write(&app_trust, app_key.trust("fixture", now))?;
        fs::write(&boot_trust, boot_key.trust("boot-fixture", now))?;
        Ok(Self {
            dir,
            app,
            boot,
            app_trust,
            boot_trust,
            app_pin,
            boot_pin,
            app_key,
            boot_key,
            evidence_key,
            now,
        })
    }

    fn request(&self) -> LaunchRequest<'_> {
        LaunchRequest {
            application: &self.app,
            boot_bundle: Some(&self.boot),
        }
    }

    fn policy(&self) -> LaunchTrust<'_> {
        LaunchTrust {
            packs: &[],
            expected_boot_bundle: None,
            expected_application: self.app_pin,
            application: TrustSource {
                snapshot: &self.app_trust,
                publisher: "fixture",
                minimum_generation: 2,
            },
            boot_bundle: TrustSource {
                snapshot: &self.boot_trust,
                publisher: "boot-fixture",
                minimum_generation: 2,
            },
        }
    }

    fn refusal(&self, wanted: Refusal) -> Result<VerifiedReceipt, Box<dyn Error>> {
        self.refusal_for(&self.request(), wanted)
    }

    fn refusal_for(
        &self,
        request: &LaunchRequest<'_>,
        wanted: Refusal,
    ) -> Result<VerifiedReceipt, Box<dyn Error>> {
        let failure = verify_for_launch(
            request,
            &self.policy(),
            &self.dir.0,
            &self.evidence_key.secret,
        );
        let Err(VerifyLaunchError::Refused {
            attempt_id,
            reason,
            receipt,
        }) = failure
        else {
            panic!("expected a durable refusal for {wanted:?}");
        };
        assert_eq!(reason, wanted);
        let audit = self.dir.0.join(&attempt_id).join("audit");
        let anchor = verify_checkpoint(
            &fs::read(audit.join("initial.root"))?,
            &self.evidence_key.public,
        )?;
        assert_eq!(
            fs::read(audit.join("execution.receipt"))?,
            receipt.as_bytes()
        );
        let verified =
            verify_receipt(receipt.as_bytes(), &self.evidence_key.public, Some(&anchor))?;
        assert_eq!(verified.attempt_id(), attempt_id);
        assert!(matches!(verified.outcome(), Outcome::Refused(_)));
        assert_eq!(verified.machine(), None);
        Ok(verified)
    }
}

/// Frame a machine carrying one software disk.
#[cfg(unix)]
fn write_one_disk(
    members: &tm_runtime::machine::MachineMembers<'_>,
    output: impl std::io::Write,
    mut bytes: &[u8],
    tree: &tm_runtime::disk::Tree,
) -> std::io::Result<()> {
    let len = bytes.len() as u64;
    members.write_with_software(
        output,
        &mut [tm_runtime::machine::DiskSource {
            bytes: &mut bytes,
            len,
            tree,
        }],
    )
}

#[test]
fn machine_verifies_embedded_base_without_a_sidecar() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::create()?;
    let application = fs::read(&fixture.app)?;
    let boot_base = fs::read(&fixture.boot)?;
    let machine = fixture.dir.0.join("sealed.tinymachine");
    let frame = |base: &[u8]| {
        tm_runtime::machine::MachineMembers {
            application: &application,
            boot_base: base,
        }
        .encode()
    };
    let mut bytes = frame(&boot_base)?;
    fs::remove_file(&fixture.boot)?;
    fs::write(&machine, &bytes)?;
    let request = LaunchRequest {
        application: &machine,
        boot_bundle: None,
    };
    verify_for_launch(
        &request,
        &fixture.policy(),
        &fixture.dir.0,
        &fixture.evidence_key.secret,
    )?;
    let mut policy = fixture.policy();
    policy.expected_boot_bundle = Some(PackageDigest::of(b"wrong owner pin"));
    assert!(matches!(
        verify_for_launch(
            &request,
            &policy,
            &fixture.dir.0,
            &fixture.evidence_key.secret
        ),
        Err(VerifyLaunchError::Refused {
            reason: Refusal::BootBundleDigestMismatch,
            ..
        })
    ));
    bytes
        .last_mut()
        .map(|byte| *byte ^= 1)
        .ok_or("empty archive")?;
    fs::write(&machine, bytes)?;
    fixture.refusal_for(&request, Refusal::BootBundleUnverified)?;

    let replacement = boot::seal_fixture(
        b"different kernel",
        b"initramfs",
        PackageDigest::of(b"replacement provenance"),
        &fixture.boot_key.secret,
    )?;
    fs::write(&machine, frame(&replacement)?)?;
    fixture.refusal_for(&request, Refusal::BootBundleDigestMismatch)?;

    let wrong_target = boot::seal_fixture_for(
        GuestArch::X86_64,
        b"kernel",
        b"initramfs",
        PackageDigest::of(b"mailbox provenance"),
        &fixture.boot_key.secret,
    )?;
    fs::write(&machine, frame(&wrong_target)?)?;
    fixture.refusal_for(&request, Refusal::BootBundleIncompatible)?;

    fs::write(&machine, frame(&boot_base)?)?;
    fs::write(
        &fixture.boot_trust,
        Key::create().trust("boot-fixture", fixture.now),
    )?;
    fixture.refusal_for(&request, Refusal::TrustKeyChanged)?;

    fs::write(&machine, application)?;
    fixture.refusal_for(&request, Refusal::ApplicationUnverified)?;
    Ok(())
}

#[test]
#[cfg(unix)]
fn sealed_disk_must_match_its_signed_base() -> Result<(), Box<dyn Error>> {
    use tm_runtime::machine::MachineMembers;
    let mut fixture = Fixture::create()?;
    let disk = [0xab; 4096];
    let tree = tm_runtime::disk::Tree::of(&disk[..], 4096)?;
    let base = boot::seal_fixture_with_software(
        GuestArch::Aarch64,
        b"kernel",
        b"init",
        PackageDigest::of(b"test provenance"),
        &fixture.boot_key.secret,
        &[boot::PackDisk {
            name: "tools".into(),
            len: 4096.try_into()?,
            digest: tree.root(),
        }],
    )?;
    let application = tm_package::seal_fixture(
        b"app with disk",
        tm_client::boot_digest(&base)?,
        &fixture.app_key.secret,
    )?;
    fixture.app_pin = PackageDigest::of(&application);
    let path = fixture.dir.0.join("sealed-disk.tinymachine");
    let request = LaunchRequest {
        application: &path,
        boot_bundle: None,
    };
    let members = MachineMembers {
        application: &application,
        boot_base: &base,
    };
    let mut frame = Vec::new();
    write_one_disk(&members, &mut frame, &disk[..], &tree)?;
    fs::write(&path, &frame)?;
    assert_eq!(tm_runtime::machine::read_application(&path)?, application);
    let verified = verify_for_launch(
        &request,
        &fixture.policy(),
        &fixture.dir.0,
        &fixture.evidence_key.secret,
    )?;
    assert!(verified.has_software_disk());
    assert!(
        fs::read_dir(fixture.dir.0.join(verified.attempt_id()))?.all(|entry| entry
            .is_ok_and(|entry| !entry.file_name().to_string_lossy().starts_with(".payload-")))
    );
    for invalid in [
        members.encode()?,
        frame[..frame.len() - 1].to_vec(),
        [&frame[..], b"extra"].concat(),
        [&frame[..frame.len() - 1], &[0x12]].concat(),
    ] {
        fs::write(&path, invalid)?;
        fixture.refusal_for(&request, Refusal::BootBundleUnverified)?;
    }
    let mut unsigned_disk = Vec::new();
    let members = MachineMembers {
        application: &fs::read(&fixture.app)?,
        boot_base: &fs::read(&fixture.boot)?,
    };
    write_one_disk(&members, &mut unsigned_disk, &disk[..], &tree)?;
    fixture.app_pin = PackageDigest::of(&fs::read(&fixture.app)?);
    fs::write(&path, unsigned_disk)?;
    fixture.refusal_for(&request, Refusal::BootBundleUnverified)?;
    Ok(())
}

#[test]
#[cfg(unix)]
fn software_pack_custody_binds_publisher_bytes_to_the_prepared_disk() -> Result<(), Box<dyn Error>>
{
    use std::os::unix::fs::FileExt;
    use tm_package::pack::PackEvidence;
    use tm_runtime::input::{PackPayload, VerifiedPackInput};
    use tm_runtime::machine::MachineMembers;

    let mut fixture = Fixture::create()?;
    let publisher = Key::create();
    let publisher_trust = fixture.dir.0.join("publisher.toml");
    fs::write(
        &publisher_trust,
        publisher.trust("tools-publisher", fixture.now),
    )?;
    let trust = TrustSource {
        snapshot: &publisher_trust,
        publisher: "tools-publisher",
        minimum_generation: 2,
    };
    let disk = [0xab; 4096];
    let root = tm_runtime::disk::Tree::of(&disk[..], 4096)?.root();
    let public_key: String = publisher
        .public
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let manifest = format!(
        "version = 1\npack_version = '1'\nsuite = 'tm-dev-mldsa87-sha384-v1'\nname = 'tools'\n\
         contribution_kind = 'software_disk'\ncontribution_len = 4096\ncontribution_digest = '{}'\n\
         public_key = '{public_key}'\n[publisher]\nname = 'tools-publisher'\nkey_id = '{}'\n\
         [target]\narch = 'aarch64'\nabi = 'linux-mailbox-v1'\n",
        root,
        PackageDigest::of(&publisher.public),
    );
    let key = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, &publisher.secret)
        .map_err(|_| "fixture signer")?;
    let signature = key
        .sign_msg(&[b"tinymachines/pack/manifest/v1\0", manifest.as_bytes()].concat())
        .map_err(|_| "fixture signature")?;
    let evidence = PackEvidence {
        manifest: manifest.as_bytes(),
        signature: signature.as_ref(),
    };
    let mut bytes = evidence.encode_prefix()?;
    bytes.extend_from_slice(&disk);
    let archive = fixture.dir.0.join("tools.tinypack");
    let pin = PackageDigest::of(&bytes);
    let capture = |pin| {
        VerifiedPackInput::capture(
            &archive,
            pin,
            &trust,
            &GuestTarget::fixture(GuestArch::Aarch64),
            &fixture.dir.0,
        )
    };
    fs::write(&archive, &bytes)?;
    assert!(capture(PackageDigest::of(b"wrong operator pin")).is_err());
    let verified = capture(pin)?;
    let PackPayload::Software(identity, file) = verified.payload() else {
        return Err("expected software disk".into());
    };
    assert_eq!(verified.declaration().software_disk(), Some(*identity));
    let mut wrong_signature = bytes.clone();
    let last_signature_byte = wrong_signature.len() - disk.len() - 1;
    wrong_signature[last_signature_byte] ^= 1;
    for wrong in [
        b"not-pack".as_slice(),
        &[b"TINYPK1\0".as_slice(), &[0; 4]].concat(),
        &[b"TINYPK1\0".as_slice(), &u32::MAX.to_be_bytes()].concat(),
        wrong_signature.as_slice(),
        &bytes[..bytes.len() - 1],
        &[&bytes[..], b"x"].concat(),
        &[&bytes[..bytes.len() - 1], b"x"].concat(),
    ] {
        fs::write(&archive, wrong)?;
        assert!(capture(PackageDigest::of(wrong)).is_err());
    }
    // A rootfs contribution is signed by the plain digest of its bytes.
    let rootfs_manifest = manifest
        .replace("software_disk", "rootfs")
        .replace(&root.to_string(), &PackageDigest::of(&disk).to_string());
    let rootfs_signature = key
        .sign_msg(
            &[
                b"tinymachines/pack/manifest/v1\0",
                rootfs_manifest.as_bytes(),
            ]
            .concat(),
        )
        .map_err(|_| "rootfs signature")?;
    let mut rootfs = PackEvidence {
        manifest: rootfs_manifest.as_bytes(),
        signature: rootfs_signature.as_ref(),
    }
    .encode_prefix()?;
    rootfs.extend_from_slice(&disk);
    fs::write(&archive, &rootfs)?;
    assert!(
        matches!(capture(PackageDigest::of(&rootfs))?.payload(), PackPayload::Rootfs(bytes) if bytes == &disk)
    );
    let mut readback = [0; 4096];
    file.file().read_exact_at(&mut readback, 0)?;
    assert_eq!(readback, disk);
    assert_eq!(verified.evidence().manifest, evidence.manifest);
    assert_eq!(verified.evidence().signature, evidence.signature);

    let path = fixture.dir.0.join("software.tinymachine");
    let request = LaunchRequest {
        application: &path,
        boot_bundle: None,
    };
    for raw_disk in [disk, [0xcd; 4096]] {
        let tree = tm_runtime::disk::Tree::of(&raw_disk[..], 4096)?;
        let base = boot::seal_fixture_with_software(
            GuestArch::Aarch64,
            b"kernel",
            b"init",
            pin,
            &fixture.boot_key.secret,
            &[boot::PackDisk {
                name: "tools".into(),
                len: identity.len,
                digest: tree.root(),
            }],
        )?;
        let app = tm_package::seal_fixture_with_packs(
            GuestArch::Aarch64,
            b"app",
            tm_client::boot_digest(&base)?,
            &fixture.app_key.secret,
            &[verified.evidence()],
            None,
        )?;
        fixture.app_pin = PackageDigest::of(&app);
        let members = MachineMembers {
            application: &app,
            boot_base: &base,
        };
        write_one_disk(&members, fs::File::create(&path)?, &raw_disk[..], &tree)?;
        let policy = LaunchTrust {
            packs: std::slice::from_ref(&trust),
            ..fixture.policy()
        };
        let result = verify_for_launch(
            &request,
            &policy,
            &fixture.dir.0,
            &fixture.evidence_key.secret,
        );
        if raw_disk == disk {
            assert!(result?.has_software_disk());
        } else {
            assert!(matches!(
                result,
                Err(VerifyLaunchError::Refused {
                    reason: Refusal::BootBundleUnverified,
                    ..
                })
            ));
        }
    }
    let base = fs::read(&fixture.boot)?;
    let app = tm_package::seal_fixture_with_packs(
        GuestArch::Aarch64,
        b"app",
        tm_client::boot_digest(&base)?,
        &fixture.app_key.secret,
        &[verified.evidence(), verified.evidence()],
        None,
    )?;
    fixture.app_pin = PackageDigest::of(&app);
    fs::write(
        &path,
        MachineMembers {
            application: &app,
            boot_base: &base,
        }
        .encode()?,
    )?;
    let trusts = [TrustSource { ..trust }, TrustSource { ..trust }];
    let policy = LaunchTrust {
        packs: &trusts,
        ..fixture.policy()
    };
    assert!(matches!(
        verify_for_launch(
            &request,
            &policy,
            &fixture.dir.0,
            &fixture.evidence_key.secret
        ),
        Err(VerifyLaunchError::Refused {
            reason: Refusal::ApplicationUnverified,
            ..
        })
    ));
    assert!(!fs::read_dir(&fixture.dir.0)?.any(|entry| {
        entry.is_ok_and(|entry| entry.file_name().to_string_lossy().starts_with(".payload-"))
    }));
    Ok(())
}

#[test]
fn machine_requires_independent_current_pack_trust() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::create()?;
    let publisher = Key::create();
    let public_key: String = publisher
        .public
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let manifest = format!(
        "version = 1\npack_version = '1'\nsuite = 'tm-dev-mldsa87-sha384-v1'\nname = 'tools'\n\
         contribution_len = 3\ncontribution_digest = '{}'\n\
         public_key = '{public_key}'\n[publisher]\nname = 'tools-publisher'\nkey_id = '{}'\n\
         [target]\narch = 'aarch64'\nabi = 'linux-mailbox-v1'\n",
        PackageDigest::of(b"abc"),
        PackageDigest::of(&publisher.public),
    );
    let key = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, &publisher.secret)
        .map_err(|_| "fixture signer")?;
    let statement = [b"tinymachines/pack/manifest/v1\0", manifest.as_bytes()].concat();
    let signature = key.sign_msg(&statement).map_err(|_| "fixture signature")?;
    let second_manifest = manifest.replace("name = 'tools'", "name = 'more-tools'");
    let second_statement = [
        b"tinymachines/pack/manifest/v1\0",
        second_manifest.as_bytes(),
    ]
    .concat();
    let second_signature = key
        .sign_msg(&second_statement)
        .map_err(|_| "second signature")?;
    let application = tm_package::seal_fixture_with_packs(
        GuestArch::Aarch64,
        b"app",
        fixture.boot_pin,
        &fixture.app_key.secret,
        &[
            tm_package::pack::PackEvidence {
                manifest: manifest.as_bytes(),
                signature: signature.as_ref(),
            },
            tm_package::pack::PackEvidence {
                manifest: second_manifest.as_bytes(),
                signature: second_signature.as_ref(),
            },
        ],
        None,
    )?;
    let machine = fixture.dir.0.join("pack.tinymachine");
    fs::write(
        &machine,
        tm_runtime::machine::MachineMembers {
            application: &application,
            boot_base: &fs::read(&fixture.boot)?,
        }
        .encode()?,
    )?;
    let request = LaunchRequest {
        application: &machine,
        boot_bundle: None,
    };
    let mut trust = fixture.policy();
    trust.expected_application = PackageDigest::of(&application);
    let verify = |trust: &LaunchTrust<'_>| {
        verify_for_launch(
            &request,
            trust,
            &fixture.dir.0,
            &fixture.evidence_key.secret,
        )
    };
    assert!(matches!(
        verify(&trust),
        Err(VerifyLaunchError::Refused {
            reason: Refusal::ApplicationUnverified,
            ..
        })
    ));
    let pack_trust = fixture.dir.0.join("pack-trust.toml");
    let snapshot = publisher.trust("tools-publisher", fixture.now);
    fs::write(&pack_trust, &snapshot)?;
    let sources = std::array::from_fn::<_, 2, _>(|_| TrustSource {
        snapshot: &pack_trust,
        publisher: "tools-publisher",
        minimum_generation: 2,
    });
    trust.packs = &sources[..1];
    assert!(matches!(
        verify(&trust),
        Err(VerifyLaunchError::Refused {
            reason: Refusal::ApplicationUnverified,
            ..
        })
    ));
    trust.packs = &sources;
    let inspect = |packs: &[TrustSource<'_>]| {
        let app = TrustSource {
            snapshot: &fixture.app_trust,
            publisher: "fixture",
            minimum_generation: 2,
        };
        tm_client::Client::local().inspect_application(&machine, app, packs)
    };
    assert_eq!(inspect(&sources)?.1, None);
    assert!(inspect(&sources[..1]).is_err());
    assert!(inspect(&[]).is_err());
    let verified = verify(&trust)?;
    // Inspection reports a mailbox-ABI pack's signed Call contract.
    let contracted = manifest.clone() + "[mailbox]\ninput = 'utf8'\nreply = 'empty'\n";
    let contracted_signature = key
        .sign_msg(&[b"tinymachines/pack/manifest/v1\0", contracted.as_bytes()].concat())
        .map_err(|_| "contract signature")?;
    let mailbox_app = fixture.dir.0.join("mailbox.tinymachine");
    fs::write(
        &mailbox_app,
        tm_package::seal_fixture_with_packs(
            GuestArch::Aarch64,
            b"app",
            fixture.boot_pin,
            &fixture.app_key.secret,
            &[tm_package::pack::PackEvidence {
                manifest: contracted.as_bytes(),
                signature: contracted_signature.as_ref(),
            }],
            None,
        )?,
    )?;
    let app = TrustSource {
        snapshot: &fixture.app_trust,
        publisher: "fixture",
        minimum_generation: 2,
    };
    let (_, mailbox) =
        tm_client::Client::local().inspect_application(&mailbox_app, app, &sources[..1])?;
    let mailbox = mailbox.ok_or("signed contract missing")?;
    assert_eq!(format!("{} {}", mailbox.input, mailbox.reply), "utf8 empty");
    let ordered: Vec<_> = verified
        .application()
        .pack_evidence()
        .map(|evidence| evidence.manifest)
        .collect();
    assert_eq!(ordered, [manifest.as_bytes(), second_manifest.as_bytes()]);
    let revoked = snapshot.replace(
        "revoked_manifests = []",
        &format!(
            "revoked_manifests = ['{}']",
            PackageDigest::of(&second_statement)
        ),
    );
    fs::write(&pack_trust, revoked)?;
    assert!(matches!(
        verify(&trust),
        Err(VerifyLaunchError::Refused {
            reason: Refusal::ApplicationUnverified,
            ..
        })
    ));
    Ok(())
}

#[test]
fn authentic_but_different_app_is_refused_and_recorded_before_boot_lookup()
-> Result<(), Box<dyn Error>> {
    let fixture = Fixture::create()?;
    let other =
        tm_package::seal_fixture(b"application B", fixture.boot_pin, &fixture.app_key.secret)?;
    let observed = PackageDigest::of(&other);
    let snapshot = TrustEvidence::parse(&fs::read(&fixture.app_trust)?)?;
    let generically_verified = tm_package::verify(
        &other,
        &snapshot,
        "fixture",
        &boot::dev_guest_target(),
        fixture.now,
        2,
    )?;
    assert_eq!(
        generically_verified.artifact("app"),
        Some(b"application B".as_slice())
    );
    fs::write(&fixture.app, other)?;
    fs::remove_file(&fixture.boot)?;

    let record = fixture.refusal(Refusal::ApplicationDigestMismatch)?;
    assert_eq!(
        record.outcome(),
        Outcome::Refused(Reason::ApplicationDigestMismatch)
    );
    assert_eq!(record.scope().application, Some(observed));
    assert_eq!(record.scope().expected_application, fixture.app_pin);
    assert!(record.scope().boot_bundle.is_none());
    Ok(())
}

#[test]
fn admits_no_authority_but_retains_verified_objects_after_paths_are_replaced()
-> Result<(), Box<dyn Error>> {
    let fixture = Fixture::create()?;
    let inputs = verify_for_launch(
        &fixture.request(),
        &fixture.policy(),
        &fixture.dir.0,
        &fixture.evidence_key.secret,
    )?;
    for path in [&fixture.app, &fixture.boot] {
        let replacement = path.with_extension("new");
        fs::write(&replacement, b"replacement")?;
        fs::rename(replacement, path)?;
    }
    assert_eq!(
        inputs.application().artifact("app"),
        Some(b"application A".as_slice())
    );
    let bundle = inputs.boot_bundle().ok_or("a lent base")?;
    assert_eq!(bundle.kernel()[..], *b"kernel A");
    assert_eq!(bundle.initramfs()[..], *b"initramfs A");
    assert_eq!(bundle.digest(), fixture.boot_pin);
    assert!(
        !fixture
            .dir
            .0
            .join(inputs.attempt_id())
            .join("audit/execution.receipt")
            .exists()
    );
    Ok(())
}

/// What an earlier release sealed for the removed cold guest: the same framing,
/// honestly signed, naming the old ABI.
fn sealed_cold(archive: &[u8], domain: &[u8], key: &Key) -> Result<Vec<u8>, Box<dyn Error>> {
    let signature = 4627; // ML-DSA-87
    let len = u32::from_be_bytes(archive[8..12].try_into()?) as usize;
    let manifest =
        std::str::from_utf8(&archive[12..12 + len])?.replace("linux-mailbox-v1", "linux-vsock-v1");
    let mut cold = archive[..8].to_vec();
    cold.extend_from_slice(&u32::try_from(manifest.len())?.to_be_bytes());
    cold.extend_from_slice(manifest.as_bytes());
    let signed = tm_client::Signer::load(&key.secret)?.sign(&[domain, &cold].concat())?;
    assert_eq!(signed.len(), signature);
    cold.extend_from_slice(&signed);
    cold.extend_from_slice(&archive[12 + len + signature..]);
    Ok(cold)
}

#[test]
fn a_cold_application_and_a_cold_boot_bundle_say_to_rebuild() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::create()?;
    let app = fs::read(&fixture.app)?;
    let cold = sealed_cold(&app, b"tinymachines/package/manifest\0", &fixture.app_key)?;
    fs::write(&fixture.app, cold)?;
    fixture.refusal(Refusal::ColdApplication)?;
    let said = verify_for_launch(
        &fixture.request(),
        &fixture.policy(),
        &fixture.dir.0,
        &fixture.evidence_key.secret,
    );
    assert!(said.is_err_and(|error| {
        error
            .to_string()
            .contains("rebuild this machine: cold mode was removed")
    }));
    fs::write(&fixture.app, app)?;
    let boot = fs::read(&fixture.boot)?;
    let cold = sealed_cold(&boot, b"tinymachines/boot/manifest\0", &fixture.boot_key)?;
    fs::write(&fixture.boot, cold)?;
    fixture.refusal(Refusal::ColdBootBundle)?;
    let said = verify_for_launch(
        &fixture.request(),
        &fixture.policy(),
        &fixture.dir.0,
        &fixture.evidence_key.secret,
    );
    assert!(said.is_err_and(|error| {
        error
            .to_string()
            .contains("rebuild this machine: cold mode was removed")
    }));
    Ok(())
}

#[test]
fn refuses_missing_unsigned_incompatible_or_mismatched_boot_bundle() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::create()?;
    let whole = fs::read(&fixture.boot)?;
    fs::remove_file(&fixture.boot)?;
    fixture.refusal(Refusal::BootBundleUnavailable)?;
    fs::write(&fixture.boot, b"unsigned")?;
    fixture.refusal(Refusal::BootBundleUnverified)?;
    let mut older = whole.clone();
    older[7] = 1;
    fs::write(&fixture.boot, older)?;
    let record = fixture.refusal(Refusal::BootBundleIncompatible)?;
    let advice = record.diagnosis().and_then(|why| why.next);
    assert!(advice.is_some_and(|next| next.contains("build the machine again")));
    // The pinned digest covers only the head, so each image is checked against it.
    let mut damaged = whole.clone();
    *damaged.last_mut().ok_or("empty")? ^= 1;
    let longer = [&whole[..], b"x"].concat();
    for changed in [&damaged[..], &whole[..whole.len() - 1], &longer] {
        assert!(boot::digest(changed)? == fixture.boot_pin);
        fs::write(&fixture.boot, changed)?;
        fixture.refusal(Refusal::BootBundleUnverified)?;
    }
    // Correctly signed, but no local backend boots it.
    let incompatible = boot::seal_fixture_for(
        GuestArch::X86_64,
        b"other kernel",
        b"other initramfs",
        PackageDigest::of(b"fixture provenance"),
        &fixture.boot_key.secret,
    )?;
    fs::write(&fixture.boot, incompatible)?;
    let record = fixture.refusal(Refusal::BootBundleIncompatible)?;
    assert_eq!(record.machine(), None);
    let other = boot::seal_fixture(
        b"kernel B",
        b"initramfs B",
        PackageDigest::of(b"fixture provenance"),
        &fixture.boot_key.secret,
    )?;
    let digest = boot::digest(&other)?;
    fs::write(&fixture.boot, other)?;
    let record = fixture.refusal(Refusal::BootBundleDigestMismatch)?;
    assert_eq!(record.scope().boot_bundle, Some(digest));
    assert_eq!(record.scope().expected_boot_bundle, Some(fixture.boot_pin));
    fs::remove_file(&fixture.boot_trust)?;
    fixture.refusal(Refusal::BootTrustUnavailable)?;
    Ok(())
}

#[test]
fn evidence_unavailability_fails_closed() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::create()?;
    for (dir, key) in [
        (
            fixture.app.as_path(),
            fixture.evidence_key.secret.as_slice(),
        ),
        (fixture.dir.0.as_path(), b"invalid key".as_slice()),
    ] {
        assert!(matches!(
            verify_for_launch(&fixture.request(), &fixture.policy(), dir, key),
            Err(VerifyLaunchError::EvidenceUnavailable { .. })
        ));
    }
    Ok(())
}

#[test]
fn trust_older_than_the_host_accepted_is_refused() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::create()?;
    let verify = || {
        verify_for_launch(
            &fixture.request(),
            &fixture.policy(),
            &fixture.dir.0,
            &fixture.evidence_key.secret,
        )
    };
    let original = fs::read_to_string(&fixture.app_trust)?;
    let newer = original.replace("generation = 2", "generation = 3");
    let revoking = |text: &str| {
        text.replace(
            "revoked_manifests = []",
            &format!("revoked_manifests = [\"{}\"]", "0".repeat(96)),
        )
    };
    drop(verify()?);
    // A revocation added without a new generation is accepted once, then held.
    fs::write(&fixture.app_trust, revoking(&original))?;
    drop(verify()?);
    fs::write(&fixture.app_trust, &original)?;
    fixture.refusal(Refusal::TrustRolledBack)?;
    // A newer generation may drop it, and then the old snapshot is refused.
    fs::write(&fixture.app_trust, &newer)?;
    drop(verify()?);
    fs::write(&fixture.app_trust, revoking(&original))?;
    let record = fixture.refusal(Refusal::TrustRolledBack)?;
    assert_eq!(
        record.diagnosis().map(|why| why.guest_may_have_run),
        Some(false)
    );
    // Seen is enough: an expired newer snapshot still stands.
    let expired = newer.replace("generation = 3", "generation = 4").replace(
        &format!("valid_until = {}", fixture.now + 300),
        &format!("valid_until = {}", fixture.now - 1),
    );
    fs::write(&fixture.app_trust, expired)?;
    fixture.refusal(Refusal::ApplicationUnverified)?;
    fs::write(&fixture.app_trust, &newer)?;
    fixture.refusal(Refusal::TrustRolledBack)?;
    // The boot publisher has its own position.
    let boot = fs::read_to_string(&fixture.boot_trust)?;
    fs::write(
        &fixture.app_trust,
        newer.replace("generation = 3", "generation = 4"),
    )?;
    drop(verify()?);
    fs::write(
        &fixture.boot_trust,
        boot.replace("generation = 2", "generation = 3"),
    )?;
    drop(verify()?);
    fs::write(&fixture.boot_trust, &boot)?;
    fixture.refusal(Refusal::TrustRolledBack)?;
    // An unreadable record fails closed.
    fs::write(fixture.dir.0.join("accepted-trust.toml"), "damaged")?;
    fixture.refusal(Refusal::ApplicationTrustUnavailable)?;
    // Deleting it is the deliberate way back.
    fs::remove_file(fixture.dir.0.join("accepted-trust.toml"))?;
    drop(verify()?);
    Ok(())
}

#[test]
fn a_clock_turned_back_does_not_revive_expired_trust() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::create()?;
    let verify = || {
        verify_for_launch(
            &fixture.request(),
            &fixture.policy(),
            &fixture.dir.0,
            &fixture.evidence_key.secret,
        )
    };
    let record = fixture.dir.0.join("accepted-trust.toml");
    drop(verify()?);
    // As if the host had once run after this trust expired.
    let later = format!("latest_unix_seconds = {}\n", fixture.now + 301);
    fs::write(&record, &later)?;
    fixture.refusal(Refusal::ClockBehind)?;
    // The later time is kept, not replaced by the clock's.
    assert!(fs::read_to_string(&record)?.starts_with(&later));
    fs::remove_file(&record)?;
    drop(verify()?);
    Ok(())
}

#[test]
fn newly_accepted_trust_is_in_the_operation_log_once() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::create()?;
    for _ in 0..2 {
        drop(verify_for_launch(
            &fixture.request(),
            &fixture.policy(),
            &fixture.dir.0,
            &fixture.evidence_key.secret,
        )?);
    }
    let signer = tm_client::Signer::load(&fixture.evidence_key.secret)?;
    let log = tm_audit::read_operations(&fixture.dir.0, signer.public_key())?;
    let accepted: Vec<_> = log
        .entries
        .into_iter()
        .map(|(_, operation)| operation)
        .collect();
    let keys: Vec<_> = [&fixture.app_trust, &fixture.boot_trust]
        .map(|path| fs::read_to_string(path).map(|text| key_id(&text)))
        .into_iter()
        .collect::<Result<_, _>>()?;
    assert_eq!(
        accepted,
        ["fixture", "boot-fixture"]
            .into_iter()
            .zip(keys)
            .map(|(publisher, key)| tm_audit::Operation::TrustAccepted {
                publisher: publisher.into(),
                generation: 2,
                key_id: Some(key),
            })
            .collect::<Vec<_>>()
    );
    Ok(())
}

#[test]
fn the_evidence_signer_cannot_double_as_a_publisher() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::create()?;
    for key in [&fixture.app_key, &fixture.boot_key] {
        assert!(matches!(
            verify_for_launch(
                &fixture.request(),
                &fixture.policy(),
                &fixture.dir.0,
                &key.secret
            ),
            Err(VerifyLaunchError::Refused {
                reason: Refusal::SignerRolesOverlap,
                ..
            })
        ));
    }
    Ok(())
}

#[test]
fn one_key_cannot_sign_both_application_and_boot_base() -> Result<(), Box<dyn Error>> {
    let mut fixture = Fixture::create()?;
    let app =
        tm_package::seal_fixture(b"application A", fixture.boot_pin, &fixture.boot_key.secret)?;
    fixture.app_pin = PackageDigest::of(&app);
    fs::write(&fixture.app, app)?;
    fs::write(
        &fixture.app_trust,
        fixture.boot_key.trust("fixture", fixture.now),
    )?;
    fixture.refusal(Refusal::SignerRolesOverlap)?;
    Ok(())
}

#[test]
fn trust_for_another_publisher_records_nothing_and_a_broken_record_fails_closed()
-> Result<(), Box<dyn Error>> {
    let fixture = Fixture::create()?;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let verify = || {
        verify_for_launch(
            &fixture.request(),
            &fixture.policy(),
            &fixture.dir.0,
            &fixture.evidence_key.secret,
        )
    };
    let record = fixture.dir.0.join("accepted-trust.toml");
    fs::write(
        &fixture.app_trust,
        fixture.app_key.trust("somebody-else", fixture.now),
    )?;
    fixture.refusal(Refusal::ApplicationUnverified)?;
    assert!(!fs::read_to_string(&record)?.contains("somebody-else"));
    fs::remove_file(&record)?;
    fs::write(
        &fixture.app_trust,
        fixture.app_key.trust("fixture", fixture.now),
    )?;
    drop(verify()?);
    let kept = fs::read_to_string(&record)?;
    let publishers = &kept[kept.find('[').ok_or("no publishers")?..];
    let holding = |time: u64| format!("latest_unix_seconds = {time}\n\n{publishers}");
    fs::write(&record, holding(fixture.now - 1))?;
    let file = fs::metadata(&record)?.ino();
    drop(verify()?);
    // The time moves on where it is: the file and the rest of it stay the same.
    let moved = fs::read_to_string(&record)?;
    assert!(
        moved.ends_with(publishers) && moved.len() == kept.len(),
        "{moved}"
    );
    assert!(
        !moved.starts_with(&holding(fixture.now - 1)[..32]),
        "{moved}"
    );
    assert_eq!(fs::metadata(&record)?.ino(), file);
    // Only the time is new, and it cannot be written down.
    fs::write(&record, holding(fixture.now - 1))?;
    fs::set_permissions(&record, fs::Permissions::from_mode(0o400))?;
    fixture.refusal(Refusal::ApplicationTrustUnavailable)?;
    fs::set_permissions(&record, fs::Permissions::from_mode(0o600))?;
    // Nor when it is a different length, which replaces the record.
    fs::write(&record, holding(1))?;
    fs::create_dir(fixture.dir.0.join("accepted-trust.pending"))?;
    fixture.refusal(Refusal::ApplicationTrustUnavailable)?;
    fs::remove_file(&record)?;
    fs::create_dir(&record)?;
    fixture.refusal(Refusal::ApplicationTrustUnavailable)?;
    Ok(())
}

#[test]
fn composed_packs_need_an_embedded_base_current_trust_and_their_memory_minimum()
-> Result<(), Box<dyn Error>> {
    let fixture = Fixture::create()?;
    let publisher = Key::create();
    let public_key: String = publisher
        .public
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let manifest = format!(
        "version = 1\npack_version = '1'\nsuite = 'tm-dev-mldsa87-sha384-v1'\nname = 'tools'\n\
         contribution_len = 3\ncontribution_digest = '{}'\n\
         public_key = '{public_key}'\n[publisher]\nname = 'tools-publisher'\nkey_id = '{}'\n\
         [target]\narch = 'aarch64'\nabi = 'linux-mailbox-v1'\n\
         [resources]\nminimum_memory_mib = 64\n",
        PackageDigest::of(b"abc"),
        PackageDigest::of(&publisher.public),
    );
    let key = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, &publisher.secret)
        .map_err(|_| "fixture signer")?;
    let signature = key
        .sign_msg(&[b"tinymachines/pack/manifest/v1\0", manifest.as_bytes()].concat())
        .map_err(|_| "fixture signature")?;
    let pack_trust = fixture.dir.0.join("pack-trust.toml");
    let snapshot = publisher.trust("tools-publisher", fixture.now);
    fs::write(&pack_trust, &snapshot)?;
    let packs = [TrustSource {
        snapshot: &pack_trust,
        publisher: "tools-publisher",
        minimum_generation: 2,
    }];
    let machine = fixture.dir.0.join("packed.tinymachine");
    let request = LaunchRequest {
        application: &machine,
        boot_bundle: None,
    };
    let sealed =
        |manifest: &str, signature: &[u8], memory: Option<u32>| -> Result<_, Box<dyn Error>> {
            let application = tm_package::seal_fixture_with_packs(
                GuestArch::Aarch64,
                b"app",
                fixture.boot_pin,
                &fixture.app_key.secret,
                &[tm_package::pack::PackEvidence {
                    manifest: manifest.as_bytes(),
                    signature,
                }],
                memory.map(TryInto::try_into).transpose()?,
            )?;
            fs::write(
                &machine,
                tm_runtime::machine::MachineMembers {
                    application: &application,
                    boot_base: &fs::read(&fixture.boot)?,
                }
                .encode()?,
            )?;
            let trust = LaunchTrust {
                expected_application: PackageDigest::of(&application),
                packs: &packs,
                ..fixture.policy()
            };
            // A composed application is never paired with a sidecar base.
            let sidecar = LaunchRequest {
                application: &fixture.dir.0.join("sidecar.app"),
                boot_bundle: Some(&fixture.boot),
            };
            fs::write(sidecar.application, &application)?;
            assert!(matches!(
                verify_for_launch(
                    &sidecar,
                    &trust,
                    &fixture.dir.0,
                    &fixture.evidence_key.secret
                ),
                Err(VerifyLaunchError::Refused {
                    reason: Refusal::ApplicationUnverified,
                    ..
                })
            ));
            Ok(verify_for_launch(
                &request,
                &trust,
                &fixture.dir.0,
                &fixture.evidence_key.secret,
            )
            .map(drop)
            .map_err(|error| match error {
                VerifyLaunchError::Refused { reason, .. } => Some(reason),
                VerifyLaunchError::EvidenceUnavailable { .. } => None,
            }))
        };
    let verify = |memory: Option<u32>| -> Result<_, Box<dyn Error>> {
        sealed(&manifest, signature.as_ref(), memory)
    };
    // A machine built before packs had versions says what to do about it.
    let unversioned = manifest.replace("pack_version = '1'\n", "");
    let old = key
        .sign_msg(&[b"tinymachines/pack/manifest/v1\0", unversioned.as_bytes()].concat())
        .map_err(|_| "fixture signature")?;
    assert_eq!(
        sealed(&unversioned, old.as_ref(), Some(64))?,
        Err(Some(Refusal::OlderPack))
    );
    assert_eq!(verify(Some(64))?, Ok(()));
    for too_small in [None, Some(32)] {
        assert_eq!(
            verify(too_small)?,
            Err(Some(Refusal::ApplicationUnverified))
        );
    }
    fs::write(
        &pack_trust,
        snapshot.replace("generation = 2", "generation = 3"),
    )?;
    assert_eq!(verify(Some(64))?, Ok(()));
    fs::write(&pack_trust, &snapshot)?;
    assert_eq!(verify(Some(64))?, Err(Some(Refusal::TrustRolledBack)));
    // The pack's trust is out of date only by a time the host once saw.
    let outlasting = |key: &Key, publisher| {
        key.trust(publisher, fixture.now).replace(
            &format!("valid_until = {}", fixture.now + 300),
            &format!("valid_until = {}", fixture.now + 9000),
        )
    };
    fs::write(&fixture.app_trust, outlasting(&fixture.app_key, "fixture"))?;
    fs::write(
        &fixture.boot_trust,
        outlasting(&fixture.boot_key, "boot-fixture"),
    )?;
    fs::write(
        fixture.dir.0.join("accepted-trust.toml"),
        format!("latest_unix_seconds = {}\n", fixture.now + 1000),
    )?;
    assert_eq!(verify(Some(64))?, Err(Some(Refusal::ClockBehind)));
    Ok(())
}

#[test]
#[cfg(unix)]
fn attempt_evidence_is_read_back_only_under_its_own_id_from_private_storage()
-> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;
    use tm_runtime::launch::inspect_attempt;
    let fixture = Fixture::create()?;
    let attempt_id = fixture.refusal_for(
        &LaunchRequest {
            application: &fixture.dir.0.join("absent"),
            boot_bundle: None,
        },
        Refusal::ApplicationUnavailable,
    )?;
    let id = attempt_id.attempt_id();
    let public = &fixture.evidence_key.public;
    assert!(matches!(
        inspect_attempt(&fixture.dir.0, id, public)?,
        tm_audit::Recovery::Closed(_)
    ));
    for invalid in ["", "../x", &"G".repeat(32)] {
        assert!(inspect_attempt(&fixture.dir.0, invalid, public).is_err());
    }
    // A receipt moved under another attempt's name is not that attempt's.
    let other = "0".repeat(32);
    fs::rename(fixture.dir.0.join(id), fixture.dir.0.join(&other))?;
    assert!(inspect_attempt(&fixture.dir.0, &other, public).is_err());
    // A store others can enter neither yields nor accepts evidence.
    fs::set_permissions(&fixture.dir.0, fs::Permissions::from_mode(0o755))?;
    assert!(inspect_attempt(&fixture.dir.0, &other, public).is_err());
    assert!(matches!(
        verify_for_launch(
            &fixture.request(),
            &fixture.policy(),
            &fixture.dir.0,
            &fixture.evidence_key.secret
        ),
        Err(VerifyLaunchError::EvidenceUnavailable { attempt_id: None })
    ));
    Ok(())
}

#[test]
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn requirements_the_fixture_cannot_enforce_are_refused_before_native_start()
-> Result<(), Box<dyn Error>> {
    use tm_runtime::launch::{ColdFailure, ColdRunError, LocalPolicy, LocalRun};
    let fixture = Fixture::create()?;
    let packed = fixture.dir.0.join("memory.app");
    let application = tm_package::seal_fixture_with_packs(
        GuestArch::Aarch64,
        b"app",
        fixture.boot_pin,
        &fixture.app_key.secret,
        &[],
        Some(999.try_into()?),
    )?;
    fs::write(&packed, &application)?;
    let sender = tm_client::generate_key()?;
    let run = |path, expected_application, max_memory_mib| {
        let result = tm_client::Client::local().run(
            &LaunchRequest {
                application: path,
                boot_bundle: Some(&fixture.boot),
            },
            &LocalRun {
                trust: LaunchTrust {
                    expected_application,
                    ..fixture.policy()
                },
                policy: LocalPolicy {
                    digest: PackageDigest::of(b"policy"),
                    max_vcpus: 1,
                    max_memory_mib,
                    backend: Default::default(),
                },
                evidence_root: &fixture.dir.0,
                evidence_key: &fixture.evidence_key.secret,
                worker: std::path::Path::new("refused-before-any-worker"),
                model: None,
                warm: Default::default(),
                ahead: Default::default(),
            },
            || tm_client::Signer::load(&sender).map_err(std::io::Error::other),
            b"",
            &mut |_, _| panic!("refused work cannot produce output"),
        );
        match result {
            Err(tm_client::TransientMailboxError::Launch(ColdRunError::Attempt {
                reason,
                receipt: Some(_),
                ..
            })) => reason,
            other => panic!("expected a recorded refusal: {other:?}"),
        }
    };
    let memory = PackageDigest::of(&application);
    assert_eq!(
        run(&packed, memory, 4096),
        ColdFailure::UnsupportedRequirements
    );
    assert_eq!(
        run(&fixture.app, fixture.app_pin, 1),
        ColdFailure::ResourceCeiling
    );
    // These boot bytes are not an arm64 Linux image.
    assert_eq!(
        run(&fixture.app, fixture.app_pin, 4096),
        ColdFailure::BackendPreflight
    );
    Ok(())
}

#[test]
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn the_native_worker_runs_only_on_anonymous_inherited_sockets() -> Result<(), Box<dyn Error>> {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::process::{Command, Stdio};

    // Directly in the temporary directory: a Unix socket path is limited.
    let path = std::env::temp_dir().join(format!("tmw-{}", std::process::id()));
    let listener = UnixListener::bind(&path)?;
    let client = UnixStream::connect(&path)?;
    // The accepted end carries the listener's name; anyone could have dialled it.
    let (accepted, _) = listener.accept()?;
    fs::remove_file(path)?;
    for (stdin, stdout) in [
        (Stdio::piped(), Stdio::piped()),
        (
            Stdio::from(OwnedFd::from(accepted.try_clone()?)),
            Stdio::from(OwnedFd::from(accepted)),
        ),
    ] {
        let status = Command::new(env!("CARGO_BIN_EXE_tinymachine"))
            .arg(tm_runtime::mailbox::NATIVE_WORKER_ARG)
            .stdin(stdin)
            .stdout(stdout)
            .stderr(Stdio::null())
            .status()?;
        assert!(!status.success());
    }
    drop(client);
    Ok(())
}

#[test]
fn a_new_key_needs_a_new_generation() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::create()?;
    let verify = || {
        verify_for_launch(
            &fixture.request(),
            &fixture.policy(),
            &fixture.dir.0,
            &fixture.evidence_key.secret,
        )
    };
    let original = fs::read_to_string(&fixture.app_trust)?;
    drop(verify()?);
    let at = original.find("public_key").expect("key") + "public_key = \"".len();
    let mut swapped = original.clone();
    let digit = if &original[at..=at] == "0" { "1" } else { "0" };
    swapped.replace_range(at..=at, digit);
    fs::write(&fixture.app_trust, &swapped)?;
    fixture.refusal(Refusal::TrustKeyChanged)?;
    // Under a newer generation it is a rotation: accepted, so the old key's
    // signature no longer verifies.
    fs::write(
        &fixture.app_trust,
        swapped.replace("generation = 2", "generation = 3"),
    )?;
    fixture.refusal(Refusal::ApplicationUnverified)?;
    Ok(())
}

#[test]
fn a_revoked_publisher_key_is_refused_at_admission() -> Result<(), Box<dyn Error>> {
    for (application, reason) in [
        (true, Refusal::ApplicationUnverified),
        (false, Refusal::BootBundleUnverified),
    ] {
        let fixture = Fixture::create()?;
        let path = if application {
            &fixture.app_trust
        } else {
            &fixture.boot_trust
        };
        let original = fs::read_to_string(path)?;
        let revoked = original.replace(
            "revoked_keys = []",
            &format!("revoked_keys = [\"{}\"]", key_id(&original)),
        );
        assert_ne!(revoked, original);
        fs::write(path, revoked)?;
        fixture.refusal(reason)?;
    }
    Ok(())
}

/// Digest of the key a trust snapshot names.
fn key_id(snapshot: &str) -> String {
    let hex = snapshot
        .split("public_key = ")
        .nth(1)
        .and_then(|rest| rest.split(['"', '\'']).nth(1))
        .expect("public_key");
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).expect("hex"))
        .collect();
    tm_package::PackageDigest::of(&bytes).to_string()
}

#[test]
fn a_record_written_before_keys_were_kept_still_loads_and_gains_one() -> Result<(), Box<dyn Error>>
{
    let fixture = Fixture::create()?;
    let verify = || {
        verify_for_launch(
            &fixture.request(),
            &fixture.policy(),
            &fixture.dir.0,
            &fixture.evidence_key.secret,
        )
    };
    let record = fixture.dir.0.join("accepted-trust.toml");
    drop(verify()?);
    let kept = fs::read_to_string(&record)?;
    let old = kept[..kept.find("[files").ok_or("no trust files")?].to_owned();
    assert_ne!(old, kept);
    fs::write(&record, old)?;
    drop(verify()?);
    // Everything but the held time, which the clock moves on.
    let publishers = |text: &str| text[text.find('[').unwrap_or(0)..].to_owned();
    assert_eq!(publishers(&fs::read_to_string(&record)?), publishers(&kept));
    Ok(())
}

#[test]
fn an_operator_clock_reset_keeps_generations_and_revocations() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::create()?;
    let verify = || {
        verify_for_launch(
            &fixture.request(),
            &fixture.policy(),
            &fixture.dir.0,
            &fixture.evidence_key.secret,
        )
    };
    let record = fixture.dir.0.join("accepted-trust.toml");
    let original = fs::read_to_string(&fixture.app_trust)?;
    let revoking = original.replace(
        "revoked_manifests = []",
        &format!("revoked_manifests = [\"{}\"]", "0".repeat(96)),
    );
    fs::write(&fixture.app_trust, &revoking)?;
    drop(verify()?);
    let kept = fs::read_to_string(&record)?;
    let accepted = &kept[kept.find('[').expect("publishers")..];

    // As if the clock had once read far ahead.
    let ahead = fixture.now + 1_000_000;
    fs::write(
        &record,
        format!("latest_unix_seconds = {ahead}\n\n{accepted}"),
    )?;
    fixture.refusal(Refusal::ClockBehind)?;
    let held = tm_client::reset_clock(&fixture.dir.0, &fixture.evidence_key.secret)?;
    assert_eq!(held, Some(ahead));
    let reset = fs::read_to_string(&record)?;
    assert!(reset.ends_with(accepted), "{reset}");
    drop(verify()?);
    // The revocation still holds, and a second reset has nothing to do.
    fs::write(&fixture.app_trust, &original)?;
    fixture.refusal(Refusal::TrustRolledBack)?;
    assert_eq!(
        tm_client::reset_clock(&fixture.dir.0, &fixture.evidence_key.secret)?,
        None
    );
    let signer = tm_client::Signer::load(&fixture.evidence_key.secret)?;
    let log = tm_audit::read_operations(&fixture.dir.0, signer.public_key())?;
    let resets: Vec<_> = log
        .entries
        .iter()
        .filter_map(|(_, operation)| match operation {
            tm_audit::Operation::ClockReset { from, .. } => Some(*from),
            _ => None,
        })
        .collect();
    assert_eq!(resets, [ahead]);
    Ok(())
}

#[test]
fn trust_files_that_share_a_publisher_name_may_hold_different_keys() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::create()?;
    let other = fixture.dir.0.join("other-trust.toml");
    fs::write(&other, Key::create().trust("fixture", fixture.now))?;
    let verify = |snapshot: &Path| {
        let mut policy = fixture.policy();
        policy.application.snapshot = snapshot;
        verify_for_launch(
            &fixture.request(),
            &policy,
            &fixture.dir.0,
            &fixture.evidence_key.secret,
        )
        .map(drop)
    };
    for _ in 0..2 {
        verify(&fixture.app_trust)?;
        // Accepted as trust; the application was just not signed with that key.
        assert!(matches!(
            verify(&other),
            Err(VerifyLaunchError::Refused {
                reason: Refusal::ApplicationUnverified,
                ..
            })
        ));
    }
    let signer = tm_client::Signer::load(&fixture.evidence_key.secret)?;
    let log = tm_audit::read_operations(&fixture.dir.0, signer.public_key())?;
    let fixtures = log
        .entries
        .iter()
        .filter(|(_, operation)| {
            matches!(operation, tm_audit::Operation::TrustAccepted { publisher, .. } if publisher == "fixture")
        })
        .count();
    assert_eq!(fixtures, 2, "each key is logged, once");
    Ok(())
}

#[test]
#[cfg(unix)]
fn enrolling_a_replaced_development_key_keeps_what_the_host_accepted() -> Result<(), Box<dyn Error>>
{
    let fixture = Fixture::create()?;
    let home = fixture.dir.0.join("home");
    let keys = home.join("state/keys");
    let app_trust = keys.join("app.trust");
    let cli = |args: &[&str]| -> Result<(), Box<dyn Error>> {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_tinymachine"))
            .args(args)
            .current_dir(&fixture.dir.0)
            .env("TINYMACHINES_HOME", &home)
            .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
            .output()?;
        assert!(output.status.success(), "{output:?}");
        Ok(())
    };
    let launch = |application: &Path, snapshot: &Path| -> Result<_, Box<dyn Error>> {
        let mut policy = fixture.policy();
        policy.expected_application = PackageDigest::of(&fs::read(application)?);
        policy.application = TrustSource {
            snapshot,
            publisher: "fixture",
            minimum_generation: 1,
        };
        Ok(verify_for_launch(
            &LaunchRequest {
                application,
                boot_bundle: Some(&fixture.boot),
            },
            &policy,
            &home.join("state/evidence"),
            &fs::read(keys.join("evidence.pkcs8"))?,
        )
        .map(drop)
        .map_err(|error| match error {
            VerifyLaunchError::Refused { reason, .. } => Some(reason),
            VerifyLaunchError::EvidenceUnavailable { .. } => None,
        }))
    };
    fs::write(fixture.dir.0.join("payload"), b"development app")?;
    let base = fixture.boot_pin.to_string();
    let seal = |name: &str| -> Result<PathBuf, Box<dyn Error>> {
        cli(&[
            "package",
            "seal-fixture",
            "--base-digest",
            &base,
            "--app",
            "payload",
            name,
        ])?;
        Ok(fixture.dir.0.join(name))
    };

    cli(&["trust", "enroll"])?;
    let first = seal("first.tinymachine")?;
    assert_eq!(launch(&first, &app_trust)?, Ok(()));
    // Another application's trust shares the development publisher name.
    let other = fs::read_to_string(&fixture.app_trust)?;
    let same_generation = other.replace("generation = 2", "generation = 1");
    fs::write(&fixture.app_trust, same_generation)?;
    // The host has since seen a revocation from the enrolled file.
    let revoked = PackageDigest::of(b"withdrawn").to_string();
    let enrolled = fs::read_to_string(&app_trust)?;
    let revoking = |text: &str| {
        text.replace(
            "revoked_manifests = []",
            &format!("revoked_manifests = [\"{revoked}\"]"),
        )
    };
    fs::write(&app_trust, revoking(&enrolled))?;
    fs::write(
        &fixture.app_trust,
        revoking(&fs::read_to_string(&fixture.app_trust)?),
    )?;
    assert_eq!(launch(&first, &app_trust)?, Ok(()));
    assert_eq!(launch(&fixture.app, &fixture.app_trust)?, Ok(()));

    for name in ["app.trust", "app.pkcs8", "app.public"] {
        fs::remove_file(keys.join(name))?;
    }
    cli(&["trust", "enroll"])?;
    let replaced = seal("replaced.tinymachine")?;
    assert_eq!(launch(&replaced, &app_trust)?, Ok(()));
    assert!(fs::read_to_string(&app_trust)?.contains(&revoked));
    // The other application still runs, and the old key does not come back.
    assert_eq!(launch(&fixture.app, &fixture.app_trust)?, Ok(()));
    let current = fs::read_to_string(&app_trust)?;
    fs::write(&app_trust, revoking(&enrolled))?;
    assert_eq!(
        launch(&first, &app_trust)?,
        Err(Some(Refusal::TrustKeyChanged))
    );
    fs::write(&app_trust, current)?;

    // Enrolling again catches up with a newer generation under the shared name.
    fs::write(&fixture.app_trust, revoking(&other))?;
    assert_eq!(launch(&fixture.app, &fixture.app_trust)?, Ok(()));
    fs::remove_file(&app_trust)?;
    cli(&["trust", "enroll"])?;
    assert_eq!(launch(&replaced, &app_trust)?, Ok(()));

    // A path that names no file is refused before anything is recorded.
    let evidence = home.join("state/evidence");
    let log = fs::read(evidence.join("operations.log"))?;
    let refused = enroll_key(
        &evidence,
        &fs::read(keys.join("evidence.pkcs8"))?,
        Path::new("/"),
        "fixture",
        PackageDigest::of(b"key"),
        |_, _| Some(()),
    );
    assert!(matches!(refused, Err(tm_package::Error::TrustEvidence)));
    assert_eq!(fs::read(evidence.join("operations.log"))?, log);
    Ok(())
}
