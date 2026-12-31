//! Pack framing, signed declarations and trust positions, without a VM.

use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroU64};

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use tm_package::pack::{
    Application, Contribution, HEADER_BYTES, MAX_CONTRIBUTION_BYTES, MAX_MANIFEST_BYTES,
    MAX_PACK_BYTES, MAX_PACKS, MAX_SOFTWARE_DISK_BYTES, MailboxBodyType, MailboxContract,
    PackDeclaration, PackDisk, PackEvidence, PackMembers, PackResources, SIGNATURE_BYTES,
    SignedPack, SoftwareDisk, VerifiedPack, manifest_length, merge_mailbox_contract,
};
use tm_package::{Error, GuestArch, GuestTarget, PackageDigest, TrustEvidence};

const SUITE: &str = "tm-dev-mldsa87-sha384-v1";
const SIGNATURE: [u8; SIGNATURE_BYTES] = [0; SIGNATURE_BYTES];
const DOMAIN: &[u8] = b"tinymachines/pack/manifest/v1\0";

fn sign(key: &PqdsaKeyPair, message: &[u8]) -> Vec<u8> {
    let mut signature = vec![0; tm_keys::SIGNATURE_LEN];
    let len = key.sign(message, &mut signature).unwrap();
    signature.truncate(len);
    signature
}

struct Publisher {
    key: PqdsaKeyPair,
    trust: String,
}

impl Publisher {
    fn new() -> Self {
        let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
        let public: String = key
            .public_key()
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let trust = format!(
            "version = 1\nsuite = '{SUITE}'\ngeneration = 2\nvalid_from = 1\nvalid_until = 10\n\
             publisher = 'official'\npublic_key = '{public}'\nrevoked_keys = []\n\
             revoked_manifests = []"
        );
        Self { key, trust }
    }

    fn public_hex(&self) -> String {
        let public = self.key.public_key();
        public
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn manifest(&self, head: &str, abi: &str, tail: &str) -> String {
        format!(
            "{head}\npack_version = '1'\npublic_key = '{}'\ncontribution_digest = '{}'\n{tail}\n[publisher]\nname = 'official'\n\
             key_id = '{}'\n[target]\narch = 'aarch64'\nabi = '{abi}'\n",
            self.public_hex(),
            PackageDigest::of(b"abc"),
            PackageDigest::of(self.key.public_key().as_ref())
        )
    }

    fn verify(&self, manifest: &[u8], target: &GuestTarget) -> Result<VerifiedPack, Error> {
        let statement = [DOMAIN, manifest].concat();
        let signature = sign(&self.key, &statement);
        PackEvidence {
            manifest,
            signature: signature.as_ref(),
        }
        .verify(
            &TrustEvidence::parse(self.trust.as_bytes())?,
            "official",
            target,
            5,
            2,
        )
    }
}

fn head(len: u64) -> String {
    format!("version = 1\nsuite = '{SUITE}'\nname = 'tools'\ncontribution_len = {len}")
}

#[test]
fn framing_refuses_every_malformed_or_oversized_member() {
    let evidence = PackEvidence {
        manifest: b"manifest",
        signature: &SIGNATURE,
    };
    let bytes = PackMembers {
        evidence,
        contribution: b"abc",
    }
    .encode()
    .unwrap();
    let mut magic = bytes.clone();
    magic[0] ^= 1;
    let mut empty = bytes.clone();
    empty[8..12].fill(0);
    let mut long = bytes.clone();
    long[8..12].copy_from_slice(&u32::try_from(MAX_MANIFEST_BYTES + 1).unwrap().to_be_bytes());
    let mut truncated = bytes.clone();
    truncated[8..12].copy_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
    let no_contribution = bytes[..bytes.len() - 3].to_vec();
    for (input, expected) in [
        (magic, Error::Format),
        (empty, Error::Format),
        (long, Error::Limit),
        (truncated, Error::Format),
        (no_contribution, Error::Format),
        (vec![0; MAX_PACK_BYTES + 1], Error::Limit),
    ] {
        assert_eq!(PackMembers::read(&input).err(), Some(expected));
    }
    assert_eq!(
        manifest_length(bytes.first_chunk().unwrap()),
        Ok(b"manifest".len())
    );
    let oversized = vec![0; MAX_CONTRIBUTION_BYTES + 1];
    for (contribution, expected) in [(&oversized[..], Error::Limit), (b"", Error::Format)] {
        let members = PackMembers {
            evidence,
            contribution,
        };
        assert_eq!(members.encode(), Err(expected));
    }
}

#[test]
fn signed_declarations_are_exposed_only_when_supported() {
    let publisher = Publisher::new();
    let target = GuestTarget::fixture(GuestArch::Aarch64);
    let contract = "[resources]\ndefault_memory_mib = 64\nminimum_memory_mib = 32\n\
                    [mailbox]\ninput = 'empty'\nreply = 'utf8'";
    let manifest = publisher.manifest(&head(3), "linux-mailbox-v1", contract);
    let verified = publisher.verify(manifest.as_bytes(), &target).unwrap();
    assert_eq!(verified.contribution_len(), 3);
    assert_eq!(verified.software_disk(), None);
    let call = verified.mailbox().unwrap();
    assert_eq!(
        (call.input, call.reply),
        (MailboxBodyType::Empty, MailboxBodyType::Utf8)
    );
    assert_eq!(format!("{} {}", call.input, call.reply), "empty utf8");
    let resources = verified.resources();
    assert_eq!(resources.default_memory_mib, NonZeroU32::new(64));
    for (memory, allowed) in [(None, false), (Some(31), false), (Some(32), true)] {
        assert_eq!(
            resources.allows_memory(memory.and_then(NonZeroU32::new)),
            allowed
        );
    }

    let valid = publisher.manifest(&head(3), "linux-mailbox-v1", "");
    for (manifest, expected) in [
        (valid.replace("version = 1", "version = 2"), Error::Format),
        (valid.replace(SUITE, "other"), Error::Format),
        (valid.replace("'tools'", "'../tools'"), Error::Manifest),
        (
            publisher.manifest(
                &head(u64::try_from(MAX_CONTRIBUTION_BYTES).unwrap() + 1),
                "linux-mailbox-v1",
                "",
            ),
            Error::Limit,
        ),
    ] {
        assert_eq!(
            publisher.verify(manifest.as_bytes(), &target).unwrap_err(),
            expected
        );
    }
    assert_eq!(
        publisher.verify(b"\xff", &target).unwrap_err(),
        Error::Manifest
    );
}

#[test]
fn a_software_disk_is_never_accepted_as_a_rootfs_contribution() {
    let publisher = Publisher::new();
    let target = GuestTarget::fixture(GuestArch::Aarch64);
    let kind = "contribution_kind = 'software_disk'";
    let manifest = publisher.manifest(&head(4096), "linux-mailbox-v1", kind);
    let verified = publisher.verify(manifest.as_bytes(), &target).unwrap();
    assert_eq!(
        verified.software_disk(),
        Some(SoftwareDisk {
            len: 4096.try_into().unwrap(),
            digest: PackageDigest::of(b"abc"),
        })
    );
    assert_eq!(verified.verify_contribution(b"abc"), Err(Error::Manifest));
    let partial = publisher.manifest(&head(4095), "linux-mailbox-v1", kind);
    assert_eq!(
        publisher.verify(partial.as_bytes(), &target).unwrap_err(),
        Error::Limit
    );
}

#[test]
fn a_trust_position_never_gives_back_a_revocation() {
    let publisher = Publisher::new();
    let position = |trust: &str| {
        TrustEvidence::parse(trust.as_bytes())
            .unwrap()
            .position("official")
    };
    let digest = PackageDigest::of(b"revoked");
    let plain = position(&publisher.trust).unwrap();
    let revoked = position(&publisher.trust.replace(
        "revoked_manifests = []",
        &format!("revoked_manifests = ['{digest}']"),
    ))
    .unwrap();
    let newer = position(&publisher.trust.replace("generation = 2", "generation = 3")).unwrap();
    assert!(plain.follows(&plain));
    assert!(revoked.follows(&plain));
    assert!(!plain.follows(&revoked));
    assert!(newer.follows(&revoked));
    assert!(!revoked.follows(&newer));
    for (from, to) in [
        ("version = 1", "version = 2"),
        (SUITE, "other"),
        ("'official'", "'someone'"),
    ] {
        assert_eq!(position(&publisher.trust.replace(from, to)), None);
    }
}

#[test]
fn digests_and_refusals_have_one_stable_text() {
    let digest = PackageDigest::from_bytes([0xab; 48]);
    assert_eq!(digest.as_bytes(), &[0xab; 48]);
    let text = "ab".repeat(48);
    assert_eq!(String::from(digest), text);
    assert_eq!(text.parse(), Ok(digest));
    for refused in [
        "",
        &"ab".repeat(47),
        &"AB".repeat(48),
        &format!("g0{}", "ab".repeat(47)),
        &format!("0g{}", "ab".repeat(47)),
    ] {
        assert_eq!(refused.parse::<PackageDigest>(), Err(Error::Digest));
    }
    let errors = [
        (Error::Digest, "invalid SHA-384 digest"),
        (
            Error::Format,
            "invalid or unsupported package framing or suite",
        ),
        (Error::Manifest, "invalid package manifest"),
        (
            Error::TrustEvidence,
            "missing or unacceptable offline trust evidence",
        ),
        (
            Error::TrustRolledBack,
            "trust evidence is older than this host already accepted",
        ),
        (Error::Publisher, "unexpected or unenrolled publisher"),
        (Error::Signature, "invalid package signature"),
        (Error::Target, "incompatible guest target"),
        (Error::Name, "unsafe or duplicate package member name"),
        (Error::Limit, "package size limit exceeded"),
        (Error::Integrity, "package artifact integrity mismatch"),
        (Error::Encoding, "invalid package member compression"),
        (Error::Signing, "development package signing failed"),
    ];
    for (error, expected) in errors {
        assert_eq!(error.to_string(), expected);
    }
}

#[test]
fn disk_capacity_and_pack_prefix_are_bounded() -> Result<(), Error> {
    for (len, expected) in [
        (4096, Ok(())),
        (512, Err(Error::Limit)),
        (MAX_SOFTWARE_DISK_BYTES, Ok(())),
        (MAX_SOFTWARE_DISK_BYTES + 4096, Err(Error::Limit)),
    ] {
        assert_eq!(
            SoftwareDisk {
                len: NonZeroU64::new(len).ok_or(Error::Limit)?,
                digest: PackageDigest::of(b"fixture"),
            }
            .validate(),
            expected
        );
    }
    let oversized = vec![0; MAX_MANIFEST_BYTES + 1];
    for (manifest, signature, expected) in [
        (&oversized[..], &[0; SIGNATURE_BYTES][..], Error::Limit),
        (b"", &[0; SIGNATURE_BYTES][..], Error::Format),
        (b"manifest", b"", Error::Format),
    ] {
        assert_eq!(
            PackEvidence {
                manifest,
                signature
            }
            .encode_prefix(),
            Err(expected)
        );
    }
    Ok(())
}

#[test]
fn call_types_are_requirements_not_ordered_defaults() -> Result<(), Error> {
    let contract = MailboxContract {
        input: MailboxBodyType::Empty,
        reply: MailboxBodyType::Utf8,
    };
    let other = MailboxContract {
        reply: MailboxBodyType::Empty,
        ..contract
    };
    assert_eq!(
        merge_mailbox_contract(None, Some(contract))?,
        Some(contract)
    );
    assert_eq!(
        merge_mailbox_contract(Some(contract), Some(contract))?,
        Some(contract)
    );
    assert_eq!(
        merge_mailbox_contract(Some(contract), Some(other)),
        Err(Error::Manifest)
    );
    assert!(contract.input.accepts(b""));
    assert!(!contract.input.accepts(b"text"));
    assert!(contract.reply.accepts(b"text"));
    assert!(!contract.reply.accepts(b""));
    assert!(!contract.reply.accepts(&[0xff]));
    Ok(())
}

#[test]
fn checks_original_statement_payload_target_and_current_trust() -> Result<(), Error> {
    let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).map_err(|_| Error::Signing)?;
    let public = key.public_key().as_ref();
    let hex: String = public.iter().map(|byte| format!("{byte:02x}")).collect();
    let trust = format!(
        "version = 1\nsuite = '{SUITE}'\ngeneration = 2\nvalid_from = 1\nvalid_until = 10\n\
         publisher = 'official'\npublic_key = '{hex}'\nrevoked_keys = []\nrevoked_manifests = []"
    );
    let snapshot = TrustEvidence::parse(trust.as_bytes())?;
    let manifest = format!(
        "version = 1\nsuite = '{SUITE}'\nname = 'tools'\n\
         pack_version = '1'\npublic_key = '{hex}'\ncontribution_len = 3\ncontribution_digest = '{}'\n\
         [publisher]\nname = 'official'\nkey_id = '{}'\n\
         [target]\narch = 'aarch64'\nabi = 'linux-mailbox-v1'\n",
        PackageDigest::of(b"abc"),
        PackageDigest::of(public)
    );
    let statement = [DOMAIN, manifest.as_bytes()].concat();
    let signature = sign(&key, &statement);
    let evidence = PackEvidence {
        manifest: manifest.as_bytes(),
        signature: signature.as_ref(),
    };
    let bytes = PackMembers {
        evidence,
        contribution: b"abc",
    }
    .encode()?;
    assert_eq!(evidence.encode_prefix()?, bytes[..bytes.len() - 3]);
    let members = PackMembers::read(&bytes)?;
    assert_eq!(members.evidence.manifest, evidence.manifest);
    assert_eq!(members.evidence.signature, evidence.signature);
    assert_eq!(members.contribution, b"abc");
    for end in [
        0,
        HEADER_BYTES - 1,
        HEADER_BYTES + manifest.len(),
        bytes.len() - 3,
    ] {
        assert!(matches!(
            PackMembers::read(&bytes[..end]),
            Err(Error::Format)
        ));
    }
    let target = GuestTarget::fixture(GuestArch::Aarch64);
    let verified = evidence.verify(&snapshot, "official", &target, 5, 2)?;
    assert_eq!(
        PackEvidence {
            signature: &[],
            ..evidence
        }
        .verify(&snapshot, "official", &target, 5, 2)
        .unwrap_err(),
        Error::Signature
    );
    let oversized = vec![0; MAX_MANIFEST_BYTES + 1];
    assert_eq!(
        PackEvidence {
            manifest: &oversized,
            ..evidence
        }
        .verify(&snapshot, "official", &target, 5, 2)
        .unwrap_err(),
        Error::Limit
    );
    verified.verify_contribution(b"abc")?;
    assert_eq!(verified.verify_contribution(b"abd"), Err(Error::Integrity));
    assert_eq!(verified.verify_contribution(b""), Err(Error::Integrity));
    assert_eq!(
        evidence
            .verify(&snapshot, "other", &target, 5, 2)
            .unwrap_err(),
        Error::Publisher
    );
    assert_eq!(
        evidence
            .verify(
                &snapshot,
                "official",
                &GuestTarget::fixture(GuestArch::X86_64),
                5,
                2
            )
            .unwrap_err(),
        Error::Target
    );
    assert_eq!(
        evidence
            .verify(&snapshot, "official", &target, 10, 2)
            .unwrap_err(),
        Error::TrustEvidence
    );
    assert_eq!(
        evidence
            .verify(&snapshot, "official", &target, 5, 3)
            .unwrap_err(),
        Error::TrustEvidence
    );
    let revoked = trust.replace(
        "revoked_manifests = []",
        &format!("revoked_manifests = ['{}']", PackageDigest::of(&statement)),
    );
    assert_eq!(
        evidence
            .verify(
                &TrustEvidence::parse(revoked.as_bytes())?,
                "official",
                &target,
                5,
                2
            )
            .unwrap_err(),
        Error::TrustEvidence
    );
    let changed = manifest.replace("'tools'", "'other-tools'");
    assert_eq!(
        PackEvidence {
            manifest: changed.as_bytes(),
            ..evidence
        }
        .verify(&snapshot, "official", &target, 5, 2)
        .unwrap_err(),
        Error::Signature
    );
    let unsupported = format!("requirements = ['postgres']\n{manifest}");
    assert_eq!(
        PackEvidence {
            manifest: unsupported.as_bytes(),
            ..evidence
        }
        .verify(&snapshot, "official", &target, 5, 2)
        .unwrap_err(),
        Error::Manifest
    );
    Ok(())
}

#[test]
fn a_machine_takes_one_named_disk_per_pack() {
    let disk = |name: &str| tm_package::pack::PackDisk {
        name: name.into(),
        len: 4096.try_into().expect("length"),
        digest: PackageDigest::of(b"disk"),
    };
    let check = |names: &[&str]| {
        let disks: Vec<_> = names.iter().map(|name| disk(name)).collect();
        tm_package::pack::PackDisk::validate_all(&disks)
    };
    assert_eq!(check(&["claude", "python"]), Ok(()));
    assert_eq!(check(&["a", "a"]), Err(Error::Manifest));
    // A name is a directory in the guest and a word on its command line.
    for name in ["", "../up", "a b", "A", "a,b"] {
        assert_eq!(check(&[name]), Err(Error::Manifest), "{name:?}");
    }
    assert_eq!(check(&["a", "b", "c", "d", "e"]), Err(Error::Limit));
}

#[test]
fn refusals_tell_the_operator_what_to_do() {
    for (error, words) in [
        (Error::ColdModeRemoved, "rebuild this machine"),
        (Error::TrustRolledBack, "older than this host"),
        (Error::TrustKeyChanged, "without a newer generation"),
        (Error::ClockBehind, "clock is behind"),
        (Error::Version, "build it again"),
        (Error::Manifest, "manifest"),
    ] {
        assert!(error.to_string().contains(words), "{error}");
    }
}

fn evidence_of<'a>(manifest: &'a str, signature: &'a [u8]) -> PackEvidence<'a> {
    PackEvidence {
        manifest: manifest.as_bytes(),
        signature,
    }
}

#[test]
fn claims_carry_the_publisher_key() -> Result<(), Error> {
    let publisher = Publisher::new();
    let manifest = publisher.manifest(&head(3), "linux-mailbox-v1", "");
    let claims = evidence_of(&manifest, &SIGNATURE).claims()?;
    assert_eq!(
        PackageDigest::of(&claims.public_key),
        claims.publisher.key_id
    );
    Ok(())
}

#[test]
fn a_key_that_is_not_the_signers_is_refused() {
    let (publisher, other) = (Publisher::new(), Publisher::new());
    let manifest = publisher
        .manifest(&head(3), "linux-mailbox-v1", "")
        .replace(&publisher.public_hex(), &other.public_hex());
    let target = GuestTarget::fixture(GuestArch::Aarch64);
    assert_eq!(
        publisher.verify(manifest.as_bytes(), &target).err(),
        Some(Error::Manifest)
    );
    assert_eq!(
        evidence_of(&manifest, &SIGNATURE).claims().err(),
        Some(Error::Manifest)
    );
}

#[test]
fn a_pack_without_a_key_says_to_seal_it_again() {
    let publisher = Publisher::new();
    let manifest = publisher
        .manifest(&head(3), "linux-mailbox-v1", "")
        .replace(&format!("public_key = '{}'\n", publisher.public_hex()), "");
    let error = evidence_of(&manifest, &SIGNATURE).claims().unwrap_err();
    assert_eq!(error, Error::OlderPack);
    assert_eq!(
        error.to_string(),
        "this pack was sealed by an older tinymachine; seal it again"
    );
}

/// Its claims are printed before anything is verified.
#[test]
fn a_target_that_could_drive_a_terminal_is_refused() {
    let publisher = Publisher::new();
    let manifest = publisher.manifest(&head(3), "linux-mailbox-v1", "");
    for (field, value) in [
        ("arch = 'aarch64'", "arch = \"\\u001b[2J\""),
        ("abi = 'linux-mailbox-v1'", "abi = \"\\u001b[2J\""),
    ] {
        assert!(manifest.contains(field), "{field}");
        let manifest = manifest.replace(field, value);
        assert_eq!(
            evidence_of(&manifest, &SIGNATURE).claims().err(),
            Some(Error::Manifest),
            "{field}"
        );
    }
}

#[test]
fn a_mailbox_pack_is_only_for_a_mailbox_guest() {
    let publisher = Publisher::new();
    let other = GuestTarget {
        arch: "aarch64".into(),
        abi: "linux-other-v1".into(),
    };
    let contract = "[mailbox]\ninput = 'empty'\nreply = 'utf8'";
    let manifest = publisher.manifest(&head(3), &other.abi, contract);
    assert_eq!(
        publisher.verify(manifest.as_bytes(), &other).err(),
        Some(Error::Target)
    );
}

/// Each limit admits its own value: the refusals above show one past it.
#[test]
fn every_limit_admits_its_own_value() {
    assert_eq!(MAX_PACK_BYTES, 12 + 65536 + SIGNATURE_BYTES + (4 << 20));
    let evidence = PackEvidence {
        manifest: &vec![b' '; MAX_MANIFEST_BYTES],
        signature: &SIGNATURE,
    };
    let contribution = vec![0; MAX_CONTRIBUTION_BYTES];
    let bytes = PackMembers {
        evidence,
        contribution: &contribution,
    }
    .encode()
    .unwrap();
    assert_eq!(bytes.len(), MAX_PACK_BYTES);
    assert!(PackMembers::read(&bytes).is_ok());
    assert_eq!(
        manifest_length(bytes.first_chunk().unwrap()),
        Ok(MAX_MANIFEST_BYTES)
    );
    assert!(evidence.encode_prefix().is_ok());

    let publisher = Publisher::new();
    let target = GuestTarget::fixture(GuestArch::Aarch64);
    // Past the length check, so the blank manifest is what gets refused.
    let trust = TrustEvidence::parse(publisher.trust.as_bytes()).unwrap();
    assert_eq!(
        evidence.verify(&trust, "official", &target, 5, 2).err(),
        Some(Error::Manifest)
    );
    let largest = publisher.manifest(&head(MAX_CONTRIBUTION_BYTES as u64), "linux-mailbox-v1", "");
    publisher.verify(largest.as_bytes(), &target).unwrap();

    let disks: Vec<_> = (0..MAX_PACKS)
        .map(|n| PackDisk {
            name: format!("disk{n}"),
            len: NonZeroU64::new(4096).unwrap(),
            digest: PackageDigest::of(b"disk"),
        })
        .collect();
    assert_eq!(PackDisk::validate_all(&disks), Ok(()));
}

fn application(name: &str, program: &str) -> Application {
    Application {
        name: name.into(),
        program: program.into(),
        args: Vec::new(),
        takes_args: false,
        env: Vec::new(),
        set: BTreeMap::new(),
    }
}

fn declare(
    applications: &[Application],
    contribution: Contribution,
) -> (Result<SignedPack, Error>, Publisher) {
    let publisher = Publisher::new();
    let key = publisher.key.to_pkcs8v1().unwrap();
    let signed = PackDeclaration {
        name: "tools",
        publisher: "official",
        target: GuestTarget::fixture(GuestArch::Aarch64),
        contribution,
        resources: PackResources::default(),
        mailbox: None,
        applications,
        version: "1",
    }
    .sign(key.as_ref());
    (signed, publisher)
}

fn disk() -> Contribution {
    Contribution::SoftwareDisk(SoftwareDisk {
        len: NonZeroU64::new(4096).unwrap(),
        digest: PackageDigest::of(b"disk"),
    })
}

/// The exact manifest inside a signed pack's prefix.
fn manifest_of(signed: &SignedPack) -> &[u8] {
    &signed.prefix[HEADER_BYTES..signed.prefix.len() - SIGNATURE_BYTES]
}

#[test]
fn applications_round_trip_under_the_signature() {
    let full = Application {
        args: vec!["-I".into()],
        takes_args: true,
        env: vec!["SEED".into()],
        set: BTreeMap::from([("LD_LIBRARY_PATH".into(), "/software/tools/lib".into())]),
        ..application("python", "usr/bin/python3")
    };
    let declared = [full, application("pip", "usr/bin/pip")];
    let (signed, publisher) = declare(&declared, disk());
    let signed = signed.unwrap();
    let verified = publisher
        .verify(
            manifest_of(&signed),
            &GuestTarget::fixture(GuestArch::Aarch64),
        )
        .unwrap();
    assert_eq!(verified.applications(), declared);
}

#[test]
fn a_pack_without_applications_encodes_as_before() {
    let signed = declare(&[], disk()).0.unwrap();
    let text = std::str::from_utf8(manifest_of(&signed)).unwrap();
    assert!(!text.contains("application"), "{text}");
}

#[test]
fn unusable_applications_are_refused() {
    let good = || application("show", "bin/show");
    let env = |name: &str| Application {
        env: vec![name.into()],
        ..good()
    };
    let set = |name: &str, value: &str| Application {
        set: BTreeMap::from([(name.into(), value.into())]),
        ..good()
    };
    let mut cases = vec![
        vec![application("Show", "bin/show")],
        vec![application("a.b", "bin/show")],
        vec![good(), good()],
        vec![Application {
            args: vec!["a\0b".into()],
            ..good()
        }],
        vec![env("")],
        vec![env("A=B")],
        vec![env("LD_PRELOAD")],
        vec![set("", "v")],
        vec![set("A=B", "v")],
        vec![set("K", "a\0b")],
        vec![Application {
            env: vec!["K".into()],
            ..set("K", "v")
        }],
    ];
    for program in ["", "/bin/x", "a/../b", "./a", "a//b", "a/", "a\0b"] {
        cases.push(vec![application("show", program)]);
    }
    for case in cases {
        let refused = declare(&case, disk()).0.map(|_| ()).unwrap_err();
        assert_eq!(refused, Error::Manifest, "{case:?}");
    }
    let rootfs = Contribution::rootfs(b"abc");
    let refused = declare(&[good()], rootfs).0.map(|_| ()).unwrap_err();
    assert_eq!(refused, Error::Manifest);
}

/// Sign a one-disk pack under `version`.
fn versioned(version: &str) -> (Result<SignedPack, Error>, Publisher) {
    let publisher = Publisher::new();
    let key = publisher.key.to_pkcs8v1().unwrap();
    let signed = PackDeclaration {
        name: "tools",
        publisher: "official",
        target: GuestTarget::fixture(GuestArch::Aarch64),
        contribution: disk(),
        resources: PackResources::default(),
        mailbox: None,
        applications: &[],
        version,
    }
    .sign(key.as_ref());
    (signed, publisher)
}

#[test]
fn a_version_is_signed_and_verified() {
    for version in ["3.14.11-r2", &"a".repeat(64)] {
        let (signed, publisher) = versioned(version);
        let signed = signed.unwrap();
        let manifest = manifest_of(&signed);
        let line = format!("pack_version = \"{version}\"");
        assert!(std::str::from_utf8(manifest).unwrap().contains(&line));
        publisher
            .verify(manifest, &GuestTarget::fixture(GuestArch::Aarch64))
            .unwrap();
    }
}

#[test]
fn unusable_versions_are_refused() {
    for version in ["", ".1", "-r1", "R2", "1 2", "1/2", "1\n2", &"a".repeat(65)] {
        assert_eq!(
            versioned(version).0.err(),
            Some(Error::Manifest),
            "{version:?}"
        );
    }
}

#[test]
fn a_pack_without_a_version_asks_to_be_sealed_again() {
    let publisher = Publisher::new();
    let manifest = publisher
        .manifest(&head(3), "linux-mailbox-v1", "")
        .replace("pack_version = '1'\n", "");
    let target = GuestTarget::fixture(GuestArch::Aarch64);
    assert_eq!(
        publisher.verify(manifest.as_bytes(), &target).err(),
        Some(Error::OlderPack)
    );
    assert_eq!(
        evidence_of(&manifest, &SIGNATURE).claims().err(),
        Some(Error::OlderPack)
    );
}

#[test]
fn claims_refuse_an_unprintable_version() {
    let publisher = Publisher::new();
    let manifest = publisher
        .manifest(&head(3), "linux-mailbox-v1", "")
        .replace("pack_version = '1'", "pack_version = \"1\\u001b\"");
    assert_eq!(
        evidence_of(&manifest, &SIGNATURE).claims().err(),
        Some(Error::Manifest)
    );
}

#[test]
fn a_signed_pack_needs_valid_names_and_enough_default_memory() {
    let publisher = Publisher::new();
    let key = publisher.key.to_pkcs8v1().unwrap();
    let sign = |name, who, default, minimum| {
        PackDeclaration {
            name,
            publisher: who,
            target: GuestTarget::fixture(GuestArch::Aarch64),
            contribution: disk(),
            resources: PackResources {
                default_memory_mib: NonZeroU32::new(default),
                minimum_memory_mib: NonZeroU32::new(minimum),
            },
            mailbox: None,
            applications: &[],
            version: "1",
        }
        .sign(key.as_ref())
        .map(drop)
    };
    assert_eq!(sign("tools", "official", 64, 64), Ok(()));
    assert_eq!(sign("tools", "official", 0, 64), Ok(()));
    assert_eq!(sign("to ols", "official", 0, 0), Err(Error::Manifest));
    assert_eq!(sign("tools", "off icial", 0, 0), Err(Error::Manifest));
    assert_eq!(sign("tools", "official", 32, 64), Err(Error::Manifest));
}

#[test]
fn a_verified_software_disk_is_named_and_sized() {
    let (signed, publisher) = declare(&[], disk());
    let signed = signed.unwrap();
    let verified = publisher
        .verify(
            manifest_of(&signed),
            &GuestTarget::fixture(GuestArch::Aarch64),
        )
        .unwrap();
    let disk = verified.pack_disk().unwrap();
    assert_eq!((disk.name.as_str(), disk.len.get()), ("tools", 4096));
}

#[test]
fn a_trust_snapshot_reports_its_position_and_key() {
    let publisher = Publisher::new();
    let digest = PackageDigest::of(b"revoked");
    let trust = publisher.trust.replace(
        "revoked_manifests = []",
        &format!("revoked_manifests = ['{digest}']"),
    );
    let snapshot = TrustEvidence::parse(trust.as_bytes()).unwrap();
    let position = snapshot.position("official").unwrap();
    assert_eq!(position.generation(), 2);
    assert_eq!(position.revoked().collect::<Vec<_>>(), [digest]);
    let public = publisher.key.public_key();
    assert_eq!(snapshot.key_id(), Some(PackageDigest::of(public.as_ref())));
}
