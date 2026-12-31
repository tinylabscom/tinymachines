//! Package trust, bounds and custody scenarios without a VM or CLI.

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use miniz_oxide::deflate::compress_to_vec_zlib;
use tm_package::pack::PackEvidence;
use tm_package::{
    Encoding, Error, GuestArch, GuestTarget, MAX_ARCHIVE_BYTES, MAX_MEMBER_BYTES, MAX_TRUST_BYTES,
    PackageDigest, PackageManifest, Role, TrustEvidence, VerifiedPackage, seal_fixture,
    seal_fixture_with_packs, verify,
};

const APP: &[u8] = include_bytes!("fixtures/app.txt");
const HEAD: usize = 12;
const SIG: usize = tm_keys::SIGNATURE_LEN;

struct Fixture {
    key: PqdsaKeyPair,
    pkcs8: Vec<u8>,
    target: GuestTarget,
    archive: Vec<u8>,
    trust: String,
}

impl Fixture {
    fn new() -> Self {
        let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
        let pkcs8 = key.to_pkcs8v1().unwrap();
        let public: String = key
            .public_key()
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let trust = format!(
            r#"
version = 1
suite = "tm-dev-mldsa87-sha384-v1"
generation = 2
valid_from = 10
valid_until = 100
publisher = "fixture"
public_key = "{public}"
revoked_keys = []
revoked_manifests = []
"#
        );
        Self {
            key,
            pkcs8: pkcs8.as_ref().to_vec(),
            target: GuestTarget {
                arch: "aarch64".into(),
                abi: "linux-mailbox-v1".into(),
            },
            archive: seal_fixture(
                APP,
                PackageDigest::of(b"separate base fixture"),
                pkcs8.as_ref(),
            )
            .unwrap(),
            trust,
        }
    }

    /// The same app stored as packages sealed before apps were kept uncompressed.
    fn compressed() -> Self {
        let f = Self::new();
        let archive = f.rewrite(|manifest, stored| {
            *stored = compress_to_vec_zlib(APP, 6);
            let member = &mut manifest.members[0];
            member.encoding = Encoding::Zlib;
            member.stored_len = stored.len();
            member.stored_digest = PackageDigest::of(stored);
        });
        Self { archive, ..f }
    }

    fn with_packs(&self) -> (Vec<u8>, VerifiedPackage) {
        let evidence = [
            PackEvidence {
                manifest: b"first",
                signature: &[1; SIG],
            },
            PackEvidence {
                manifest: b"second",
                signature: &[2; SIG],
            },
        ];
        let archive = seal_fixture_with_packs(
            GuestArch::Aarch64,
            APP,
            PackageDigest::of(b"base"),
            &self.pkcs8,
            &evidence,
            std::num::NonZeroU32::new(64),
        )
        .unwrap();
        let verified = self.verify(&archive).unwrap();
        (archive, verified)
    }

    fn verify(&self, bytes: &[u8]) -> Result<VerifiedPackage, Error> {
        self.verify_with(bytes, &self.trust, "fixture", &self.target, 50, 2)
    }

    fn verify_with(
        &self,
        bytes: &[u8],
        trust: &str,
        publisher: &str,
        target: &GuestTarget,
        now: u64,
        floor: u64,
    ) -> Result<VerifiedPackage, Error> {
        verify(
            bytes,
            &TrustEvidence::parse(trust.as_bytes())?,
            publisher,
            target,
            now,
            floor,
        )
    }

    fn rewrite(&self, edit: impl FnOnce(&mut PackageManifest, &mut Vec<u8>)) -> Vec<u8> {
        let len = u32::from_be_bytes(self.archive[8..HEAD].try_into().unwrap()) as usize;
        let mut manifest: PackageManifest =
            toml::from_slice(&self.archive[HEAD..HEAD + len]).unwrap();
        let mut stored = self.archive[HEAD + len + SIG..].to_vec();
        edit(&mut manifest, &mut stored);
        let encoded = toml::to_string(&manifest).unwrap();
        let mut archive = b"TINYMAC\x01".to_vec();
        archive.extend_from_slice(&u32::try_from(encoded.len()).unwrap().to_be_bytes());
        archive.extend_from_slice(encoded.as_bytes());
        let statement = [b"tinymachines/package/manifest\0".as_slice(), &archive].concat();
        let mut signature = vec![0; SIG];
        assert_eq!(self.key.sign(&statement, &mut signature).unwrap(), SIG);
        archive.extend_from_slice(&signature);
        archive.extend_from_slice(&stored);
        archive
    }
}

#[test]
fn authenticates_target_and_retains_application_custody() {
    let mut f = Fixture::new();
    let expected = PackageDigest::of(&f.archive);
    let verified = f.verify(&f.archive).unwrap();
    f.archive.fill(0);
    assert_eq!(verified.digest(), expected);
    assert_eq!(
        verified.manifest().base_digest,
        PackageDigest::of(b"separate base fixture")
    );
    assert_eq!(verified.manifest().required_capabilities, ["vsock"]);
    assert_eq!(
        verified.artifact(&verified.manifest().entrypoint),
        Some(APP)
    );
    assert_eq!(verified.artifact("base"), None);
    assert!(!format!("{verified:?}").contains("fixture application bytes"));
    let member = &verified.manifest().members[0];
    assert_eq!(member.encoding, Encoding::Identity);
    assert_eq!(member.stored_digest, member.decoded_digest);
}

#[test]
fn refuses_tampering_before_expansion() {
    let f = Fixture::new();
    let mut bytes = f.archive.clone();
    let len = u32::from_be_bytes(bytes[8..HEAD].try_into().unwrap()) as usize;
    bytes[HEAD + len] ^= 1;
    assert_eq!(f.verify(&bytes).unwrap_err(), Error::Signature);
    let mut bytes = f.archive.clone();
    *bytes.last_mut().unwrap() ^= 1;
    assert_eq!(f.verify(&bytes).unwrap_err(), Error::Integrity);
    // A valid signature cannot make the wrong bytes match the signed decoded digest.
    for f in [f, Fixture::compressed()] {
        let wrong_output = f.rewrite(|manifest, _| {
            let digest = PackageDigest::of(b"not the app");
            manifest.members[0].decoded_digest = digest;
            manifest.provenance.input_digest = digest;
        });
        assert_eq!(f.verify(&wrong_output).unwrap_err(), Error::Integrity);
    }
}

#[test]
fn refuses_wrong_or_unenrolled_publisher() {
    let f = Fixture::new();
    let other = Fixture::new();
    let wrong_name = f.rewrite(|manifest, _| manifest.publisher.name = "other".into());
    assert_eq!(f.verify(&wrong_name).unwrap_err(), Error::Publisher);
    assert_eq!(f.verify(&other.archive).unwrap_err(), Error::Publisher);
    assert_eq!(
        f.verify_with(&f.archive, &f.trust, "other", &f.target, 50, 2)
            .unwrap_err(),
        Error::Publisher
    );
}

#[test]
fn refuses_missing_stale_rolled_back_or_revoking_trust() {
    let f = Fixture::new();
    let manifest_len = u32::from_be_bytes(f.archive[8..HEAD].try_into().unwrap()) as usize;
    let statement = [
        b"tinymachines/package/manifest\0".as_slice(),
        &f.archive[..HEAD + manifest_len],
    ]
    .concat();
    let revoked_pkg = f.trust.replace(
        "revoked_manifests = []",
        &format!(
            "revoked_manifests = [\"{}\"]",
            PackageDigest::of(&statement)
        ),
    );
    let revoked_key = f.trust.replace(
        "revoked_keys = []",
        &format!(
            "revoked_keys = [\"{}\"]",
            PackageDigest::of(f.key.public_key().as_ref())
        ),
    );
    let bad_key = {
        // Same length, but not hex.
        let at = f.trust.find("public_key = \"").expect("key") + "public_key = \"".len();
        let mut trust = f.trust.clone();
        trust.replace_range(at..at + 2, "XX");
        trust
    };
    let other_version = f.trust.replace("version = 1", "version = 2");
    let other_suite = f.trust.replace("tm-dev-mldsa87-sha384-v1", "unavailable");
    let bad_publisher = f
        .trust
        .replace("publisher = \"fixture\"", "publisher = \"not a name\"");
    for (trust, now, floor) in [
        ("", 50, 2),
        (&other_version, 50, 2),
        (&other_suite, 50, 2),
        (&bad_publisher, 50, 2),
        (&f.trust, 50, 0),
        (&f.trust, 9, 2),
        (&f.trust, 100, 2),
        (&f.trust, 50, 3),
        (&revoked_pkg, 50, 2),
        (&revoked_key, 50, 2),
        (&bad_key, 50, 2),
    ] {
        assert_eq!(
            f.verify_with(&f.archive, trust, "fixture", &f.target, now, floor)
                .unwrap_err(),
            Error::TrustEvidence
        );
    }
    assert!(matches!(
        TrustEvidence::parse(&vec![b' '; MAX_TRUST_BYTES + 1]),
        Err(Error::TrustEvidence)
    ));
    assert!(matches!(
        TrustEvidence::parse(&[0xff]),
        Err(Error::TrustEvidence)
    ));
}

#[test]
fn accepts_each_supported_target_only_when_expected() {
    let f = Fixture::new();
    let x86 = f.rewrite(|manifest, _| manifest.target.arch = "x86_64".into());
    let target = GuestTarget {
        arch: "x86_64".into(),
        ..f.target.clone()
    };
    f.verify_with(&x86, &f.trust, "fixture", &target, 50, 2)
        .unwrap();
}

#[test]
fn refuses_wrong_target() {
    let f = Fixture::new();
    for target in [
        GuestTarget {
            arch: "x86_64".into(),
            ..f.target.clone()
        },
        GuestTarget {
            abi: "linux-vsock-v2".into(),
            ..f.target.clone()
        },
    ] {
        assert_eq!(
            f.verify_with(&f.archive, &f.trust, "fixture", &target, 50, 2)
                .unwrap_err(),
            Error::Target
        );
    }
}

#[test]
fn refuses_even_signed_unsafe_or_duplicate_names() {
    let f = Fixture::new();
    for name in ["../app", "/app", "a/b", "a\\b", "APP", "", "a.b"] {
        let bad = f.rewrite(|manifest, _| manifest.members[0].name = name.into());
        assert_eq!(f.verify(&bad).unwrap_err(), Error::Name, "{name:?}");
    }
    let duplicate = f.rewrite(|manifest, _| {
        manifest
            .members
            .push(toml::from_str(&toml::to_string(&manifest.members[0]).unwrap()).unwrap());
    });
    assert_eq!(f.verify(&duplicate).unwrap_err(), Error::Name);
}

#[test]
fn refuses_oversized_declared_or_observed_expansion() {
    let f = Fixture::compressed();
    assert_eq!(f.verify(&f.archive).unwrap().artifact("app"), Some(APP));
    let oversized = f.rewrite(|manifest, _| manifest.members[0].decoded_len = MAX_MEMBER_BYTES + 1);
    assert_eq!(f.verify(&oversized).unwrap_err(), Error::Limit);
    let understated = f.rewrite(|manifest, _| manifest.members[0].decoded_len = 4);
    assert_eq!(f.verify(&understated).unwrap_err(), Error::Limit);
    let oversized_stored =
        f.rewrite(|manifest, _| manifest.members[0].stored_len = MAX_MEMBER_BYTES + 1);
    assert_eq!(f.verify(&oversized_stored).unwrap_err(), Error::Limit);
}

#[test]
fn refuses_trailing_bytes_concatenated_streams_and_bad_framing() {
    let f = Fixture::compressed();
    let mut bytes = f.archive.clone();
    bytes.push(0);
    assert_eq!(f.verify(&bytes).unwrap_err(), Error::Format);
    let bad_codec = f.rewrite(|manifest, stored| {
        stored.extend(compress_to_vec_zlib(b"trailing", 6));
        manifest.members[0].stored_len = stored.len();
        manifest.members[0].stored_digest = PackageDigest::of(stored);
    });
    assert_eq!(f.verify(&bad_codec).unwrap_err(), Error::Encoding);
    for len in [0, HEAD - 1, HEAD, f.archive.len() - 1] {
        assert_eq!(f.verify(&f.archive[..len]).unwrap_err(), Error::Format);
    }
    let mut bytes = f.archive.clone();
    bytes[8..HEAD].fill(255);
    assert_eq!(f.verify(&bytes).unwrap_err(), Error::Limit);
    bytes[0] ^= 1;
    assert_eq!(f.verify(&bytes).unwrap_err(), Error::Format);
    let new_suite = f.rewrite(|manifest, _| manifest.suite = "unavailable".into());
    assert_eq!(f.verify(&new_suite).unwrap_err(), Error::Format);
}

#[test]
fn verifies_identity_bytes_without_interpreting_inner_format() {
    let f = Fixture::new();
    let stored = compress_to_vec_zlib(b"already compressed application", 6);
    let archive = f.rewrite(|manifest, payload| {
        let member = &mut manifest.members[0];
        *payload = stored.clone();
        member.stored_len = payload.len();
        member.decoded_len = payload.len();
        member.stored_digest = PackageDigest::of(payload);
        member.decoded_digest = member.stored_digest;
        manifest.provenance.input_digest = member.decoded_digest;
    });
    assert_eq!(
        f.verify(&archive).unwrap().artifact("app"),
        Some(stored.as_slice())
    );
}

#[test]
fn carries_original_pack_evidence_in_signed_order() {
    let f = Fixture::new();
    let (archive, verified) = f.with_packs();
    assert_eq!(
        verified.manifest().memory_mib,
        std::num::NonZeroU32::new(64)
    );
    let evidence: Vec<_> = verified
        .pack_evidence()
        .map(|pack| (pack.manifest.to_vec(), pack.signature.to_vec()))
        .collect();
    assert_eq!(
        evidence,
        [
            (b"first".to_vec(), vec![1; SIG]),
            (b"second".to_vec(), vec![2; SIG])
        ]
    );
    assert_eq!(f.verify(&archive).unwrap().pack_evidence().len(), 2);
    assert_eq!(f.verify(&f.archive).unwrap().pack_evidence().len(), 0);
}

#[test]
fn refuses_signed_inventories_that_break_pack_or_entrypoint_rules() {
    let f = Fixture::new();
    let (archive, _) = f.with_packs();
    let signed = Fixture { archive, ..f };
    type Edit = fn(&mut PackageManifest);
    let cases: [(Edit, Error); 14] = [
        (
            |m| m.members[1].name = "pack-manifest-1".into(),
            Error::Manifest,
        ),
        (|m| m.members.swap(1, 2), Error::Manifest),
        (|m| m.members[1].encoding = Encoding::Zlib, Error::Manifest),
        (|m| m.members[1].decoded_len = 0, Error::Manifest),
        (|m| m.members[2].decoded_len = 63, Error::Manifest),
        (|m| drop(m.members.pop()), Error::Manifest),
        (|m| m.members[1].role = Role::Application, Error::Manifest),
        (|m| m.members[0].role = Role::Dependency, Error::Manifest),
        (|m| m.entrypoint = "other".into(), Error::Manifest),
        (
            |m| m.provenance.input_digest = PackageDigest::of(b"x"),
            Error::Manifest,
        ),
        (|m| m.target.arch = "riscv64".into(), Error::Target),
        (|m| m.members[0].stored_len -= 1, Error::Format),
        (
            |m| m.required_capabilities = vec!["vsock".into(), "vsock".into()],
            Error::Manifest,
        ),
        (
            |m| m.required_capabilities = (0..17).map(|i| i.to_string()).collect(),
            Error::Limit,
        ),
    ];
    for (index, (edit, expected)) in cases.into_iter().enumerate() {
        let bad = signed.rewrite(|manifest, _| edit(manifest));
        assert_eq!(signed.verify(&bad).unwrap_err(), expected, "case {index}");
    }
    let capability = signed.rewrite(|m, _| m.required_capabilities = vec!["VSOCK".into()]);
    assert_eq!(signed.verify(&capability).unwrap_err(), Error::Manifest);
    let source = signed.rewrite(|m, _| m.provenance.source = "../x".into());
    assert_eq!(signed.verify(&source).unwrap_err(), Error::Manifest);
    let many = signed.rewrite(|m, _| {
        let copy = toml::to_string(&m.members[0]).unwrap();
        while m.members.len() <= 16 {
            m.members.push(toml::from_str(&copy).unwrap());
        }
    });
    assert_eq!(signed.verify(&many).unwrap_err(), Error::Limit);
    // Five well-formed pairs exceed the pack limit even though each is valid.
    let packs = signed.rewrite(|m, _| {
        let manifest = toml::to_string(&m.members[1]).unwrap();
        let signature = toml::to_string(&m.members[2]).unwrap();
        m.members.truncate(1);
        for index in 0..5 {
            for (name, copy) in [("pack-manifest", &manifest), ("pack-signature", &signature)] {
                let mut member: tm_package::Member = toml::from_str(copy).unwrap();
                member.name = format!("{name}-{index}");
                m.members.push(member);
            }
        }
    });
    assert_eq!(signed.verify(&packs).unwrap_err(), Error::Manifest);
}

#[test]
fn refuses_a_signed_identity_member_whose_lengths_disagree() {
    let f = Fixture::new();
    let bad = f.rewrite(|manifest, _| manifest.members[0].decoded_len += 1);
    assert_eq!(f.verify(&bad).unwrap_err(), Error::Integrity);
}

#[test]
fn refuses_unparseable_or_oversized_archives_before_trust() {
    let f = Fixture::new();
    for manifest in [&b"\xff"[..], b"not toml ="] {
        let mut archive = b"TINYMAC\x01".to_vec();
        archive.extend_from_slice(&u32::try_from(manifest.len()).unwrap().to_be_bytes());
        archive.extend_from_slice(manifest);
        archive.extend_from_slice(&[0; SIG]);
        assert_eq!(f.verify(&archive).unwrap_err(), Error::Manifest);
        archive.truncate(HEAD + manifest.len() + SIG - 1);
        assert_eq!(f.verify(&archive).unwrap_err(), Error::Format);
    }
    assert_eq!(
        f.verify(&vec![0; MAX_ARCHIVE_BYTES + 1]).unwrap_err(),
        Error::Limit
    );
}

#[test]
fn sealer_refuses_unusable_keys_and_unbounded_inputs() {
    let base = PackageDigest::of(b"base");
    assert_eq!(seal_fixture(APP, base, b"not a key"), Err(Error::Signing));
    assert_eq!(
        seal_fixture(&vec![0; MAX_MEMBER_BYTES + 1], base, b""),
        Err(Error::Limit)
    );
    let evidence = PackEvidence {
        manifest: b"",
        signature: &[0; SIG],
    };
    assert_eq!(
        seal_fixture_with_packs(GuestArch::Aarch64, APP, base, b"", &[evidence; 5], None),
        Err(Error::Limit)
    );
    let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
        .unwrap()
        .to_pkcs8v1()
        .unwrap();
    assert_eq!(
        seal_fixture_with_packs(
            GuestArch::Aarch64,
            APP,
            base,
            key.as_ref(),
            &[evidence],
            None
        ),
        Err(Error::Manifest)
    );
}

/// Each limit admits its own value; other tests show one past it is refused.
#[test]
fn every_archive_limit_admits_its_own_value() {
    assert_eq!(MAX_MEMBER_BYTES, 64 << 20);
    assert_eq!(MAX_ARCHIVE_BYTES, (64 << 20) + 65536 + 12 + SIG);
    assert_eq!(MAX_TRUST_BYTES, 65536);
    let f = Fixture::new();
    let mut padded = f.trust.clone().into_bytes();
    padded.resize(MAX_TRUST_BYTES, b'\n');
    assert!(TrustEvidence::parse(&padded).is_ok());

    // A manifest length at the limit is read, and then found to be truncated.
    let mut bytes = f.archive.clone();
    bytes[8..HEAD].copy_from_slice(&65536_u32.to_be_bytes());
    assert_eq!(f.verify(&bytes).unwrap_err(), Error::Format);

    let capabilities = |n| {
        f.rewrite(|manifest, _| {
            manifest.required_capabilities = (0..n).map(|i| format!("c{i}")).collect();
        })
    };
    f.verify(&capabilities(16)).unwrap();
    assert_eq!(f.verify(&capabilities(17)).unwrap_err(), Error::Limit);

    // Sixteen members are looked at, and refused only for repeating a name.
    let members = |n| {
        f.rewrite(|manifest, _| {
            let one = toml::to_string(&manifest.members[0]).unwrap();
            manifest.members = (0..n).map(|_| toml::from_str(&one).unwrap()).collect();
        })
    };
    assert_eq!(f.verify(&members(16)).unwrap_err(), Error::Name);
    assert_eq!(f.verify(&members(17)).unwrap_err(), Error::Limit);

    let evidence = [PackEvidence {
        manifest: b"pack",
        signature: &[1; SIG],
    }; 4];
    let base = PackageDigest::of(b"base");
    let four =
        seal_fixture_with_packs(GuestArch::Aarch64, APP, base, &f.pkcs8, &evidence, None).unwrap();
    assert_eq!(f.verify(&four).unwrap().pack_evidence().len(), 4);
}

#[test]
fn trust_expires_at_its_end_and_only_once() {
    let trust = TrustEvidence::parse(Fixture::new().trust.as_bytes()).unwrap();
    assert!(trust.expires_between(99, 100));
    assert!(!trust.expires_between(100, 101));
    assert!(!trust.expires_between(98, 99));
}

#[test]
fn the_largest_application_and_archive_are_not_over_their_limits() {
    let f = Fixture::new();
    let app = vec![0; MAX_MEMBER_BYTES];
    seal_fixture(&app, PackageDigest::of(b"base"), &f.pkcs8).unwrap();
    // Read at the limit, then refused for what it holds rather than its size.
    let largest = vec![0; MAX_ARCHIVE_BYTES];
    assert_eq!(f.verify(&largest).unwrap_err(), Error::Format);
}

#[test]
fn a_removed_guest_abi_and_printed_values_say_what_they_are() {
    let f = Fixture::new();
    let current = GuestTarget::fixture(GuestArch::Aarch64);
    let cold = GuestTarget {
        arch: "aarch64".into(),
        abi: "linux-vsock-v1".into(),
    };
    assert_eq!(cold.expect(&current), Err(Error::ColdModeRemoved));
    assert_eq!(GuestArch::X86_64.to_string(), "x86_64");
    let verified = f.verify(&f.archive).unwrap();
    let printed = format!("{verified:?}");
    assert!(printed.starts_with("VerifiedPackage { digest"), "{printed}");
}
