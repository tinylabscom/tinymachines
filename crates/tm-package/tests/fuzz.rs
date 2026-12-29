//! Mutated archives, packs and trust must never panic or verify.

#[path = "../../../tests/support/fuzz.rs"]
mod mutate;

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use mutate::fuzz;
use tm_package::pack::{PackEvidence, PackMembers};
use tm_package::{GuestArch, GuestTarget, PackageDigest, TrustEvidence, seal_fixture, verify};

fn signer() -> (Vec<u8>, String) {
    let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("key");
    let pkcs8 = key.to_pkcs8v1().expect("pkcs8");
    let public: String = key
        .public_key()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let trust = format!(
        "version = 1\nsuite = \"tm-dev-mldsa87-sha384-v1\"\ngeneration = 2\n\
         valid_from = 10\nvalid_until = 100\npublisher = \"fixture\"\n\
         public_key = \"{public}\"\nrevoked_keys = []\nrevoked_manifests = []\n"
    );
    (pkcs8.as_ref().to_vec(), trust)
}

#[test]
fn a_mutated_archive_never_verifies() {
    let (key, trust) = signer();
    let target = GuestTarget::fixture(GuestArch::Aarch64);
    let trust = TrustEvidence::parse(trust.as_bytes()).expect("trust");
    let archive = seal_fixture(b"application", PackageDigest::of(b"base"), &key).expect("seal");
    let check = |bytes: &[u8]| verify(bytes, &trust, "fixture", &target, 50, 2);
    check(&archive).expect("the seed verifies");
    fuzz(&archive, |bytes| {
        assert!(
            check(bytes).is_err() || bytes == archive,
            "forged: {bytes:?}"
        );
    });
}

#[test]
fn mutated_packs_and_trust_never_panic() {
    let (_, trust) = signer();
    let pack = PackMembers {
        evidence: PackEvidence {
            manifest: b"version = 1\nname = 'tools'\n",
            signature: &[7; tm_keys::SIGNATURE_LEN],
        },
        contribution: b"rootfs bytes",
    }
    .encode()
    .expect("pack");
    fuzz(&pack, |bytes| {
        let _ = PackMembers::read(bytes);
    });
    fuzz(trust.as_bytes(), |bytes| {
        drop(TrustEvidence::parse(bytes));
    });
}
