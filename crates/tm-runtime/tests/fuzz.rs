//! A mutated boot bundle must never panic or verify.

#[path = "../../../tests/support/fuzz.rs"]
mod mutate;

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use mutate::fuzz;
use tm_package::{PackageDigest, TrustEvidence};
use tm_runtime::boot;

#[test]
fn a_mutated_boot_bundle_never_verifies() {
    let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
        .and_then(|pair| pair.to_pkcs8v1())
        .expect("key");
    let pair = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, key.as_ref()).expect("pair");
    let public: String = pair
        .public_key()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let trust = TrustEvidence::parse(
        format!(
            "version = 1\nsuite = \"tm-dev-mldsa87-sha384-v1\"\ngeneration = 2\n\
             valid_from = 10\nvalid_until = 100\npublisher = \"boot-fixture\"\n\
             public_key = \"{public}\"\nrevoked_keys = []\nrevoked_manifests = []\n"
        )
        .as_bytes(),
    )
    .expect("trust");
    let bundle = boot::seal_fixture(
        b"kernel",
        b"initramfs",
        PackageDigest::of(b"base"),
        key.as_ref(),
    )
    .expect("seal");
    let target = boot::dev_guest_target();
    let check = |bytes: &[u8]| boot::verify(bytes, &trust, "boot-fixture", &target, 50, 2);
    check(&bundle).expect("the seed verifies");
    fuzz(&bundle, |bytes| {
        assert!(
            check(bytes).is_err() || bytes == bundle,
            "forged: {bytes:?}"
        );
    });
}
