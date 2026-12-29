//! A mutated receipt must never panic or verify.

#[path = "../../../tests/support/fuzz.rs"]
mod mutate;

use std::fs;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use mutate::fuzz;
use tm_audit::{AuditJournal, Event, Reason, Scope, verify_receipt};
use tm_package::PackageDigest;

#[test]
fn a_mutated_receipt_never_verifies() -> Result<(), Box<dyn std::error::Error>> {
    let rng = SystemRandom::new();
    let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("key");
    let key = pair.to_pkcs8v1().expect("pkcs8");
    let public = pair.public_key().as_ref();
    let mut id = [0; 16];
    rng.fill(&mut id).expect("entropy");
    let id = format!("{:032x}", u128::from_ne_bytes(id));
    let directory = std::env::temp_dir().join(format!("tm-fuzz-{id}"));
    fs::create_dir(&directory)?;

    let mut journal = AuditJournal::create(&directory, &id, key.as_ref())?;
    let scope = Scope {
        expected_application: PackageDigest::from_bytes([1; 48]),
        ..Scope::default()
    };
    journal.append(Event::Requested, scope)?;
    journal.append(Event::Refused(Reason::ApplicationUnavailable), scope)?;
    let receipt = journal.finish()?;
    fs::remove_dir_all(directory)?;

    verify_receipt(receipt.as_bytes(), public, None)?;
    fuzz(receipt.as_bytes(), |bytes| {
        assert!(
            verify_receipt(bytes, public, None).is_err() || bytes == receipt.as_bytes(),
            "forged: {bytes:?}"
        );
    });
    Ok(())
}
