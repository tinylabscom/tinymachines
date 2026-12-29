//! A receipt signed by whatever key this host generates, including hardware
//! that certifies one key for the whole attempt, verifies against that
//! key alone.

use std::fs;

use tm_audit::{AuditJournal, Event, Reason, Scope, verify_receipt};
use tm_package::PackageDigest;

#[test]
fn a_receipt_verifies_against_the_generating_key_alone() -> Result<(), Box<dyn std::error::Error>> {
    let key = tm_keys::generate()?;
    let public = *tm_keys::Signer::load(&key)?.public_key();
    let id = "0123456789abcdef0123456789abcdef";
    let directory = std::env::temp_dir().join(format!("tm-delegation-{}", std::process::id()));
    fs::create_dir(&directory)?;
    let mut journal = AuditJournal::create(&directory, id, &key)?;
    let scope = Scope {
        expected_application: PackageDigest::from_bytes([1; 48]),
        ..Scope::default()
    };
    journal.append(Event::Requested, scope)?;
    journal.append(Event::Refused(Reason::ApplicationUnavailable), scope)?;
    let receipt = journal.finish();
    fs::remove_dir_all(&directory)?;
    let receipt = receipt?;
    verify_receipt(receipt.as_bytes(), &public, None)?;
    let other = *tm_keys::Signer::load(&tm_keys::generate()?)?.public_key();
    assert!(verify_receipt(receipt.as_bytes(), &other, None).is_err());
    Ok(())
}
