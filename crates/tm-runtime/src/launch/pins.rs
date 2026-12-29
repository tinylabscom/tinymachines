//! Checks that tie two independently verified artifacts together.
//!
//! No I/O, clock, tracing or audit writes: `proofs/` translates this file to
//! Lean, and the caller records the outcome.

use tm_package::{PackageDigest, VerifiedPackage};

use super::Refusal;
use crate::boot::VerifiedBootHead;

/// Require the application's signed base pin, the owner's pin if there is one,
/// and distinct application, boot and evidence signers.
pub(super) fn check(
    application: &VerifiedPackage,
    bundle: &VerifiedBootHead,
    owner_pin: Option<PackageDigest>,
    evidence_signer: PackageDigest,
) -> Result<(), Refusal> {
    if bundle.digest() != application.manifest().base_digest {
        return Err(Refusal::BootBundleDigestMismatch);
    }
    if let Some(pin) = owner_pin
        && pin != bundle.digest()
    {
        return Err(Refusal::BootBundleDigestMismatch);
    }
    let application_signer = application.manifest().publisher.key_id;
    let boot_signer = bundle.signer();
    if application_signer == boot_signer
        || application_signer == evidence_signer
        || boot_signer == evidence_signer
    {
        return Err(Refusal::SignerRolesOverlap);
    }
    Ok(())
}
