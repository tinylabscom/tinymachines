//! Seal the exact parts of a headless builder under one signed manifest.
//!
//! The manifest names the kernel, ABI 2 payload, read-only base and input lock
//! by SHA-384, and the publisher that signed it. Nothing here trusts the
//! publisher: an operator enrolls that key independently, and `build` verifies
//! the manifest and every part again before a job runs.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use aws_lc_rs::digest::{Context, SHA384};
use serde::{Deserialize, Serialize};
use tm_package::PackageDigest;

use super::BuildEvidenceError;

/// What to seal. Every input is a file; none is read into memory whole.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BuilderSeal<'a> {
    /// `nix` or `bitbake`.
    pub toolchain: &'a str,
    /// `aarch64` or `x86_64`.
    pub architecture: &'a str,
    /// The publisher name the operator will enroll.
    pub publisher: &'a str,
    /// The verified builder kernel image.
    pub kernel: &'a Path,
    /// The ABI 2 boot payload (init, job runner and helpers).
    pub payload: &'a Path,
    /// The read-only toolchain base.
    pub base: &'a Path,
    /// The pinned toolchain input lock.
    pub lock: &'a Path,
}

/// A signed builder manifest and the pins an operator needs to enroll it.
#[derive(Debug)]
pub struct SealedBuilder {
    /// Exact manifest text; it is what was signed.
    pub manifest: String,
    /// Raw ML-DSA-87 signature over the domain and manifest.
    pub signature: Vec<u8>,
    /// Digest the operator pins for the manifest.
    pub manifest_pin: PackageDigest,
    /// Fingerprint of the publisher's public key, for the trust snapshot.
    pub key_id: PackageDigest,
}

/// Hash the parts and sign their manifest with `key`.
///
/// # Errors
/// Refuses an unknown toolchain, any architecture but aarch64 (no build uses another), an invalid publisher name,
/// unreadable inputs and an unusable signing key.
pub fn seal_builder(
    seal: &BuilderSeal<'_>,
    key: &[u8],
) -> Result<SealedBuilder, BuildEvidenceError> {
    let name = seal.publisher.as_bytes();
    if !matches!(seal.toolchain, "nix" | "bitbake")
        || seal.architecture != "aarch64"
        || name.len() > 64
        || !name
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        || !name
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        return Err(BuildEvidenceError::Manifest);
    }
    let signer = tm_keys::Signer::load(key)
        .map_err(|_| BuildEvidenceError::ArtifactTrust(tm_package::Error::Signing))?;
    let key_id = PackageDigest::of(signer.public_key());
    let manifest = format!(
        "version = 1\nboot_abi = 2\narchitecture = '{}'\ntoolchain = '{}'\n\
         kernel = '{}'\npayload = '{}'\nbase = '{}'\nlock = '{}'\n\
         [publisher]\nname = '{}'\nkey_id = '{key_id}'\n",
        seal.architecture,
        seal.toolchain,
        digest_file(seal.kernel)?,
        digest_file(seal.payload)?,
        digest_file(seal.base)?,
        digest_file(seal.lock)?,
        seal.publisher,
    );
    let signature = signer
        .sign(&[super::project::IMAGE_DOMAIN, manifest.as_bytes()].concat())
        .map_err(|_| BuildEvidenceError::ArtifactTrust(tm_package::Error::Signing))?;
    Ok(SealedBuilder {
        manifest_pin: PackageDigest::of(manifest.as_bytes()),
        manifest,
        signature: signature.to_vec(),
        key_id,
    })
}

fn digest_file(path: &Path) -> Result<PackageDigest, BuildEvidenceError> {
    let mut context = Context::new(&SHA384);
    let mut file = File::open(path).map_err(BuildEvidenceError::Io)?;
    let mut chunk = [0; 64 * 1024];
    loop {
        let read = file.read(&mut chunk).map_err(BuildEvidenceError::Io)?;
        if read == 0 {
            break;
        }
        context.update(&chunk[..read]);
    }
    let digest = context.finish();
    let mut bytes = [0; 48];
    bytes.copy_from_slice(digest.as_ref());
    Ok(PackageDigest::from_bytes(bytes))
}
