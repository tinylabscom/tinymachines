//! Streaming custody of a publisher-authenticated software pack.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{Context, SHA384};
#[cfg(unix)]
use tm_package::pack::SoftwareDisk;
use tm_package::pack::{
    HEADER_BYTES, MAX_MANIFEST_BYTES, MAX_SOFTWARE_DISK_BYTES, PackClaims, PackEvidence,
    SIGNATURE_BYTES, VerifiedPack, manifest_length,
};
use tm_package::{GuestTarget, PackageDigest, TrustEvidence};

#[cfg(unix)]
use super::VerifiedFile;
use super::{open_regular, read_bounded};
use crate::disk::Tree;
use crate::launch::TrustSource;

/// Original publisher evidence and retained, exact software bytes.
#[derive(Debug)]
pub struct VerifiedPackInput {
    manifest: Vec<u8>,
    signature: [u8; SIGNATURE_BYTES],
    declaration: VerifiedPack,
    payload: PackPayload,
}

/// Verified preparation payload; software stays file-backed.
#[derive(Debug)]
pub enum PackPayload {
    /// Small rootfs contribution for the existing layout validator.
    Rootfs(Vec<u8>),
    /// Exact software disk and its retained bytes.
    #[cfg(unix)]
    Software(SoftwareDisk, VerifiedFile),
}

/// Read what the pack at `path` claims and digest the whole file, verifying neither.
///
/// # Errors
/// Refuses an unreadable file or one that is not a pack.
pub fn pack_claims(path: &Path) -> io::Result<(PackClaims, PackageDigest)> {
    let mut pack = OpenPack::read(path)?;
    let claims = PackEvidence {
        manifest: &pack.manifest,
        signature: &pack.signature,
    }
    .claims()
    .map_err(invalid)?;
    io::copy(&mut pack.input, &mut io::sink())?;
    let digest = <[u8; 48]>::try_from(pack.input.hash.finish().as_ref()).map_err(invalid)?;
    Ok((claims, PackageDigest::from_bytes(digest)))
}

/// What a pack says about itself. Reads the signed manifest only and verifies
/// nothing: use it to choose what to verify against.
///
/// # Errors
/// As [`pack_claims`].
pub fn pack_manifest(path: &Path) -> io::Result<PackClaims> {
    let pack = OpenPack::read(path)?;
    PackEvidence {
        manifest: &pack.manifest,
        signature: &pack.signature,
    }
    .claims()
    .map_err(invalid)
}

/// Verify the pack at `path` as [`VerifiedPackInput::capture`] does, without a pin
/// and keeping nothing: it says whether a failure is the file's own.
///
/// # Errors
/// [`io::ErrorKind::InvalidData`] or [`io::ErrorKind::UnexpectedEof`] for a pack that
/// `trust` does not verify.
pub fn check_pack(path: &Path, trust: &TrustSource<'_>, target: &GuestTarget) -> io::Result<()> {
    let mut pack = OpenPack::read(path)?;
    let declaration = pack.verify(&read_trust(trust)?, trust, target)?;
    let length = declaration.contribution_len();
    match declaration.software_disk() {
        Some(disk) if Tree::of(&mut pack.input, length)?.root() == disk.digest => Ok(()),
        Some(_) => Err(invalid(tm_package::Error::Integrity)),
        None => {
            let mut bytes = vec![0; length as usize];
            pack.input.read_exact(&mut bytes)?;
            declaration.verify_contribution(&bytes).map_err(invalid)
        }
    }
}

fn read_trust(trust: &TrustSource<'_>) -> io::Result<TrustEvidence> {
    let snapshot = read_bounded(trust.snapshot, tm_package::MAX_TRUST_BYTES)?;
    TrustEvidence::parse(&snapshot).map_err(invalid)
}

/// A pack read up to its contribution.
struct OpenPack {
    input: HashedInput,
    size: u64,
    manifest: Vec<u8>,
    signature: [u8; SIGNATURE_BYTES],
}

impl OpenPack {
    fn read(path: &Path) -> io::Result<Self> {
        const MAX_FILE: u64 =
            (HEADER_BYTES + MAX_MANIFEST_BYTES + SIGNATURE_BYTES) as u64 + MAX_SOFTWARE_DISK_BYTES;
        let (file, size) = open_regular(path, MAX_FILE)?;
        let mut input = HashedInput {
            file,
            hash: Context::new(&SHA384),
        };
        let mut header = [0; HEADER_BYTES];
        input.read_exact(&mut header)?;
        let mut manifest = vec![0; manifest_length(&header).map_err(invalid)?];
        let mut signature = [0; SIGNATURE_BYTES];
        input.read_exact(&mut manifest)?;
        input.read_exact(&mut signature)?;
        Ok(Self {
            input,
            size,
            manifest,
            signature,
        })
    }

    /// Check the signature, and that the file is as long as it says.
    fn verify(
        &self,
        snapshot: &TrustEvidence,
        trust: &TrustSource<'_>,
        target: &GuestTarget,
    ) -> io::Result<VerifiedPack> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs();
        let declaration = PackEvidence {
            manifest: &self.manifest,
            signature: &self.signature,
        }
        .verify(
            snapshot,
            trust.publisher,
            target,
            now,
            trust.minimum_generation,
        )
        .map_err(invalid)?;
        let prefix_len = (HEADER_BYTES + self.manifest.len() + SIGNATURE_BYTES) as u64;
        if self.size != prefix_len + declaration.contribution_len() {
            return Err(invalid(tm_package::Error::Format));
        }
        Ok(declaration)
    }
}

impl VerifiedPackInput {
    /// Capture a regular `.tinypack` without allocating its disk in memory.
    ///
    /// `pin` and `trust` are independent operator inputs. `staging` must be
    /// private and trusted. The signature is checked before creating custody;
    /// the whole-pack pin includes original framing, signature and disk.
    ///
    /// # Errors
    /// Refuses wrong trust, target, pin, length or digest.
    pub fn capture(
        path: &Path,
        pin: PackageDigest,
        trust: &TrustSource<'_>,
        target: &GuestTarget,
        staging: &Path,
    ) -> io::Result<Self> {
        Self::capture_under(path, pin, &read_trust(trust)?, trust, target, staging)
    }

    /// [`Self::capture`] under a `snapshot` already read, or not yet written.
    ///
    /// # Errors
    /// As [`Self::capture`].
    pub fn capture_under(
        path: &Path,
        pin: PackageDigest,
        snapshot: &TrustEvidence,
        trust: &TrustSource<'_>,
        target: &GuestTarget,
        staging: &Path,
    ) -> io::Result<Self> {
        let pack = OpenPack::read(path)?;
        let declaration = pack.verify(snapshot, trust, target)?;
        let length = declaration.contribution_len();
        let OpenPack {
            mut input,
            manifest,
            signature,
            ..
        } = pack;
        #[cfg(not(unix))]
        let _ = staging;
        let payload = match declaration.software_disk() {
            #[cfg(unix)]
            Some(identity) => PackPayload::Software(
                identity,
                VerifiedFile::capture(
                    &mut input,
                    length,
                    MAX_SOFTWARE_DISK_BYTES,
                    identity.digest,
                    staging,
                )?,
            ),
            #[cfg(not(unix))]
            Some(_) => return Err(io::ErrorKind::Unsupported.into()),
            None => {
                let mut bytes = vec![0; length as usize];
                input.read_exact(&mut bytes)?;
                declaration.verify_contribution(&bytes).map_err(invalid)?;
                PackPayload::Rootfs(bytes)
            }
        };
        if input.read(&mut [0])? != 0 {
            return Err(invalid(tm_package::Error::Format));
        }
        if input.hash.finish().as_ref() != pin.as_bytes() {
            return Err(invalid(tm_package::Error::Digest));
        }
        Ok(Self {
            manifest,
            signature,
            declaration,
            payload,
        })
    }

    /// Evidence to carry unchanged into the signed application inventory.
    pub fn evidence(&self) -> PackEvidence<'_> {
        PackEvidence {
            manifest: &self.manifest,
            signature: &self.signature,
        }
    }

    /// Signed policy and mailbox requirements, not authority to grant them.
    pub fn declaration(&self) -> &VerifiedPack {
        &self.declaration
    }

    /// Exact verified bytes, separate from the publisher's declarations.
    pub fn payload(&self) -> &PackPayload {
        &self.payload
    }
}

struct HashedInput {
    file: File,
    hash: Context,
}

impl Read for HashedInput {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let count = self.file.read(output)?;
        self.hash.update(&output[..count]);
        Ok(count)
    }
}

fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}
