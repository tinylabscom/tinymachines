//! Signed development application packages. Verification confers no launch authority.

mod archive;
mod error;
pub mod pack;
pub mod record;
mod trust;

use std::{fmt, str::FromStr};

use aws_lc_rs::digest::{SHA384, digest};
use serde::{Deserialize, Serialize};

pub use archive::{seal_fixture, seal_fixture_for, seal_fixture_with_packs, verify};
pub use error::Error;
pub use trust::{TrustEvidence, TrustPosition};

/// Maximum total stored member bytes, and independently the maximum total decoded bytes.
pub const MAX_MEMBER_BYTES: usize = 64 * 1024 * 1024;
/// Maximum bytes in a complete development archive, including framing.
pub const MAX_ARCHIVE_BYTES: usize = MAX_MEMBER_BYTES + archive::MAX_MANIFEST + archive::OVERHEAD;
/// Maximum bytes in an operator-provided development trust snapshot.
pub const MAX_TRUST_BYTES: usize = 64 * 1024;

const SUITE: &str = "tm-dev-mldsa87-sha384-v1";

/// SHA-384 of exact distributed package bytes, not a content label or grant.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct PackageDigest([u8; 48]);

impl Default for PackageDigest {
    fn default() -> Self {
        Self([0; 48])
    }
}

impl PackageDigest {
    /// Wrap an already computed SHA-384 digest, without hashing it again.
    pub const fn from_bytes(bytes: [u8; 48]) -> Self {
        Self(bytes)
    }

    /// Hash exact bytes without normalizing or decoding them.
    pub fn of(bytes: &[u8]) -> Self {
        let mut hash = [0; 48];
        hash.copy_from_slice(digest(&SHA384, bytes).as_ref());
        Self(hash)
    }

    /// Return the exact 48 hash bytes for binary handoff.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 48] {
        &self.0
    }
}

impl fmt::Display for PackageDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl FromStr for PackageDigest {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self, Error> {
        decode_hex(value).map(Self).ok_or(Error::Digest)
    }
}

impl TryFrom<String> for PackageDigest {
    type Error = Error;

    fn try_from(value: String) -> Result<Self, Error> {
        value.parse()
    }
}

impl From<PackageDigest> for String {
    fn from(value: PackageDigest) -> Self {
        value.to_string()
    }
}

fn decode_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2 {
        return None;
    }
    fn digit(value: u8) -> Option<u8> {
        match value {
            b'0'..=b'9' => Some(value - b'0'),
            b'a'..=b'f' => Some(value - b'a' + 10),
            _ => None,
        }
    }
    let mut bytes = [0; N];
    for (out, pair) in bytes.iter_mut().zip(value.as_bytes().as_chunks::<2>().0) {
        *out = digit(pair[0])? * 16 + digit(pair[1])?;
    }
    Some(bytes)
}

/// Publisher name and fingerprint of its enrolled SEC1 verification key.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublisherIdentity {
    /// Operator-scoped publisher name.
    pub name: String,
    /// SHA-384 fingerprint of the exact public key encoding.
    pub key_id: PackageDigest,
}

/// Backend-neutral guest target expected independently of the archive.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GuestTarget {
    /// Guest CPU architecture, not the host CPU.
    pub arch: String,
    /// Versioned guest runtime ABI.
    pub abi: String,
}

/// Guest CPU architecture selected when sealing or launching, not the host CPU.
///
/// A signed architecture says what the bytes were built for. It does not mean
/// that a backend on this host can boot them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuestArch {
    /// 64-bit Arm.
    Aarch64,
    /// 64-bit x86.
    X86_64,
}

impl GuestArch {
    /// Every architecture accepted in signed manifests.
    pub const ALL: [Self; 2] = [Self::Aarch64, Self::X86_64];

    /// Exact architecture name used in signed app and base manifests.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aarch64 => "aarch64",
            Self::X86_64 => "x86_64",
        }
    }
}

impl fmt::Display for GuestArch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for GuestArch {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|arch| arch.as_str() == value)
            .ok_or("expected aarch64 or x86_64")
    }
}

/// The guest ABI that signed app and base manifests name.
const MAILBOX_ABI: &str = "linux-mailbox-v1";
/// The removed boot-and-run-once ABI, known only to say why it is refused.
const COLD_ABI: &str = "linux-vsock-v1";

impl GuestTarget {
    /// The development guest target on the selected architecture.
    pub fn fixture(arch: GuestArch) -> Self {
        Self {
            arch: arch.as_str().into(),
            abi: MAILBOX_ABI.into(),
        }
    }

    /// Why a signed manifest naming `self` cannot run as `expected`.
    ///
    /// # Errors
    /// [`Error::ColdModeRemoved`] for the removed ABI, else [`Error::Target`].
    pub fn expect(&self, expected: &Self) -> Result<(), Error> {
        match self {
            _ if self == expected => Ok(()),
            _ if self.abi == COLD_ABI => Err(Error::ColdModeRemoved),
            _ => Err(Error::Target),
        }
    }
}

/// Signed application metadata. Does not establish that a pinned base is present or bootable.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackageManifest {
    /// Manifest schema version.
    pub version: u32,
    /// Signature and digest suite identifier.
    pub suite: String,
    /// Claimed publisher (established by verification, not by parsing).
    pub publisher: PublisherIdentity,
    /// Architecture and runtime ABI for the app and base.
    pub target: GuestTarget,
    /// Exact distributed bytes of the separately verified bootable base.
    pub base_digest: PackageDigest,
    /// Hard capability requirements, not grants or achieved enforcement.
    pub required_capabilities: Vec<String>,
    /// Resolved memory request, never an allocation or a destination grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<std::num::NonZeroU32>,
    /// Logical application member invoked through the declared guest ABI.
    pub entrypoint: String,
    /// Publisher's build provenance assertion.
    pub provenance: Provenance,
    /// Exact order and byte identities of application artifacts.
    pub members: Vec<Member>,
}

/// Source and build declaration made by the publisher, not a build attestation.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    /// Versioned source/build description.
    pub source: String,
    /// Digest of the fixture input used by the sealer.
    pub input_digest: PackageDigest,
}

/// Signed storage and materialization recipe for an application member.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    /// Flat, case-sensitive logical identifier, never a host path.
    pub name: String,
    /// Artifact role (not a filesystem type).
    pub role: Role,
    /// How to decode the exact stored bytes.
    pub encoding: Encoding,
    /// Stored byte length.
    pub stored_len: usize,
    /// Digest of exact compressed or identity bytes.
    pub stored_digest: PackageDigest,
    /// Expected decoded byte length.
    pub decoded_len: usize,
    /// Digest of the bytes retained after decoding.
    pub decoded_digest: PackageDigest,
}

/// Supported member roles. An archive has exactly one application entrypoint.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Application entrypoint bytes.
    Application,
    /// Packaged application dependency bytes.
    Dependency,
    /// Original publisher manifest for a composed pack.
    PackManifest,
    /// Original publisher signature for that manifest.
    PackSignature,
}

/// Supported storage encodings.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    /// Exactly one zlib stream.
    Zlib,
    /// Bytes already in their required representation; no inner decoding is implied.
    Identity,
}

/// Metadata and owned, immutable decoded bytes verified under a local trust snapshot.
///
/// Not an admission or evidence that the separately supplied base has been verified.
pub struct VerifiedPackage {
    manifest: PackageManifest,
    digest: PackageDigest,
    artifacts: Vec<Box<[u8]>>,
}

impl fmt::Debug for VerifiedPackage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedPackage")
            .field("digest", &self.digest)
            .finish_non_exhaustive()
    }
}

impl VerifiedPackage {
    /// Signed manifest verified by the enrolled publisher's key.
    #[must_use]
    pub fn manifest(&self) -> &PackageManifest {
        &self.manifest
    }

    /// Exact signed archive digest.
    #[must_use]
    pub fn digest(&self) -> PackageDigest {
        self.digest
    }

    /// Borrow verified application bytes without reopening any file.
    #[must_use]
    pub fn artifact(&self, name: &str) -> Option<&[u8]> {
        self.manifest
            .members
            .iter()
            .zip(&self.artifacts)
            .find_map(|(member, bytes)| (member.name == name).then_some(bytes.as_ref()))
    }

    /// Return publisher evidence in the exact order authenticated by the app inventory.
    pub fn pack_evidence(&self) -> impl ExactSizeIterator<Item = pack::PackEvidence<'_>> {
        let bytes: Vec<_> = self
            .manifest
            .members
            .iter()
            .zip(&self.artifacts)
            .filter_map(|(member, bytes)| {
                matches!(member.role, Role::PackManifest | Role::PackSignature)
                    .then_some(bytes.as_ref())
            })
            .collect();
        (0..bytes.len() / 2).map(move |i| pack::PackEvidence {
            manifest: bytes[i * 2],
            signature: bytes[i * 2 + 1],
        })
    }
}

fn identifier(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() <= 64
        && bytes
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}
