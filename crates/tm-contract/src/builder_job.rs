//! Versioned wire metadata for the first bounded builder job.
//!
//! Headers do not authenticate the builder or authorize a job. The host owns
//! builder admission and verifies the body length, digest, and provenance.

pub use crate::error::JobFrameError;
use crate::workload::BuilderKind;

/// Bytes in a SHA-384 digest.
pub const DIGEST_LEN: usize = 48;
/// SHA-384 of exact bytes, in wire byte order.
pub type Digest = [u8; DIGEST_LEN];

/// Maximum staged source bytes for one managed job.
pub const MAX_SOURCE_BYTES: u32 = 4 * 1024 * 1024;
/// Maximum returned entrypoint bytes for the first signed workload format.
pub const MAX_ARTIFACT_BYTES: u32 = 4 * 1024 * 1024;
/// Fixed wire size of a pinned job request; source bytes immediately follow.
pub const REQUEST_LEN: usize = 30 + 3 * DIGEST_LEN;
/// Fixed wire size of a successful result; artifact bytes immediately follow.
pub const RESULT_LEN: usize = 28 + DIGEST_LEN;
const REQUEST_MAGIC: &[u8; 8] = b"TMBJOB01";
const RESULT_MAGIC: &[u8; 8] = b"TMBRES01";
const ROOTFS_OUTPUT: u8 = 0x80;
const INIT_OUTPUT: u8 = 0x40;
const OUTPUT_FLAGS: u8 = ROOTFS_OUTPUT | INIT_OUTPUT;

/// Target of the produced Linux artifact, not a host backend selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum BuildTarget {
    /// Linux on 64-bit ARM.
    Aarch64Linux = 1,
    /// Linux on 64-bit x86.
    X86_64Linux = 2,
}

/// Output format pinned before the guest runs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutputKind {
    /// Static executable for the existing application envelope.
    Entrypoint,
    /// Bounded newc contribution for offline boot-base preparation.
    Rootfs,
    /// A newc archive holding only the trusted init, for a new boot bundle.
    Init,
}

/// One prepared source build, with no unresolved tags, paths, or shell commands.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PinnedSourceJob {
    /// Exact managed toolchain selection.
    pub builder: BuilderKind,
    /// Expected candidate format.
    pub output: OutputKind,
    /// Fresh host-assigned correlation, scoped to the builder session.
    pub id: [u8; 16],
    /// Exact output target.
    pub target: BuildTarget,
    /// Length of the staged source bytes.
    pub source_len: u32,
    /// SHA-384 of the staged source bytes.
    pub source: Digest,
    /// SHA-384 of the resolved dependency lock.
    pub lock: Digest,
    /// SHA-384 identity of the selected, verified toolchain image.
    pub toolchain: Digest,
}

impl PinnedSourceJob {
    /// Encode the canonical big-endian header.
    ///
    /// # Errors
    /// Refuses an empty or over-budget body or a zero correlation identifier.
    pub fn encode(self) -> Result<[u8; REQUEST_LEN], JobFrameError> {
        check_bounds(self.id, self.source_len, MAX_SOURCE_BYTES)?;
        let mut out = [0; REQUEST_LEN];
        out[..8].copy_from_slice(REQUEST_MAGIC);
        out[8] = match self.builder {
            BuilderKind::Nix => 1,
            BuilderKind::BitBake => 2,
            BuilderKind::Buildroot => 3,
        };
        out[8] |= match self.output {
            OutputKind::Entrypoint => 0,
            OutputKind::Rootfs => ROOTFS_OUTPUT,
            OutputKind::Init => INIT_OUTPUT,
        };
        out[9] = self.target as u8;
        out[10..26].copy_from_slice(&self.id);
        out[26..30].copy_from_slice(&self.source_len.to_be_bytes());
        out[30..30 + DIGEST_LEN].copy_from_slice(&self.source);
        out[30 + DIGEST_LEN..30 + 2 * DIGEST_LEN].copy_from_slice(&self.lock);
        out[30 + 2 * DIGEST_LEN..].copy_from_slice(&self.toolchain);
        Ok(out)
    }

    /// Parse the header before allocating or reading source bytes.
    ///
    /// # Errors
    /// Refuses an unsupported request or an invalid length or correlation.
    pub fn decode(bytes: &[u8; REQUEST_LEN]) -> Result<Self, JobFrameError> {
        if &bytes[..8] != REQUEST_MAGIC {
            return Err(JobFrameError::Invalid);
        }
        let builder = match bytes[8] & !OUTPUT_FLAGS {
            1 => BuilderKind::Nix,
            2 => BuilderKind::BitBake,
            3 => BuilderKind::Buildroot,
            _ => return Err(JobFrameError::Invalid),
        };
        let target = match bytes[9] {
            1 => BuildTarget::Aarch64Linux,
            2 => BuildTarget::X86_64Linux,
            _ => return Err(JobFrameError::Invalid),
        };
        let id = array(&bytes[10..26]);
        let source_len = u32::from_be_bytes(array(&bytes[26..30]));
        check_bounds(id, source_len, MAX_SOURCE_BYTES)?;
        Ok(Self {
            builder,
            output: match bytes[8] & OUTPUT_FLAGS {
                0 => OutputKind::Entrypoint,
                ROOTFS_OUTPUT => OutputKind::Rootfs,
                INIT_OUTPUT => OutputKind::Init,
                _ => return Err(JobFrameError::Invalid),
            },
            id,
            target,
            source_len,
            source: array(&bytes[30..30 + DIGEST_LEN]),
            lock: array(&bytes[30 + DIGEST_LEN..30 + 2 * DIGEST_LEN]),
            toolchain: array(&bytes[30 + 2 * DIGEST_LEN..]),
        })
    }
}

/// Claimed identity of the returned entrypoint, not yet verified artifact bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArtifactHeader {
    /// Correlation of the original job.
    pub id: [u8; 16],
    /// Number of artifact bytes following the header.
    pub artifact_len: u32,
    /// SHA-384 claimed by the builder; the receiver must recompute it.
    pub artifact: Digest,
}

impl ArtifactHeader {
    /// Encode the canonical big-endian successful result header.
    ///
    /// # Errors
    /// Refuses an empty or over-budget artifact or a zero correlation identifier.
    pub fn encode(self) -> Result<[u8; RESULT_LEN], JobFrameError> {
        check_bounds(self.id, self.artifact_len, MAX_ARTIFACT_BYTES)?;
        let mut out = [0; RESULT_LEN];
        out[..8].copy_from_slice(RESULT_MAGIC);
        out[8..24].copy_from_slice(&self.id);
        out[24..28].copy_from_slice(&self.artifact_len.to_be_bytes());
        out[28..].copy_from_slice(&self.artifact);
        Ok(out)
    }

    /// Parse a result only for the expected job, before reading its artifact.
    ///
    /// # Errors
    /// Refuses wrong magic, wrong correlation, or invalid length.
    pub fn decode(bytes: &[u8; RESULT_LEN], expected_id: [u8; 16]) -> Result<Self, JobFrameError> {
        if &bytes[..8] != RESULT_MAGIC || bytes[8..24] != expected_id {
            return Err(JobFrameError::Invalid);
        }
        let artifact_len = u32::from_be_bytes(array(&bytes[24..28]));
        check_bounds(expected_id, artifact_len, MAX_ARTIFACT_BYTES)?;
        Ok(Self {
            id: expected_id,
            artifact_len,
            artifact: array(&bytes[28..]),
        })
    }
}

// Callers pass fixed ranges of fixed-size headers.
fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(bytes);
    out
}

fn check_bounds(id: [u8; 16], len: u32, max: u32) -> Result<(), JobFrameError> {
    if id == [0; 16] {
        return Err(JobFrameError::Invalid);
    }
    if len == 0 || len > max {
        return Err(JobFrameError::InvalidLength);
    }
    Ok(())
}
