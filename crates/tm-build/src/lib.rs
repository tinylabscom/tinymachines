//! Host-side custody for the bounded headless builder exchange.
//!
//! A candidate is not signed, prepared boot material or launch authorization.

use std::io::Read;

use tm_contract::builder_job::{
    ArtifactHeader, BuildTarget, OutputKind, PinnedSourceJob, REQUEST_LEN, RESULT_LEN,
};
use tm_contract::workload::BuilderKind;
use tm_package::PackageDigest;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod builders;
mod error;
mod project;
pub mod rootfs;
mod seal_builder;
mod seal_pack;

// Hosts that cannot run a builder guest still test everything around one.
#[cfg(all(test, target_os = "linux"))]
extern crate self as tm_build;
#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/support/provisioning.rs"]
mod provisioning;
#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/support/stand_in.rs"]
mod stand_in;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub use builders::bitbake::HvfBitBakeProducer;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub use builders::nix::HvfNixProducer;
pub use error::BuildEvidenceError;
pub use project::{
    BuildOverrides, BuiltApplication, BuiltBase, BuiltInit, ImageRoot, OperatorTrust, Program,
    ProgramSelection, SealedMachine, Word, build_base, build_init, build_project, check_base,
    check_image_base, choose_word, init_project, launch_trust, pack_archive, pack_pin,
    project_packs, seal_program,
};
pub use seal_builder::{BuilderSeal, SealedBuilder, seal_builder};
pub use seal_pack::{PackContents, PackSeal, SealedPack, seal_pack};

/// Pinned source material for any managed producer, with no runtime authority.
pub struct PinnedBuildInputs<'a> {
    /// Expected builder output format.
    pub output: OutputKind,
    /// Fresh job correlation identifier.
    pub id: [u8; 16],
    /// Exact staged source bytes.
    pub source: &'a [u8],
    /// Independently resolved source pin.
    pub source_digest: PackageDigest,
    /// Exact resolved dependency lock bytes.
    pub lock: &'a [u8],
    /// Independently resolved dependency lock pin.
    pub lock_digest: PackageDigest,
    /// Independently selected, verified builder image identity.
    pub toolchain: PackageDigest,
}

/// A selectable managed toolchain behind the headless builder boundary.
pub trait WorkloadImageProducer {
    /// Exact supported selection. It is never treated as a preference.
    fn kind(&self) -> BuilderKind;

    /// Whether this provisioned producer supports the selected guest target.
    fn supports(&self, target: BuildTarget) -> bool;

    /// Produce a candidate; never sign it or grant workload admission.
    ///
    /// # Errors
    /// Refuses invalid pins, incompatible inputs, failed execution, or invalid output.
    fn produce(
        &self,
        inputs: &PinnedBuildInputs<'_>,
        target: BuildTarget,
    ) -> Result<CandidateImage, BuildEvidenceError>;
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn produce_hvf(
    worker: &std::path::Path,
    producer: &dyn WorkloadImageProducer,
    boot: tm_vmm::backends::BuilderBoot<'_>,
    inputs: &PinnedBuildInputs<'_>,
    target: BuildTarget,
) -> Result<CandidateImage, BuildEvidenceError> {
    if !producer.supports(target) {
        return Err(BuildEvidenceError::Unavailable);
    }
    let request = PinnedSourceJob {
        builder: producer.kind(),
        output: inputs.output,
        id: inputs.id,
        target,
        source_len: u32::try_from(inputs.source.len()).map_err(|_| BuildEvidenceError::Request)?,
        source: *inputs.source_digest.as_bytes(),
        lock: *inputs.lock_digest.as_bytes(),
        toolchain: *inputs.toolchain.as_bytes(),
    };
    PreparedBuildJob::new(request, inputs.source, inputs.lock, inputs.toolchain)?
        .exchange_hvf(worker, boot)
}

/// A prepared request retaining exactly the bytes that were checked.
#[derive(Debug)]
pub struct PreparedBuildJob<'a> {
    request: PinnedSourceJob,
    header: [u8; REQUEST_LEN],
    source: &'a [u8],
}

impl<'a> PreparedBuildJob<'a> {
    /// Bind staged bytes to the request and to already-verified builder identity.
    ///
    /// # Errors
    /// Refuses unsupported framing, incorrect lengths or mismatched pins.
    pub fn new(
        request: PinnedSourceJob,
        source: &'a [u8],
        lock: &[u8],
        verified_toolchain: PackageDigest,
    ) -> Result<Self, BuildEvidenceError> {
        let header = request.encode().map_err(|_| BuildEvidenceError::Request)?;
        if source.len() != request.source_len as usize
            || lock.is_empty()
            || PackageDigest::of(source).as_bytes() != &request.source
            || PackageDigest::of(lock).as_bytes() != &request.lock
            || verified_toolchain.as_bytes() != &request.toolchain
        {
            return Err(BuildEvidenceError::Request);
        }
        Ok(Self {
            request,
            header,
            source,
        })
    }

    /// Verified request header followed by exact source bytes, without copying them.
    pub fn wire_parts(&self) -> [&[u8]; 2] {
        [&self.header, self.source]
    }

    /// Run the bounded source-build envelope against already verified builder boot inputs.
    /// The guest runs in `worker`, a signed program that serves the worker argument.
    ///
    /// The caller owns builder image and toolchain trust, capacity admission,
    /// and staging of resolved inputs. This does not sign or launch the candidate.
    ///
    /// # Errors
    /// Refuses invalid output, host/backend failure, or unconfirmed teardown.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub fn exchange_hvf(
        &self,
        worker: &std::path::Path,
        boot: tm_vmm::backends::BuilderBoot<'_>,
    ) -> Result<CandidateImage, BuildEvidenceError> {
        use tm_contract::builder_job::MAX_ARTIFACT_BYTES;

        if PackageDigest::of(boot.base).as_bytes() != &self.request.toolchain {
            return Err(BuildEvidenceError::Request);
        }
        let message = self.wire_parts().concat();
        let digest = PackageDigest::of(&message);
        let response = tm_runtime::mailbox::run_builder(
            worker,
            boot,
            &message,
            digest.as_bytes(),
            RESULT_LEN + MAX_ARTIFACT_BYTES as usize,
        )
        .map_err(BuildEvidenceError::Backend)?;
        self.collect(response.as_slice())
    }

    /// Read one result on a bounded, job-owned response stream.
    ///
    /// The caller must enforce the transport deadline and supply EOF for the
    /// result (not for the VM lifecycle). A valid result is not proof of
    /// teardown, and is not sufficient to sign or start a workload.
    ///
    /// # Errors
    /// Refuses invalid framing, wrong correlation, truncated or surplus bytes,
    /// a digest mismatch, or an unsupported executable.
    pub fn collect(&self, mut response: impl Read) -> Result<CandidateImage, BuildEvidenceError> {
        let mut header = [0; RESULT_LEN];
        response
            .read_exact(&mut header)
            .map_err(BuildEvidenceError::Io)?;
        let result = ArtifactHeader::decode(&header, self.request.id)
            .map_err(|_| BuildEvidenceError::Result)?;
        let mut bytes = vec![0; result.artifact_len as usize];
        response
            .read_exact(&mut bytes)
            .map_err(BuildEvidenceError::Io)?;
        if response.read(&mut [0]).map_err(BuildEvidenceError::Io)? != 0 {
            return Err(BuildEvidenceError::Result);
        }
        CandidateImage::verify(
            bytes,
            &result.artifact,
            BuildProvenance {
                builder: self.request.builder,
                output: self.request.output,
                id: self.request.id,
                target: self.request.target,
                source: self.request.source,
                lock: self.request.lock,
                toolchain: self.request.toolchain,
            },
        )
    }
}

/// Host-owned correlation and immutable input identity for a managed candidate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BuildProvenance {
    /// The selected producer, never inferred from returned output.
    pub builder: BuilderKind,
    /// Expected candidate format, checked before the host acknowledges it.
    pub output: OutputKind,
    /// Job that returned this candidate.
    pub id: [u8; 16],
    /// Requested Linux guest target.
    pub target: BuildTarget,
    /// SHA-384 of the exact staged source.
    pub source: [u8; 48],
    /// SHA-384 of the exact resolved dependency lock.
    pub lock: [u8; 48],
    /// SHA-384 of the verified builder toolchain image.
    pub toolchain: [u8; 48],
}

/// Bounded, digest-checked entrypoint and its host-owned input pins.
#[derive(Debug)]
pub struct CandidateImage {
    bytes: Vec<u8>,
    digest: PackageDigest,
    provenance: BuildProvenance,
}

impl CandidateImage {
    /// Verify the first shared candidate format, a static Linux entrypoint.
    /// Callers must bound the input before buffering it and supply host-owned
    /// provenance; this is not a signature or a launch permit.
    ///
    /// # Errors
    /// Refuses oversized output, a digest mismatch, or a target or format mismatch.
    pub fn verify(
        bytes: Vec<u8>,
        claimed_digest: &[u8; 48],
        provenance: BuildProvenance,
    ) -> Result<Self, BuildEvidenceError> {
        if bytes.len() > tm_contract::builder_job::MAX_ARTIFACT_BYTES as usize {
            return Err(BuildEvidenceError::Result);
        }
        let digest = PackageDigest::of(&bytes);
        if digest.as_bytes() != claimed_digest {
            return Err(BuildEvidenceError::Digest);
        }
        match provenance.output {
            OutputKind::Entrypoint if !static_entrypoint(&bytes, provenance.target) => {
                return Err(BuildEvidenceError::Entrypoint);
            }
            OutputKind::Rootfs => {
                rootfs::validate_contribution(&bytes).map_err(BuildEvidenceError::Rootfs)?
            }
            OutputKind::Init => rootfs::validate_init(&bytes, provenance.target)
                .map_err(BuildEvidenceError::Rootfs)?,
            OutputKind::Entrypoint => (),
        }
        Ok(Self {
            bytes,
            digest,
            provenance,
        })
    }

    /// Exact decoded entrypoint bytes, not a signed application archive.
    pub fn entrypoint(&self) -> Option<&[u8]> {
        (self.provenance.output == OutputKind::Entrypoint).then_some(&self.bytes)
    }

    /// Bounded rootfs contribution, not an already trusted boot base.
    pub fn rootfs(&self) -> Option<&[u8]> {
        (self.provenance.output == OutputKind::Rootfs).then_some(&self.bytes)
    }

    /// A boot archive holding only `/init`, not yet a signed boot bundle.
    pub fn init(&self) -> Option<&[u8]> {
        (self.provenance.output == OutputKind::Init).then_some(&self.bytes)
    }

    /// Host-recomputed output digest.
    pub fn digest(&self) -> PackageDigest {
        self.digest
    }

    /// Verified input identity, not a guest attestation.
    pub fn provenance(&self) -> BuildProvenance {
        self.provenance
    }
}

fn static_entrypoint(bytes: &[u8], target: BuildTarget) -> bool {
    let Some(header) = bytes.first_chunk::<64>() else {
        return false;
    };
    let machine = match target {
        BuildTarget::Aarch64Linux => 183,
        BuildTarget::X86_64Linux => 62,
    };
    if header[..7] != *b"\x7fELF\x02\x01\x01"
        || !matches!(header[16..18], [2 | 3, 0])
        || header[18..20] != [machine, 0]
        || header[20..24] != [1, 0, 0, 0]
        || header[52..56] != [64, 0, 56, 0]
    {
        return false;
    }
    let word = |bytes: &[u8], at: usize| -> u64 {
        bytes
            .get(at..at + 8)
            .and_then(<[u8]>::first_chunk::<8>)
            .copied()
            .map_or(0, u64::from_le_bytes)
    };
    let entry = word(header, 24);
    let count = usize::from(u16::from_le_bytes([header[56], header[57]]));
    let Some(table) = usize::try_from(word(header, 32))
        .ok()
        .filter(|start| *start >= 64)
        .and_then(|start| {
            start
                .checked_add(count * 56)
                .and_then(|end| bytes.get(start..end))
        })
    else {
        return false;
    };
    let mut executable = false;
    for segment in table.as_chunks::<56>().0 {
        match segment[..4] {
            [3, 0, 0, 0] => return false, // PT_INTERP: the first format is static.
            [1, 0, 0, 0] => {
                let offset = word(segment, 8);
                let address = word(segment, 16);
                let size = word(segment, 32);
                if size > word(segment, 40)
                    || offset
                        .checked_add(size)
                        .is_none_or(|end| end > bytes.len() as u64)
                {
                    return false;
                }
                executable |= segment[4] & 1 != 0 && entry >= address && entry - address < size;
            }
            _ => (),
        }
    }
    executable
}
