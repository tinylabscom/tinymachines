//! Builder lanes for hosts that cannot run a builder guest, in tests only.
//!
//! Everything but the guest is real: these lanes stage the project, and check the
//! job and its answer, with the code the native lanes use.

use std::io;
use std::path::Path;

use tm_contract::builder_job::{ArtifactHeader, BuildTarget, PinnedSourceJob};
use tm_contract::workload::BuilderKind;
use tm_package::PackageDigest;

use crate::project::{BuildLane, VerifiedBuilder, stage_c_entrypoint};
use crate::{BuildEvidenceError, CandidateImage, PinnedBuildInputs, PreparedBuildJob};

/// Starts a payload that names its own answer: a claimed digest, then the artifact.
const ANSWER: &[u8] = b"stand-in answer\0";

pub(crate) const NIX: BuildLane = BuildLane {
    kind: BuilderKind::Nix,
    target: BuildTarget::Aarch64Linux,
    max_base_bytes: 1 << 20,
    stage: stage_c_entrypoint,
    produce: |builder, _: &Path, inputs| answer(BuilderKind::Nix, builder, inputs),
};

pub(crate) const BITBAKE: BuildLane = BuildLane {
    kind: BuilderKind::BitBake,
    produce: |builder, _: &Path, inputs| answer(BuilderKind::BitBake, builder, inputs),
    ..NIX
};

pub(crate) fn payload(artifact: &[u8], claimed: PackageDigest) -> Vec<u8> {
    [ANSWER, claimed.as_bytes(), artifact].concat()
}

fn answer(
    builder: BuilderKind,
    (_, payload, _): &VerifiedBuilder,
    inputs: &PinnedBuildInputs<'_>,
) -> Result<CandidateImage, BuildEvidenceError> {
    let request = PinnedSourceJob {
        builder,
        output: inputs.output,
        id: inputs.id,
        target: BuildTarget::Aarch64Linux,
        source_len: inputs.source.len() as u32,
        source: *inputs.source_digest.as_bytes(),
        lock: *inputs.lock_digest.as_bytes(),
        toolchain: *inputs.toolchain.as_bytes(),
    };
    let job = PreparedBuildJob::new(request, inputs.source, inputs.lock, inputs.toolchain)?;
    let Some((claimed, artifact)) = payload
        .strip_prefix(ANSWER)
        .and_then(|rest| rest.split_first_chunk())
    else {
        // No other refusal uses this variant, so a test can tell it apart.
        return Err(BuildEvidenceError::Scratch(io::Error::other(
            "the stand-in builder has no answer",
        )));
    };
    let header = ArtifactHeader {
        id: inputs.id,
        artifact_len: artifact.len() as u32,
        artifact: *claimed,
    }
    .encode()
    .map_err(|_| BuildEvidenceError::Result)?;
    job.collect([&header[..], artifact].concat().as_slice())
}
