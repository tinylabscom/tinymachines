//! Managed BitBake fixture producer, separate from the Nix lane.

use std::{fs, os::unix::fs::DirBuilderExt, path::Path};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use tm_contract::{builder_job::BuildTarget, workload::BuilderKind};
use tm_vmm::backends::{BuilderBoot, BuilderScratch};

use crate::{
    BuildEvidenceError, CandidateImage, PinnedBuildInputs, WorkloadImageProducer, produce_hvf,
};

use crate::project::{BuildLane, VerifiedBuilder, stage_c_entrypoint};

const KIND: BuilderKind = BuilderKind::BitBake;
const TARGET: BuildTarget = BuildTarget::Aarch64Linux;
const FIXTURE_SCRATCH_CAPACITY: u64 = 128 << 20;

pub(crate) const LANE: BuildLane = BuildLane {
    kind: KIND,
    target: TARGET,
    max_base_bytes: 2 << 30,
    stage: stage_c_entrypoint,
    produce,
};

fn produce(
    builder: &VerifiedBuilder,
    worker: &Path,
    inputs: &PinnedBuildInputs<'_>,
) -> Result<CandidateImage, BuildEvidenceError> {
    let mut nonce = [0; 16];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| BuildEvidenceError::Request)?;
    let dir = Path::new("/tmp").join(format!(
        "tinymachines-bitbake-{:032x}",
        u128::from_be_bytes(nonce)
    ));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(BuildEvidenceError::Scratch)?;
    let scratch = BuilderScratch::create(&dir.join("work"), FIXTURE_SCRATCH_CAPACITY);
    let cleanup = fs::remove_dir(dir);
    let scratch = scratch.map_err(BuildEvidenceError::Scratch)?;
    cleanup.map_err(BuildEvidenceError::Scratch)?;
    let (kernel, payload, base) = builder;
    HvfBitBakeProducer {
        worker,
        kernel,
        payload,
        base,
        scratch: &scratch,
    }
    .produce(inputs, TARGET)
}

/// Independently verified boot inputs for one offline BitBake fixture job.
///
/// Its signed base supplies a pinned BitBake engine and fixture recipe. The
/// host must provision its separate capacity-bounded disposable scratch disk.
pub struct HvfBitBakeProducer<'a> {
    /// The signed program the guest runs in.
    pub worker: &'a Path,
    /// Exact verified kernel bytes.
    pub kernel: &'a [u8],
    /// Exact verified ABI 2 BitBake payload bytes.
    pub payload: &'a [u8],
    /// Exact verified BitBake base bytes.
    pub base: &'a [u8],
    /// Separate scratch disk for this job only.
    pub scratch: &'a BuilderScratch,
}

impl WorkloadImageProducer for HvfBitBakeProducer<'_> {
    fn kind(&self) -> BuilderKind {
        KIND
    }

    fn supports(&self, target: BuildTarget) -> bool {
        target == TARGET
    }

    fn produce(
        &self,
        inputs: &PinnedBuildInputs<'_>,
        target: BuildTarget,
    ) -> Result<CandidateImage, BuildEvidenceError> {
        if inputs.output != tm_contract::builder_job::OutputKind::Entrypoint {
            return Err(BuildEvidenceError::Unavailable);
        }
        produce_hvf(
            self.worker,
            self,
            BuilderBoot {
                kernel: self.kernel,
                payload: self.payload,
                base: self.base,
                scratch: Some(self.scratch),
            },
            inputs,
            target,
        )
    }
}
