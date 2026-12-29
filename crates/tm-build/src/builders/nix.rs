//! Offline Nix source staging and HVF producer.

use std::path::Path;

use tm_contract::{builder_job::BuildTarget, workload::BuilderKind};

use crate::project::{BuildLane, VerifiedBuilder, stage_c_entrypoint};
use crate::{
    BuildEvidenceError, CandidateImage, PinnedBuildInputs, WorkloadImageProducer, produce_hvf,
};

const KIND: BuilderKind = BuilderKind::Nix;
const TARGET: BuildTarget = BuildTarget::Aarch64Linux;

pub(crate) const LANE: BuildLane = BuildLane {
    kind: KIND,
    target: TARGET,
    max_base_bytes: 1 << 30,
    stage: stage_c_entrypoint,
    produce,
};

fn produce(
    builder: &VerifiedBuilder,
    worker: &Path,
    inputs: &PinnedBuildInputs<'_>,
) -> Result<CandidateImage, BuildEvidenceError> {
    let (kernel, payload, base) = builder;
    HvfNixProducer {
        worker,
        kernel,
        payload,
        base,
    }
    .produce(inputs, TARGET)
}

/// The Nix producer for an independently verified local HVF builder image.
pub struct HvfNixProducer<'a> {
    /// The signed program the guest runs in.
    pub worker: &'a Path,
    /// Exact verified kernel bytes.
    pub kernel: &'a [u8],
    /// Exact verified ABI 2 build payload bytes.
    pub payload: &'a [u8],
    /// Exact verified Nix builder base bytes.
    pub base: &'a [u8],
}

impl WorkloadImageProducer for HvfNixProducer<'_> {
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
        produce_hvf(
            self.worker,
            self,
            tm_vmm::backends::BuilderBoot {
                kernel: self.kernel,
                payload: self.payload,
                base: self.base,
                scratch: None,
            },
            inputs,
            target,
        )
    }
}
