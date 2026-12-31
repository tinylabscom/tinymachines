//! Pinned job and bounded-result wire contracts.

use tm_contract::builder_job::{
    ArtifactHeader, BuildTarget, JobFrameError, MAX_ARTIFACT_BYTES, MAX_SOURCE_BYTES,
    PinnedSourceJob,
};

use tm_contract::workload::BuilderKind;

#[test]
fn request_binds_every_pin_and_refuses_unsupported_selections() {
    for target in [BuildTarget::Aarch64Linux, BuildTarget::X86_64Linux] {
        let job = PinnedSourceJob {
            output: tm_contract::builder_job::OutputKind::Entrypoint,
            builder: BuilderKind::Nix,
            id: [0x0a; 16],
            target,
            source_len: MAX_SOURCE_BYTES,
            source: [0x11; 48],
            lock: [0x22; 48],
            toolchain: [0x33; 48],
        };
        let bytes = job.encode().unwrap();
        assert_eq!(
            &bytes[..10],
            &[
                b'T',
                b'M',
                b'B',
                b'J',
                b'O',
                b'B',
                b'0',
                b'1',
                1,
                target as u8
            ]
        );
        assert_eq!(PinnedSourceJob::decode(&bytes), Ok(job));
        for index in [0, 8, 9] {
            let mut wrong = bytes;
            wrong[index] = u8::MAX;
            assert_eq!(PinnedSourceJob::decode(&wrong), Err(JobFrameError::Invalid));
        }
        for size in [0, MAX_SOURCE_BYTES + 1, u32::MAX] {
            let mut wrong = bytes;
            wrong[26..30].copy_from_slice(&size.to_be_bytes());
            assert_eq!(
                PinnedSourceJob::decode(&wrong),
                Err(JobFrameError::InvalidLength)
            );
        }
    }
}

#[test]
fn backend_identity_is_preserved_without_substitution() {
    for (builder, code) in [
        (BuilderKind::Nix, 1),
        (BuilderKind::BitBake, 2),
        (BuilderKind::Buildroot, 3),
    ] {
        let request = PinnedSourceJob {
            output: tm_contract::builder_job::OutputKind::Entrypoint,
            builder,
            id: [1; 16],
            target: BuildTarget::Aarch64Linux,
            source_len: 1,
            source: [2; 48],
            lock: [3; 48],
            toolchain: [4; 48],
        };
        let wire = request.encode().unwrap();
        assert_eq!(wire[8], code);
        assert_eq!(PinnedSourceJob::decode(&wire), Ok(request));
        let rootfs = PinnedSourceJob {
            output: tm_contract::builder_job::OutputKind::Rootfs,
            ..request
        };
        let rootfs_wire = rootfs.encode().unwrap();
        assert_eq!(rootfs_wire[8], code | 0x80);
        assert_eq!(PinnedSourceJob::decode(&rootfs_wire), Ok(rootfs));
        let init = PinnedSourceJob {
            output: tm_contract::builder_job::OutputKind::Init,
            ..request
        };
        let mut init_wire = init.encode().unwrap();
        assert_eq!(init_wire[8], code | 0x40);
        assert_eq!(PinnedSourceJob::decode(&init_wire), Ok(init));
        // A job asks for one output.
        init_wire[8] |= 0x80;
        assert_eq!(
            PinnedSourceJob::decode(&init_wire),
            Err(JobFrameError::Invalid)
        );
    }
}

#[test]
fn result_must_match_the_job_and_bound_the_artifact_before_reading() {
    let result = ArtifactHeader {
        id: [1; 16],
        artifact_len: MAX_ARTIFACT_BYTES,
        artifact: [0x44; 48],
    };
    let bytes = result.encode().unwrap();
    assert_eq!(&bytes[..8], b"TMBRES01");
    assert_eq!(ArtifactHeader::decode(&bytes, result.id), Ok(result));
    assert_eq!(
        ArtifactHeader::decode(&bytes, [2; 16]),
        Err(JobFrameError::Invalid)
    );
    let mut oversized = bytes;
    oversized[24..28].copy_from_slice(&(MAX_ARTIFACT_BYTES + 1).to_be_bytes());
    assert_eq!(
        ArtifactHeader::decode(&oversized, result.id),
        Err(JobFrameError::InvalidLength)
    );
    assert_eq!(
        ArtifactHeader {
            id: [0; 16],
            ..result
        }
        .encode(),
        Err(JobFrameError::Invalid)
    );
}

#[test]
fn builder_error_codes_explain_invalid_and_out_of_budget_wire() {
    use std::error::Error;

    let invalid = JobFrameError::Invalid;
    assert_eq!(
        invalid.to_string(),
        "invalid or uncorrelated builder header"
    );
    assert!(invalid.source().is_none());
    let length = JobFrameError::InvalidLength;
    assert_eq!(
        length.to_string(),
        "builder body exceeds its bounds or is empty"
    );
    assert!(length.source().is_none());
}

#[test]
fn an_unbound_or_unbounded_request_cannot_be_encoded() {
    let job = PinnedSourceJob {
        output: tm_contract::builder_job::OutputKind::Entrypoint,
        builder: BuilderKind::Nix,
        id: [1; 16],
        target: BuildTarget::Aarch64Linux,
        source_len: 1,
        source: [2; 48],
        lock: [3; 48],
        toolchain: [4; 48],
    };
    assert_eq!(
        PinnedSourceJob { id: [0; 16], ..job }.encode(),
        Err(JobFrameError::Invalid)
    );
    for source_len in [0, MAX_SOURCE_BYTES + 1] {
        assert_eq!(
            PinnedSourceJob { source_len, ..job }.encode(),
            Err(JobFrameError::InvalidLength)
        );
    }
}

#[test]
fn source_and_artifact_budgets_are_four_mebibytes() {
    assert_eq!(MAX_SOURCE_BYTES, 4_194_304);
    assert_eq!(MAX_ARTIFACT_BYTES, 4_194_304);
}
