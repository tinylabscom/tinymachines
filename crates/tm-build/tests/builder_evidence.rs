//! Builder custody refusal cases and an optional real Nix artifact witness.

use tm_build::{BuildEvidenceError, PreparedBuildJob, rootfs::RootfsError};
use tm_contract::builder_job::{ArtifactHeader, BuildTarget, PinnedSourceJob};
use tm_package::PackageDigest;

const SOURCE: &[u8] = b"staged source archive";
const LOCK: &[u8] = b"resolved dependency lock";

fn request() -> (PinnedSourceJob, PackageDigest) {
    let toolchain = PackageDigest::of(b"independently verified builder identity");
    (
        PinnedSourceJob {
            output: tm_contract::builder_job::OutputKind::Entrypoint,
            builder: tm_contract::workload::BuilderKind::Nix,
            id: [1; 16],
            target: BuildTarget::Aarch64Linux,
            source_len: SOURCE.len() as u32,
            source: *PackageDigest::of(SOURCE).as_bytes(),
            lock: *PackageDigest::of(LOCK).as_bytes(),
            toolchain: *toolchain.as_bytes(),
        },
        toolchain,
    )
}

fn response(id: [u8; 16], artifact: &[u8]) -> Vec<u8> {
    let header = ArtifactHeader {
        id,
        artifact_len: artifact.len() as u32,
        artifact: *PackageDigest::of(artifact).as_bytes(),
    };
    let mut wire = header.encode().unwrap().to_vec();
    wire.extend_from_slice(artifact);
    wire
}

fn static_elf() -> [u8; 121] {
    let mut bytes = [0; 121];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[16] = 2;
    bytes[18] = 183;
    bytes[20] = 1;
    bytes[24..32].copy_from_slice(&0x1000_u64.to_le_bytes());
    bytes[32] = 64;
    bytes[52..58].copy_from_slice(&[64, 0, 56, 0, 1, 0]);
    bytes[64] = 1;
    bytes[68] = 5;
    bytes[72] = 120;
    bytes[80..88].copy_from_slice(&0x1000_u64.to_le_bytes());
    bytes[96] = 1;
    bytes[104] = 1;
    bytes
}

#[test]
fn rejects_a_substituted_source_lock_or_toolchain() {
    let (job, toolchain) = request();
    let prepared = PreparedBuildJob::new(job, SOURCE, LOCK, toolchain).unwrap();
    assert_eq!(prepared.wire_parts()[1], SOURCE);
    for (source, lock, selected) in [
        (b"different".as_slice(), LOCK, toolchain),
        (SOURCE, b"different".as_slice(), toolchain),
        (SOURCE, LOCK, PackageDigest::of(b"different")),
    ] {
        assert!(matches!(
            PreparedBuildJob::new(job, source, lock, selected),
            Err(BuildEvidenceError::Request)
        ));
    }
}

#[test]
fn checks_exact_body_correlation_digest_and_target() {
    let (job, toolchain) = request();
    let prepared = PreparedBuildJob::new(job, SOURCE, LOCK, toolchain).unwrap();
    let elf = static_elf();
    let wire = response(job.id, &elf);
    let candidate = prepared.collect(wire.as_slice()).unwrap();
    assert_eq!(candidate.entrypoint(), Some(elf.as_slice()));
    assert_eq!(candidate.provenance().id, job.id);
    assert_eq!(candidate.provenance().builder, job.builder);
    assert_eq!(candidate.provenance().toolchain, job.toolchain);
    assert_eq!(candidate.digest(), PackageDigest::of(&elf));
    assert!(matches!(
        prepared.collect(&wire[..wire.len() - 1]),
        Err(BuildEvidenceError::Io(_))
    ));
    assert!(matches!(
        prepared.collect(response([2; 16], &elf).as_slice()),
        Err(BuildEvidenceError::Result)
    ));
    let mut extra = wire.clone();
    extra.push(0);
    assert!(matches!(
        prepared.collect(extra.as_slice()),
        Err(BuildEvidenceError::Result)
    ));
    let mut tampered = wire;
    *tampered.last_mut().unwrap() ^= 1;
    assert!(matches!(
        prepared.collect(tampered.as_slice()),
        Err(BuildEvidenceError::Digest)
    ));
    for (offset, bad_byte) in [(18, 62), (64, 3), (72, 121), (96, 2)] {
        let mut wrong = elf;
        wrong[offset] = bad_byte;
        assert!(matches!(
            prepared.collect(response(job.id, &wrong).as_slice()),
            Err(BuildEvidenceError::Entrypoint)
        ));
    }
}

#[test]
#[ignore = "requires an independently built arm64 Nix fixture path"]
fn collects_a_real_nix_entrypoint() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::var_os("TM_NIX_FIXTURE_APP").ok_or("missing TM_NIX_FIXTURE_APP")?;
    let elf = std::fs::read(path)?;
    let (job, toolchain) = request();
    let prepared = PreparedBuildJob::new(job, SOURCE, LOCK, toolchain)?;
    let candidate = prepared.collect(response(job.id, &elf).as_slice())?;
    assert_eq!(candidate.digest(), PackageDigest::of(&elf));
    Ok(())
}

/// The builder guest runs in a signed copy of the `tm-worker` example.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn signed_worker() -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    #[allow(dead_code)]
    mod support {
        use std::fs;
        use std::path::{Path, PathBuf};
        use std::process::Command;

        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../tm-runtime/tests/support/entitled_worker.rs"
        ));

        pub(super) fn sign() -> Result<PathBuf, Box<dyn std::error::Error>> {
            let directory = std::env::temp_dir().join(format!("tm-builder-{}", std::process::id()));
            fs::create_dir_all(&directory)?;
            sign_worker(&directory)
        }
    }
    support::sign()
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
#[ignore = "requires an entitled HVF test binary and independently pinned builder inputs"]
fn managed_nix_guest_builds_a_static_entrypoint() -> Result<(), Box<dyn std::error::Error>> {
    use std::{io::Write, path::PathBuf};
    use tm_build::{HvfNixProducer, PinnedBuildInputs, WorkloadImageProducer};

    let dir = PathBuf::from(
        std::env::var_os("TM_NIX_BUILDER_FIXTURE").ok_or("missing builder fixture directory")?,
    );
    let input = |name: &str, pin: &str, limit: usize| -> Result<_, Box<dyn std::error::Error>> {
        let bytes = tm_runtime::input::read_bounded(&dir.join(name), limit)?;
        let got = PackageDigest::of(&bytes);
        let expected: PackageDigest = std::env::var(pin)?.parse()?;
        if got != expected {
            return Err(format!("builder fixture pin mismatch: {name}").into());
        }
        Ok((bytes, expected))
    };
    let (kernel, _) = input("Image", "TM_NIX_KERNEL_PIN", 8 << 20)?;
    let (payload, _) = input("builder-probe.cpio", "TM_NIX_PAYLOAD_PIN", 24 << 20)?;
    let (base, toolchain) = input("builder-rootfs.ext4", "TM_NIX_BASE_PIN", 1 << 30)?;
    let (lock, lock_digest) = input("nix-inputs.lock", "TM_NIX_LOCK_PIN", 4 << 20)?;
    let source = include_bytes!("../../../tools/boot-bundle/mailbox-fixture-app.c");
    let worker = signed_worker()?;
    let producer = HvfNixProducer {
        worker: &worker,
        kernel: &kernel,
        payload: &payload,
        base: &base,
    };
    let target = BuildTarget::Aarch64Linux;
    let mut id = [0; 16];
    use aws_lc_rs::rand::SecureRandom;
    aws_lc_rs::rand::SystemRandom::new()
        .fill(&mut id)
        .map_err(|_| "cannot allocate builder job ID")?;
    let candidate = producer.produce(
        &PinnedBuildInputs {
            output: tm_contract::builder_job::OutputKind::Entrypoint,
            id,
            source,
            source_digest: PackageDigest::of(source),
            lock: &lock,
            lock_digest,
            toolchain,
        },
        target,
    )?;
    assert_eq!(candidate.provenance().id, id);
    let output =
        std::env::var_os("TM_NIX_BUILDER_OUTPUT").ok_or("missing candidate output path")?;
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(output)?
        .write_all(
            candidate
                .entrypoint()
                .ok_or("expected compiled entrypoint")?,
        )?;
    println!(
        "verified managed Nix candidate sha384:{} ({} bytes), builder teardown confirmed",
        candidate.digest(),
        candidate
            .entrypoint()
            .ok_or("expected compiled entrypoint")?
            .len()
    );
    Ok(())
}

#[test]
fn entrypoint_validation_requires_a_complete_executable_load_segment() {
    use tm_build::{BuildProvenance, CandidateImage};
    use tm_contract::{builder_job::MAX_ARTIFACT_BYTES, workload::BuilderKind};

    let (request, _) = request();
    let provenance = BuildProvenance {
        output: tm_contract::builder_job::OutputKind::Entrypoint,
        builder: BuilderKind::Nix,
        id: request.id,
        target: request.target,
        source: request.source,
        lock: request.lock,
        toolchain: request.toolchain,
    };
    let verify = |bytes: Vec<u8>, provenance| {
        let digest = PackageDigest::of(&bytes);
        CandidateImage::verify(bytes, digest.as_bytes(), provenance)
    };
    assert!(matches!(
        verify(vec![0; (MAX_ARTIFACT_BYTES + 1) as usize], provenance),
        Err(BuildEvidenceError::Result)
    ));
    let elf = static_elf();
    for size in [0, 63, 64, 119, 120] {
        assert!(matches!(
            verify(elf[..size].to_vec(), provenance),
            Err(BuildEvidenceError::Entrypoint)
        ));
    }
    for (offset, byte) in [
        (0, 0),
        (4, 1),
        (5, 2),
        (16, 1),
        (20, 0),
        (52, 0),
        (54, 0),
        (32, 63),
        (56, 0),
        (64, 0),
        (68, 4),
        (24, 1),
    ] {
        let mut wrong = elf;
        wrong[offset] = byte;
        assert!(
            matches!(
                verify(wrong.to_vec(), provenance),
                Err(BuildEvidenceError::Entrypoint)
            ),
            "accepted corruption at {offset}"
        );
    }
    let x86 = BuildProvenance {
        target: BuildTarget::X86_64Linux,
        ..provenance
    };
    assert!(matches!(
        verify(elf.to_vec(), x86),
        Err(BuildEvidenceError::Entrypoint)
    ));
    let mut x86_elf = elf;
    x86_elf[18] = 62;
    assert!(verify(x86_elf.to_vec(), x86).is_ok());
}

#[test]
fn builder_diagnostics_keep_stable_reasons_without_echoing_private_input() {
    use std::{error::Error, io};

    for (error, expected, has_source) in [
        (
            BuildEvidenceError::NotManaged,
            "source is an import, not a managed build",
            false,
        ),
        (
            BuildEvidenceError::Unavailable,
            "selected builder is unavailable for this guest target",
            false,
        ),
        (
            BuildEvidenceError::Request,
            "builder request does not match pinned inputs",
            false,
        ),
        (
            BuildEvidenceError::Result,
            "invalid or uncorrelated builder result",
            false,
        ),
        (
            BuildEvidenceError::Digest,
            "builder artifact digest mismatch",
            false,
        ),
        (
            BuildEvidenceError::Entrypoint,
            "builder output is not a supported static Linux entrypoint",
            false,
        ),
        (
            BuildEvidenceError::Manifest,
            "invalid builder manifest or owner configuration",
            false,
        ),
        (
            BuildEvidenceError::Clock,
            "trusted build clock unavailable",
            false,
        ),
        (
            BuildEvidenceError::SignerOverlap,
            "builder, workload base, pulled image and application must have distinct signers",
            false,
        ),
        (
            BuildEvidenceError::Io(io::Error::other("private fixture input")),
            "could not read a needed file or a complete builder result: other error",
            true,
        ),
        (
            BuildEvidenceError::Input("sources/guest-init.c".into(), io::ErrorKind::NotFound),
            "cannot read sources/guest-init.c: entity not found",
            false,
        ),
        (
            BuildEvidenceError::Input("a\x1b\nb".into(), io::ErrorKind::NotFound),
            "cannot read a\\u{1b}\\nb: entity not found",
            false,
        ),
        (
            BuildEvidenceError::ArtifactTrust(tm_package::Error::Signature),
            "invalid package signature",
            true,
        ),
        (
            BuildEvidenceError::Project,
            "expected a managed project with app.c, entrypoint /bin/app, and no added build inputs or policy effects",
            false,
        ),
        (
            BuildEvidenceError::Template,
            "expected a bounded template with safe flat file names and literal content",
            false,
        ),
        (
            BuildEvidenceError::PackMemoryRequirement,
            "resolved memory does not meet a signed pack minimum",
            false,
        ),
        (
            BuildEvidenceError::BaseUnavailable,
            "selected workload base is unavailable; no fallback",
            false,
        ),
        (
            BuildEvidenceError::PackUnavailable,
            "selected pack is unavailable; no fallback",
            false,
        ),
        (
            BuildEvidenceError::Scratch(io::Error::other("private fixture input")),
            "could not prepare private disposable builder scratch",
            true,
        ),
        (
            BuildEvidenceError::Rootfs(RootfsError::Pin),
            "rootfs or base digest does not match its pin",
            true,
        ),
        (
            BuildEvidenceError::Rootfs(RootfsError::Limit),
            "rootfs exceeds its byte or member limit",
            true,
        ),
        (
            BuildEvidenceError::Rootfs(RootfsError::Format),
            "invalid or unsupported newc archive",
            true,
        ),
        (
            BuildEvidenceError::Rootfs(RootfsError::BaseLayout),
            "expected a development base containing only its verified boot init",
            true,
        ),
        (
            BuildEvidenceError::Rootfs(RootfsError::SoftwareLayout),
            "software disk requires exactly one compatible signed mount-only parent",
            true,
        ),
        (
            BuildEvidenceError::Rootfs(RootfsError::Entry),
            "rootfs must contain only safe regular files and directories under opt/tinymachine",
            true,
        ),
        (
            BuildEvidenceError::Rootfs(RootfsError::Collision),
            "rootfs contributions collide",
            true,
        ),
    ] {
        let message = error.to_string();
        assert_eq!(message, expected);
        assert!(!message.contains("private fixture input"));
        assert_eq!(error.source().is_some(), has_source);
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
#[ignore = "requires an entitled executable and independently pinned arm64 BitBake inputs"]
fn managed_bitbake_guest_builds_a_static_entrypoint() -> Result<(), Box<dyn std::error::Error>> {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    use std::{io::Write, path::PathBuf};
    use tm_build::{HvfBitBakeProducer, PinnedBuildInputs, WorkloadImageProducer};
    use tm_vmm::backends::BuilderScratch;

    let dir = PathBuf::from(
        std::env::var_os("TM_BITBAKE_BUILDER_FIXTURE")
            .ok_or("missing BitBake fixture directory")?,
    );
    let input = |name: &str, pin: &str, limit: usize| -> Result<_, Box<dyn std::error::Error>> {
        let bytes = tm_runtime::input::read_bounded(&dir.join(name), limit)?;
        let expected: PackageDigest = std::env::var(pin)?.parse()?;
        if PackageDigest::of(&bytes) != expected {
            return Err(format!("BitBake fixture pin mismatch: {name}").into());
        }
        Ok((bytes, expected))
    };
    let (kernel, _) = input("Image", "TM_BITBAKE_KERNEL_PIN", 8 << 20)?;
    let (payload, _) = input("builder-probe.cpio", "TM_BITBAKE_PAYLOAD_PIN", 24 << 20)?;
    let (base, toolchain) = input("builder-rootfs.ext4", "TM_BITBAKE_BASE_PIN", 2 << 30)?;
    let (lock, lock_digest) = input("bitbake-inputs.lock", "TM_BITBAKE_LOCK_PIN", 4 << 20)?;
    // The fixture compiles one file. A full Yocto image needs a separately
    // admitted storage budget, not this small smoke-fixture capacity.
    let scratch = BuilderScratch::create(&dir.join("job-scratch"), 128 << 20)?;
    let worker = signed_worker()?;
    let producer = HvfBitBakeProducer {
        worker: &worker,
        kernel: &kernel,
        payload: &payload,
        base: &base,
        scratch: &scratch,
    };
    let source = include_bytes!("../../../tools/boot-bundle/mailbox-fixture-app.c");
    let mut id = [0; 16];
    SystemRandom::new()
        .fill(&mut id)
        .map_err(|_| "cannot allocate builder job ID")?;
    let candidate = producer.produce(
        &PinnedBuildInputs {
            output: tm_contract::builder_job::OutputKind::Entrypoint,
            id,
            source,
            source_digest: PackageDigest::of(source),
            lock: &lock,
            lock_digest,
            toolchain,
        },
        BuildTarget::Aarch64Linux,
    )?;
    assert_eq!(candidate.provenance().id, id);
    assert_eq!(
        candidate.provenance().builder,
        tm_contract::workload::BuilderKind::BitBake
    );
    assert!(!dir.join("job-scratch").exists());
    let output =
        std::env::var_os("TM_BITBAKE_BUILDER_OUTPUT").ok_or("missing candidate output path")?;
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(output)?
        .write_all(
            candidate
                .entrypoint()
                .ok_or("expected compiled entrypoint")?,
        )?;
    println!(
        "verified managed BitBake fixture sha384:{} ({} bytes), builder teardown confirmed",
        candidate.digest(),
        candidate
            .entrypoint()
            .ok_or("expected compiled entrypoint")?
            .len()
    );
    Ok(())
}

#[test]
fn wrapped_causes_keep_their_own_message_and_chain() {
    use std::error::Error;

    let cause = tm_package::Error::Signature;
    let rootfs = RootfsError::Package(cause);
    assert_eq!(rootfs.to_string(), cause.to_string());
    assert!(rootfs.source().is_some());
    assert!(RootfsError::Pin.source().is_none());
    let wrapped = BuildEvidenceError::Rootfs(rootfs);
    assert_eq!(wrapped.to_string(), cause.to_string());
    let config = tm_runtime::config::load(std::path::Path::new("/nonexistent-project"))
        .map(drop)
        .expect_err("missing project");
    let text = config.to_string();
    let wrapped = BuildEvidenceError::Config(config);
    assert_eq!(wrapped.to_string(), text);
    assert_eq!(wrapped.source().expect("cause").to_string(), text);
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        let backend = BuildEvidenceError::Backend(tm_vmm::ProbeError::new("guest reset"));
        assert_eq!(backend.source().expect("cause").to_string(), "guest reset");
    }
}

#[test]
fn a_response_that_fails_after_the_artifact_is_not_accepted() {
    use std::io::{self, Read};

    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("transport lost"))
        }
    }
    let (job, toolchain) = request();
    let prepared = PreparedBuildJob::new(job, SOURCE, LOCK, toolchain).expect("job");
    let wire = response(job.id, &static_elf());
    for refused in [
        prepared.collect([].as_slice()),
        prepared.collect(wire.as_slice().chain(Broken)),
    ] {
        assert!(matches!(refused, Err(BuildEvidenceError::Io(_))));
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn producers_refuse_unsupported_or_unpinned_jobs_before_any_vm() {
    use tm_build::{HvfBitBakeProducer, HvfNixProducer, PinnedBuildInputs, WorkloadImageProducer};
    use tm_contract::builder_job::OutputKind;
    use tm_vmm::backends::{BuilderBoot, BuilderScratch};

    let (job, toolchain) = request();
    let worker = std::path::Path::new("/usr/bin/true");
    let nix = HvfNixProducer {
        worker,
        kernel: b"kernel",
        payload: b"payload",
        base: b"base",
    };
    let inputs = PinnedBuildInputs {
        output: OutputKind::Entrypoint,
        id: job.id,
        source: SOURCE,
        source_digest: PackageDigest::of(SOURCE),
        lock: LOCK,
        lock_digest: PackageDigest::of(LOCK),
        toolchain,
    };
    let arm = BuildTarget::Aarch64Linux;
    assert!(matches!(
        nix.produce(&inputs, BuildTarget::X86_64Linux),
        Err(BuildEvidenceError::Unavailable)
    ));
    for bad in [
        PinnedBuildInputs {
            id: [0; 16],
            ..inputs
        },
        PinnedBuildInputs {
            source_digest: toolchain,
            ..inputs
        },
    ] {
        assert!(matches!(
            nix.produce(&bad, arm),
            Err(BuildEvidenceError::Request)
        ));
    }
    let scratch_path = std::env::temp_dir().join(format!("tm-evidence-{}", std::process::id()));
    let scratch = BuilderScratch::create(&scratch_path, 512).expect("scratch");
    let bitbake = HvfBitBakeProducer {
        worker,
        kernel: b"kernel",
        payload: b"payload",
        base: b"base",
        scratch: &scratch,
    };
    assert!(matches!(
        bitbake.produce(
            &PinnedBuildInputs {
                output: OutputKind::Rootfs,
                ..inputs
            },
            arm
        ),
        Err(BuildEvidenceError::Unavailable)
    ));
    // The boot disk must be the toolchain the request names.
    let prepared = PreparedBuildJob::new(job, SOURCE, LOCK, toolchain).expect("job");
    assert!(matches!(
        prepared.exchange_hvf(
            worker,
            BuilderBoot {
                kernel: b"kernel",
                payload: b"payload",
                base: b"another toolchain",
                scratch: None,
            }
        ),
        Err(BuildEvidenceError::Request)
    ));
}
