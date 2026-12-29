//! Hostile definitions, base bundles, frames and guest observations are refused.

use std::fs;
use std::io;
use std::num::NonZeroU64;
use std::path::PathBuf;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ML_DSA_87_SIGNING, PqdsaKeyPair};
use tm_contract::mailbox::{Body, Correlation, Envelope, Epoch, Message, MessageId, WorkloadId};
use tm_contract::mailbox_carrier;
use tm_package::{Error, GuestArch, GuestTarget, PackageDigest, TrustEvidence};
use tm_runtime::boot;
use tm_runtime::config::load;
use tm_runtime::launch::{ColdFailure, ColdRunError, VerifyLaunchError};
use tm_runtime::machine::{MachineMembers, read_application};
use tm_runtime::mailbox::{
    GuestOutput, InspectionError, Observation, OutputInspector, ProtocolError, SubmissionKind,
};
use tm_runtime::policy::{Ceiling, Origin, OwnerGrants, ResourceDefaults, resolve};

type Check = Result<(), Box<dyn std::error::Error>>;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> io::Result<Self> {
        let mut nonce = [0; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| io::Error::other("test entropy unavailable"))?;
        let path =
            std::env::temp_dir().join(format!("tm-refusal-{:032x}", u128::from_ne_bytes(nonce)));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const VALID: &str = "entrypoint = '/bin/app'\n[source]\nproject = '.'\n";

#[test]
fn definitions_that_escape_conflict_or_exceed_bounds_are_refused() -> Check {
    let outer = Scratch::new()?;
    let root = outer.0.join("project");
    fs::create_dir(&root)?;
    fs::write(outer.0.join("outside.toml"), "")?;
    let manifest = root.join("tinymachine.toml");
    let refused = |text: &[u8], reason: &str| -> Check {
        fs::write(&manifest, text)?;
        let error = load(&root).err().ok_or("definition was accepted")?;
        assert!(error.to_string().contains(reason), "{reason}: {error}");
        Ok(())
    };
    let with = |line: &str| format!("{line}\n{VALID}").into_bytes();
    refused(
        &with("include = ['../outside.toml']"),
        "escapes the project",
    )?;
    refused(&with("include = ['/etc/hosts']"), "nonempty relative path")?;
    refused(&with("include = ['']"), "nonempty relative path")?;
    refused(&with("include = ['absent.toml']"), "absent.toml")?;
    fs::write(root.join("one.toml"), "")?;
    refused(
        &with("include = ['one.toml', 'one.toml']"),
        "duplicate include",
    )?;
    let many: Vec<_> = (0..16).map(|n| format!("'{n}.toml'")).collect();
    for n in 0..16 {
        fs::write(root.join(format!("{n}.toml")), "")?;
    }
    refused(
        &with(&format!("include = [{}]", many.join(","))),
        "too many definition files",
    )?;
    refused(&with("base = 'a b'"), "base must name")?;
    refused(&with("packs = ['ok', '']"), "packs must contain")?;
    refused(&with("packages = [{}]"), "exactly one package")?;
    refused(&with("packages = [{ a = '*' }]"), "exact version")?;
    refused(&with("packages = ['a b']"), "nonempty package names")?;
    refused(
        &with("packages = [{ a = '1' }, { a = '2' }]"),
        "conflicting pins",
    )?;
    refused(&with("build_files = ['.']"), "must name files")?;
    refused(&with("build_files = ['../x']"), "project-relative")?;
    refused(
        &with("permissions = { egress = ['not an endpoint'] }"),
        "permissions.egress",
    )?;
    refused(b"[source]\nproject = '.'\n", "missing entrypoint")?;
    refused(b"entrypoint = '/bin/app'\n", "missing source")?;
    refused(b"entrypoint = 'bin/app'\n", "absolute guest executable")?;
    refused(
        b"[source]\nproject = '.'\nbuilder = 'make'\n",
        "source.builder",
    )?;
    refused(b"[source]\nproject = '.'\nnix = 'a'\n", "exactly one of")?;
    refused(b"[source]\nnix = '/abs'\n", "source.nix")?;
    refused(b"[source]\nproject = '/abs'\n", "source.project")?;
    refused(b"[source]\nyocto_rootfs = 'a:b'\n", "source.yocto_rootfs")?;
    refused(b"entrypoint = '\xff'\n", "utf-8")?;
    refused(&vec![b'#'; 64 * 1024 + 1], "at most 64 KiB")?;
    fs::remove_file(&manifest)?;
    fs::create_dir(&manifest)?;
    assert!(load(&root).is_err(), "a directory is not a definition");
    assert!(load(&outer.0.join("absent")).is_err());
    // A bare file name resolves against the working directory.
    let error = load(std::path::Path::new("Cargo.toml"))
        .err()
        .ok_or("a package manifest was accepted")?;
    assert!(error.to_string().contains("unknown field"), "{error}");
    Ok(())
}

#[test]
fn a_ceiling_network_block_names_its_authority_and_ungranted_egress_names_the_file() -> Check {
    let scratch = Scratch::new()?;
    let manifest = scratch.0.join("tinymachine.toml");
    fs::write(
        &manifest,
        format!("permissions = {{ egress = ['example.com:443'] }}\n{VALID}"),
    )?;
    let workload = load(&manifest)?;
    let refusal = resolve(
        &workload,
        &OwnerGrants::default(),
        &[],
        &ResourceDefaults::default(),
    )
    .err()
    .ok_or("ungranted egress was resolved")?;
    let message = refusal.to_string();
    assert!(message.contains("tinymachine.toml"), "{message}");
    assert!(
        message.contains("example.com") && message.ends_with("without an owner grant"),
        "{message}"
    );
    let ceiling = Ceiling {
        authority: "organization".into(),
        block_network: true,
        ..Ceiling::default()
    };
    let policy = resolve(
        &workload,
        &OwnerGrants::default(),
        &[ceiling],
        &ResourceDefaults::default(),
    )?;
    let authority = Origin::Authority("organization".into());
    assert_eq!(policy.network_block(), Some(&authority));
    assert!(
        policy
            .egress_decisions()
            .values()
            .all(|decision| !decision.value && decision.origin == authority)
    );
    assert!(policy.cpus().effective().is_none());
    Ok(())
}

#[test]
fn boot_bundles_refuse_bad_framing_before_trusting_anything_in_them() -> Check {
    let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
        .and_then(|pair| pair.to_pkcs8v1())
        .map_err(|_| "key")?;
    let provenance = PackageDigest::of(b"provenance");
    let sealed = boot::seal_fixture(b"kernel", b"init", provenance, key.as_ref())?;
    // Framing is refused whatever the trust says, so any parsed snapshot serves.
    let evidence = TrustEvidence::parse(
        format!(
            "version = 1\nsuite = 'tm-dev-mldsa87-sha384-v1'\ngeneration = 1\n\
             valid_from = 0\nvalid_until = 1\npublisher = 'boot-fixture'\n\
             public_key = '{}'\nrevoked_keys = []\nrevoked_manifests = []\n",
            "0".repeat(2 * tm_keys::PUBLIC_KEY_LEN)
        )
        .as_bytes(),
    )?;
    let verify = |archive: Vec<u8>| {
        boot::verify(
            &archive,
            &evidence,
            "boot-fixture",
            &GuestTarget::fixture(GuestArch::Aarch64),
            0,
            1,
        )
        .err()
    };
    let mut wrong_magic = sealed.clone();
    wrong_magic[0] ^= 1;
    assert_eq!(verify(wrong_magic), Some(Error::Format));
    // Version 1 bundles had another identity, so they are refused by name.
    let mut older = sealed.clone();
    older[7] = 1;
    assert_eq!(boot::digest(&older), Err(Error::Version));
    assert_eq!(verify(older), Some(Error::Version));
    let manifest_len = u32::from_be_bytes(sealed[8..12].try_into()?) as usize;
    for cut in [
        11,
        12 + manifest_len - 1,
        12 + manifest_len + tm_keys::SIGNATURE_LEN - 1,
    ] {
        assert_eq!(verify(sealed[..cut].to_vec()), Some(Error::Format), "{cut}");
    }
    let mut huge = sealed.clone();
    huge[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(verify(huge), Some(Error::Limit));
    let mut future = sealed.clone();
    let version = sealed
        .windows(11)
        .position(|window| window == b"version = 1")
        .ok_or("version")?;
    future[version + 10] = b'2';
    assert_eq!(verify(future), Some(Error::Format));
    let mut garbled = sealed;
    garbled[12] = 0xff;
    assert_eq!(verify(garbled), Some(Error::Manifest));
    assert_eq!(
        boot::seal_fixture(b"", b"init", provenance, key.as_ref()).err(),
        Some(Error::Manifest)
    );
    Ok(())
}

#[test]
fn machine_frames_refuse_truncation_and_out_of_bound_members() -> Check {
    let scratch = Scratch::new()?;
    let path = scratch.0.join("machine");
    let kind = |bytes: &[u8]| -> io::Result<io::ErrorKind> {
        fs::write(&path, bytes)?;
        Ok(read_application(&path)
            .map(drop)
            .map_or_else(|error| error.kind(), |()| io::ErrorKind::Other))
    };
    let framed = |magic: &[u8], lengths: &[u32]| {
        let mut bytes = magic.to_vec();
        for length in lengths {
            bytes.extend(length.to_be_bytes());
        }
        bytes
    };
    assert_eq!(kind(b"short")?, io::ErrorKind::UnexpectedEof);
    assert_eq!(
        kind(&framed(b"TMACH01\0", &[]))?,
        io::ErrorKind::UnexpectedEof
    );
    for bytes in [
        framed(b"TMACH01\0", &[u32::MAX]),
        // The application claims more than the file holds.
        framed(b"TMACH01\0", &[9]),
        framed(b"TMACH03\0", &[9, 9]),
        framed(b"TMACH01\0", &[0]),
    ] {
        assert_eq!(kind(&bytes)?, io::ErrorKind::InvalidData, "{bytes:?}");
    }
    assert_eq!(
        kind(&framed(b"TMACH03\0", &[1]))?,
        io::ErrorKind::UnexpectedEof
    );
    // A bare archive larger than any package is refused before it is read.
    fs::File::create(&path)?.set_len(tm_package::MAX_ARCHIVE_BYTES as u64 + 1)?;
    assert_eq!(
        read_application(&path).map_err(|error| error.kind()),
        Err(io::ErrorKind::InvalidData)
    );
    let empty = MachineMembers {
        application: b"",
        boot_base: b"base",
    };
    assert_eq!(empty.encode().err(), Some(Error::Format));
    assert_eq!(
        empty.write_to(io::sink()).map_err(|error| error.kind()),
        Err(io::ErrorKind::InvalidData)
    );
    let oversized = vec![0; tm_package::MAX_ARCHIVE_BYTES + 1];
    let oversized = MachineMembers {
        application: &oversized,
        boot_base: b"base",
    };
    assert_eq!(oversized.encode().err(), Some(Error::Limit));
    Ok(())
}

#[test]
fn a_failed_guest_stream_stays_failed_and_held_output_is_released_at_its_end() -> Check {
    const CORRELATION: Correlation = Correlation {
        workload: WorkloadId([1; 16]),
        epoch: Epoch(NonZeroU64::MIN),
        message: MessageId([2; 16]),
    };
    let frame = |message| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let wire = Envelope {
            correlation: CORRELATION,
            message,
        }
        .encode()?;
        Ok(mailbox_carrier::encode(&wire)?)
    };
    let policy = OutputInspector::new(&["secret"])?;
    let mut receiver = GuestOutput::new(CORRELATION, SubmissionKind::Call, &policy);
    let exited = frame(Message::Acknowledged)?;
    assert_eq!(
        receiver.receive(&mut exited.as_slice()).err(),
        Some(ProtocolError::Transition)
    );
    // Even a valid frame is refused after a violation.
    let delivered = frame(Message::Delivered)?;
    assert_eq!(
        receiver.receive(&mut delivered.as_slice()).err(),
        Some(ProtocolError::Transition)
    );
    // A stream that stops before the exit report is not a completed invocation.
    let mut truncated = GuestOutput::new(CORRELATION, SubmissionKind::Cast, &policy);
    truncated.receive(&mut frame(Message::Delivered)?.as_slice())?;
    assert_eq!(truncated.finish(), Err(ProtocolError::Transition));
    let mut receiver = GuestOutput::new(CORRELATION, SubmissionKind::Cast, &policy);
    for message in [
        Message::Delivered,
        Message::Output {
            source: tm_runtime::mailbox::OutputSource::Stdout,
            sequence: 0,
            body: Body::from_slice(b"sec")?,
        },
    ] {
        receiver.receive(&mut frame(message)?.as_slice())?;
    }
    // A prefix of a protected value is released only once the pipe ends.
    let end = frame(Message::OutputEnd(
        tm_runtime::mailbox::OutputSource::Stdout,
    ))?;
    assert!(matches!(
        receiver.receive(&mut end.as_slice())?,
        Some(Observation::Output { text, .. }) if text.as_str() == "sec"
    ));
    receiver.receive(&mut frame(Message::Exited { status: 0 })?.as_slice())?;
    assert!(matches!(receiver.receive(&mut [].as_slice()), Ok(None)));
    Ok(())
}

#[test]
fn failures_are_reported_by_attempt_and_with_distinct_payload_free_messages() {
    let attempt = |attempt_id: Option<&str>| VerifyLaunchError::EvidenceUnavailable {
        attempt_id: attempt_id.map(str::to_owned),
    };
    assert_eq!(attempt(None).to_string(), "launch evidence unavailable");
    assert_eq!(
        ColdRunError::Verification(attempt(Some("7"))).to_string(),
        "attempt 7: launch evidence unavailable"
    );
    assert_eq!(
        ColdRunError::Attempt {
            attempt_id: "7".into(),
            reason: ColdFailure::SlotUnavailable,
            receipt: None,
        }
        .to_string(),
        "attempt 7: SlotUnavailable"
    );
    assert!(
        ColdRunError::UnsupportedLocalTransport
            .to_string()
            .contains("unsupported")
    );
    use tm_runtime::claude::Refusal as Claude;
    let messages = [
        ProtocolError::Carrier.to_string(),
        ProtocolError::Envelope.to_string(),
        ProtocolError::Correlation.to_string(),
        ProtocolError::Transition.to_string(),
        ProtocolError::Sequence.to_string(),
        InspectionError::TooManyLiterals.to_string(),
        InspectionError::InvalidLiteralLength.to_string(),
        InspectionError::InvalidUtf8.to_string(),
        Claude::Route.to_string(),
        Claude::Headers.to_string(),
        Claude::Body.to_string(),
        Claude::Policy.to_string(),
    ];
    let distinct: std::collections::BTreeSet<_> = messages.iter().collect();
    assert_eq!(distinct.len(), messages.len());
}
