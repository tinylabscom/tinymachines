// Native cold-lifecycle witnesses; included inside `launch::cold::local`.

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/support/native_input.rs"
));
use std::cell::Cell;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::Command;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use tm_audit::{Recovery, inspect_journal};
use tm_package::PackageDigest;

use super::*;
use crate::launch::sealed_machine::SealedMachine;
use crate::launch::{
    LaunchRequest, LaunchTrust, TrustSource, VerifiedLaunchInputs, verify_for_launch,
};

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/support/entitled_worker.rs"
));

thread_local! {
    static FAIL_READY: Cell<bool> = const { Cell::new(false) };
    static OBSERVED_STOP: Cell<Option<Stopped>> = const { Cell::new(None) };
}

pub(super) fn before_ready_commit(root: &Path, id: &str) {
    if FAIL_READY.replace(false) {
        // Without its log, the actual journal commit fails.
        let audit = root.join(id).join("audit");
        fs::rename(audit.join("journal.audit"), audit.join("kept")).expect("take the log away");
    }
}

pub(super) fn observe_stop(outcome: Option<Stopped>) {
    OBSERVED_STOP.set(outcome);
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn native_custody_ignores_replaced_staging_files() -> Result<(), Box<dyn std::error::Error>> {
    native_scenario("native_custody_ignores_replaced_staging_files", false)
}

#[test]
fn native_audit_write_failure_destroys_vm_without_a_receipt()
-> Result<(), Box<dyn std::error::Error>> {
    native_scenario(
        "native_audit_write_failure_destroys_vm_without_a_receipt",
        true,
    )
}

fn native_scenario(name: &str, fail_ready: bool) -> Result<(), Box<dyn std::error::Error>> {
    let Some(fixture) = native_input("TM_SLICE4_SIGNED_FIXTURE_DIR") else {
        return Ok(());
    };
    let fixture = PathBuf::from(fixture);
    let scratch = scratch()?;
    if signed_child(&scratch, name)? {
        return Ok(());
    }
    let app = scratch.0.join("original.app");
    let bundle = scratch.0.join("original.boot");
    fs::copy(fixture.join("fixture.tinymachine"), &app)?;
    fs::copy(fixture.join("fixture.boot"), &bundle)?;
    let starting = Instant::now();
    let expected: PackageDigest = fs::read_to_string(fixture.join("expected-app.digest"))?
        .trim()
        .parse()?;
    let signer = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).and_then(|pair| pair.to_pkcs8v1())
        .map_err(|_| "test evidence signer unavailable")?;
    let verified = verify_for_launch(
        &LaunchRequest {
            application: &app,
            boot_bundle: Some(&bundle),
        },
        &LaunchTrust {
            packs: &[],
            expected_boot_bundle: None,
            expected_application: expected,
            application: TrustSource {
                snapshot: &fixture.join("app-trust.toml"),
                publisher: "fixture",
                minimum_generation: 1,
            },
            boot_bundle: TrustSource {
                snapshot: &fixture.join("boot-trust.toml"),
                publisher: "boot-fixture",
                minimum_generation: 1,
            },
        },
        &scratch.0,
        signer.as_ref(),
    )?;
    if fail_ready {
        let attempt = verified.attempt_id().to_owned();
        let trusted =
            PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, signer.as_ref())
                .map_err(|_| "invalid fixture evidence signer")?;
        FAIL_READY.set(true);
        let result = launch(
            &select(&crate::launch::ReadAhead::default(), &test_worker()?, &crate::launch::LocalBackend::Hvf, None).map_err(|reason| format!("{reason:?}"))?,
            verified,
            &LocalPolicy {
                digest: PackageDigest::of(b"fixture-only cold boot policy"),
                max_vcpus: 1,
                max_memory_mib: 128,
                backend: Default::default(),
},
            &scratch.0,
            starting,
            RunMode::mailbox(None),
            |_, _, _, _, _| panic!("failed readiness evidence cannot report ready"),
        );
        let Err(ColdRunError::Attempt {
            attempt_id,
            reason,
            receipt: None,
        }) = result
        else {
            panic!("expected an unsealed evidence failure");
        };
        assert_eq!(attempt_id, attempt);
        assert_eq!(reason, ColdFailure::EvidenceUnavailable);
        assert!(
            !FAIL_READY.get(),
            "the guest must reach the real readiness boundary"
        );
        assert_eq!(OBSERVED_STOP.get(), Some(Stopped::HostDestroyed));
        let path = scratch.0.join(attempt);
        // Admission was committed. The start only rides with readiness, which was not.
        let kept = fs::read(path.join("audit/kept"))?;
        let (size, _) = kept.split_first_chunk::<4>().ok_or("no commit")?;
        // One commit: a length, that many bytes, and their digest. Zeros follow.
        let end = 4 + u32::from_be_bytes(*size) as usize + 48;
        assert!(kept[end..].iter().all(|byte| *byte == 0));
        fs::rename(path.join("audit/kept"), path.join("audit/journal.audit"))?;
        assert!(!path.join("audit/execution.receipt").exists());
        assert!(matches!(
            inspect_journal(&path, trusted.public_key().as_ref())?,
            Recovery::Incomplete,
        ));
        // HVF permits one VM per process. Reuse proves the slot wasn't orphaned.
        tm_vmm::probe_hvf()?;
        return Ok(());
    }
    assert_eq!(verified.application().digest(), expected);
    let retained = verified.boot_bundle().ok_or("a lent base")?;
    assert!(
        retained.kernel()[..] == fs::read(fixture.join("Image"))?,
        "retained kernel differs from the staged build output"
    );
    assert!(
        retained.initramfs()[..] == fs::read(fixture.join("initramfs.cpio"))?,
        "retained initramfs differs from the staged build output"
    );
    assert!(
        verified.application().artifact("app")
            == Some(fs::read(fixture.join("fixture-app"))?.as_slice()),
        "retained app differs from the staged build output"
    );
    for path in [&app, &bundle] {
        let replacement = path.with_extension("replacement");
        fs::write(&replacement, b"not a signed artifact")?;
        fs::rename(replacement, path)?;
    }
    let attempt = verified.attempt_id().to_owned();
    let finished = launch(
        &select(&crate::launch::ReadAhead::default(), &test_worker()?, &crate::launch::LocalBackend::Hvf, None).map_err(|reason| format!("{reason:?}"))?,
        verified,
        &LocalPolicy {
            digest: PackageDigest::of(b"fixture-only cold boot policy"),
            max_vcpus: 1,
            max_memory_mib: 128,
            backend: Default::default(),
},
        &scratch.0,
        starting,
        RunMode::mailbox(None),
        |_, id, _, _, _| {
            assert_eq!(id, attempt);
            Ok(())
        },
    )?;
    assert_eq!(finished.attempt_id, attempt);
    assert_eq!(
        fs::read(scratch.0.join(attempt).join("audit/execution.receipt"))?,
        finished.receipt.as_bytes()
    );
    Ok(())
}

fn scratch() -> Result<Scratch, Box<dyn std::error::Error>> {
    let mut nonce = [0; 16];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| "test nonce unavailable")?;
    let path = std::env::temp_dir().join(format!("tm-custody-{:032x}", u128::from_ne_bytes(nonce)));
    DirBuilder::new().mode(0o700).create(&path)?;
    Ok(Scratch(path))
}

/// Rerun test `name` in an entitled copy of this binary. `false` in that child.
fn signed_child(scratch: &Scratch, name: &str) -> Result<bool, Box<dyn std::error::Error>> {
    const CHILD: &str = "TM_HVF_CUSTODY_CHILD";
    if std::env::var_os(CHILD).is_some() {
        return Ok(false);
    }
    let binary = scratch.0.join("native-custody");
    fs::copy(std::env::current_exe()?, &binary)?;
    let signed = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-", "--entitlements"])
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../tm-vmm/examples/hvf.entitlements"
        ))
        .arg(&binary)
        .output()?;
    assert!(signed.status.success(), "{signed:?}");
    let ran = Command::new(binary)
        .env(CHILD, "1")
        .env(WORKER, sign_worker(&scratch.0)?)
        .arg(name)
        .output()?;
    assert!(
        ran.status.success() && String::from_utf8_lossy(&ran.stdout).contains("1 passed"),
        "{ran:?}"
    );
    Ok(true)
}

/// Freshly signed artifacts around caller-chosen boot bytes, verified for launch.
fn sealed(
    root: &Path,
    kernel: &[u8],
    initramfs: &[u8],
    disk: Option<&[u8]>,
) -> Result<(VerifiedLaunchInputs, Vec<u8>), Box<dyn std::error::Error>> {
    let arch = tm_package::GuestArch::Aarch64;
    let machine = SealedMachine::new(root, arch, kernel, initramfs, disk)?;
    let key = &machine.evidence_key;
    let verified = verify_for_launch(&machine.request(), &machine.trust(), root, key)?;
    Ok((verified, machine.evidence_key))
}

fn refusal(
    root: &Path,
    inputs: VerifiedLaunchInputs,
    mode: RunMode<'_>,
) -> Result<ColdFailure, Box<dyn std::error::Error>> {
    let policy = LocalPolicy {
        digest: PackageDigest::of(b"fixture-only cold boot policy"),
        max_vcpus: 2,
        max_memory_mib: 4096,
        backend: Default::default(),
};
    let result = launch(
        // Most refusals happen before any worker starts; those pass none.
        &select(&crate::launch::ReadAhead::default(), &test_worker().unwrap_or_default(), &crate::launch::LocalBackend::Hvf, None).unwrap(),
        inputs,
        &policy,
        root,
        Instant::now(),
        mode,
        |_, _, _, _, _| panic!("refused work cannot become ready"),
    );
    match result {
        Err(ColdRunError::Attempt {
            reason,
            receipt: Some(_),
            ..
        }) => Ok(reason),
        other => Err(format!("expected a recorded refusal: {other:?}").into()),
    }
}

#[test]
fn a_software_disk_launch_takes_no_peer() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = scratch()?;
    let (inputs, _) = sealed(&scratch.0, b"kernel", b"init", Some(&[7; 4096]))?;
    assert_eq!(
        refusal(&scratch.0, inputs, RunMode::mailbox(Some(PackageDigest::from_bytes([9; 48]))))?,
        ColdFailure::UnsupportedRequirements
    );
    Ok(())
}

#[test]
fn fresh_boot_inputs_retain_verified_images_and_disk() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = scratch()?;
    let (verified, _) = sealed(&scratch.0, b"kernel", b"init", Some(&[7; 4096]))?;
    let bundle = verified.boot_bundle().ok_or("fresh launch has no boot bundle")?;
    let application = verified.application();
    let member = application
        .manifest()
        .members
        .iter()
        .find(|member| member.role == Role::Application)
        .ok_or("missing application member")?;
    let bytes = application.artifact(&member.name).ok_or("missing application bytes")?;
    let selected = select(&crate::launch::ReadAhead::default(), Path::new("unused-worker"), &crate::launch::LocalBackend::Hvf, None)
        .map_err(|reason| format!("{reason:?}"))?;
    let (inputs, _) = boot_inputs(
        &selected,
        &verified.artifacts,
        &LocalPolicy {
            digest: PackageDigest::of(b"fixture-only cold boot policy"),
            max_vcpus: 2,
            max_memory_mib: 512,
            backend: Default::default(),
        },
    )
    .map_err(|reason| format!("{reason:?}"))?;
    assert!(std::ptr::eq(inputs.kernel, bundle.kernel()));
    assert!(std::ptr::eq(inputs.initramfs, bundle.initramfs()));
    assert_eq!(inputs.application, bytes);
    assert_eq!(inputs.application_digest, member.decoded_digest.as_bytes());
    let (name, disk) = &verified.artifacts.software_disks[0];
    let supplied = inputs.software_disks[0].ok_or("missing verified disk")?;
    let expected = disk.vmm(name);
    assert_eq!(supplied.name, name);
    assert!(std::ptr::eq(supplied.file, expected.file));
    assert_eq!(supplied.offset, expected.offset);
    assert_eq!(supplied.len, expected.len);
    assert_eq!(supplied.leaves, expected.leaves);
    assert_eq!(supplied.root, expected.root);
    assert!(inputs.software_disks[1..].iter().all(Option::is_none));
    assert_eq!(inputs.protocol, BootProtocol::Mailbox);
    Ok(())
}

#[test]
fn a_refusal_without_durable_evidence_does_not_return_a_receipt()
-> Result<(), Box<dyn std::error::Error>> {
    // A failure to append or to seal the refusal must not be reported as
    // an ordinary policy refusal with a valid receipt.
    for occupied in ["journal.audit", "execution.receipt"] {
        let scratch = scratch()?;
        let (inputs, _) = sealed(&scratch.0, b"kernel", b"init", None)?;
        let id = inputs.attempt_id().to_owned();
        let audit = scratch.0.join(&id).join("audit");
        fs::write(audit.join(occupied), b"existing")?;
        let policy = LocalPolicy {
            digest: PackageDigest::of(b"test policy"),
            max_vcpus: 1,
            max_memory_mib: 128,
            backend: Default::default(),
        };
        let result =
            crate::launch::cold::refuse(inputs.attempt, &policy, ColdFailure::UnsupportedRequirements);
        assert!(matches!(
            result,
            Err(ColdRunError::Attempt {
                attempt_id, reason: ColdFailure::EvidenceUnavailable, receipt: None,
            }) if attempt_id == id
        ));
        assert_eq!(fs::read(audit.join(occupied))?, b"existing");
        if occupied == "journal.audit" {
            assert!(!audit.join("execution.receipt").exists());
        }
    }
    Ok(())
}

#[test]
fn prepared_admission_cannot_return_admitted_without_a_journal_write()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = scratch()?;
    let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
        .and_then(|pair| pair.to_pkcs8v1())
        .map_err(|_| "test evidence signer unavailable")?;
    let application = PackageDigest::of(b"application");
    let boot = PackageDigest::of(b"boot");
    let policy = PackageDigest::of(b"policy");
    let scope = Scope {
        expected_application: application,
        application: Some(application),
        expected_boot_bundle: Some(boot),
        boot_bundle: Some(boot),
        policy: Some(policy),
    };
    let mut attempt = Attempt::with_scope(&scratch.0, key.as_ref(), scope)?;
    for event in [
        Event::Requested,
        Event::ApplicationVerified,
        Event::ApplicationPinned,
        Event::BootBundleVerified,
        Event::BootBundlePinned,
    ] {
        attempt.observe(event)?;
    }
    let audit = scratch.0.join(attempt.id()).join("audit");
    fs::rename(audit.join("journal.audit"), audit.join("kept"))?;
    let plan = ExecutionPlan {
        application,
        boot_bundle: boot,
        policy,
        machine: tm_audit::Machine {
            vcpus: 1,
            memory_mib: 128,
            backend: tm_audit::Backend::MacosArm64Hvf,
            snapshot: None,
            guest_checks_disks: false,
        },
        capabilities: &[],
    };
    let prepared = PreparedLaunch {
        plan,
        prepared: (),
        reservation: Reservation::Owned(File::create(scratch.0.join("slot"))?),
    };
    assert!(matches!(
        prepared.commit(&mut attempt),
        Err(ColdFailure::EvidenceUnavailable)
    ));
    assert!(!audit.join("execution.receipt").exists());
    assert!(fs::read(audit.join("kept"))?.iter().all(|byte| *byte == 0));
    Ok(())
}

#[test]
fn a_peer_must_be_distinct_from_the_primary() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = scratch()?;
    let (inputs, _) = sealed(&scratch.0, b"kernel", b"init", None)?;
    let same = inputs.attempt.scope.expected_application;
    assert_eq!(
        refusal(&scratch.0, inputs, RunMode::mailbox(Some(same)))?,
        ColdFailure::UnsupportedRequirements
    );
    Ok(())
}

#[test]
fn a_substituted_slot_lock_is_refused() -> Result<(), Box<dyn std::error::Error>> {
    let Some(fixture) = native_input("TM_SLICE4_SIGNED_FIXTURE_DIR") else {
        return Ok(());
    };
    let fixture = PathBuf::from(fixture);
    let scratch = scratch()?;
    if signed_child(&scratch, "a_substituted_slot_lock_is_refused")? {
        return Ok(());
    }
    let lock = scratch.0.join("cold-slot.lock");
    let made = Command::new("/usr/bin/mkfifo").arg(&lock).status()?;
    assert!(made.success());
    // With a reader attached the write-only open succeeds.
    let _reader = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&lock)?;
    let (inputs, _) = sealed(
        &scratch.0,
        &fs::read(fixture.join("Image"))?,
        &fs::read(fixture.join("initramfs.cpio"))?,
        None,
    )?;
    assert_eq!(
        refusal(&scratch.0, inputs, RunMode::mailbox(None))?,
        ColdFailure::SlotUnavailable
    );
    Ok(())
}

#[test]
fn a_guest_that_never_reports_ready_is_destroyed() -> Result<(), Box<dyn std::error::Error>> {
    let Some(fixture) = native_input("TM_SLICE4_SIGNED_FIXTURE_DIR") else {
        return Ok(());
    };
    let scratch = scratch()?;
    if signed_child(&scratch, "a_guest_that_never_reports_ready_is_destroyed")? {
        return Ok(());
    }
    let kernel = fs::read(PathBuf::from(fixture).join("Image"))?;
    let (inputs, _) = sealed(&scratch.0, &kernel, b"not an initramfs", None)?;
    assert_eq!(
        refusal(&scratch.0, inputs, RunMode::mailbox(None))?,
        ColdFailure::ReadinessFailed
    );
    assert_eq!(OBSERVED_STOP.get(), Some(Stopped::HostDestroyed));
    // HVF permits one VM per process, so this proves teardown completed.
    tm_vmm::probe_hvf()?;
    Ok(())
}

#[test]
fn a_refused_disk_block_is_its_own_record_whatever_else_happened() {
    let refused = (
        Event::HostDestroyed(Reason::DiskBlockRefused),
        Some(ColdFailure::DiskBlockRefused),
    );
    // Even a guest that powered off cleanly, or one that never became ready.
    assert_eq!(conclude(Ok(Stopped::DiskRefused), None, false), refused);
    assert_eq!(
        conclude(
            Ok(Stopped::DiskRefused),
            Some(ColdFailure::ReadinessFailed),
            true
        ),
        refused
    );
    // The records every other stop earns are unchanged.
    assert_eq!(
        conclude(Ok(Stopped::GuestPoweredOff), None, false),
        (Event::GuestPoweredOff, None)
    );
    assert_eq!(
        conclude(Ok(Stopped::HostDestroyed), None, true),
        (Event::HostStopped, None)
    );
    assert_eq!(
        conclude(Ok(Stopped::HostDestroyed), None, false),
        (
            Event::HostDestroyed(Reason::StopFailed),
            Some(ColdFailure::StopFailed)
        )
    );
    assert_eq!(
        conclude(Err(ProbeError::new("x")), None, false),
        (
            Event::Unknown(Reason::StopUnconfirmed),
            Some(ColdFailure::StopFailed)
        )
    );
}
