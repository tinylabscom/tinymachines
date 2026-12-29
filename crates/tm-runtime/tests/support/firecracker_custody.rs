// Real KVM custody witness: verification, source replacement, admission,
// Firecracker boot and the signed receipt. Run by tools/firecracker/vm-sandboxes.sh.
include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/support/native_input.rs"
));

use std::cell::Cell;
use std::fs;
use std::path::{Path, PathBuf};

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use tm_audit::{Backend, Outcome, Recovery, inspect_journal};

use super::custody_tests::Scratch;
use super::*;
use crate::launch::sealed_machine::SealedMachine;
use crate::launch::{FirecrackerSandbox, LocalBackend, verify_for_fixture};

#[expect(
    dead_code,
    reason = "the shared native helper also provides sandbox setup"
)]
#[path = "../../../tm-vmm/tests/support/run_app.rs"]
mod guest_run;

#[test]
#[ignore = "needs KVM, Firecracker and a built mailbox guest"]
fn native_firecracker_custody_runs_verified_bytes_after_source_replacement()
-> Result<(), Box<dyn std::error::Error>> {
    let Some(program) = native_input("TM_FIRECRACKER") else {
        return Ok(());
    };
    let Some(guest) = native_input("TM_FIRECRACKER_GUEST_DIR") else {
        return Ok(());
    };
    let program = fs::canonicalize(program)?;
    let guest = PathBuf::from(guest);
    let scratch = Scratch::new()?;
    let arch = if cfg!(target_arch = "x86_64") {
        GuestArch::X86_64
    } else {
        GuestArch::Aarch64
    };
    let kernel = fs::read(guest.join("kernel"))?;
    let initramfs = fs::read(guest.join("initramfs.cpio"))?;
    let app = fs::read(guest.join("fixture-app"))?;
    let machine =
        SealedMachine::with_application(&scratch.0, arch, &kernel, &initramfs, &app, None)?;
    let request = machine.request();
    let trust = machine.trust();
    let verified = verify_for_fixture(
        arch,
        &request,
        &trust,
        &scratch.0,
        &machine.evidence_key,
        None,
        &ReadAhead::default(),
    )
    .map_err(|error| error.to_string())?;
    let app_pin = verified.application().digest();
    let base_pin = verified
        .boot_bundle()
        .ok_or("fresh launch has no boot bundle")?
        .digest();

    // An in-place write would also change an open file. Rename the path away
    // so any later reopen sees only the invalid substitute.
    let substitute = scratch.0.join("substitute");
    fs::write(&substitute, b"not the signed machine")?;
    fs::rename(substitute, request.application)?;

    let policy = LocalPolicy {
        digest: PackageDigest::of(b"native Firecracker custody policy"),
        max_vcpus: 1,
        max_memory_mib: 128,
        backend: LocalBackend::Firecracker {
            program: program.clone(),
            digest: PackageDigest::of(&fs::read(&program)?),
            sandbox: FirecrackerSandbox::Builtin,
        },
    };
    let selected = select(
        &ReadAhead::default(),
        Path::new("no warm worker"),
        &policy.backend,
        None,
    )
    .map_err(|reason| format!("selected backend refused: {reason:?}"))?;
    let idle = Cell::new(false);
    let finished = launch(
        &selected,
        verified,
        &policy,
        &scratch.0,
        Instant::now(),
        RunMode::mailbox(None).with_idle(&idle),
        |vm, _, _, _, _| {
            if guest_run::run_app(vm).map_err(|_| ColdFailure::ReadinessFailed)? {
                idle.set(true);
                Ok(())
            } else {
                Err(ColdFailure::ReadinessFailed)
            }
        },
    )
    .map_err(|reason| format!("native custody launch failed: {reason:?}"))?;
    assert!(idle.get(), "the original guest application must run");
    assert_eq!(finished.plan.application(), app_pin);
    assert_eq!(finished.plan.boot_bundle(), base_pin);

    let key = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, &machine.evidence_key)
        .map_err(|_| "fixture evidence signer unavailable")?;
    let Recovery::Closed(receipt) = inspect_journal(
        &scratch.0.join(&finished.attempt_id),
        key.public_key().as_ref(),
    )?
    else {
        return Err("the native launch has no closed receipt".into());
    };
    assert_eq!(receipt.outcome(), Outcome::ConfirmedStop);
    assert_eq!(receipt.scope().application, Some(app_pin));
    assert_eq!(receipt.scope().boot_bundle, Some(base_pin));
    assert_eq!(
        receipt.machine().ok_or("no started machine")?.backend,
        Backend::LinuxFirecrackerBuiltin
    );
    Ok(())
}
