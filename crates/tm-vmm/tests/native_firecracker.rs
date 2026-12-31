//! Boot the real x86_64 or arm64 guest on Linux/KVM with Firecracker.
//!
//! `TM_FIRECRACKER` names a trusted Firecracker executable. `TM_FIRECRACKER_GUEST_DIR`
//! holds `kernel` and the `build-initramfs.sh` outputs for this host's architecture.
//! Set `TM_TEST_SANDBOX=builtin` or `namespaces` to run exactly the same tests
//! under an opt-in provider; `namespaces` needs the `sandbox-setup` example built. This variable is read by the test binary, not by launch.
#![cfg(target_os = "linux")]

#[path = "support/image.rs"]
mod image;
#[path = "support/run_app.rs"]
mod run_app;

use std::error::Error;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::time::Instant;

use aws_lc_rs::digest::{SHA384, digest};
use image::boot_image;
use run_app::run_app;
use tm_vmm::backends::{Firecracker, FirecrackerSandbox};
use tm_vmm::{
    BootImage, BootInputs, BootProtocol, ProbeError, RunningVm, Snapshot, Stop, Stopped, VmBackend,
};

struct Guest {
    backend: Firecracker,
    root: PathBuf,
    kernel: BootImage,
    initramfs: BootImage,
    app: Vec<u8>,
    digest: [u8; 48],
}

impl Guest {
    fn load(name: &str) -> Result<Self, Box<dyn Error>> {
        let program = std::env::var_os("TM_FIRECRACKER").ok_or("set TM_FIRECRACKER")?;
        let dir = PathBuf::from(
            std::env::var_os("TM_FIRECRACKER_GUEST_DIR").ok_or("set TM_FIRECRACKER_GUEST_DIR")?,
        );
        let sandbox = match std::env::var("TM_TEST_SANDBOX").as_deref() {
            Err(std::env::VarError::NotPresent) | Ok("namespaces") => {
                FirecrackerSandbox::Namespaces
            }
            Ok("builtin") => FirecrackerSandbox::Builtin,
            _ => return Err("TM_TEST_SANDBOX must be namespaces or builtin".into()),
        };
        // Ours is checked by each boot's preflight: this binary cannot set it up.
        if sandbox != FirecrackerSandbox::Namespaces {
            Firecracker::readiness_for(sandbox)?;
        }
        let app = fs::read(dir.join("fixture-app"))?;
        let digest = digest(&SHA384, &app).as_ref().try_into()?;
        let root = std::env::temp_dir().join(format!("tm-fcn-{}-{name}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&root)?;
        Ok(Self {
            backend: Firecracker::new(fs::read(program)?, root.clone())
                .with_sandbox(sandbox)
                .with_setup_program(run_app::setup_program()?),
            root,
            kernel: boot_image(fs::read(dir.join("kernel"))?),
            initramfs: boot_image(fs::read(dir.join("initramfs.cpio"))?),
            app,
            digest,
        })
    }

    fn boot(
        &self,
        digest: &[u8; 48],
        stop: Stop,
    ) -> Result<(Result<(), ProbeError>, Stopped), ProbeError> {
        let started = Instant::now();
        let prepared = self.backend.preflight(BootInputs {
            protocol: BootProtocol::Mailbox,
            kernel: &self.kernel,
            initramfs: &self.initramfs,
            application: &self.app,
            application_digest: digest,
            software_disks: [None; 4],
            memory_mib: 128,
        })?;
        let mut vm = self.backend.start(prepared)?;
        let ready = vm.wait_ready();
        let ready_at = started.elapsed();
        let stopped = vm.stop(stop)?;
        println!(
            "wait {ready_at:?} {ready:?}, stopped {:?} {stopped:?}",
            started.elapsed()
        );
        Ok((ready, stopped))
    }
}

impl Drop for Guest {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
#[ignore = "needs KVM, Firecracker and a built Firecracker guest"]
fn native_mailbox_confirms_only_acknowledged_idle_stop() -> Result<(), Box<dyn Error>> {
    let guest = Guest::load("idle")?;
    for (authorization, expected) in [
        (Stop::AcknowledgeReady, Stopped::GuestPoweredOff),
        (Stop::Abort, Stopped::HostDestroyed),
    ] {
        let prepared = guest.backend.preflight(BootInputs {
            protocol: BootProtocol::Mailbox,
            kernel: &guest.kernel,
            initramfs: &guest.initramfs,
            application: &guest.app,
            application_digest: &guest.digest,
            software_disks: [None; 4],
            memory_mib: 128,
        })?;
        let mut vm = guest.backend.start(prepared)?;
        vm.wait_ready()?;
        vm.begin_mailbox()?;
        assert_eq!(vm.stop(authorization)?, expected);
        assert_eq!(fs::read_dir(&guest.root)?.count(), 0);
    }
    Ok(())
}

#[test]
#[ignore = "needs KVM, Firecracker and built guests"]
fn native_guest_is_saved_once_and_each_restore_runs_the_app() -> Result<(), Box<dyn Error>> {
    let guest = Guest::load("saved")?;
    let inputs = BootInputs {
        protocol: BootProtocol::Mailbox,
        kernel: &guest.kernel,
        initramfs: &guest.initramfs,
        application: &guest.app,
        application_digest: &guest.digest,
        software_disks: [None; 4],
        memory_mib: 128,
    };
    let path = guest.root.join("saved");
    let hash = |bytes: &[u8]| digest(&SHA384, bytes).as_ref().try_into().expect("SHA384");
    let saved = guest
        .backend
        .snapshot(inputs, &fs::File::create(&path)?, hash);
    if std::env::var("TM_TEST_SANDBOX").as_deref() == Ok("builtin") {
        assert!(saved.is_err());
        return Ok(());
    }
    let saved = saved?;
    let file = fs::File::open(&path)?;
    let snapshot = Snapshot {
        file: &file,
        digest: &saved,
        hash,
    };
    for stop in [Stop::AcknowledgeReady, Stop::Abort] {
        let preparing = Instant::now();
        let waiting = guest
            .backend
            .wait_from(BootProtocol::Mailbox, None, 128, &snapshot)?;
        let prepared = preparing.elapsed();
        let started = Instant::now();
        let mut vm = waiting.start(&guest.app, &guest.digest)?;
        vm.wait_ready()?;
        println!("prepared in {prepared:?}, ready in {:?}", started.elapsed());
        assert!(run_app(&mut vm)?, "the restored app failed");
        let expected = match stop {
            Stop::AcknowledgeReady => Stopped::GuestPoweredOff,
            Stop::Abort => Stopped::HostDestroyed,
        };
        assert_eq!(vm.stop(stop)?, expected);
    }
    assert_eq!(fs::read_dir(&guest.root)?.count(), 1);
    Ok(())
}

#[test]
#[ignore = "needs KVM, Firecracker and built guest files"]
fn native_guest_runs_the_app_and_shuts_down() -> Result<(), Box<dyn Error>> {
    let guest = Guest::load("clean")?;
    for _ in 0..5 {
        let mut vm = guest.backend.start(guest.backend.preflight(BootInputs {
            protocol: BootProtocol::Mailbox,
            kernel: &guest.kernel,
            initramfs: &guest.initramfs,
            application: &guest.app,
            application_digest: &guest.digest,
            software_disks: [None; 4],
            memory_mib: 128,
        })?)?;
        vm.wait_ready()?;
        assert!(run_app(&mut vm)?, "the app failed");
        assert_eq!(vm.stop(Stop::AcknowledgeReady)?, Stopped::GuestPoweredOff);
    }
    assert_eq!(fs::read_dir(&guest.root)?.count(), 0);
    Ok(())
}

#[test]
#[ignore = "needs KVM, Firecracker and built guest files"]
fn native_guest_is_destroyed_without_acknowledgement() -> Result<(), Box<dyn Error>> {
    let guest = Guest::load("abort")?;
    let (ready, stopped) = guest.boot(&guest.digest, Stop::Abort)?;
    ready?;
    assert_eq!(stopped, Stopped::HostDestroyed);
    Ok(())
}

#[test]
#[ignore = "needs KVM, Firecracker and built guest files"]
fn native_guest_refuses_an_app_that_does_not_match_its_digest() -> Result<(), Box<dyn Error>> {
    let guest = Guest::load("digest")?;
    let mut wrong = guest.digest;
    wrong[0] ^= 1;
    let (ready, stopped) = guest.boot(&wrong, Stop::AcknowledgeReady)?;
    assert_eq!(
        ready.expect_err("guest must refuse the app").to_string(),
        "guest did not report valid boot readiness"
    );
    assert_eq!(stopped, Stopped::FinishUnconfirmed);
    Ok(())
}
