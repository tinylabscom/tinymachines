// Caller-to-backend custody witness. No VM starts here: the backend records
// the exact preflight argument; backend staging and guest behavior have separate witnesses.
use std::cell::RefCell;
use std::fs;
use std::path::PathBuf;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};

use super::*;
use crate::launch::sealed_machine::SealedMachine;
use crate::launch::{LocalBackend, VerifyLaunchError, verify_for_fixture};

pub(super) struct Scratch(pub(super) PathBuf);

impl Scratch {
    pub(super) fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let mut nonce = [0; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| "fixture entropy unavailable")?;
        let path = std::env::temp_dir().join(format!(
            "tm-backend-custody-{:032x}",
            u128::from_ne_bytes(nonce)
        ));
        let mut dir = fs::DirBuilder::new();
        use std::os::unix::fs::DirBuilderExt;
        dir.mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Seen {
    kernel: Vec<u8>,
    initramfs: Vec<u8>,
    application: Vec<u8>,
    digest: [u8; DISK_HASH_BYTES],
}

#[derive(Default)]
struct RecordingBackend {
    seen: RefCell<Option<Seen>>,
}

impl VmBackend for RecordingBackend {
    type Prepared<'a> = BootInputs<'a>;
    type Running<'a> = Worker;

    fn profile(&self) -> BackendProfile {
        BackendProfile {
            vcpus: 1,
            memory_mib: 128,
            capabilities: &["vsock"],
        }
    }

    fn preflight<'a>(&self, inputs: BootInputs<'a>) -> Result<Self::Prepared<'a>, ProbeError> {
        #[cfg(target_os = "linux")]
        Firecracker::check(inputs)?;
        assert!(
            self.seen.borrow().is_none(),
            "fresh boot must reach preflight exactly once"
        );
        self.seen.replace(Some(Seen {
            kernel: inputs.kernel.to_vec(),
            initramfs: inputs.initramfs.to_vec(),
            application: inputs.application.to_vec(),
            digest: *inputs.application_digest,
        }));
        Ok(inputs)
    }

    fn start<'a>(&self, _: Self::Prepared<'a>) -> Result<Self::Running<'a>, ProbeError> {
        Err(ProbeError::new("fixture does not start a VM"))
    }
}

impl Adopts for RecordingBackend {
    fn adopt<'a>(&self, _: App<'a>) -> Result<Self::Prepared<'a>, ProbeError> {
        panic!("fresh verified bundle must not take the warm-VM path")
    }
}

#[test]
fn cold_resolve_passes_verified_bytes_to_preflight_after_source_replacement()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let arch = if cfg!(target_arch = "x86_64") {
        GuestArch::X86_64
    } else {
        GuestArch::Aarch64
    };
    let mut kernel = vec![0; 64];
    if cfg!(target_arch = "x86_64") {
        kernel[..6].copy_from_slice(b"\x7fELF\x02\x01");
        kernel[18] = 62;
    } else {
        kernel[56..60].copy_from_slice(b"ARM\x64");
    }
    let machine = SealedMachine::new(&scratch.0, arch, &kernel, b"initramfs A", None)?;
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
    let bundle = verified
        .boot_bundle()
        .ok_or("fresh launch has no boot bundle")?;
    let member = verified
        .application()
        .manifest()
        .members
        .iter()
        .find(|member| member.role == tm_package::Role::Application)
        .ok_or("signed application member missing")?;
    let expected_app = verified
        .application()
        .artifact(&member.name)
        .ok_or("signed application member missing")?;

    // Mutate the distribution source after verification, not the retained objects.
    fs::write(request.application, b"kernel B / application B")?;
    assert!(
        matches!(
            verify_for_fixture(
                arch,
                &request,
                &trust,
                &scratch.0,
                &machine.evidence_key,
                None,
                &ReadAhead::default(),
            ),
            Err(VerifyLaunchError::Refused { .. })
        ),
        "the replacement must be refused, not just lose audit evidence"
    );

    let backend = RecordingBackend::default();
    let selected = Selected {
        backend,
        identity: if cfg!(target_os = "linux") {
            Backend::LinuxFirecrackerNamespaces
        } else {
            Backend::MacosArm64Hvf
        },
        guest_arch: arch,
        snapshot: None,
    };
    let policy = LocalPolicy {
        digest: PackageDigest::of(b"fixture policy"),
        max_vcpus: 1,
        max_memory_mib: 128,
        #[cfg(target_os = "linux")]
        backend: LocalBackend::Firecracker {
            program: scratch.0.join("unused"),
            digest: PackageDigest::of(b"unused"),
            sandbox: super::super::FirecrackerSandbox::Namespaces,
        },
        #[cfg(not(target_os = "linux"))]
        backend: LocalBackend::default(),
    };
    let resolved = resolve(&selected, &verified.artifacts, &policy)
        .map_err(|reason| format!("fresh verified input refused: {reason:?}"))?;
    let seen = selected.backend.seen.borrow();
    let seen = seen.as_ref().ok_or("backend preflight was not reached")?;
    assert_eq!(seen.kernel.as_slice(), kernel.as_slice());
    assert_eq!(seen.initramfs.as_slice(), b"initramfs A");
    assert_eq!(seen.application.as_slice(), expected_app);
    assert_eq!(seen.digest, *member.decoded_digest.as_bytes());
    assert_eq!(seen.digest, *resolved.prepared.application_digest);
    assert!(std::ptr::eq(resolved.prepared.kernel, bundle.kernel()));
    assert!(std::ptr::eq(
        resolved.prepared.initramfs,
        bundle.initramfs()
    ));
    assert!(std::ptr::eq(
        resolved.prepared.application.as_ptr(),
        expected_app.as_ptr()
    ));
    Ok(())
}
