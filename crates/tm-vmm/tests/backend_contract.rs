//! Exercise the public backend interface from a separate crate with no native imports.

#[path = "support/image.rs"]
mod image;

use image::boot_image;
use tm_vmm::{
    BackendProfile, BootInputs, BootProtocol, MailboxProgress, ProbeError, RunningVm, Snapshot,
    Stop, Stopped, VmBackend,
};

struct TestBackend;
struct Prepared<'a>(&'a [u8]);
/// The workload, and a mailbox that echoes what it is sent.
struct Running<'a>(&'a [u8], Vec<u8>);

impl VmBackend for TestBackend {
    type Prepared<'a> = Prepared<'a>;
    type Running<'a> = Running<'a>;

    fn profile(&self) -> BackendProfile {
        BackendProfile {
            vcpus: 1,
            memory_mib: 32,
            capabilities: &[],
        }
    }

    fn preflight<'a>(&self, inputs: BootInputs<'a>) -> Result<Prepared<'a>, ProbeError> {
        if inputs.application.is_empty() {
            return Err(ProbeError::new("test backend requires an application"));
        }
        Ok(Prepared(inputs.application))
    }

    fn start<'a>(&self, prepared: Self::Prepared<'a>) -> Result<Self::Running<'a>, ProbeError> {
        Ok(Running(prepared.0, Vec::new()))
    }
}

impl RunningVm for Running<'_> {
    fn wait_ready(&mut self) -> Result<(), ProbeError> {
        if self.0 == b"fixture" {
            Ok(())
        } else {
            Err(ProbeError::new("test workload did not become ready"))
        }
    }

    fn begin_mailbox(&mut self) -> Result<(), ProbeError> {
        Ok(())
    }

    fn queue_mailbox_tx(&mut self, bytes: &[u8]) -> Result<usize, ProbeError> {
        self.1.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn read_mailbox_rx(&mut self, out: &mut [u8]) -> Result<usize, ProbeError> {
        let count = out.len().min(self.1.len());
        for (to, from) in out.iter_mut().zip(self.1.drain(..count)) {
            *to = from;
        }
        Ok(count)
    }

    fn run_mailbox_slice(&mut self) -> Result<MailboxProgress, ProbeError> {
        Ok(MailboxProgress::Running)
    }

    fn save(&mut self, _: &std::fs::File, _: tm_vmm::DiskHash) -> Result<[u8; 48], ProbeError> {
        Err(ProbeError::new("the test VM has no memory to save"))
    }

    fn stop(self, _: Stop) -> Result<Stopped, ProbeError> {
        Ok(Stopped::HostDestroyed)
    }
}

fn exercise(backend: &impl VmBackend, inputs: BootInputs<'_>) -> Result<Stopped, ProbeError> {
    let mut vm = backend.start(backend.preflight(inputs)?)?;
    let ready = vm.wait_ready();
    let stopped = vm.stop(Stop::Abort);
    ready?;
    stopped
}

#[test]
fn a_separate_crate_can_supply_a_backend_without_platform_types() -> Result<(), ProbeError> {
    let unused = boot_image(*b"unused");
    let inputs = BootInputs {
        protocol: BootProtocol::Mailbox,
        kernel: &unused,
        initramfs: &unused,
        application: b"fixture",
        application_digest: &[0; 48],
        software_disks: [None; 4],
        memory_mib: 128,
    };
    assert_eq!(exercise(&TestBackend, inputs)?, Stopped::HostDestroyed);
    // A backend offers no software-disk profile unless it says so.
    assert_eq!(TestBackend.software_profile(), None);
    // Nor can it save or restore a VM.
    let file = std::fs::File::open(std::env::current_exe().expect("test program")).expect("open");
    let hash = |_: &[u8]| [0; 48];
    let refusals = [
        TestBackend.snapshot(inputs, &file, hash).err(),
        TestBackend
            .restore(
                inputs,
                Snapshot {
                    file: &file,
                    digest: &[0; 48],
                    hash,
                },
            )
            .err(),
    ];
    for refusal in refusals {
        assert_eq!(
            refusal.map(|error| error.to_string()).as_deref(),
            Some("this backend cannot save or restore a VM")
        );
    }
    let empty = BootInputs {
        application: &[],
        ..inputs
    };
    assert_eq!(
        exercise(&TestBackend, empty).unwrap_err().to_string(),
        "test backend requires an application"
    );
    Ok(())
}

#[test]
fn a_backend_carries_mailbox_bytes() -> Result<(), ProbeError> {
    let mut vm = Running(b"fixture", Vec::new());
    vm.wait_ready()?;
    vm.begin_mailbox()?;
    assert_eq!(vm.queue_mailbox_tx(b"hi")?, 2);
    assert_eq!(vm.run_mailbox_slice()?, MailboxProgress::Running);
    let mut out = [0; 4];
    let count = vm.read_mailbox_rx(&mut out)?;
    assert_eq!(&out[..count], b"hi");
    // A backend without a guest timer says so.
    assert_eq!(vm.vtimer_offset()?, None);
    Ok(())
}
