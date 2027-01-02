//! Native VM ownership and platform mechanics, not workload admission.

pub mod backends;
#[cfg(target_os = "linux")]
mod cores;
mod error;
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
mod host_page;
mod image;
mod launcher;
#[cfg(unix)]
pub mod local_peer;
#[cfg(unix)]
mod own_memory;
#[cfg(unix)]
mod typed_ahead;

#[cfg(target_os = "linux")]
pub use cores::use_fast_cores;
pub use error::ProbeError;
pub use image::{BootImage, ImageHash};
pub use launcher::command;
#[cfg(unix)]
pub use own_memory::protect_own_memory;
#[cfg(unix)]
pub use typed_ahead::discard_typed_ahead;

/// Capacity bound for the optional read-only software disk.
pub const MAX_SOFTWARE_DISK_BYTES: u64 = 512 * 1024 * 1024;

/// Bytes covered by one hash of the read-only software disk: the dm-verity
/// data block, which a Linux guest also checks.
pub const DISK_BLOCK_BYTES: u64 = 4096;

/// Bytes read and checked from a software disk in one piece.
pub const DISK_READ_BYTES: u64 = 16 * DISK_BLOCK_BYTES;

/// Bytes in one block hash (SHA-384).
pub const DISK_HASH_BYTES: usize = 48;

/// The caller's SHA-384, so this crate carries no cryptography of its own.
pub type DiskHash = fn(&[u8]) -> [u8; DISK_HASH_BYTES];

/// Caller-supplied block hash retained with a software disk.
#[derive(Clone, Copy)]
pub struct SoftwareDiskHash(DiskHash);

impl SoftwareDiskHash {
    /// Retain the supplied block hash function.
    pub const fn new(hash: DiskHash) -> Self {
        Self(hash)
    }

    /// Hash a block with the retained function.
    pub fn of(self, block: &[u8]) -> [u8; DISK_HASH_BYTES] {
        (self.0)(block)
    }
}

/// A read-only software disk whose blocks are checked as the guest reads them.
///
/// `leaves` holds one hash per block in order, and the caller has already
/// checked them against a signed root. Worker threads read and hash the blocks
/// the guest is about to touch, and the guest receives only bytes that passed,
/// so a changed backing file reaches it as an I/O error, never as data.
#[derive(Clone, Copy)]
pub struct SoftwareDisk<'a> {
    /// The signed name of the pack it came from. The guest mounts it under this
    /// name: lowercase letters, digits, `-` and `_`, unique among the disks.
    pub name: &'a str,
    /// The retained backing file, read-only.
    pub file: &'a std::fs::File,
    /// Where the disk starts in the file.
    pub offset: u64,
    /// Exact disk bytes.
    pub len: u64,
    /// One hash per `DISK_BLOCK_BYTES` block.
    pub leaves: &'a [u8],
    /// The signed root over `leaves`, for a guest that checks the blocks itself.
    pub root: &'a [u8; DISK_HASH_BYTES],
    /// Block hash supplied by the caller (SHA-384 in production).
    pub hash: SoftwareDiskHash,
}

/// Most software disks one machine can carry: one per composed pack.
pub const MAX_SOFTWARE_DISKS: usize = 4;

/// A machine's software disks, filled from the start.
pub type SoftwareDisks<'a> = [Option<SoftwareDisk<'a>>; MAX_SOFTWARE_DISKS];

/// The names the guest mounts the disks under, in device order. They go on the
/// kernel command line, so nothing but the allowed characters gets there.
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
fn software_names<'a>(disks: &SoftwareDisks<'a>) -> Result<Vec<&'a str>, ProbeError> {
    let names: Vec<_> = disks.iter().flatten().map(|disk| disk.name).collect();
    let allowed = |name: &&str| {
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    };
    let unique = names
        .iter()
        .enumerate()
        .all(|(i, n)| !names[..i].contains(n));
    if !names.iter().all(allowed) || !unique {
        return Err(ProbeError::new(
            "software disk names must be unique and plain",
        ));
    }
    Ok(names)
}

/// Boot stream protocol selected by the host after verifying the guest ABI.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BootProtocol {
    /// The guest must wait for an admitted mailbox submission before running the app.
    #[default]
    Mailbox,
    /// Fixed ABI 2 builder transport probe; not a workload protocol.
    BuilderProbe,
    /// Bounded ABI 2 build request and result stream; not a workload protocol.
    BuilderJob,
}

/// Largest application a guest takes over its boot stream.
pub const MAX_APPLICATION_BYTES: usize = 4 * 1024 * 1024;

/// Exact boot inputs retained by the host. This low-level value grants no authority.
#[derive(Clone, Copy)]
pub struct BootInputs<'a> {
    /// Protocol required by the admitted guest ABI.
    pub protocol: BootProtocol,
    /// The checked uncompressed kernel.
    pub kernel: &'a BootImage,
    /// The checked initramfs.
    pub initramfs: &'a BootImage,
    /// Exact decoded application entrypoint bytes.
    pub application: &'a [u8],
    /// Signed SHA-256 of the decoded application entrypoint.
    pub application_digest: &'a [u8; 48],
    /// Retained read-only software images, verified block by block, not host
    /// paths. The guest sees them as block devices in this order.
    pub software_disks: SoftwareDisks<'a>,
    /// Guest RAM in MiB. A saved guest is restored with the size it was saved at.
    pub memory_mib: u32,
}

/// A guest saved by [`VmBackend::snapshot`]. It holds no application.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    /// The saved guest, read-only.
    pub file: &'a std::fs::File,
    /// What `snapshot` returned for it.
    pub digest: &'a [u8; DISK_HASH_BYTES],
    /// The same hash that `snapshot` was given.
    pub hash: DiskHash,
}

/// What a machine with a software disk boots with unless it asks otherwise.
pub const SOFTWARE_MEMORY_MIB: u32 = 512;

/// Resources and capabilities provided by the selected backend profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BackendProfile {
    /// Guest vCPUs presented by this profile; not a host CPU placement guarantee.
    pub vcpus: u16,
    /// Guest RAM made available by this profile in MiB.
    pub memory_mib: u32,
    /// Capabilities implemented by this profile, not permissions granted to the caller.
    pub capabilities: &'static [&'static str],
}

const NO_SNAPSHOTS: &str = "this backend cannot save or restore a VM";

/// Local VM mechanics. `preflight` has no launch effects and `start` consumes
/// the prepared inputs only after the runtime has committed its admission.
/// Native objects and device state stay behind the backend's owned handles.
pub trait VmBackend {
    /// Inputs transformed during preflight without creating a VM.
    type Prepared<'a>;
    /// Owned native instance after start.
    type Running<'a>: RunningVm;

    /// Report the guest resources and enforceable capabilities used for admission.
    fn profile(&self) -> BackendProfile;

    /// Report the profile for a workload requiring a read-only software disk.
    fn software_profile(&self) -> Option<BackendProfile> {
        None
    }

    /// Check compatibility and prepare the exact inputs without starting a VM.
    ///
    /// # Errors
    /// Refuses unsupported or malformed boot inputs.
    fn preflight<'a>(&self, inputs: BootInputs<'a>) -> Result<Self::Prepared<'a>, ProbeError>;

    /// Start from the retained prepared inputs; the host must already have committed admission.
    ///
    /// # Errors
    /// Returns failure if the native machine or its devices cannot start.
    fn start<'a>(&self, prepared: Self::Prepared<'a>) -> Result<Self::Running<'a>, ProbeError>;

    /// Boot `inputs` until the guest asks for its application, save it to the
    /// empty `file`, destroy the VM, and return the digest of what was saved.
    /// The application is not used: the guest never gets one.
    ///
    /// # Errors
    /// Refuses a backend that cannot save a VM, or a guest that never asks.
    fn snapshot(
        &self,
        _inputs: BootInputs<'_>,
        _file: &std::fs::File,
        _hash: DiskHash,
    ) -> Result<[u8; DISK_HASH_BYTES], ProbeError> {
        Err(ProbeError::new(NO_SNAPSHOTS))
    }

    /// Like `preflight`, for a guest that carries on from `snapshot` instead of
    /// booting. `inputs` must be those it was saved with, apart from the
    /// application. `start` gives the guest new random state and the time, and
    /// it gets the application only after it confirms them.
    ///
    /// # Errors
    /// Refuses a backend that cannot restore a VM, or a changed snapshot.
    fn restore<'a>(
        &self,
        _inputs: BootInputs<'a>,
        _snapshot: Snapshot<'_>,
    ) -> Result<Self::Prepared<'a>, ProbeError> {
        Err(ProbeError::new(NO_SNAPSHOTS))
    }
}

/// Observation after a bounded run of a mailbox-mode VM.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MailboxProgress {
    /// The transport is open and can be driven again.
    Running,
    /// The guest closed the stream; buffered bytes can still be read.
    PeerClosed,
    /// The guest requested power-off; `stop` still needs to confirm destruction.
    GuestPoweredOff,
}

/// Owned VM lifecycle. Observing readiness does not itself acknowledge it.
pub trait RunningVm {
    /// Run until the guest sends the bounded ready message, leaving the vCPU stopped.
    ///
    /// # Errors
    /// Refuses malformed or missing readiness, unexpected exits, or a guest failure.
    fn wait_ready(&mut self) -> Result<(), ProbeError>;

    /// Release the ready mailbox relay. The caller must have recorded readiness.
    ///
    /// # Errors
    /// Requires a successful `wait_ready` and no earlier call.
    fn begin_mailbox(&mut self) -> Result<(), ProbeError>;

    /// Queue some of `bytes` for the guest; a zero count means none were taken.
    ///
    /// # Errors
    /// Requires an active mailbox and an open peer stream.
    fn queue_mailbox_tx(&mut self, bytes: &[u8]) -> Result<usize, ProbeError>;

    /// Copy buffered bytes into `out`; a zero count alone does not indicate EOF.
    ///
    /// # Errors
    /// Requires a mailbox session that has not failed.
    fn read_mailbox_rx(&mut self, out: &mut [u8]) -> Result<usize, ProbeError>;

    /// Drive the mailbox for a bounded slice, without waiting for a whole message.
    ///
    /// # Errors
    /// Requires an active mailbox. A failure ends the session; `stop` still applies.
    fn run_mailbox_slice(&mut self) -> Result<MailboxProgress, ProbeError>;

    /// Guest timer offset for tracing; a backend without one returns `None`.
    ///
    /// # Errors
    /// A backend may report a failure, or answer `None` when it cannot read one.
    fn vtimer_offset(&mut self) -> Result<Option<u64>, ProbeError> {
        Ok(None)
    }

    /// Save this running VM to the empty `file` and let it carry on. Returns the
    /// digest of what was saved. Call it between submissions.
    ///
    /// # Errors
    /// Refuses a VM that cannot be saved. A failure may leave one that can only
    /// be stopped.
    fn save(
        &mut self,
        file: &std::fs::File,
        hash: DiskHash,
    ) -> Result<[u8; DISK_HASH_BYTES], ProbeError>;

    /// Stop and confirm native destruction. Acknowledge readiness only if the host recorded it.
    ///
    /// # Errors
    /// Returns failure when native destruction could not be confirmed.
    fn stop(self, authorization: Stop) -> Result<Stopped, ProbeError>;
}

/// Stop mode chosen by the host after it decides whether to acknowledge readiness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stop {
    /// Readiness is durably committed; acknowledge it and give the guest a chance to stop.
    AcknowledgeReady,
    /// Destroy without acknowledging readiness.
    Abort,
}

/// Confirmed teardown observation. Neither outcome asserts physical erasure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stopped {
    /// Guest requested power-off and native destruction was confirmed.
    GuestPoweredOff,
    /// Host destroyed the VM without observing a clean guest power-off.
    HostDestroyed,
    /// Destroyed because the finish exchange with the guest did not complete.
    FinishUnconfirmed,
    /// Destroyed because the VM's own exit was not seen in time after the guest finished.
    ExitUnconfirmed,
    /// Destroyed because the VM exited with a failure after the guest finished.
    ExitFailed,
    /// The VM was destroyed after the software disk failed a block check.
    DiskRefused,
}

/// Run a native fixed-instruction probe without admitting or booting a workload.
///
/// # Errors
/// Refuses unsupported hosts, missing entitlements, or an unconfirmed native
/// execution or teardown. Run this in a dedicated diagnostic process.
pub fn probe_hvf() -> Result<(), ProbeError> {
    backends::hvf::probe()
}

/// Boot trusted diagnostic Linux inputs and require PSCI power-off and native teardown.
///
/// This lower-level diagnostic does not admit an application or establish readiness.
///
/// # Errors
/// Refuses unsupported hosts, inputs outside the probe memory layout, unexpected
/// VM exits, timeouts, and unconfirmed teardown.
pub fn probe_hvf_linux(image: &[u8], initrd: &[u8], dtb: &[u8]) -> Result<(), ProbeError> {
    backends::hvf::linux_probe(image, initrd, dtb)
}

#[cfg(test)]
#[path = "../../../tests/support/fuzz.rs"]
mod fuzz_support;
