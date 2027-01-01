//! Save a guest that waits for its app, and carry on from one.
//!
//! Only the namespace sandbox is qualified for this. Both VMs run under the same
//! confinement as any other, plus Firecracker's API socket, which only this host
//! can reach and which is gone before a restored guest is sent anything.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::time::{Duration, Instant};

use super::confine::Payload;
use super::{
    App, ApplicationGate, BOOT_TIMEOUT, DeadlineIo, Firecracker, FirecrackerSandbox, FirecrackerVm,
    Phase, Process, StateDir, connect_unix, dial, disk, validate,
};
use crate::{BootInputs, BootProtocol, DISK_HASH_BYTES, DiskHash, ProbeError, Snapshot};

/// The guest opens this port last and never answers on it. Once it exists, the
/// guest is waiting for its app.
const WAITING_PORT: u32 = 4052;
const API: &str = "sockets/api.sock";
/// Far more than the device and CPU state of this fixed profile.
const MAX_STATE_BYTES: u64 = 1024 * 1024;

/// A restored guest that is loaded but paused. It has no app yet.
pub struct WaitingFirecracker {
    process: Process,
    state: StateDir,
    protocol: BootProtocol,
}

impl Firecracker {
    fn require_snapshots(&self) -> Result<(), ProbeError> {
        match self.sandbox {
            FirecrackerSandbox::Namespaces => Ok(()),
            FirecrackerSandbox::Builtin => Err(ProbeError::new(
                "the built-in sandbox cannot save or restore a VM",
            )),
        }
    }

    pub(super) fn save(
        &self,
        inputs: BootInputs<'_>,
        file: &File,
        hash: DiskHash,
    ) -> Result<[u8; DISK_HASH_BYTES], ProbeError> {
        self.require_snapshots()?;
        validate(inputs)?;
        let failed = |_| ProbeError::new("Firecracker could not save the guest");
        let drive = disk::prepare(&inputs.software_disks)?;
        let mut state = StateDir::stage_boot(
            &self.state_root,
            &self.program,
            inputs.kernel,
            inputs.initramfs,
        )
        .map_err(failed)?;
        state.drive = drive;
        state.memory_mib = inputs.memory_mib;
        let mut process = self
            .sandbox
            .confined(&state, &self.setup, Payload::Save)
            .map_err(failed)?;
        let deadline = Instant::now() + BOOT_TIMEOUT;
        let socket = state.path.join("sockets/v.sock");
        process.connect(deadline, || dial(&socket, WAITING_PORT, deadline))?;
        let api = state.path.join(API);
        request(&api, "PATCH", "/vm", r#"{"state":"Paused"}"#)?;
        request(
            &api,
            "PUT",
            "/snapshot/create",
            r#"{"snapshot_type":"Full","mem_file_path":"sockets/memory","snapshot_path":"sockets/state"}"#,
        )?;
        process
            .destroy()
            .map_err(|_| ProbeError::new("could not confirm Firecracker exit"))?;
        let copy = || {
            let mut saved = Vec::new();
            for name in ["sockets/memory", "sockets/state"] {
                File::open(state.path.join(name))?.read_to_end(&mut saved)?;
            }
            write_sparse(file, &saved)?;
            // Now, or the drive stores it later and holds up a launch meanwhile.
            file.sync_data()?;
            Ok(hash(&saved))
        };
        copy().map_err(failed)
    }

    /// Start a VMM and load `snapshot` into it, without running the guest. `disk`
    /// is the machine file, for a guest that was saved with software disks: it
    /// checks what it reads from there against the roots it was booted with.
    ///
    /// # Errors
    /// Refuses a changed snapshot, and a sandbox that cannot restore one.
    pub fn wait_from(
        &self,
        protocol: BootProtocol,
        disk: Option<File>,
        memory_mib: u32,
        snapshot: &Snapshot<'_>,
    ) -> Result<WaitingFirecracker, ProbeError> {
        self.require_snapshots()?;
        let failed = |_| ProbeError::new("Firecracker could not restore the guest");
        let memory_bytes = memory_mib as usize * 1024 * 1024;
        let length = snapshot.file.metadata().map_err(failed)?.len();
        let mut saved = vec![0; length.min(memory_bytes as u64 + MAX_STATE_BYTES) as usize];
        // Every restore shares one open file, so do not depend on its cursor.
        snapshot.file.read_exact_at(&mut saved, 0).map_err(failed)?;
        if (snapshot.hash)(&saved) != *snapshot.digest {
            return Err(ProbeError::new("snapshot does not match its digest"));
        }
        let (memory, devices) = saved
            .split_at_checked(memory_bytes)
            .ok_or_else(|| ProbeError::new("snapshot is incomplete"))?;
        // Its own copy, so nothing can change between this check and its use.
        let mut state = StateDir::stage_saved(&self.state_root, &self.program, memory, devices)
            .map_err(failed)?;
        drop(saved);
        state.drive = disk.map(disk::Drive::attach);
        state.memory_mib = memory_mib;
        let mut process = self
            .sandbox
            .confined(&state, &self.setup, Payload::Restore)
            .map_err(failed)?;
        let api = state.path.join(API);
        let deadline = Instant::now() + BOOT_TIMEOUT;
        process.connect(deadline, || connect_unix(&api))?;
        request(
            &api,
            "PUT",
            "/snapshot/load",
            r#"{"snapshot_path":"state","mem_backend":{"backend_type":"File","backend_path":"memory"},"resume_vm":false}"#,
        )?;
        Ok(WaitingFirecracker {
            process,
            state,
            protocol,
        })
    }
}

impl WaitingFirecracker {
    /// Run the guest. It gets the app only after it confirms new random state,
    /// and only through a VMM that passes the same checks as one that booted.
    ///
    /// # Errors
    /// Refuses an app the guest could not take, and a VM that does not resume.
    pub fn start<'a>(
        self,
        application: &'a [u8],
        application_digest: &'a [u8; 48],
    ) -> Result<FirecrackerVm<'a>, ProbeError> {
        let app = App::new(self.protocol, application, application_digest, true)?;
        let api = self.state.path.join(API);
        request(&api, "PATCH", "/vm", r#"{"state":"Resumed"}"#)?;
        fs::remove_file(api).map_err(|_| ProbeError::new("could not retire the API socket"))?;
        Ok(FirecrackerVm {
            process: self.process,
            app,
            phase: Phase::Boot(self.state, ApplicationGate::Verify),
        })
    }
}

/// Write `bytes` to an empty file, leaving out blocks of zeros. Those are most of a
/// guest that has only booted, and a drive that stores them holds up launches.
pub(super) fn write_sparse(file: &File, bytes: &[u8]) -> io::Result<()> {
    const ZEROS: [u8; 16 * 1024] = [0; 16 * 1024];
    file.set_len(bytes.len() as u64)?;
    for (index, block) in bytes.chunks(ZEROS.len()).enumerate() {
        if *block != ZEROS[..block.len()] {
            file.write_all_at(block, (index * ZEROS.len()) as u64)?;
        }
    }
    Ok(())
}

const API_TIMEOUT: Duration = Duration::from_secs(60);

/// Saving writes all of a guest's memory, so a deadline would cap how large a
/// machine a slow drive can keep warm. A VMM that exits still ends the request.
fn api_timeout(path: &str) -> Option<Duration> {
    (path != "/snapshot/create").then_some(API_TIMEOUT)
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

/// One request on its own connection. Firecracker answers 204 when it is done.
fn request(socket: &Path, method: &str, path: &str, body: &str) -> Result<(), ProbeError> {
    let exchange = |io: &mut dyn ReadWrite| {
        let length = body.len();
        io.write_all(
            format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {length}\r\n\r\n{body}"
            )
            .as_bytes(),
        )?;
        let mut status = [0; b"HTTP/1.1 204".len()];
        io.read_exact(&mut status)?;
        if &status == b"HTTP/1.1 204" {
            return Ok(None);
        }
        // Its own words, so an operator can tell what it refused.
        let mut reason = [0; 1024];
        let length = io.read(&mut reason)?;
        let reason = String::from_utf8_lossy(&reason[..length]);
        Ok(Some(reason.lines().last().unwrap_or_default().to_owned()))
    };
    let answer = connect_unix(socket).and_then(|mut stream| match api_timeout(path) {
        Some(timeout) => exchange(&mut DeadlineIo(&mut stream, Instant::now() + timeout)),
        None => exchange(&mut stream),
    });
    match answer {
        Ok(None) => Ok(()),
        Ok(Some(reason)) => Err(ProbeError::reported(format!(
            "Firecracker refused {path}: {reason}"
        ))),
        Err::<_, io::Error>(_) => Err(ProbeError::new("Firecracker did not answer a request")),
    }
}

#[cfg(test)]
#[path = "snapshot_tests.rs"]
mod tests;
