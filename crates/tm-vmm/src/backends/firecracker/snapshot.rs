//! Save a guest and carry on from one: a guest that waits for its app, or a
//! running one that was started [saveable](Firecracker::saveable).
//!
//! Only the namespace sandbox is qualified for this. Both VMs run under the same
//! confinement as any other, plus Firecracker's API socket, which only this host
//! can reach. It is gone before a warm guest is sent anything, and stays for as
//! long as a saveable guest runs.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use super::confine::Payload;
use super::mailbox::{self, Mailbox};
use super::{
    App, ApplicationGate, BOOT_TIMEOUT, DeadlineIo, Firecracker, FirecrackerSandbox, FirecrackerVm,
    Phase, Process, STOP_TIMEOUT, StateDir, confine, connect_unix, dial, disk, reseed, validate,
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
        request(&api, "PUT", "/snapshot/create", CREATE)?;
        process
            .destroy()
            .map_err(|_| ProbeError::new("could not confirm Firecracker exit"))?;
        let digest = copy_out(&state, file, hash).map_err(failed)?;
        // Now, or the drive stores it later and holds up a launch meanwhile.
        file.sync_data().map_err(failed)?;
        Ok(digest)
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
        state.saveable = self.saveable;
        let payload = if self.saveable {
            Payload::Copy
        } else {
            Payload::Restore
        };
        let mut process = self
            .sandbox
            .confined(&state, &self.setup, payload)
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
            phase: Phase::Boot(Box::new(self.state), ApplicationGate::Verify),
            kept: None,
            carried: false,
        })
    }

    /// Run a copy of a guest that [`FirecrackerVm::save`] saved. It has its app
    /// already. It takes messages once it confirms new random state.
    ///
    /// # Errors
    /// Refuses a VM not loaded by a saveable backend, and a guest that does not
    /// come back or confirm.
    pub fn carry_on(mut self) -> Result<FirecrackerVm<'static>, ProbeError> {
        if !self.state.saveable {
            return Err(ProbeError::new("only a saveable backend runs a copy"));
        }
        let deadline = Instant::now() + BOOT_TIMEOUT;
        // The app is already in its memory, so the checks come before it runs.
        confine::verify_application_gate(&self.process, true, deadline)
            .map_err(|e| ProbeError::reported(format!("VMM thread filters not verified: {e}")))?;
        request(
            &self.state.path.join(API),
            "PATCH",
            "/vm",
            r#"{"state":"Resumed"}"#,
        )?;
        let (mut data, finish) = reconnect(&mut self.process, &self.state, deadline)?;
        reseed(&mut DeadlineIo(&mut data, deadline))
            .and_then(|()| data.set_nonblocking(true))
            .map_err(|_| ProbeError::new("the copy did not confirm new random state"))?;
        if let Some(vmm) = &self.process.payload {
            let _ = crate::cores::use_every_core(vmm.pid);
        }
        Ok(FirecrackerVm {
            process: self.process,
            // Never sent: the guest's app is in its saved memory.
            app: App {
                protocol: self.protocol,
                bytes: &[],
                digest: &[0; 48],
                restored: true,
            },
            phase: Phase::Mailbox(Mailbox::new(data, finish)),
            kept: Some(Box::new(self.state)),
            carried: true,
        })
    }
}

impl FirecrackerVm<'_> {
    /// Pause this VM, save it to the empty `file` and let it carry on. Returns
    /// the digest of what was saved, for [`Firecracker::wait_from`].
    ///
    /// Call it between submissions: the guest takes the word to hold only then.
    /// A failure after that word leaves a VM that can only be stopped.
    ///
    /// # Errors
    /// Refuses a VM not started saveable or not idle in its mailbox, and fails
    /// if it cannot be saved or does not come back.
    pub fn save(
        &mut self,
        file: &File,
        hash: DiskHash,
    ) -> Result<[u8; DISK_HASH_BYTES], ProbeError> {
        if self.kept.is_none() {
            return Err(ProbeError::new("this VM was not started to be saved"));
        }
        let Phase::Mailbox(mailbox) = std::mem::replace(&mut self.phase, Phase::Failed) else {
            return Err(ProbeError::new("mailbox is not running"));
        };
        let Some(state) = &self.kept else {
            unreachable!("checked above")
        };
        let failed = |_| ProbeError::new("the guest did not hold for a save");
        let mut data = mailbox.into_idle_data().map_err(failed)?;
        let mut held = [0; 8];
        let mut io = DeadlineIo(&mut data, Instant::now() + STOP_TIMEOUT);
        io.write_all(&HOLD).map_err(failed)?;
        io.read_exact(&mut held).map_err(failed)?;
        if &held != b"TMHELD01" {
            return Err(ProbeError::new("the guest did not hold for a save"));
        }
        drop(data);
        let api = state.path.join(API);
        request(&api, "PATCH", "/vm", r#"{"state":"Paused"}"#)?;
        let created = request(&api, "PUT", "/snapshot/create", CREATE);
        // It carries on even if it could not be saved.
        request(&api, "PATCH", "/vm", r#"{"state":"Resumed"}"#)?;
        let deadline = Instant::now() + BOOT_TIMEOUT;
        let (mut data, finish) = reconnect(&mut self.process, state, deadline)?;
        let mut back = [0; 8];
        let mut io = DeadlineIo(&mut data, deadline);
        io.write_all(b"TMBACK01")
            .and_then(|()| io.read_exact(&mut back))
            .map_err(failed)?;
        if &back != b"TMBACKOK" {
            return Err(ProbeError::new("the guest did not carry on"));
        }
        data.set_nonblocking(true).map_err(failed)?;
        self.phase = Phase::Mailbox(Mailbox::new(data, finish));
        created?;
        let digest = copy_out(state, file, hash);
        for name in SAVED {
            let _ = fs::remove_file(state.path.join(name));
        }
        digest.map_err(|_| ProbeError::new("Firecracker could not save the guest"))
    }
}

/// The word to hold: a length no mailbox frame has.
const HOLD: [u8; 4] = [0xff; 4];
const SAVED: [&str; 2] = ["sockets/memory", "sockets/state"];
const CREATE: &str =
    r#"{"snapshot_type":"Full","mem_file_path":"sockets/memory","snapshot_path":"sockets/state"}"#;

/// Write what Firecracker saved to `file`, and return its digest.
fn copy_out(state: &StateDir, file: &File, hash: DiskHash) -> io::Result<[u8; DISK_HASH_BYTES]> {
    let memory = u64::from(state.memory_mib) << 20;
    let mut saved = Vec::new();
    // The VMM writes these, so neither its sizes nor what a name is are taken on trust.
    for (name, sizes) in SAVED
        .into_iter()
        .zip([memory..=memory, 0..=MAX_STATE_BYTES])
    {
        let source = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(state.path.join(name))?;
        let regular = source.metadata()?.is_file();
        let read = source.take(sizes.end() + 1).read_to_end(&mut saved)?;
        if !regular || !sizes.contains(&(read as u64)) {
            return Err(io::Error::other("the VMM saved something else"));
        }
    }
    write_sparse(file, &saved)?;
    Ok(hash(&saved))
}

/// New data and finish streams to a guest that holds, whose old ones are gone.
fn reconnect(
    process: &mut Process,
    state: &StateDir,
    deadline: Instant,
) -> Result<(UnixStream, UnixStream), ProbeError> {
    let socket = state.path.join("sockets/v.sock");
    let mut finish = process.connect(deadline, || dial(&socket, 4051, deadline))?;
    let data = process.connect(deadline, || dial(&socket, 4050, deadline))?;
    mailbox::require_idle(&mut finish)
        .map_err(|_| ProbeError::new("invalid mailbox finish channel after a save"))?;
    Ok((data, finish))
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
