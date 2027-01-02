//! The worker on Linux: it owns one restored Firecracker VM, so that a warm host
//! can hand the VM over. The VM is confined exactly as one that a launch boots
//! itself; a launch that boots its VM needs no worker.

use std::ffi::OsStr;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use super::*;
use tm_vmm::Snapshot;
use tm_vmm::backends::{Firecracker, FirecrackerSandbox};

const MAX_PATH: usize = 4096;

/// A worker process of ours, reaped when this is dropped. By then our end of its
/// socket is closed, so it first gets to remove its VM's files.
pub(super) struct NativeChild(pub(super) Child);

impl NativeChild {
    pub(super) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.0.try_wait()
    }

    pub(super) fn terminate(&mut self) -> io::Result<()> {
        self.0.kill()?;
        self.0.wait().map(drop)
    }
}

impl Drop for NativeChild {
    fn drop(&mut self) {
        let _ = exited(self);
        let _ = self.terminate();
    }
}

impl Worker {
    /// Start the worker that will carry on from `snapshot`, before any launch is
    /// admitted. Returns once the paused VM is loaded. It has no app yet, and it
    /// may outlive this process group's terminal: see [`Worker::lend`].
    pub(crate) fn ready_from(
        program: &Path,
        vmm: &Firecracker,
        inputs: &BootInputs<'_>,
        snapshot: &Snapshot<'_>,
    ) -> io::Result<Self> {
        Self::saved(RESTORE, program, vmm, inputs, snapshot)
    }

    /// Start a worker that runs a copy of the guest `snapshot` was saved from,
    /// which has its app already. Returns once the copy has new random state.
    #[expect(dead_code, reason = "the clone request is not built yet")]
    pub(crate) fn copy_from(
        program: &Path,
        vmm: &Firecracker,
        inputs: &BootInputs<'_>,
        snapshot: &Snapshot<'_>,
    ) -> io::Result<Self> {
        Self::saved(COPY, program, vmm, inputs, snapshot)
    }

    fn saved(
        session: u8,
        program: &Path,
        vmm: &Firecracker,
        inputs: &BootInputs<'_>,
        snapshot: &Snapshot<'_>,
    ) -> io::Result<Self> {
        // The one sandbox that can carry on from a saved guest, and the worker's.
        if vmm.sandbox() != FirecrackerSandbox::Namespaces {
            return Err(invalid());
        }
        let (wire, inherited) = UnixStream::pair()?;
        wire.set_read_timeout(Some(IO_TIMEOUT))?;
        wire.set_write_timeout(Some(IO_TIMEOUT))?;
        let inherited = OwnedFd::from(inherited);
        let mut command = Command::new(program);
        command
            .arg(ARG)
            .env_clear()
            .stdin(Stdio::from(inherited.try_clone()?))
            .stdout(Stdio::from(inherited))
            .stderr(Stdio::null())
            .process_group(0);
        if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
            command.env("LLVM_PROFILE_FILE", profile);
        }
        let mut worker = Self {
            wire,
            owner: Owner::Us(NativeChild(command.spawn()?)),
            synchronized: true,
        };
        // Our copies of the worker's end must close, or we would not hear it end.
        drop(command);
        let wire = &mut worker.wire;
        // Every software disk is in the one machine file.
        let mut files = vec![snapshot.file.as_fd()];
        files.extend(
            inputs
                .software_disks
                .iter()
                .flatten()
                .take(1)
                .map(|disk| disk.file.as_fd()),
        );
        send_with_files(wire, HELLO, &files)?;
        wire.write_all(&[session, protocol_byte(inputs.protocol)?])?;
        wire.write_all(&inputs.memory_mib.to_be_bytes())?;
        wire.write_all(snapshot.digest)?;
        wire.write_all(inputs.application_digest)?;
        write_field(wire, vmm.program())?;
        write_field(wire, vmm.state_root().as_os_str().as_bytes())?;
        // A copy is running by the time it answers, which grows with its memory.
        if session == COPY {
            wire.set_read_timeout(None)?;
        }
        read_ack(wire)?;
        wire.set_read_timeout(Some(IO_TIMEOUT))?;
        Ok(worker)
    }
}

/// Own one restored VM for whoever holds the other end of our socket.
///
/// # Errors
/// Refuses non-socket stdio, invalid framing, a changed snapshot, and a VM that
/// cannot be confined, loaded or stopped.
#[doc(hidden)]
pub fn run() -> io::Result<()> {
    // The VM waits where it is loaded, and a launch resumes it there.
    tm_vmm::use_fast_cores();
    let (mut input, output) = parent()?;
    let mut magic = [0; HELLO.len()];
    let files = receive_with_files(&mut input, &mut magic)?;
    if &magic != HELLO {
        return Err(invalid());
    }
    let mut files = files.into_iter().map(File::from);
    let file = files.next().ok_or_else(invalid)?;
    restore(input, output, &file, files.next())
}

fn restore(
    mut input: impl Wire,
    mut output: impl Write,
    file: &File,
    disk: Option<File>,
) -> io::Result<()> {
    let session = read_byte(&mut input)?;
    if session != RESTORE && session != COPY {
        return Err(invalid());
    }
    let protocol = read_protocol(&mut input)?;
    let mut memory_mib = [0; 4];
    input.read_exact(&mut memory_mib)?;
    let digest = read_digest(&mut input)?;
    let app_digest = read_digest(&mut input)?;
    let program = read_field(&mut input, MAX_MEMBER_BYTES)?;
    let root = read_field(&mut input, MAX_PATH)?;
    let snapshot = Snapshot {
        file,
        digest: &digest,
        hash: crate::disk::hash,
    };
    let mut vmm = Firecracker::new(program, OsStr::from_bytes(&root).into());
    if session == COPY {
        // So that a copy can be copied in turn.
        vmm = vmm.saveable();
    }
    let waiting = vmm
        .wait_from(protocol, disk, u32::from_be_bytes(memory_mib), &snapshot)
        .map_err(io::Error::other)?;
    if session == COPY {
        // Its app is in its memory, so it gets no other.
        let vm = waiting.carry_on().map_err(io::Error::other)?;
        return serve(vm, input, output);
    }
    output.write_all(&[0])?;
    // Until an app comes, this process holds a paused VM and waits. Its owner
    // going away ends the wait, and with it the VM and its files.
    let app = read_admitted_app(&mut input, &app_digest)?;
    let vm = waiting.start(&app, &app_digest).map_err(io::Error::other)?;
    serve(vm, input, output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_damaged_request_or_snapshot_never_loads_a_vm() -> io::Result<()> {
        let file = File::open(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))?;
        let field = |bytes: &[u8]| {
            let mut field = Vec::new();
            write_field(&mut field, bytes).expect("frame");
            field
        };
        let memory = 128_u32.to_be_bytes();
        let frame = |session: &[u8], program: &[u8]| {
            let root = std::env::temp_dir();
            let root = field(root.as_os_str().as_bytes());
            // No file has this digest.
            [session, &memory, &[0; 96], &field(program), &root].concat()
        };
        let whole = frame(&[RESTORE, 1], b"program");
        for bad in [
            &frame(&[RESTORE + 2, 1], b"program")[..],
            &frame(&[COPY, 1], b"program"),
            &frame(&[RESTORE, 9], b"program"),
            &whole[..whole.len() - 1],
            &whole,
        ] {
            let mut output = Vec::new();
            assert!(restore(bad, &mut output, &file, None).is_err());
            assert!(output.is_empty(), "the worker answered as if a VM waits");
        }
        Ok(())
    }
}
