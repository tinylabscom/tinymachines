//! Private native VM mechanics. The owning broker retains all evidence and grants.

#[cfg(target_os = "linux")]
#[path = "worker/firecracker.rs"]
mod native;
#[cfg(not(target_os = "linux"))]
#[path = "worker/hvf.rs"]
mod native;

#[cfg(test)]
#[path = "../../tests/support/mailbox_worker.rs"]
pub(crate) mod tests;

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::process::ExitStatus;
use std::time::{Duration, Instant};

use tm_package::MAX_MEMBER_BYTES;
use tm_vmm::local_peer::{receive_with_files, send_with_files};
use tm_vmm::{
    BootInputs, BootProtocol, DISK_HASH_BYTES, MailboxProgress, RunningVm, Stop, Stopped,
};

use native::NativeChild;
pub use native::run;
#[cfg(not(target_os = "linux"))]
pub use native::run_builder;

/// Private subcommand consumed before the public CLI parser.
#[doc(hidden)]
pub const ARG: &str = "__tm-mailbox-worker";

pub(crate) const HELLO: &[u8; 8] = b"TMWORK07";
const WAIT_READY: u8 = 1;
const BEGIN: u8 = 2;
const QUEUE_TX: u8 = 3;
const PUMP: u8 = 4;
const READ_RX: u8 = 5;
const STOP: u8 = 6;
const TIMER_OFFSET: u8 = 7;
/// Save the running VM into the file that follows.
const SAVE: u8 = 8;
/// Carry on from a saved guest that waits for its app.
const RESTORE: u8 = 4;
/// Run a copy of a saved running guest.
const COPY: u8 = 5;
/// The reply to a stop whose VM may still exist.
const STOP_UNCONFIRMED: u8 = 6;
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const CHUNK: usize = 4096;

use super::native::MailboxTransport;

pub(crate) struct Worker {
    // Closed before the owner is dropped, so that the worker can end by itself.
    wire: UnixStream,
    owner: Owner,
    synchronized: bool,
}

/// Whose child the worker process is. Dropping either kind ends it, which is not
/// confirmation that it destroyed its VM.
enum Owner {
    /// Ours, killed and reaped when this is dropped.
    Us(NativeChild),
    /// A warm host's. It hears that the guest is ready on this connection, and
    /// kills and reaps the worker once we close it.
    WarmHost(UnixStream),
}

/// A worker that another process is driving, and our connection to that process.
pub(crate) struct Lent {
    child: NativeChild,
    borrower: UnixStream,
}

impl Lent {
    /// Block until the borrower's guest is ready, or the borrower is gone.
    pub(crate) fn wait_ready(&mut self) {
        let _ = self.borrower.read(&mut [0]);
    }

    /// Block until the borrower is done, then end the worker if it is still there.
    pub(crate) fn wait_done(mut self) {
        while matches!(self.borrower.read(&mut [0]), Ok(1)) {}
        // It hears that too, and leaves nothing behind if it can end by itself.
        let _ = exited(&mut self.child);
        if let Err(error) = self.child.terminate() {
            tracing::debug!(kind = ?error.kind(), "could not terminate and reap a lent worker");
        }
    }
}

impl Worker {
    /// Hand this waiting worker to the process at the other end of `borrower`,
    /// with `message`. From here on only that process can drive it.
    pub(crate) fn lend(self, mut borrower: UnixStream, message: &[u8]) -> io::Result<Lent> {
        let Owner::Us(child) = self.owner else {
            return Err(invalid());
        };
        send_with_files(&mut borrower, message, &[self.wire.as_fd()])?;
        borrower.set_read_timeout(None)?;
        Ok(Lent { child, borrower })
    }

    /// Take over a worker that was handed to us by [`lend`](Self::lend).
    pub(crate) fn borrowed(wire: UnixStream, host: UnixStream) -> Self {
        Self {
            owner: Owner::WarmHost(host),
            wire,
            synchronized: true,
        }
    }

    /// Send an admitted launch's app to a worker whose saved guest lacks only that.
    /// The worker checks it against the digest it was prepared with.
    pub(crate) fn resume(mut self, app: &[u8]) -> io::Result<Self> {
        write_field(&mut self.wire, app)?;
        read_ack(&mut self.wire)?;
        Ok(self)
    }

    pub(crate) fn wait_ready(&mut self) -> io::Result<()> {
        // A guest that is not ready is an answer, not a broken exchange: the
        // worker can still be asked to destroy it and confirm that.
        let ready = self.exchange(|wire| {
            wire.write_all(&[WAIT_READY])?;
            match read_byte(wire)? {
                0 => Ok(true),
                1 => Ok(false),
                _ => Err(invalid()),
            }
        })?;
        if ready {
            if let Owner::WarmHost(host) = &mut self.owner {
                // Only so that it can prepare the next VM; this one is ready either way.
                let _ = host.write_all(&[0]);
            }
            Ok(())
        } else {
            Err(io::Error::other("the guest never reported ready"))
        }
    }

    pub(crate) fn stop(mut self, authorization: Stop) -> io::Result<Stopped> {
        let stopped = self.exchange(|wire| {
            let acknowledge = authorization == Stop::AcknowledgeReady;
            wire.write_all(&[STOP, u8::from(acknowledge)])?;
            match read_byte(wire)? {
                0 => Ok(Stopped::HostDestroyed),
                1 => Ok(Stopped::GuestPoweredOff),
                2 => Ok(Stopped::DiskRefused),
                3 => Ok(Stopped::FinishUnconfirmed),
                4 => Ok(Stopped::ExitUnconfirmed),
                5 => Ok(Stopped::ExitFailed),
                STOP_UNCONFIRMED => Err(io::Error::other(
                    "the worker could not confirm that the VM was destroyed",
                )),
                _ => Err(invalid()),
            }
        })?;
        self.finish()?;
        Ok(stopped)
    }

    /// Wait for a worker that has answered to exit cleanly.
    fn finish(&mut self) -> io::Result<()> {
        let Owner::Us(child) = &mut self.owner else {
            // Not our child, so no exit status. It holds the only other end of the
            // wire until it exits, and it already confirmed what it did.
            return match self.wire.read(&mut [0])? {
                0 => Ok(()),
                _ => Err(invalid()),
            };
        };
        if exited(child)?.success() {
            Ok(())
        } else {
            Err(invalid())
        }
    }

    fn exchange<T>(&mut self, f: impl FnOnce(&mut UnixStream) -> io::Result<T>) -> io::Result<T> {
        if !self.synchronized {
            return Err(invalid());
        }
        let result = f(&mut self.wire);
        // A truncated exchange cannot be interpreted as the result of a
        // later operation, especially a teardown result.
        self.synchronized = result.is_ok();
        result
    }
}

impl Worker {
    pub(crate) fn begin_mailbox(&mut self) -> io::Result<()> {
        self.exchange(|wire| {
            wire.write_all(&[BEGIN])?;
            read_ack(wire)
        })
    }

    pub(crate) fn queue_mailbox_tx(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let bytes = &bytes[..bytes.len().min(CHUNK)];
        self.exchange(|wire| {
            wire.write_all(&[QUEUE_TX])?;
            write_field(wire, bytes)?;
            read_count(wire, bytes.len())
        })
    }

    pub(crate) fn run_mailbox_slice(&mut self) -> io::Result<MailboxProgress> {
        self.exchange(|wire| {
            wire.write_all(&[PUMP])?;
            match read_byte(wire)? {
                0 => Ok(MailboxProgress::Running),
                1 => Ok(MailboxProgress::PeerClosed),
                2 => Ok(MailboxProgress::GuestPoweredOff),
                _ => Err(invalid()),
            }
        })
    }

    pub(crate) fn read_mailbox_rx(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let cap = bytes.len().min(CHUNK);
        self.exchange(|wire| {
            wire.write_all(&[READ_RX])?;
            write_count(wire, cap)?;
            let len = read_count(wire, cap)?;
            wire.read_exact(&mut bytes[..len])?;
            Ok(len)
        })
    }

    /// Have the worker save its running VM into the empty `file`. It may hold
    /// no other file than those it was started with, so this one is sent to it.
    pub(crate) fn save(&mut self, file: &File) -> io::Result<[u8; DISK_HASH_BYTES]> {
        let saved = self.exchange(|wire| {
            wire.write_all(&[SAVE])?;
            send_with_files(wire, &[SAVE], &[file.as_fd()])?;
            // How long it takes grows with the guest's memory.
            let limit = wire.read_timeout()?;
            wire.set_read_timeout(None)?;
            let saved = match read_byte(wire)? {
                0 => Some(read_digest(wire)?),
                1 => None,
                _ => return Err(invalid()),
            };
            wire.set_read_timeout(limit)?;
            Ok(saved)
        })?;
        saved.ok_or_else(|| io::Error::other("the worker could not save the VM"))
    }

    pub(crate) fn vtimer_offset(&mut self) -> io::Result<Option<u64>> {
        self.exchange(|wire| {
            wire.write_all(&[TIMER_OFFSET])?;
            match read_byte(wire)? {
                0 => Ok(None),
                1 => {
                    let mut offset = [0; 8];
                    wire.read_exact(&mut offset)?;
                    Ok(Some(u64::from_be_bytes(offset)))
                }
                _ => Err(invalid()),
            }
        })
    }
}

/// Wait for a child that has nothing left to do.
fn exited(child: &mut NativeChild) -> io::Result<ExitStatus> {
    let deadline = Instant::now() + IO_TIMEOUT;
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    Err(io::ErrorKind::TimedOut.into())
}

fn read_protocol(input: &mut impl Read) -> io::Result<BootProtocol> {
    match read_byte(input)? {
        1 => Ok(BootProtocol::Mailbox),
        _ => Err(invalid()),
    }
}

fn protocol_byte(protocol: BootProtocol) -> io::Result<u8> {
    match protocol {
        BootProtocol::Mailbox => Ok(1),
        _ => Err(invalid()),
    }
}

/// Our own socket from the parent, as standard input and output.
fn parent() -> io::Result<(UnixStream, UnixStream)> {
    // No read timeout: an idle run has nothing to send for as long as it lives,
    // and losing the parent closes the socket.
    let input = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    let output = UnixStream::from(io::stdout().as_fd().try_clone_to_owned()?);
    input.peer_addr()?;
    output.peer_addr()?;
    if !input.local_addr()?.is_unnamed() || !output.local_addr()?.is_unnamed() {
        return Err(invalid());
    }
    output.set_write_timeout(Some(IO_TIMEOUT))?;
    Ok((input, output))
}

/// What the parent sends: bytes, and now and then a file.
trait Wire: Read {
    fn file(&mut self) -> io::Result<File>;
}

impl Wire for UnixStream {
    fn file(&mut self) -> io::Result<File> {
        let mut files = receive_with_files(self, &mut [0])?;
        match (files.pop(), files.is_empty()) {
            (Some(file), true) => Ok(file.into()),
            _ => Err(invalid()),
        }
    }
}

impl Wire for &UnixStream {
    fn file(&mut self) -> io::Result<File> {
        self.try_clone()?.file()
    }
}

/// Bytes held in memory carry no file.
impl Wire for &[u8] {
    fn file(&mut self) -> io::Result<File> {
        Err(invalid())
    }
}

/// Serve the parent until it is done with the VM, and report the teardown.
fn serve(mut vm: impl RunningVm, mut input: impl Wire, mut output: impl Write) -> io::Result<()> {
    let result = drive(&mut vm, &mut input, &mut output);
    // Anything but an explicit stop destroys the guest without acknowledging it.
    let authorization = *result
        .as_ref()
        .ok()
        .and_then(Option::as_ref)
        .unwrap_or(&Stop::Abort);
    let stopped = vm.stop(authorization);
    // Only a parent that asked for the stop is waiting to hear how it went.
    if matches!(result, Ok(Some(_))) {
        output.write_all(&[match stopped {
            Ok(Stopped::HostDestroyed) => 0,
            Ok(Stopped::GuestPoweredOff) => 1,
            Ok(Stopped::DiskRefused) => 2,
            Ok(Stopped::FinishUnconfirmed) => 3,
            Ok(Stopped::ExitUnconfirmed) => 4,
            Ok(Stopped::ExitFailed) => 5,
            Err(_) => STOP_UNCONFIRMED,
        }])?;
    }
    stopped.map_err(io::Error::other)?;
    result.map(drop)
}

/// Serve the parent until it asks to stop, or goes away.
fn drive(
    vm: &mut impl RunningVm,
    input: &mut impl Wire,
    output: &mut impl Write,
) -> io::Result<Option<Stop>> {
    let mut buffer = [0; CHUNK];
    output.write_all(&[0])?;
    loop {
        match read_byte(input) {
            Ok(WAIT_READY) => {
                let ready = vm.wait_ready().is_ok();
                output.write_all(&[u8::from(!ready)])?;
            }
            Ok(BEGIN) => {
                vm.begin()?;
                output.write_all(&[0])?;
            }
            Ok(QUEUE_TX) => {
                let len = read_count(input, CHUNK)?;
                input.read_exact(&mut buffer[..len])?;
                write_count(output, vm.queue_tx(&buffer[..len])?)?;
            }
            Ok(PUMP) => output.write_all(&[match vm.pump()? {
                MailboxProgress::Running => 0,
                MailboxProgress::PeerClosed => 1,
                MailboxProgress::GuestPoweredOff => 2,
            }])?,
            Ok(READ_RX) => {
                let cap = read_count(input, CHUNK)?;
                let len = vm.read_rx(&mut buffer[..cap])?;
                write_field(output, &buffer[..len])?;
            }
            Ok(STOP) => {
                return match read_byte(input)? {
                    0 => Ok(Some(Stop::Abort)),
                    1 => Ok(Some(Stop::AcknowledgeReady)),
                    _ => Err(invalid()),
                };
            }
            Ok(SAVE) => {
                let file = input.file()?;
                match vm.save(&file, crate::disk::hash) {
                    Ok(digest) => {
                        output.write_all(&[0])?;
                        output.write_all(&digest)?;
                    }
                    Err(error) => {
                        tracing::debug!(%error, "the VM was not saved");
                        output.write_all(&[1])?;
                    }
                }
            }
            Ok(TIMER_OFFSET) => match RunningVm::vtimer_offset(vm) {
                Ok(Some(offset)) => {
                    output.write_all(&[1])?;
                    output.write_all(&offset.to_be_bytes())?;
                }
                Ok(None) | Err(_) => output.write_all(&[0])?,
            },
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(error) => return Err(error),
            Ok(_) => return Err(invalid()),
        }
    }
}

fn read_digest(input: &mut impl Read) -> io::Result<[u8; 48]> {
    let mut digest = [0; 48];
    input.read_exact(&mut digest)?;
    Ok(digest)
}

/// The caller supplies admitted bytes, not the digest to check them against.
fn read_admitted_app(input: &mut impl Read, expected: &[u8; 48]) -> io::Result<Vec<u8>> {
    let app = read_field(input, MAX_MEMBER_BYTES)?;
    if tm_package::PackageDigest::of(&app).as_bytes() != expected {
        return Err(invalid());
    }
    Ok(app)
}

fn read_byte(stream: &mut impl Read) -> io::Result<u8> {
    let mut byte = [0];
    stream.read_exact(&mut byte)?;
    Ok(byte[0])
}

fn read_ack(stream: &mut impl Read) -> io::Result<()> {
    if read_byte(stream)? == 0 {
        Ok(())
    } else {
        Err(invalid())
    }
}

fn write_count(stream: &mut impl Write, count: usize) -> io::Result<()> {
    stream.write_all(&u32::try_from(count).map_err(|_| invalid())?.to_be_bytes())
}

fn read_count(stream: &mut impl Read, bound: usize) -> io::Result<usize> {
    let mut bytes = [0; 4];
    stream.read_exact(&mut bytes)?;
    let count = u32::from_be_bytes(bytes) as usize;
    if count > bound {
        return Err(invalid());
    }
    Ok(count)
}

// macOS refuses a single socket transfer of 2 GiB or more, and a builder's
// base image reaches that, so fields move in pieces.
const PIECE: usize = 1 << 20;

fn write_field(stream: &mut impl Write, value: &[u8]) -> io::Result<()> {
    write_count(stream, value.len())?;
    value
        .chunks(PIECE)
        .try_for_each(|piece| stream.write_all(piece))
}

fn read_field(stream: &mut impl Read, bound: usize) -> io::Result<Vec<u8>> {
    let mut value = vec![0; read_count(stream, bound)?];
    value
        .chunks_mut(PIECE)
        .try_for_each(|piece| stream.read_exact(piece))?;
    Ok(value)
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid native mailbox worker exchange",
    )
}
