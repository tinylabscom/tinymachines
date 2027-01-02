//! Bounded raw carrier I/O. Application framing belongs to the runtime.

use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::ops::Range;
use std::os::unix::net::UnixStream;
use std::time::Instant;

use super::{
    CHUNK, DeadlineIo, FirecrackerVm, MAILBOX_ACK, POLL, Phase, STOP_TIMEOUT, expect_finished,
    retry_later,
};
use crate::ProbeError;
use crate::backends::MailboxProgress;

pub(super) struct Mailbox {
    data: UnixStream,
    // PID 1's shutdown channel: never interpret carrier bytes as FINISHED.
    finish: UnixStream,
    rx: Box<[u8; CHUNK]>,
    pending: Range<usize>,
    closed: bool,
}

impl FirecrackerVm<'_> {
    /// Release the ready mailbox relay after the caller has recorded readiness.
    ///
    /// # Errors
    /// Requires a ready mailbox VM and a writable boot stream.
    pub fn begin_mailbox(&mut self) -> Result<(), ProbeError> {
        if std::mem::take(&mut self.carried) && matches!(self.phase, Phase::Mailbox(_)) {
            return Ok(());
        }
        let phase = std::mem::replace(&mut self.phase, Phase::Failed);
        let Phase::Ready { mut data, finish } = phase else {
            self.phase = phase;
            return Err(ProbeError::new("mailbox requires observed boot readiness"));
        };
        DeadlineIo(&mut data, Instant::now() + STOP_TIMEOUT)
            .write_all(&[MAILBOX_ACK])
            .and_then(|()| data.set_nonblocking(true))
            .map_err(|_| ProbeError::new("could not acknowledge mailbox readiness"))?;
        self.phase = Phase::Mailbox(Mailbox::new(data, finish));
        Ok(())
    }

    fn mailbox(&mut self) -> Result<&mut Mailbox, ProbeError> {
        match &mut self.phase {
            Phase::Mailbox(mailbox) => Ok(mailbox),
            _ => Err(ProbeError::new("mailbox is not running")),
        }
    }

    /// Attempt one nonblocking write. A zero count means no bytes were queued.
    ///
    /// # Errors
    /// Requires an active stream; a broken connection cannot be resumed.
    pub fn queue_mailbox_tx(&mut self, bytes: &[u8]) -> Result<usize, ProbeError> {
        let mailbox = self.mailbox()?;
        if !mailbox.closed {
            match mailbox.data.write(&bytes[..bytes.len().min(CHUNK)]) {
                Ok(n) if n != 0 || bytes.is_empty() => return Ok(n),
                Err(error) if retry_later(&error) => return Ok(0),
                _ => {}
            }
        }
        self.phase = Phase::Failed;
        Err(ProbeError::new("guest mailbox write failed"))
    }

    /// Fetch at most one chunk. Draining RX cannot starve the caller's deadline
    /// checks, even if the guest sends forever. Firecracker runs independently.
    ///
    /// # Errors
    /// Requires an active mailbox without a transport failure.
    pub fn run_mailbox_slice(&mut self) -> Result<MailboxProgress, ProbeError> {
        let mailbox = self.mailbox()?;
        if mailbox.pending.is_empty() && !mailbox.closed {
            match mailbox.data.read(&mut *mailbox.rx) {
                Ok(0) => mailbox.closed = true,
                Ok(n) => mailbox.pending = 0..n,
                Err(error) if retry_later(&error) => std::thread::sleep(POLL),
                Err(_) => {
                    self.phase = Phase::Failed;
                    return Err(ProbeError::new("guest mailbox read failed"));
                }
            }
        }
        Ok(if mailbox.closed {
            MailboxProgress::PeerClosed
        } else {
            MailboxProgress::Running
        })
    }

    /// Drain bytes fetched by the last slice without reading the socket.
    ///
    /// # Errors
    /// Requires an active mailbox.
    pub fn read_mailbox_rx(&mut self, out: &mut [u8]) -> Result<usize, ProbeError> {
        let mailbox = self.mailbox()?;
        let n = out.len().min(mailbox.pending.len());
        let start = mailbox.pending.start;
        out[..n].copy_from_slice(&mailbox.rx[start..start + n]);
        mailbox.pending.start += n;
        Ok(n)
    }
}

impl Mailbox {
    /// Over a nonblocking `data` stream that has nothing unread.
    pub(super) fn new(data: UnixStream, finish: UnixStream) -> Self {
        Self {
            data,
            finish,
            rx: Box::new([0; CHUNK]),
            pending: 0..0,
            closed: false,
        }
    }

    /// The data stream, blocking, of a mailbox with nothing in it. The finish
    /// stream is dropped: a save ends it anyway.
    pub(super) fn into_idle_data(mut self) -> io::Result<UnixStream> {
        if !self.pending.is_empty() || self.closed {
            return Err(io::ErrorKind::InvalidData.into());
        }
        require_idle(&mut self.data)?;
        Ok(self.data)
    }

    pub(super) fn finish(self, deadline: Instant) -> io::Result<()> {
        if !self.pending.is_empty() || self.closed {
            return Err(io::ErrorKind::InvalidData.into());
        }
        finish(self.data, self.finish, deadline)
    }
}

pub(super) fn finish(
    mut data: UnixStream,
    mut finish: UnixStream,
    deadline: Instant,
) -> io::Result<()> {
    // A preexisting finish, a closed witness, or unread carrier bytes cannot
    // establish an orderly stop at an idle invocation boundary.
    require_idle(&mut finish)?;
    require_idle(&mut data)?;
    data.shutdown(Shutdown::Write)?;
    expect_eof(&mut DeadlineIo(&mut data, deadline))?;
    drop(data);
    let mut witness = DeadlineIo(&mut finish, deadline);
    expect_finished(&mut witness)?;
    witness.0.shutdown(Shutdown::Write)?;
    expect_eof(&mut witness)
}

/// Refuse both unexpected bytes and preexisting EOF; return a blocking socket
/// for the deadline-bounded shutdown exchange.
pub(super) fn require_idle(channel: &mut UnixStream) -> io::Result<()> {
    channel.set_nonblocking(true)?;
    match channel.read(&mut [0]) {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => channel.set_nonblocking(false),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

fn expect_eof(reader: &mut impl Read) -> io::Result<()> {
    loop {
        match reader.read(&mut [0]) {
            Ok(0) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
            Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
        }
    }
}
