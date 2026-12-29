//! A single-use subreaper for one Linux provider tree. The `Child` returned by
//! std denotes the guardian; only its child returns from the final pre-exec hook.

use std::io;
use std::net::Shutdown;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};

mod child;
mod identity;
#[cfg(test)]
mod tests;

/// Cleanup reached ECHILD, but the launch did not finish cleanly.
pub(crate) const DRAINED: i32 = 1;

#[derive(Debug)]
pub(crate) struct Guardian {
    control: UnixStream,
    provider: i32,
    identity: OwnedFd,
}

impl Guardian {
    pub(crate) fn provider_pid(&self) -> u32 {
        self.provider as u32
    }

    /// Check after any outer validation that relied on the numeric provider PID.
    pub(crate) fn check_provider(&self) -> io::Result<()> {
        super::check_alive(&self.identity)
    }

    pub(crate) fn cancel(&self) -> io::Result<()> {
        match self.control.shutdown(Shutdown::Both) {
            Err(e) if e.raw_os_error() == Some(libc::ENOTCONN) => Ok(()),
            result => result,
        }
    }
}

impl Drop for Guardian {
    fn drop(&mut self) {
        // shutdown also reaches the peer if another fork briefly holds a copy.
        let _ = self.cancel();
    }
}

/// Consumes a command already configured by secure_exec. Retrying an exec
/// failure must build a fresh command: its control channel is per attempt.
#[expect(unsafe_code, reason = "install the final fork hook")]
pub(crate) fn spawn(mut cmd: Command) -> io::Result<(Child, Guardian)> {
    let owner = super::open_pidfd(std::process::id() as i32)?;
    let (control, peer) = UnixStream::pair()?;
    let local = control.as_raw_fd();
    if [local, peer.as_raw_fd(), owner.as_raw_fd()]
        .iter()
        .any(|&fd| fd < 3)
    {
        return Err(io::Error::other(
            "guardian descriptor overlaps standard I/O",
        ));
    }
    // SAFETY: only scalar, allocation-free child operations. The command is
    // consumed here; the descriptors cannot be dropped/reused before spawn.
    unsafe {
        cmd.pre_exec(move || child::enter(owner.as_raw_fd(), peer.as_raw_fd(), local));
    }
    let mut guard = cmd.spawn()?;
    drop(cmd); // EOF must be observable even on a child-side setup failure.
    match identity::receive(&control) {
        Ok((provider, identity)) => Ok((
            guard,
            Guardian {
                control,
                provider,
                identity,
            },
        )),
        Err(error) => {
            let _ = control.shutdown(Shutdown::Both);
            let _ = guard.wait();
            Err(error)
        }
    }
}
