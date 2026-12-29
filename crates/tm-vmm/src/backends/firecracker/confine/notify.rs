//! Single-reader broker for the native Linux v1 notification ABI.
//!
//! The launcher supplies the *known* direct child's TGID, in the same PID
//! namespace, and an exclusively consumed listener. Before arming signals it
//! must have acquired exclusive wait ownership: no wait/try_wait, SIGCHLD
//! disposition changes or independent reaper until shutdown has joined the
//! worker. An unreaped child reserves its TGID; a pidfd alone does not.

#![expect(unsafe_code, reason = "typed Linux seccomp, signal and wait UAPI")]

use super::seccomp::{AUDIT_ARCH, Notification};
use libc::{
    SECCOMP_IOCTL_NOTIF_ID_VALID as VALID, SECCOMP_IOCTL_NOTIF_RECV as RECV,
    SECCOMP_IOCTL_NOTIF_SEND as SEND,
};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::thread::{self, JoinHandle};
use std::time::Duration;

const KICK: u64 = 35;
const ARM: u8 = 1;
const SEAL: u8 = 2;

fn check(rc: libc::c_long) -> io::Result<()> {
    if rc == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn verify_child(pidfd: &OwnedFd) -> io::Result<()> {
    // SAFETY: these integer-only C structures accept zero initialization; the
    // kernel writes at most one value of each specified type.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        check(libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut action).into())?;
        if action.sa_sigaction != libc::SIG_DFL || action.sa_flags & libc::SA_NOCLDWAIT != 0 {
            return Err(io::Error::other("exclusive child wait ownership required"));
        }
        let mut info: libc::siginfo_t = std::mem::zeroed();
        check(
            libc::waitid(
                libc::P_PIDFD,
                pidfd.as_raw_fd() as u32,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
            .into(),
        )?;
        if info.si_pid() != 0 {
            return Err(io::Error::other("child exited"));
        }
    }
    Ok(())
}

fn check_sizes() -> io::Result<()> {
    let mut sizes = libc::seccomp_notif_sizes {
        seccomp_notif: 0,
        seccomp_notif_resp: 0,
        seccomp_data: 0,
    };
    // SAFETY: GET_NOTIF_SIZES writes exactly the three u16 fields.
    check(unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_GET_NOTIF_SIZES,
            0u32,
            &mut sizes,
        )
    })?;
    if usize::from(sizes.seccomp_notif) != size_of::<libc::seccomp_notif>()
        || usize::from(sizes.seccomp_notif_resp) != size_of::<libc::seccomp_notif_resp>()
        || usize::from(sizes.seccomp_data) != size_of::<libc::seccomp_data>()
    {
        return Err(io::Error::other("unsupported seccomp notification ABI"));
    }
    Ok(())
}

/// Joined before the parent may reap the child or release its wait ownership.
pub(crate) struct Supervisor {
    control: UnixStream,
    worker: Option<JoinHandle<io::Result<()>>>,
}

impl Supervisor {
    /// Start during trusted bootstrap. No numeric signal delivery is armed.
    pub(crate) fn start(listener: OwnedFd, child_pid: i32) -> io::Result<Self> {
        if child_pid <= 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        check_sizes()?;
        // Validate the listener without consuming a request. No notification
        // has been received on this exclusive descriptor yet.
        let probe = 0u64;
        // SAFETY: the trusted bootstrap passed a listener and VALID reads one u64.
        match check(unsafe { libc::ioctl(listener.as_raw_fd(), VALID, &probe) }.into()) {
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => (),
            Err(e) => return Err(e),
            Ok(()) => return Err(io::Error::other("notification already consumed")),
        }
        let child = super::open_pidfd(child_pid)?;
        verify_child(&child)?;
        let (control, peer) = UnixStream::pair()?;
        let timeout = Some(Duration::from_secs(2));
        control.set_read_timeout(timeout)?;
        control.set_write_timeout(timeout)?;
        let worker = thread::Builder::new()
            .name("seccomp-broker".into())
            .spawn(move || {
                let result = serve(listener.as_raw_fd(), &child, peer, |armed, sealed| {
                    reply(&listener, child_pid, armed, sealed)
                });
                if result.is_err() {
                    // SAFETY: terminate only the original child, even on startup
                    // exec failure where Command::spawn may already have reaped it.
                    unsafe {
                        libc::syscall(
                            libc::SYS_pidfd_send_signal,
                            child.as_raw_fd(),
                            libc::SIGKILL,
                            std::ptr::null::<libc::siginfo_t>(),
                            0u32,
                        )
                    };
                }
                result
            })?;
        Ok(Self {
            control,
            worker: Some(worker),
        })
    }

    /// Called after spawn succeeds, with exclusive no-reap ownership held.
    pub(crate) fn arm_signals(&mut self) -> io::Result<()> {
        self.command(ARM)
    }

    /// Checkpoint after trusted startup, before releasing any untrusted work.
    pub(crate) fn seal(&mut self) -> io::Result<()> {
        self.command(SEAL)
    }

    fn command(&mut self, op: u8) -> io::Result<()> {
        self.control.write_all(&[op])?;
        let mut ack = [0];
        self.control.read_exact(&mut ack)?;
        if ack != [op] {
            return Err(io::Error::other("unexpected broker acknowledgment"));
        }
        Ok(())
    }

    /// Cancel, join, and report any worker failure before the child is reaped.
    pub(crate) fn shutdown(mut self) -> io::Result<()> {
        self.stop()
    }

    fn stop(&mut self) -> io::Result<()> {
        let Some(worker) = self.worker.take() else {
            return Ok(());
        };
        let _ = self.control.shutdown(Shutdown::Both);
        worker
            .join()
            .map_err(|_| io::Error::other("broker panicked"))?
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn serve(
    listener: i32,
    child: &OwnedFd,
    mut control: UnixStream,
    mut one_reply: impl FnMut(bool, bool) -> io::Result<()>,
) -> io::Result<()> {
    let (mut armed, mut sealed) = (false, false);
    loop {
        let mut fds = [control.as_raw_fd(), child.as_raw_fd(), listener].map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
        // SAFETY: all three descriptors and the writable array live across poll.
        if let Err(e) = check(unsafe { libc::poll(fds.as_mut_ptr(), 3, -1) }.into()) {
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        // Give cancellation and control priority over a permanently busy child.
        if fds[0].revents & libc::POLLHUP != 0 {
            return Ok(());
        }
        if fds[1].revents & libc::POLLIN != 0 {
            return Ok(());
        }
        if fds[2].revents == libc::POLLHUP {
            // On exit_group the kernel can detach the final filter before
            // publishing the exit through pidfd. Confirm that exit; never
            // resume serving with a lost listener or reap the child's TGID.
            let mut exit = fds[1];
            // SAFETY: a single writable pollfd for the still-owned pidfd.
            if unsafe { libc::poll(&mut exit, 1, 1000) } == 1 && exit.revents & libc::POLLIN != 0 {
                return Ok(());
            }
            return Err(io::Error::other(
                "notification listener closed while VMM remained live",
            ));
        }
        if fds.iter().any(|fd| fd.revents & !libc::POLLIN != 0) {
            return Err(io::Error::other("unexpected broker descriptor event"));
        }
        if fds[0].revents != 0 {
            let mut op = [0];
            if control.read(&mut op)? == 0 {
                return Ok(());
            }
            verify_child(child)?;
            match op[0] {
                ARM if !sealed => armed = true,
                SEAL if armed => sealed = true,
                _ => return Err(io::Error::other("invalid broker checkpoint")),
            }
            // All earlier SENDs have returned on this same thread.
            control.write_all(&op)?;
        } else if fds[2].revents != 0 {
            // Exactly one RECV per POLLIN and one exclusive reader. Only RECV
            // consumes the kernel's request count: cancellation can make this
            // receive return ENOENT but cannot steal its wakeup. Never drain
            // in a loop or rely on O_NONBLOCK for the notification ioctl.
            if let Err(e) = one_reply(armed, sealed)
                && e.raw_os_error() != Some(libc::ENOENT)
            {
                return Err(e);
            }
        }
    }
}

#[derive(Debug, PartialEq)]
enum Action {
    Deny(i32),
    Continue,
    Kick(i32),
}

fn decide(req: &libc::seccomp_notif, member: bool, armed: bool, sealed: bool) -> Action {
    use Notification::*;
    if !member || req.flags != 0 || req.data.arch != AUDIT_ARCH {
        return Action::Deny(libc::EPERM);
    }
    let nr = libc::c_long::from(req.data.nr);
    match Notification::classify(nr) {
        Some(Open | Stat | Access | Readlink) if sealed => Action::Deny(libc::ENOENT),
        Some(Open | Stat | Access | Readlink | Exec | Bind | Listen) if !sealed => Action::Continue,
        Some(Signal) if armed && nr == libc::SYS_tkill && req.data.args[1] == KICK => {
            match i32::try_from(req.data.args[0]) {
                Ok(tid) if tid > 0 => Action::Kick(tid),
                _ => Action::Deny(libc::EPERM),
            }
        }
        _ => Action::Deny(libc::EPERM),
    }
}

fn reply(listener: &OwnedFd, leader: i32, armed: bool, sealed: bool) -> io::Result<()> {
    let fd = listener.as_raw_fd();
    // SAFETY: RECV requires zero-filled storage, checked against the kernel ABI.
    let mut req: libc::seccomp_notif = unsafe { std::mem::zeroed() };
    if let Err(e) = check(unsafe { libc::ioctl(fd, RECV, &mut req) }.into()) {
        if e.kind() == io::ErrorKind::Interrupted {
            return Ok(());
        }
        return Err(e);
    }
    // A signal of zero checks source membership without delivering a signal.
    // ID_VALID after this lookup binds it to the original blocked source.
    let member = i32::try_from(req.pid).is_ok_and(|tid| {
        tid > 0 && unsafe { libc::syscall(libc::SYS_tgkill, leader, tid, 0i32) } == 0
    });
    let action = decide(&req, member, armed, sealed);
    // SAFETY: ID_VALID reads one u64. SEND also checks the id atomically.
    check(unsafe { libc::ioctl(fd, VALID, &req.id) }.into())?;
    let mut resp = libc::seccomp_notif_resp {
        id: req.id,
        val: 0,
        flags: 0,
        error: 0,
    };
    match action {
        Action::Continue => resp.flags = libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32,
        Action::Deny(errno) => resp.error = -errno,
        Action::Kick(tid) => {
            // SAFETY: scalar args; kernel compares group and target atomically.
            // Wait ownership prevents TGID reuse even if the VMM just exited.
            if unsafe { libc::syscall(libc::SYS_tgkill, leader, tid, KICK as i32) } != 0 {
                resp.error = -libc::EPERM;
            }
        }
    }
    check(unsafe { libc::ioctl(fd, SEND, &resp) }.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(nr: libc::c_long) -> libc::seccomp_notif {
        libc::seccomp_notif {
            id: 1,
            pid: 1,
            flags: 0,
            data: libc::seccomp_data {
                nr: nr as i32,
                arch: AUDIT_ARCH,
                instruction_pointer: 0,
                args: [0; 6],
            },
        }
    }

    #[test]
    fn startup_exceptions_end_at_seal() {
        for (nr, errno) in [
            (libc::SYS_openat, libc::ENOENT),
            (libc::SYS_readlinkat, libc::ENOENT),
            (libc::SYS_execve, libc::EPERM),
            (libc::SYS_bind, libc::EPERM),
            (libc::SYS_listen, libc::EPERM),
        ] {
            let mut req = request(nr);
            assert_eq!(decide(&req, true, false, false), Action::Continue);
            assert_eq!(decide(&req, true, true, true), Action::Deny(errno));
            assert_eq!(decide(&req, false, true, false), Action::Deny(libc::EPERM));
            req.flags = 1;
            assert_eq!(decide(&req, true, true, false), Action::Deny(libc::EPERM));
            req.flags = 0;
            req.data.arch ^= 1;
            assert_eq!(decide(&req, true, true, false), Action::Deny(libc::EPERM));
        }
        assert_eq!(
            decide(&request(-1), true, true, false),
            Action::Deny(libc::EPERM)
        );
    }

    #[test]
    fn only_exact_armed_thread_kick_is_mediated() {
        let mut req = request(libc::SYS_tkill);
        req.data.args[..2].copy_from_slice(&[123, KICK]);
        for sealed in [false, true] {
            assert_eq!(decide(&req, true, true, sealed), Action::Kick(123));
            assert_eq!(decide(&req, false, true, sealed), Action::Deny(libc::EPERM));
            assert_eq!(decide(&req, true, false, sealed), Action::Deny(libc::EPERM));
        }
        for (nr, tid, sig) in [
            (libc::SYS_tkill, 0, KICK),
            (libc::SYS_tkill, 1 << 32, KICK),
            (libc::SYS_tkill, 123, KICK + 1),
            (libc::SYS_tkill, 123, KICK + (1 << 32)),
            (libc::SYS_kill, 123, KICK),
            (libc::SYS_tgkill, 123, KICK),
        ] {
            req.data.nr = nr as i32;
            req.data.args[..2].copy_from_slice(&[tid, sig]);
            assert_eq!(decide(&req, true, true, true), Action::Deny(libc::EPERM));
        }
    }

    #[test]
    fn start_rejects_nonpositive_child_pid_before_probing_listener() -> io::Result<()> {
        for pid in [0, -1] {
            let fd = std::fs::File::open("/dev/null")?.into();
            let Err(err) = Supervisor::start(fd, pid) else {
                panic!("started broker for pid {pid}");
            };
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "pid {pid}");
        }
        Ok(())
    }

    #[test]
    fn start_propagates_notifier_probe_error_for_nonlistener() -> io::Result<()> {
        let fd = std::fs::File::open("/dev/null")?.into();
        let Err(err) = Supervisor::start(fd, std::process::id() as i32) else {
            panic!("accepted /dev/null as a notification listener");
        };
        assert_eq!(err.raw_os_error(), Some(libc::ENOTTY));
        Ok(())
    }

    #[test]
    fn arm_requires_matching_acknowledgment() -> io::Result<()> {
        let (control, mut peer) = UnixStream::pair()?;
        peer.write_all(&[SEAL])?;
        peer.shutdown(Shutdown::Write)?;
        let mut supervisor = Supervisor {
            control,
            worker: None,
        };
        let err = supervisor.arm_signals().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert_eq!(err.to_string(), "unexpected broker acknowledgment");
        Ok(())
    }

    #[test]
    fn serve_retries_a_vanished_notification_but_propagates_other_reply_errors() -> io::Result<()> {
        let (_driver, control) = UnixStream::pair()?;
        let (_live, child) = UnixStream::pair()?;
        let (mut sender, listener) = UnixStream::pair()?;
        // Keep the synthetic listener readable for both replies; no kernel filter is installed.
        sender.write_all(&[1])?;
        let mut replies = [libc::ENOENT, libc::EIO].into_iter();
        let err = serve(listener.as_raw_fd(), &child.into(), control, |_, _| {
            Err(io::Error::from_raw_os_error(
                replies.next().expect("broker retried a fatal reply error"),
            ))
        })
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EIO));
        Ok(())
    }

    #[test]
    fn missing_seal_ack_and_worker_failure_are_reported_separately() -> io::Result<()> {
        let (control, mut peer) = UnixStream::pair()?;
        peer.set_read_timeout(Some(Duration::from_secs(2)))?;
        let worker = thread::spawn(move || {
            let mut op = [0];
            peer.read_exact(&mut op)?;
            assert_eq!(op, [SEAL]);
            Err(io::Error::from_raw_os_error(libc::EIO))
        });
        let mut supervisor = Supervisor {
            control,
            worker: Some(worker),
        };
        assert_eq!(
            supervisor.seal().unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_eq!(
            supervisor.shutdown().unwrap_err().raw_os_error(),
            Some(libc::EIO)
        );
        Ok(())
    }

    #[test]
    fn pidfd_for_nonchild_does_not_grant_supervision() -> io::Result<()> {
        let own = super::super::open_pidfd(std::process::id() as i32)?;
        assert_eq!(
            verify_child(&own).unwrap_err().raw_os_error(),
            Some(libc::ECHILD)
        );
        Ok(())
    }

    #[test]
    fn seal_ack_follows_inflight_reply_and_idle_shutdown_joins() -> io::Result<()> {
        // The child only supplies a real waitable identity. Requests and SEND
        // completions are synthetic; no filters or signals are installed.
        let mut child = std::process::Command::new("cat")
            .stdin(std::process::Stdio::piped())
            .spawn()?;
        let pin = super::super::open_pidfd(child.id() as i32)?;
        let (control, peer) = UnixStream::pair()?;
        let (mut driver, mut receiver) = UnixStream::pair()?;
        driver.set_read_timeout(Some(Duration::from_secs(2)))?;
        receiver.set_read_timeout(Some(Duration::from_secs(2)))?;
        control.set_read_timeout(Some(Duration::from_secs(2)))?;
        let worker = thread::spawn(move || {
            serve(receiver.as_raw_fd(), &pin, peer, |_, sealed| {
                let mut byte = [0];
                receiver.read_exact(&mut byte)?;
                receiver.write_all(&[u8::from(sealed)])?;
                // Explicit synthetic completion of SEND.
                receiver.read_exact(&mut byte)
            })
        });
        let mut supervisor = Supervisor {
            control,
            worker: Some(worker),
        };
        supervisor.arm_signals()?;
        driver.write_all(&[0])?;
        let mut phase = [1];
        driver.read_exact(&mut phase)?;
        assert_eq!(phase, [0]);
        supervisor.control.write_all(&[SEAL])?;
        supervisor
            .control
            .set_read_timeout(Some(Duration::from_millis(50)))?;
        assert!(matches!(
            supervisor.control.read(&mut phase).unwrap_err().kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        supervisor
            .control
            .set_read_timeout(Some(Duration::from_secs(2)))?;
        driver.write_all(&[1])?; // finish the in-flight reply
        supervisor.control.read_exact(&mut phase)?;
        assert_eq!(phase, [SEAL]);
        driver.write_all(&[0])?;
        driver.read_exact(&mut phase)?;
        assert_eq!(phase, [1]);
        driver.write_all(&[1])?;
        supervisor.shutdown()?;
        drop(child.stdin.take());
        assert!(child.wait()?.success());
        Ok(())
    }
}
