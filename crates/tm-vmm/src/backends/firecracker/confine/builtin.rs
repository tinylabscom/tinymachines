//! Direct-child launcher. Only the trusted, single-threaded pre-exec hook
//! speaks the listener handoff protocol. Both endpoints disappear at exec.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write, pipe};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Instant;

use super::super::disk;
use super::landlock::Policy;
use super::notify::Supervisor;
use super::seccomp::{Filter, SignalPolicy};
use super::{
    Payload, ProbeError, Process, STOP_TIMEOUT, StateDir, check_alive, observe_baseline,
    open_pidfd, parent_pid, pin_direct_payload, release_config, remaining, secure_exec,
};

#[path = "builtin/probe.rs"]
mod probe;

#[cfg(test)]
#[path = "builtin/qualification_tests.rs"]
mod qualification;

pub(in super::super) fn preflight(root: &Path) -> Result<(), ProbeError> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .map_err(|_| ProbeError::new("/dev/kvm is missing or not accessible"))?;
    probe(root).map_err(|e| ProbeError::reported(format!("built-in sandbox unavailable: {e}")))
}

fn probe(root: &Path) -> io::Result<()> {
    // Empty contents cannot supply an executable image.
    let stage = StateDir::stage_boot(root, &[], &[], &[])?;
    let mut process = start(&stage, Payload::Readiness)?;
    if process
        .wait_until(Instant::now() + STOP_TIMEOUT)
        .is_some_and(|s| s.success())
    {
        Ok(())
    } else {
        Err(io::Error::other("built-in readiness child failed"))
    }
}

pub(in super::super) fn launch(stage: &StateDir) -> io::Result<Process> {
    start(stage, Payload::Firecracker)
}

fn start(stage: &StateDir, payload: Payload) -> io::Result<Process> {
    start_with_probe(stage, payload, probe::run)
}

fn start_with_probe(
    stage: &StateDir,
    payload: Payload,
    readiness: fn(RawFd) -> io::Result<()>,
) -> io::Result<Process> {
    require_waitable_children()?;
    let program = stage.path.join("firecracker");
    let executable = File::open(&program)?;
    let drive = match payload {
        Payload::Readiness => None,
        _ => stage.drive.as_ref(),
    };
    // There is no private mount here: the VMM reopens its inherited descriptor.
    let drive_path = drive.map(|drive| format!("/proc/self/fd/{}", drive.file.as_raw_fd()));
    let config = disk::config(drive.zip(drive_path.as_deref()), stage.memory_mib);
    let fds: Vec<_> = drive.iter().map(|drive| drive.file.as_raw_fd()).collect();
    let policy = Policy::prepare(&stage.path, &stage.staged)?;
    if let Some(drive) = drive {
        policy.allow_read(&drive.file)?;
    }
    let filter = Filter::build(SignalPolicy::Supervised)?;
    let (reader, mut writer) = pipe()?;
    if matches!(payload, Payload::Readiness) {
        writer.write_all(b"probe")?;
    }
    let (parent, child) = UnixDatagram::pair()?;
    let parent = Arc::new(parent);
    let writer_fd = writer.as_raw_fd();
    if [writer_fd, parent.as_raw_fd(), child.as_raw_fd()]
        .into_iter()
        .any(|fd| fd < 3)
    {
        return Err(io::Error::other("sandbox controls overlap standard I/O"));
    }
    child.set_read_timeout(Some(STOP_TIMEOUT))?;
    child.set_write_timeout(Some(STOP_TIMEOUT))?;
    let mut cmd = crate::command(program)?;
    cmd.current_dir(&stage.path)
        .env_clear()
        .stdin(Stdio::from(reader))
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    super::vmm_args(&mut cmd, payload);
    let baseline = observe_baseline(secure_exec(&mut cmd, &fds)?)?;
    let peer = Arc::clone(&parent);
    let sockets = [fd_link(parent.as_raw_fd())?, fd_link(child.as_raw_fd())?];
    // SAFETY: secure_exec is registered first. All subsequent child operations
    // use already prepared state, stack buffers and nonallocating syscalls.
    #[expect(unsafe_code, reason = "install policy in the final direct child")]
    unsafe {
        cmd.pre_exec(move || {
            // If our own memory is protected, this copy is too, and the parent
            // could not take the listener from it. Exec would lift that anyway;
            // the dump limit set above already applies.
            if libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            // Parent owners stay live across fork. Do not close a raw fd whose
            // owner might already have dropped it and allowed number reuse.
            libc::close(peer.as_raw_fd());
            libc::close(writer_fd);
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            let pid = libc::getpid();
            policy.enforce()?;
            let listener = filter.install_with_listener()?;
            let report = [pid, listener.as_raw_fd()];
            let fd = child.as_raw_fd();
            if libc::write(fd, report.as_ptr().cast(), size_of_val(&report))
                != size_of_val(&report) as isize
            {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
            read_ack(fd)?;
            drop(listener);
            if matches!(payload, Payload::Readiness) {
                readiness(fd)?;
                libc::_exit(0);
            }
            Ok(())
        });
    }

    let deadline = Instant::now() + STOP_TIMEOUT;
    let (spawned, completed) = mpsc::channel();
    let helper =
        thread::Builder::new().spawn(move || handoff(parent, completed, payload, deadline))?;
    // Never retry this command: its handoff belongs to exactly one child.
    let result = cmd.spawn();
    drop(cmd);
    let _ = spawned.send(());
    let handoff = helper
        .join()
        .map_err(|_| io::Error::other("sandbox handoff panicked"));
    let mut process = Process {
        launcher: result.map_err(|e| io::Error::other(format!("pre-exec setup: {e}")))?,
        guardian: None,
        namespace_init: None,
        payload: None,
        supervisor: None,
    };
    let Handoff {
        pid,
        identity,
        supervisor,
        proc_fds,
        listener_name,
    } = handoff?.map_err(|e| io::Error::other(format!("listener handoff: {e}")))?;
    if process.launcher.id() != pid as u32 {
        return Err(io::Error::other("unexpected child in listener handoff"));
    }
    process.supervisor = Some(supervisor);
    if matches!(payload, Payload::Firecracker) {
        pin_direct_payload(&mut process, &executable, baseline, deadline)?;
        verify_no_bootstrap(
            &proc_fds,
            &[&sockets[0], &sockets[1], &listener_name],
            deadline,
        )?;
        process
            .supervisor
            .as_mut()
            .expect("installed above")
            .arm_signals()?;
        check_alive(&identity)?;
        release_config(writer, payload.input(config.as_bytes()), deadline)?;
    }
    Ok(process)
}

struct Handoff {
    pid: i32,
    identity: OwnedFd,
    supervisor: Supervisor,
    proc_fds: File,
    listener_name: PathBuf,
}

fn fd_link(fd: RawFd) -> io::Result<PathBuf> {
    fs::read_link(format!("/proc/self/fd/{fd}"))
}

fn verify_no_bootstrap(proc_fds: &File, forbidden: &[&Path], deadline: Instant) -> io::Result<()> {
    // Read through the pinned proc directory, not a fresh numeric PID lookup.
    // FC may already have opened its own fds: reject the bootstrap objects,
    // not their reusable fd numbers. Inspection errors fail admission closed.
    'scan: loop {
        remaining(deadline)?;
        for entry in fs::read_dir(format!("/proc/self/fd/{}", proc_fds.as_raw_fd()))? {
            remaining(deadline)?;
            let target = match fs::read_link(entry?.path()) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue 'scan,
                r => r?,
            };
            if forbidden.contains(&target.as_path()) {
                return Err(io::Error::other("bootstrap descriptor survived exec"));
            }
        }
        return Ok(());
    }
}

// SO_RCVTIMEO bounds even failure before a pidfd is available. A datagram
// keeps the two native i32 fields atomic; the extra byte detects oversize.
fn handoff(
    socket: Arc<UnixDatagram>,
    spawned: mpsc::Receiver<()>,
    payload: Payload,
    deadline: Instant,
) -> io::Result<Handoff> {
    let mut report = [0; 9];
    socket.set_read_timeout(Some(remaining(deadline)?))?;
    if socket.recv(&mut report)? != 8 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let pid = i32::from_ne_bytes(report[..4].try_into().expect("four bytes"));
    let fd = i32::from_ne_bytes(report[4..8].try_into().expect("four bytes"));
    if pid <= 1 || fd < 3 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let identity = open_pidfd(pid)?;
    let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
    if parent_pid(&status) != Some(std::process::id()) {
        return Err(io::Error::other("listener owner is not our direct child"));
    }
    check_alive(&identity)?;
    verify_waitable(&identity)?;
    let finish = || -> io::Result<_> {
        let proc_fds = File::open(format!("/proc/{pid}/fd"))?;
        let listener = duplicate_listener(&identity, fd)?;
        let listener_name = fd_link(listener.as_raw_fd())?;
        let mut supervisor = Supervisor::start(listener, pid)?;
        ack(&socket, deadline)?;
        if matches!(payload, Payload::Readiness) {
            let mut marker = [0; 2];
            socket.set_read_timeout(Some(remaining(deadline)?))?;
            if socket.recv(&mut marker)? != 1 || marker[0] != 1 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            supervisor.arm_signals()?;
            supervisor.seal()?;
            #[cfg(test)]
            super::startup_tests::checkpoint();
            ack(&socket, deadline)?;
        }
        // Command::spawn waits on exec's error pipe. Bound it even if the
        // first notification is never answered or the hook stalls.
        spawned
            .recv_timeout(remaining(deadline)?)
            .map_err(|_| io::ErrorKind::TimedOut)?;
        Ok((supervisor, proc_fds, listener_name))
    };
    let result = finish();
    if result.is_err() {
        super::terminate_namespace(&identity)?;
    }
    let (supervisor, proc_fds, listener_name) = result?;
    Ok(Handoff {
        pid,
        identity,
        supervisor,
        proc_fds,
        listener_name,
    })
}

fn ack(socket: &UnixDatagram, deadline: Instant) -> io::Result<()> {
    socket.set_write_timeout(Some(remaining(deadline)?))?;
    if socket.send(&[1])? != 1 {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}

#[expect(unsafe_code, reason = "postfork byte acknowledgement without recvmsg")]
fn read_ack(fd: RawFd) -> io::Result<()> {
    let mut ack = 0u8;
    // SAFETY: the socket is open and the one-byte destination is writable.
    if unsafe { libc::read(fd, (&raw mut ack).cast(), 1) } == 1 && ack == 1 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(libc::EIO))
    }
}

#[expect(
    unsafe_code,
    reason = "duplicate the blocked child's listener by pidfd"
)]
fn duplicate_listener(identity: &OwnedFd, fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: only scalars; a successful call returns a new CLOEXEC fd.
    let copy = unsafe { libc::syscall(libc::SYS_pidfd_getfd, identity.as_raw_fd(), fd, 0u32) };
    if copy < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(copy as RawFd) })
    }
}

#[expect(
    unsafe_code,
    reason = "inspect SIGCHLD without changing global signal state"
)]
fn require_waitable_children() -> io::Result<()> {
    // SAFETY: a null new action is a query; the kernel initializes old.
    let mut old = std::mem::MaybeUninit::uninit();
    if unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), old.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let old = unsafe { old.assume_init() };
    if old.sa_sigaction != libc::SIG_DFL || old.sa_flags & libc::SA_NOCLDWAIT != 0 {
        return Err(io::Error::other(
            "built-in sandbox requires default SIGCHLD",
        ));
    }
    Ok(())
}

#[expect(
    unsafe_code,
    reason = "verify child custody without consuming exit status"
)]
fn verify_waitable(identity: &OwnedFd) -> io::Result<()> {
    // The embedding process must leave these children to Process. No kernel
    // query can predict another thread issuing waitpid(-1) in the future.
    // SAFETY: waitid writes to siginfo and WNOWAIT leaves the child waitable.
    let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
    if unsafe {
        libc::waitid(
            libc::P_PIDFD,
            identity.as_raw_fd() as libc::id_t,
            info.as_mut_ptr(),
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    if unsafe { info.assume_init().si_pid() } != 0 {
        return Err(io::Error::other("direct child exited during handoff"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn invalid_listener_reports_are_refused_before_handoff() -> io::Result<()> {
        let report = |pid: i32, fd: i32| [pid.to_ne_bytes(), fd.to_ne_bytes()].concat();
        for bytes in [vec![], vec![0; 9], report(1, 3), report(2, 2)] {
            let (host, peer) = UnixDatagram::pair()?;
            peer.send(&bytes)?;
            let (_tx, rx) = mpsc::channel();
            let err = handoff(
                Arc::new(host),
                rx,
                Payload::Readiness,
                Instant::now() + STOP_TIMEOUT,
            )
            .err()
            .expect("invalid report accepted");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
        Ok(())
    }

    #[test]
    fn only_the_explicit_bootstrap_ack_allows_progress() -> io::Result<()> {
        for bytes in [&[][..], &[0], &[2]] {
            let (host, peer) = UnixDatagram::pair()?;
            host.send(bytes)?;
            assert_eq!(
                read_ack(peer.as_raw_fd()).unwrap_err().raw_os_error(),
                Some(libc::EIO)
            );
        }
        let (host, peer) = UnixDatagram::pair()?;
        ack(&host, Instant::now() + STOP_TIMEOUT)?;
        read_ack(peer.as_raw_fd())
    }

    /// The readiness check must notice when no restriction is in force.
    #[test]
    fn readiness_refuses_a_process_with_no_sandbox() -> io::Result<()> {
        const CHILD: &str = "TM_TEST_UNCONFINED_READINESS";
        if std::env::var_os(CHILD).is_none() {
            // The check opens standard input, so give it a known one.
            let status = Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "backends::firecracker::confine::builtin::tests::readiness_refuses_a_process_with_no_sandbox",
                ])
                .env(CHILD, "1")
                .stdin(Stdio::null())
                .status()?;
            assert!(status.success());
            return Ok(());
        }
        let (host, peer) = UnixDatagram::pair()?;
        ack(&host, Instant::now() + STOP_TIMEOUT)?;
        let refusal = probe::run(peer.as_raw_fd()).unwrap_err();
        assert_eq!(refusal.raw_os_error(), Some(libc::EPROTO));
        let mut checkpoint = [0; 2];
        assert_eq!(host.recv(&mut checkpoint)?, 1);
        Ok(())
    }

    #[test]
    fn unrelated_non_cloexec_fd_does_not_survive_secure_exec() -> io::Result<()> {
        let sentinel = UnixDatagram::unbound()?;
        let name = fd_link(sentinel.as_raw_fd())?;
        let (reader, writer) = pipe()?;
        let mut cmd = Command::new("/bin/cat");
        cmd.env_clear()
            .stdin(Stdio::from(reader))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // Seed only this test child's descriptor table, never the test host.
        #[expect(
            unsafe_code,
            reason = "seed an inheritable sentinel before secure_exec"
        )]
        unsafe {
            cmd.pre_exec(move || {
                if libc::fcntl(sentinel.as_raw_fd(), libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        secure_exec(&mut cmd, &[])?;
        let mut child = cmd.spawn()?;
        let inspected = File::open(format!("/proc/{}/fd", child.id()))
            .and_then(|dir| verify_no_bootstrap(&dir, &[&name], Instant::now() + STOP_TIMEOUT));
        drop(writer);
        assert!(child.wait()?.success());
        inspected
    }
}
