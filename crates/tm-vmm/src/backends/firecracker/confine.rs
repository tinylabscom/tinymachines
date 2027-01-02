//! The production Firecracker launcher. No PATH search or direct-exec fallback.

use std::fs;
use std::io::{self, Read, Write, pipe};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Instant;

use super::{POLL, Process, STOP_TIMEOUT, StateDir, core_dump, disk, remaining, secure_exec};
use crate::ProbeError;

pub(super) mod builtin;
pub(super) mod guardian;
mod landlock;
pub(crate) mod namespace;
pub(super) mod notify;
mod seccomp;
#[cfg(target_arch = "aarch64")]
pub(super) mod store_bypass;
mod thread_filters;

#[derive(Debug)]
pub(super) struct PinnedPayload {
    pub(super) pid: u32,
    fd: OwnedFd,
    executable: fs::File,
    baseline: Baseline,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Baseline {
    filters: u32,
    core_bytes: libc::rlim_t,
}

/// Observe the spawning thread, not the process leader or a post-exec VMM task.
pub(super) fn observe_baseline(core_bytes: libc::rlim_t) -> io::Result<Baseline> {
    let filters = thread_filters::baseline(&thread_filters::read_bounded(Path::new(
        "/proc/thread-self/status",
    ))?)?;
    Ok(Baseline {
        filters,
        core_bytes,
    })
}

impl PinnedPayload {
    fn matches_executable(&self) -> io::Result<bool> {
        let expected = self.executable.metadata()?;
        let actual = fs::metadata(format!("/proc/{}/exe", self.pid))?;
        Ok((actual.dev(), actual.ino()) == (expected.dev(), expected.ino()))
    }

    fn verify_identity(&self) -> io::Result<()> {
        if !self.matches_executable()? {
            return Err(io::Error::other("payload executable changed"));
        }
        check_alive(&self.fd)
    }
}

/// `spawn` confirmed exec, and we still own the unreaped direct child and its
/// sole config writer. Never admit the launcher itself on the namespace path.
pub(super) fn pin_direct_payload(
    process: &mut Process,
    executable: &fs::File,
    baseline: Baseline,
    deadline: Instant,
) -> io::Result<()> {
    remaining(deadline)?;
    if process.namespace_init.is_some() || process.payload.is_some() {
        return Err(io::Error::other("direct child already in custody"));
    }
    let pid = process.launcher.id();
    let fd = open_pidfd(i32::try_from(pid).map_err(|_| io::ErrorKind::InvalidData)?)?;
    let pinned = PinnedPayload {
        pid,
        fd,
        executable: executable.try_clone()?,
        baseline,
    };
    // The exec status pipe can close before /proc/<pid>/exe reflects exec.
    // Keep both custody and the config writer until the inode actually matches.
    while !pinned.matches_executable()? {
        check_alive(&pinned.fd)?;
        std::thread::sleep(remaining(deadline)?.min(POLL));
    }
    check_alive(&pinned.fd)?;
    remaining(deadline)?;
    process.payload = Some(pinned);
    Ok(())
}

pub(super) fn verify_application_gate(
    process: &Process,
    api: bool,
    deadline: Instant,
) -> io::Result<()> {
    let payload = process
        .payload
        .as_ref()
        .ok_or_else(|| io::Error::other("no pinned VMM"))?;
    // Both production paths install exactly one outer filter. The pinned,
    // single-vCPU VMM adds one runtime filter to each task.
    let one = std::num::NonZeroU32::MIN;
    let role = |threads| thread_filters::Role {
        threads,
        firecracker: one,
    };
    let mut roles = std::collections::BTreeMap::from([
        ("firecracker", role(1..=1)),
        ("fc_vcpu 0", role(1..=1)),
        ("kvm-nx-lpage-re", role(0..=1)),
    ]);
    if api {
        // It serves the socket that loads or saves the guest, and cannot be ended.
        roles.insert("fc_api", role(1..=1));
    }
    let policy = thread_filters::Policy {
        leader: "firecracker",
        vcpu: "fc_vcpu 0",
        outer: one,
        roles,
    };
    thread_filters::verify(payload, Some(&policy), deadline)
}

/// The running program, which executes itself to set the sandbox up. Whatever is
/// passed as `program` below answers [`namespace::SANDBOX_SETUP_ARG`].
pub(super) const SELF: &str = "/proc/self/exe";

#[derive(Clone, Copy)]
pub(super) enum Payload {
    Firecracker,
    /// Boots a guest that never gets an app, and writes it to files.
    Save,
    /// Boots nothing: it loads a saved guest when asked.
    Restore,
    /// Boots a guest that gets its app, and can save it while it runs.
    Saveable,
    /// Like `Restore`, for a copy of a running guest, which can be saved again.
    Copy,
    Readiness,
}

impl Payload {
    /// What the child reads on standard input.
    fn input(self, config: &[u8]) -> &[u8] {
        match self {
            Self::Firecracker | Self::Save | Self::Saveable => config,
            Self::Restore | Self::Copy => b"{}",
            Self::Readiness => b"probe",
        }
    }
}

/// Whoever can rename a VM's private directory can swap what is in it for their
/// own, so refuse to make one under a directory another user controls.
///
/// shortcut: the parents above `root` are not checked; check them if a state root
/// is ever chosen by someone other than the launcher.
pub(super) fn refuse_shared_directory(root: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let found = fs::metadata(root)?;
    let ours = [0, crate::local_peer::effective_uid()].contains(&found.uid());
    let shared = found.mode() & 0o022 != 0 && found.mode() & 0o1000 == 0;
    if !ours || shared {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "another user controls the state directory",
        ));
    }
    Ok(())
}

pub(super) fn preflight(root: &Path, program: &Path) -> Result<(), ProbeError> {
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .map_err(|_| ProbeError::new("/dev/kvm is missing or not accessible"))?;
    core_dump::limit()?;
    probe(root, program).map_err(|_| {
        ProbeError::new(
            "Firecracker namespace confinement unavailable; a host that restricts user \
             namespaces needs the AppArmor profile; see the operator guide",
        )
    })
}

fn probe(root: &Path, program: &Path) -> io::Result<()> {
    // Exercise the namespace/mount/exec and custody paths, without any operator
    // code, boot images, or KVM_CREATE_VM. Unlink the fixtures on return.
    let state = StateDir::stage_boot(root, &[], &[], &[])?;
    let mut child = launch(program, &state, Payload::Readiness)?;
    let exited = child.wait_until(Instant::now() + STOP_TIMEOUT);
    child.destroy()?;
    if exited.is_some_and(|status| status.success()) {
        Ok(())
    } else {
        Err(io::Error::other("sandbox readiness probe failed"))
    }
}

/// Ask our setup process for a sandbox holding this VM's files, KVM and nothing
/// else.
fn setup(
    program: &Path,
    state: &StateDir,
    payload: Payload,
    report_fd: RawFd,
    policy_fd: Option<RawFd>,
) -> io::Result<Command> {
    let descriptor = |fd: Option<RawFd>| fd.map_or_else(|| "-".into(), |fd| fd.to_string());
    let mut cmd = crate::command(program)?;
    cmd.env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .arg(namespace::SANDBOX_SETUP_ARG)
        .arg(report_fd.to_string())
        .arg(descriptor(policy_fd))
        .arg(descriptor(
            state.drive.as_ref().map(|drive| drive.file.as_raw_fd()),
        ))
        .arg(&state.path)
        .args(&state.staged)
        .arg("--");
    if !matches!(payload, Payload::Readiness) {
        vmm_args(cmd.arg("/vm/firecracker"), payload);
    }
    Ok(cmd)
}

fn vmm_args(cmd: &mut Command, payload: Payload) {
    if matches!(payload, Payload::Firecracker) {
        cmd.arg("--no-api");
    } else {
        cmd.args(["--api-sock", "sockets/api.sock"]);
    }
    // Each reads stdin to its end first, so nothing starts until we release it.
    cmd.arg(match payload {
        Payload::Restore | Payload::Copy => "--metadata",
        _ => "--config-file",
    });
    cmd.arg("/proc/self/fd/0");
    #[cfg(test)]
    if negative_qualification::ACTIVE.get() {
        cmd.arg("--no-seccomp");
    }
}

#[cfg(test)]
#[path = "confine/negative_qualification_tests.rs"]
pub(super) mod negative_qualification;

pub(super) fn launch(program: &Path, state: &StateDir, payload: Payload) -> io::Result<Process> {
    // A program that does not answer the setup argument runs from its start
    // instead. If that launches, it would start itself again without end.
    if std::env::args_os().nth(1).as_deref() == Some(namespace::SANDBOX_SETUP_ARG.as_ref()) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this program does not answer the sandbox setup argument",
        ));
    }
    // What the pinned process must be running once setup is over.
    let executable = fs::File::open(match payload {
        Payload::Readiness => program.into(),
        _ => state.path.join("firecracker"),
    })?;
    let (report, child_report) = UnixStream::pair()?;
    let (reader, config) = pipe()?;
    let bpf = (!matches!(payload, Payload::Readiness))
        .then(|| payload_filter(payload, state.memory_mib))
        .transpose()?;
    let mut fds = vec![child_report.as_raw_fd()];
    if let Some(file) = &bpf {
        fds.push(file.as_raw_fd());
    }
    if let Some(drive) = &state.drive {
        fds.push(drive.file.as_raw_fd());
    }
    if fds[0] < 3 {
        return Err(io::Error::other(
            "sandbox report pipe overlaps standard I/O",
        ));
    }
    let ((launcher, guardian), baseline) = super::retry_exec(|| {
        let policy = bpf.as_ref().map(AsRawFd::as_raw_fd);
        let mut cmd = setup(program, state, payload, fds[0], policy)?;
        if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
            // Only the setup process sees it: the payload gets no environment.
            cmd.env("LLVM_PROFILE_FILE", profile);
        }
        cmd.stdin(Stdio::from(reader.try_clone()?));
        let baseline = observe_baseline(secure_exec(&mut cmd, &fds)?)?;
        Ok((guardian::spawn(cmd)?, baseline))
    })?;
    drop(reader);
    let process = Process {
        launcher,
        guardian: Some(guardian),
        namespace_init: None,
        payload: None,
        supervisor: None,
    };
    drop(child_report);
    let drive = state.drive.as_ref().map(|drive| (drive, "disk"));
    let data = disk::config(drive, state.memory_mib);
    finish_launch(
        process,
        report,
        (config, data.as_bytes()),
        payload,
        &executable,
        baseline,
        Instant::now() + STOP_TIMEOUT,
    )
}

/// No named policy file; the setup process reads the sealed instructions.
#[expect(
    unsafe_code,
    reason = "Linux memfd_create, F_ADD_SEALS and owned descriptor adoption"
)]
fn payload_filter(payload: Payload, memory_mib: u32) -> io::Result<fs::File> {
    use std::io::Seek;
    // SAFETY: static NUL-terminated name; successful syscall returns our fd.
    let raw = unsafe {
        libc::memfd_create(
            c"vmm-policy".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: raw was just created above, and ownership transfers once.
    let mut file = unsafe { fs::File::from_raw_fd(raw) };
    let filter = seccomp::Filter::build(seccomp::SignalPolicy::PrivatePidNamespace)?;
    match payload {
        Payload::Save | Payload::Saveable => filter.and_save(memory_mib),
        Payload::Restore => filter.and_restore(),
        Payload::Copy => filter.and_restore().and_save(memory_mib),
        _ => filter,
    }
    .write_bpf(&mut file)?;
    file.rewind()?;
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    // SAFETY: valid live memfd, scalar seal flags.
    if unsafe { libc::fcntl(raw, libc::F_ADD_SEALS, seals) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

// Keep ownership of both the child and the sole config writer throughout
// admission. Any failure drops both, without releasing a boot configuration.
fn finish_launch(
    mut process: Process,
    mut report: UnixStream,
    (config, data): (io::PipeWriter, &[u8]),
    payload: Payload,
    executable: &fs::File,
    baseline: Baseline,
    deadline: Instant,
) -> io::Result<Process> {
    let pid = reported_pid(&mut report, deadline)?;
    let launcher_pid = process
        .guardian
        .as_ref()
        .map_or_else(|| process.launcher.id(), |g| g.provider_pid());
    let fd = namespace_init(pid, launcher_pid)?;
    if let Some(guardian) = &process.guardian {
        guardian.check_provider()?;
    }
    let init = process.namespace_init.insert(fd);
    #[cfg(test)]
    if matches!(payload, Payload::Readiness) {
        startup_tests::checkpoint();
    }
    let pinned = wait_for_init(pid, init, executable, baseline, deadline)?;
    if !matches!(payload, Payload::Readiness) {
        process.payload = Some(pinned);
    }
    release_config(config, payload.input(data), deadline)?;
    Ok(process)
}

fn reported_pid(report: &mut UnixStream, deadline: Instant) -> io::Result<i32> {
    let mut bytes = Vec::new();
    let mut buf = [0; 512];
    loop {
        report.set_read_timeout(Some(remaining(deadline)?))?;
        match report.read(&mut buf) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) if bytes.len() + n <= 4096 => bytes.extend_from_slice(&buf[..n]),
            Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
        match serde_json::from_slice::<serde_json::Value>(&bytes) {
            Ok(info) => {
                return info["child-pid"]
                    .as_i64()
                    .and_then(|pid| i32::try_from(pid).ok())
                    .filter(|pid| *pid > 1)
                    .ok_or_else(|| io::ErrorKind::InvalidData.into());
            }
            Err(err) if err.is_eof() => {}
            Err(_) => return Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

fn release_config(mut config: io::PipeWriter, data: &[u8], deadline: Instant) -> io::Result<()> {
    // --block-fd releases on EOF and cannot gate boot. Instead, the VMM
    // must receive a complete JSON config on stdin before it can start a VM.
    // One fresh, empty pipe with exactly one writer. A single write smaller
    // than PIPE_BUF is atomic and fits even the minimum Linux pipe capacity.
    if data.len() > libc::PIPE_BUF {
        return Err(io::Error::other("VM configuration does not fit one write"));
    }
    loop {
        remaining(deadline)?;
        match config.write(data) {
            Ok(n) if n == data.len() => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
            Ok(_) => return Err(io::ErrorKind::WriteZero.into()),
        }
    }
}

/// Our setup process makes the payload PID 1 itself, so wait for that very
/// process, held since its namespace began, to be running the payload.
fn wait_for_init(
    init: i32,
    init_fd: &OwnedFd,
    executable: &fs::File,
    baseline: Baseline,
    deadline: Instant,
) -> io::Result<PinnedPayload> {
    let pinned = PinnedPayload {
        pid: u32::try_from(init).map_err(|_| io::ErrorKind::InvalidData)?,
        fd: init_fd.try_clone()?,
        executable: executable.try_clone()?,
        baseline,
    };
    loop {
        remaining(deadline)?;
        check_alive(init_fd)?;
        match pinned.matches_executable() {
            Ok(true) => break,
            Ok(false) => std::thread::sleep(POLL),
            // Unreadable for the instant its credentials are changing.
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                std::thread::sleep(POLL);
            }
            Err(err) => return Err(err),
        }
    }
    check_alive(init_fd)?;
    Ok(pinned)
}

#[expect(
    unsafe_code,
    reason = "check the retained pidfd without sending a signal"
)]
fn check_alive(init: &OwnedFd) -> io::Result<()> {
    let mut poll = libc::pollfd {
        fd: init.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: init remains open and poll points to one writable pollfd.
    match unsafe { libc::poll(&mut poll, 1, 0) } {
        0 => Ok(()),
        -1 => Err(io::Error::last_os_error()),
        _ => Err(io::Error::other("pinned sandbox process no longer live")),
    }
}

fn parent_pid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("PPid:"))?
        .trim()
        .parse()
        .ok()
}

#[expect(
    unsafe_code,
    reason = "Linux pidfd_open returns a new owned file descriptor"
)]
fn open_pidfd(pid: i32) -> io::Result<OwnedFd> {
    // SAFETY: pidfd_open has no pointer arguments. Its successful result is ours.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

fn namespace_init(pid: i32, launcher: u32) -> io::Result<OwnedFd> {
    let fd = open_pidfd(pid)?;
    let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
    if !is_namespace_init(&status, launcher) {
        return Err(io::Error::other("unexpected sandbox PID namespace owner"));
    }
    Ok(fd)
}

fn is_namespace_init(status: &str, launcher: u32) -> bool {
    let nested = status.lines().find_map(|line| line.strip_prefix("NSpid:"));
    parent_pid(status) == Some(launcher)
        && nested.and_then(|ids| ids.split_whitespace().next_back()) == Some("1")
}

/// Signal by identity, not a reusable pid. Linux tears down every task (and
/// KVM handle) in a PID namespace before its init's pidfd becomes readable.
#[expect(unsafe_code, reason = "Linux pidfd signal and readiness system calls")]
pub(super) fn terminate_namespace(init: &OwnedFd) -> io::Result<()> {
    let fd = init.as_raw_fd();
    // SAFETY: init remains open; null siginfo requests a normal SIGKILL.
    let sent = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd,
            libc::SIGKILL,
            std::ptr::null::<libc::siginfo_t>(),
            0u32,
        )
    };
    if sent != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ESRCH) {
            return Err(err);
        }
    }
    let mut poll = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let deadline = Instant::now() + STOP_TIMEOUT;
    loop {
        let millis = remaining(deadline)?.as_millis().max(1) as i32;
        // SAFETY: one initialized pollfd, borrowed for the duration of poll.
        let n = unsafe { libc::poll(&mut poll, 1, millis) };
        if n > 0 && poll.revents & (libc::POLLIN | libc::POLLHUP) != 0 {
            return Ok(());
        }
        let err = if n < 0 {
            io::Error::last_os_error()
        } else {
            io::ErrorKind::TimedOut.into()
        };
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

#[cfg(test)]
mod custody_tests;
#[cfg(test)]
mod gate_tests;
#[cfg(test)]
pub(super) mod namespace_tests;
#[cfg(test)]
pub(super) mod startup_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_state_directory_others_control_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let root = StateDir::create(&std::env::temp_dir()).expect("private root");
        let mode = |mode| fs::set_permissions(&root.path, fs::Permissions::from_mode(mode));
        for (bits, accepted) in [
            (0o700, true),
            (0o755, true),
            (0o1777, true),
            (0o777, false),
            (0o775, false),
            (0o770, false),
        ] {
            mode(bits).expect("mode");
            let made = StateDir::create(&root.path);
            assert_eq!(made.is_ok(), accepted, "{bits:o}");
        }
        mode(0o700).expect("mode");
    }

    #[test]
    fn unavailable_provider_and_failed_setup_do_not_leave_state() {
        let root = StateDir::create(&std::env::temp_dir()).expect("private root");
        for (program, expected) in [
            (root.path.join("missing"), io::ErrorKind::NotFound),
            ("/usr/bin/false".into(), io::ErrorKind::UnexpectedEof),
        ] {
            assert_eq!(probe(&root.path, &program).unwrap_err().kind(), expected);
            assert_eq!(fs::read_dir(&root.path).expect("read root").count(), 0);
        }
    }

    /// Like any test binary, this one runs its tests when started as the setup.
    #[test]
    fn a_program_started_as_the_setup_does_not_start_another() {
        if std::env::args().nth(1).as_deref() == Some(namespace::SANDBOX_SETUP_ARG) {
            let error = probe(&std::env::temp_dir(), Path::new("/usr/bin/false")).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            return;
        }
        let name = "a_program_started_as_the_setup_does_not_start_another";
        let nested = Command::new(SELF)
            .args([namespace::SANDBOX_SETUP_ARG, name])
            .output()
            .expect("run this test binary");
        let output = String::from_utf8_lossy(&nested.stdout);
        assert!(nested.status.success(), "{output}");
        assert!(output.contains("1 passed"), "{output}");
    }

    #[test]
    fn trusted_readiness_uses_real_confinement_or_reports_missing_prerequisite() {
        let root = StateDir::create(&std::env::temp_dir()).expect("private root");
        let result = preflight(&root.path, &namespace_tests::setup_program());
        if fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .is_err()
        {
            assert_eq!(
                result.unwrap_err().to_string(),
                "/dev/kvm is missing or not accessible"
            );
        } else if let Err(error) = result {
            // Device access does not imply that user namespaces or all the
            // required mounts are allowed by this host.
            let message = error.to_string();
            assert!(message.starts_with("Firecracker namespace confinement unavailable;"));
        }
        assert_eq!(fs::read_dir(&root.path).expect("read root").count(), 0);
    }

    #[test]
    fn vmm_command_exposes_only_boot_state_and_kvm() {
        let mut state = StateDir::stage_boot(&std::env::temp_dir(), &[], &[], &[]).unwrap();
        state.write("extra", 0o400, &[]).unwrap();
        fs::write(state.path.join("unlisted"), []).unwrap();
        assert!(state.write("unlisted", 0o400, &[]).is_err());
        let cmd = setup(Path::new(SELF), &state, Payload::Firecracker, 7, Some(8)).unwrap();
        assert_eq!(cmd.get_program(), SELF);
        let args: Vec<_> = cmd.get_args().map(|arg| arg.to_str().unwrap()).collect();
        // Only the members that were written through the state, and no drive.
        assert_eq!(
            args[..9],
            [
                namespace::SANDBOX_SETUP_ARG,
                "7",
                "8",
                "-",
                state.path.to_str().unwrap(),
                "firecracker",
                "kernel",
                "initramfs",
                "extra",
            ]
        );
        assert_eq!(args[9..11], ["--", "/vm/firecracker"]);
    }
}
