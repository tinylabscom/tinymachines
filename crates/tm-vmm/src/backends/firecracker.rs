//! Linux/KVM backend that owns one Firecracker process per VM.
//!
//! The host connects through Firecracker's staged `sockets/v.sock` to one-shot
//! guest listeners before delivering the application.
//! The host runtime selects this backend only when the operator names it.

#[cfg(test)]
mod cold_tests;
mod confine;
pub use confine::namespace::{SANDBOX_SETUP_ARG, run_sandbox_setup};
mod core_dump;
mod disk;
mod mailbox;
mod snapshot;
#[cfg(test)]
mod tests;

use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::{
    BackendProfile, BootInputs, BootProtocol, DISK_HASH_BYTES, DiskHash, MailboxProgress,
    ProbeError, RunningVm, Stop, Stopped, VmBackend,
};
use mailbox::Mailbox;
pub use snapshot::WaitingFirecracker;

const MEMORY_MIB: u32 = 128;
/// Guest memory for a machine with software disks, as on the other backends.
use crate::SOFTWARE_MEMORY_MIB;
const MAILBOX_ACK: u8 = 0xad;
const CHUNK: usize = 4096;
/// Sent by the guest after the acknowledgement, just before it ends the VM.
const FINISHED: u8 = 0xae;
const BOOT_TIMEOUT: Duration = Duration::from_secs(10);
const STOP_TIMEOUT: Duration = Duration::from_secs(2);
/// Room for Firecracker's longest error, which names every layer it passed.
const MAX_LAST_WORDS: u64 = 4096;
const POLL: Duration = Duration::from_millis(1);

/// Backend that runs exact, caller-verified Firecracker bytes.
///
/// The executable and boot files are written to a new owner-only directory
/// under `state_root`, so replacing the original files has no effect.
pub struct Firecracker {
    program: Vec<u8>,
    state_root: PathBuf,
    sandbox: FirecrackerSandbox,
    /// The program that sets up our own sandbox: this one, outside tests.
    setup: PathBuf,
    /// This very sandbox passed its probe, so preflight need not repeat it.
    probed: bool,
    /// Its VMs keep their API socket, so that they can be saved while they run.
    saveable: bool,
}

/// Confinement selected by the operator. A failing provider is never replaced
/// by a more permissive one during launch.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum FirecrackerSandbox {
    /// Our own namespace sandbox, which needs no program but this one.
    #[default]
    Namespaces,
    /// Explicit opt-in to the built-in filesystem and syscall sandbox.
    Builtin,
}

/// Boot inputs checked for this host's architecture, with no VM started.
pub struct PreparedFirecracker<'a>(BootInputs<'a>);

/// Owned Firecracker process, its boot channels, and private directory.
///
/// Dropping it kills the process, but only [`RunningVm::stop`] confirms destruction.
/// Keep the spawning thread alive as long as the VM. Its death initiates
/// teardown but cannot itself supply a confirmed stop or a signed receipt.
pub struct FirecrackerVm<'a> {
    // Declared first: the process must be gone before its directory is removed.
    process: Process,
    app: App<'a>,
    phase: Phase,
    /// The directory of a VM that can be saved, with its sockets.
    /// Boxed, as few VMs have one.
    kept: Option<Box<StateDir>>,
    /// A copy arrives with its mailbox running, and its owner still begins it.
    carried: bool,
}

/// What the guest is sent once its VMM is checked.
struct App<'a> {
    protocol: BootProtocol,
    bytes: &'a [u8],
    digest: &'a [u8; 48],
    /// The guest was restored, so it needs new random state and the time first.
    restored: bool,
}

impl<'a> App<'a> {
    fn new(
        protocol: BootProtocol,
        bytes: &'a [u8],
        digest: &'a [u8; 48],
        restored: bool,
    ) -> Result<Self, ProbeError> {
        if !matches!(protocol, BootProtocol::Mailbox) {
            return Err(ProbeError::new("Firecracker supports only workload boot"));
        }
        if bytes.is_empty() || bytes.len() > crate::MAX_APPLICATION_BYTES {
            return Err(ProbeError::new("application exceeds the boot stream limit"));
        }
        Ok(Self {
            protocol,
            bytes,
            digest,
            restored,
        })
    }
}

enum Phase {
    Boot(Box<StateDir>, ApplicationGate),
    Ready {
        data: UnixStream,
        finish: UnixStream,
    },
    Mailbox(Mailbox),
    Failed,
}

enum ApplicationGate {
    Verify,
    #[cfg(test)]
    StandIn,
}

impl Firecracker {
    /// Retain verified executable bytes and a parent directory for per-VM state.
    pub fn new(program: Vec<u8>, state_root: PathBuf) -> Self {
        Self {
            program,
            state_root,
            sandbox: FirecrackerSandbox::default(),
            setup: confine::SELF.into(),
            probed: false,
            saveable: false,
        }
    }

    /// Start VMs that [`FirecrackerVm::save`] can save while they run. Each keeps
    /// its API socket, and may create files in its private directory and read
    /// its processor state, for as long as its guest runs.
    #[must_use]
    pub fn saveable(mut self) -> Self {
        self.saveable = true;
        self
    }

    /// Require this confinement provider for both preflight and execution.
    #[must_use]
    pub fn with_sandbox(mut self, sandbox: FirecrackerSandbox) -> Self {
        self.sandbox = sandbox;
        self.probed = false;
        self
    }

    /// Run the sandbox probe now, and not again in each preflight.
    ///
    /// # Errors
    /// Refuses what `preflight` would refuse about this host.
    pub fn probed(mut self) -> Result<Self, ProbeError> {
        self.sandbox.probe(&self.state_root, &self.setup)?;
        self.probed = true;
        Ok(self)
    }

    /// Test binaries cannot answer [`SANDBOX_SETUP_ARG`], so they name a
    /// program that does.
    #[doc(hidden)]
    #[must_use]
    pub fn with_setup_program(mut self, program: PathBuf) -> Self {
        self.setup = program;
        self.probed = false;
        self
    }

    /// The confinement every VM of this backend gets, a restored one included.
    pub fn sandbox(&self) -> FirecrackerSandbox {
        self.sandbox
    }

    /// The executable this backend runs.
    pub fn program(&self) -> &[u8] {
        &self.program
    }

    /// Where it keeps the private directory of each VM.
    pub fn state_root(&self) -> &Path {
        &self.state_root
    }

    /// Check only the inputs. A guest that was restored for them already waits,
    /// so its executable and this host have been checked.
    ///
    /// # Errors
    /// Refuses the inputs that `preflight` would.
    pub fn check(inputs: BootInputs<'_>) -> Result<(), ProbeError> {
        validate(inputs).map(drop)
    }

    /// Check KVM access and run a trusted no-op in the required sandbox.
    ///
    /// # Errors
    /// Refuses missing KVM or confinement. Never executes operator-supplied bytes.
    pub fn readiness() -> Result<(), ProbeError> {
        Self::readiness_for(FirecrackerSandbox::default())
    }

    /// Check access and confinement without admitting a workload.
    ///
    /// # Errors
    /// Refuses an unavailable or unenforceable selection.
    pub fn readiness_for(sandbox: FirecrackerSandbox) -> Result<(), ProbeError> {
        sandbox.probe(&std::env::temp_dir(), Path::new(confine::SELF))
    }
}

impl FirecrackerSandbox {
    fn probe(self, root: &Path, setup: &Path) -> Result<(), ProbeError> {
        #[cfg(target_arch = "aarch64")]
        confine::store_bypass::check_host()?;
        match self {
            Self::Namespaces => confine::preflight(root, setup),
            Self::Builtin => confine::builtin::preflight(root),
        }
    }

    /// Start a payload in namespaces, which the built-in sandbox has none of.
    fn confined(
        self,
        state: &StateDir,
        setup: &Path,
        payload: confine::Payload,
    ) -> io::Result<Process> {
        match self {
            Self::Namespaces => confine::launch(setup, state, payload),
            Self::Builtin => Err(io::ErrorKind::Unsupported.into()),
        }
    }

    fn launch(self, state: &StateDir, setup: &Path) -> io::Result<Process> {
        match self {
            Self::Builtin => confine::builtin::launch(state),
            _ => self.confined(state, setup, confine::Payload::Firecracker),
        }
    }
}

impl VmBackend for Firecracker {
    type Prepared<'a> = PreparedFirecracker<'a>;
    type Running<'a> = FirecrackerVm<'a>;

    fn software_profile(&self) -> Option<BackendProfile> {
        Some(BackendProfile {
            memory_mib: SOFTWARE_MEMORY_MIB,
            ..self.profile()
        })
    }

    fn profile(&self) -> BackendProfile {
        BackendProfile {
            vcpus: 1,
            memory_mib: MEMORY_MIB,
            capabilities: &["vsock"],
        }
    }

    fn preflight<'a>(&self, inputs: BootInputs<'a>) -> Result<Self::Prepared<'a>, ProbeError> {
        let prepared = validate(inputs)?;
        if !static_native_program(&self.program) {
            return Err(ProbeError::new(
                "sandbox needs a native static VMM executable",
            ));
        }
        if !self.probed {
            self.sandbox.probe(&self.state_root, &self.setup)?;
        }
        Ok(prepared)
    }

    fn start<'a>(&self, prepared: Self::Prepared<'a>) -> Result<Self::Running<'a>, ProbeError> {
        self.start_with(
            prepared,
            |state| {
                if state.saveable {
                    let payload = confine::Payload::Saveable;
                    self.sandbox.confined(state, &self.setup, payload)
                } else {
                    self.sandbox.launch(state, &self.setup)
                }
            },
            ApplicationGate::Verify,
        )
    }

    fn snapshot(
        &self,
        inputs: BootInputs<'_>,
        file: &File,
        hash: DiskHash,
    ) -> Result<[u8; DISK_HASH_BYTES], ProbeError> {
        self.save(inputs, file, hash)
    }
}

// Before admission, reject scripts and executables that request a loader.
// The executable pin, not this format check, establishes its identity.
fn static_native_program(image: &[u8]) -> bool {
    let Some(header) = image.get(..64) else {
        return false;
    };
    let machine: u16 = if cfg!(target_arch = "x86_64") {
        62
    } else if cfg!(target_arch = "aarch64") {
        183
    } else {
        return false;
    };
    if !header.starts_with(b"\x7fELF\x02\x01\x01")
        || !matches!(u16::from_le_bytes([header[16], header[17]]), 2 | 3)
        || header[18..20] != machine.to_le_bytes()
        || header[54..56] != 56u16.to_le_bytes()
    {
        return false;
    }
    let offset = u64::from_le_bytes(header[32..40].try_into().expect("ELF64 field"));
    let count = usize::from(u16::from_le_bytes([header[56], header[57]]));
    let Some(table) = usize::try_from(offset)
        .ok()
        .and_then(|o| image.get(o..))
        .and_then(|s| s.get(..count * 56))
    else {
        return false;
    };
    let mut load = false;
    for ph in table.as_chunks::<56>().0 {
        match u32::from_le_bytes(ph[..4].try_into().expect("ELF64 field")) {
            1 => load = true,  // PT_LOAD
            3 => return false, // PT_INTERP
            _ => {}
        }
    }
    load
}

fn validate(inputs: BootInputs<'_>) -> Result<PreparedFirecracker<'_>, ProbeError> {
    app_of(&inputs)?;
    disk::prepare(&inputs.software_disks)?;
    if !native_kernel(inputs.kernel) {
        return Err(ProbeError::new(
            "kernel format does not match this Firecracker host architecture",
        ));
    }
    if inputs.initramfs.is_empty() {
        return Err(ProbeError::new("initramfs is empty"));
    }
    Ok(PreparedFirecracker(inputs))
}

fn app_of<'a>(inputs: &BootInputs<'a>) -> Result<App<'a>, ProbeError> {
    App::new(
        inputs.protocol,
        inputs.application,
        inputs.application_digest,
        false,
    )
}

impl Firecracker {
    fn start_with<'a>(
        &self,
        prepared: PreparedFirecracker<'a>,
        launch: impl FnOnce(&StateDir) -> io::Result<Process>,
        gate: ApplicationGate,
    ) -> Result<FirecrackerVm<'a>, ProbeError> {
        let inputs = prepared.0;
        let app = app_of(&inputs)?;
        let drive = disk::prepare(&inputs.software_disks)?;
        let fail = |_| ProbeError::new("could not start Firecracker");
        let mut state = StateDir::stage_boot(
            &self.state_root,
            &self.program,
            inputs.kernel,
            inputs.initramfs,
        )
        .map_err(fail)?;
        state.drive = drive;
        state.memory_mib = inputs.memory_mib;
        state.saveable = self.saveable;
        let process = launch(&state).map_err(fail)?;
        Ok(FirecrackerVm {
            process,
            app,
            phase: Phase::Boot(Box::new(state), gate),
            kept: None,
            carried: false,
        })
    }
}

impl RunningVm for FirecrackerVm<'_> {
    fn save(
        &mut self,
        file: &std::fs::File,
        hash: crate::DiskHash,
    ) -> Result<[u8; crate::DISK_HASH_BYTES], ProbeError> {
        FirecrackerVm::save(self, file, hash)
    }

    fn wait_ready(&mut self) -> Result<(), ProbeError> {
        if matches!(self.phase, Phase::Ready { .. } | Phase::Mailbox(_)) {
            return Ok(());
        }
        let Phase::Boot(state, gate) = std::mem::replace(&mut self.phase, Phase::Failed) else {
            return Err(ProbeError::new("guest readiness already failed"));
        };
        let deadline = Instant::now() + BOOT_TIMEOUT;
        let socket = state.path.join("sockets/v.sock");
        let mut finish = self
            .process
            .connect(deadline, || dial(&socket, 4051, deadline))?;
        let mut data = self
            .process
            .connect(deadline, || dial(&socket, 4050, deadline))?;
        if state.saveable {
            self.kept = Some(state);
        } else {
            fs::remove_file(socket)
                .map_err(|_| ProbeError::new("could not retire the boot socket"))?;
            drop(state);
        }
        match gate {
            ApplicationGate::Verify => {
                let api = self.app.restored || self.kept.is_some();
                confine::verify_application_gate(&self.process, api, deadline).map_err(|e| {
                    #[cfg(test)]
                    confine::negative_qualification::observe_rejection(&self.process);
                    ProbeError::reported(format!("VMM thread filters not verified: {e}"))
                })?;
                if let Some(s) = &mut self.process.supervisor {
                    s.seal()
                        .map_err(|_| ProbeError::new("could not seal VMM syscall policy"))?;
                }
            }
            #[cfg(test)]
            ApplicationGate::StandIn => {}
        }
        exchange(&mut data, &self.app, deadline)
            .map_err(|_| ProbeError::new("guest did not report valid boot readiness"))?;
        mailbox::require_idle(&mut finish)
            .map_err(|_| ProbeError::new("invalid mailbox finish channel at readiness"))?;
        self.phase = Phase::Ready { data, finish };
        // The app may use every core. Failing here means that the VMM is gone,
        // which whatever uses it next finds out.
        if let Some(vmm) = &self.process.payload {
            let _ = crate::cores::use_every_core(vmm.pid);
        }
        Ok(())
    }

    fn begin_mailbox(&mut self) -> Result<(), ProbeError> {
        FirecrackerVm::begin_mailbox(self)
    }

    fn queue_mailbox_tx(&mut self, bytes: &[u8]) -> Result<usize, ProbeError> {
        FirecrackerVm::queue_mailbox_tx(self, bytes)
    }

    fn read_mailbox_rx(&mut self, out: &mut [u8]) -> Result<usize, ProbeError> {
        FirecrackerVm::read_mailbox_rx(self, out)
    }

    fn run_mailbox_slice(&mut self) -> Result<MailboxProgress, ProbeError> {
        FirecrackerVm::run_mailbox_slice(self)
    }

    fn stop(mut self, authorization: Stop) -> Result<Stopped, ProbeError> {
        let deadline = Instant::now() + STOP_TIMEOUT;
        // Firecracker exits successfully for every guest reset, including a
        // panic, so only the guest's own word tells a clean finish apart.
        let stopped = if authorization == Stop::Abort {
            Stopped::HostDestroyed
        } else if self.finish(deadline).is_err() {
            Stopped::FinishUnconfirmed
        } else {
            // The guest waits for that stream to close before it ends the VM.
            match self.process.wait_until(deadline) {
                Some(status) if status.success() => Stopped::GuestPoweredOff,
                Some(_) => Stopped::ExitFailed,
                None => Stopped::ExitUnconfirmed,
            }
        };
        // Confirm both the launcher and its private PID namespace are gone.
        self.process
            .destroy()
            .map_err(|_| ProbeError::new("could not confirm Firecracker exit"))?;
        Ok(stopped)
    }
}

impl FirecrackerVm<'_> {
    fn finish(&mut self, deadline: Instant) -> io::Result<()> {
        match std::mem::replace(&mut self.phase, Phase::Failed) {
            Phase::Ready { mut data, finish } => {
                DeadlineIo(&mut data, deadline).write_all(&[MAILBOX_ACK])?;
                mailbox::finish(data, finish, deadline)
            }
            Phase::Mailbox(mailbox) => mailbox.finish(deadline),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

/// Linux AF_UNIX connect can block when the accept queue is full. Use
/// SOCK_NONBLOCK at creation (EAGAIN means retry with a fresh socket).
#[expect(unsafe_code, reason = "std has no nonblocking UnixStream constructor")]
fn connect_unix(path: &Path) -> io::Result<UnixStream> {
    let bytes = path.as_os_str().as_bytes();
    // SAFETY: zero is a valid initialization for sockaddr_un.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() >= addr.sun_path.len() || bytes.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    addr.sun_family = libc::AF_UNIX as _;
    for (dst, src) in addr.sun_path.iter_mut().zip(bytes) {
        *dst = *src as _;
    }
    // SAFETY: no pointers; a successful call transfers a fresh fd to us.
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is exclusively owned and is a Unix stream socket.
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    // SAFETY: addr is initialized and lives through the call.
    if unsafe {
        libc::connect(
            stream.as_raw_fd(),
            (&raw const addr).cast(),
            std::mem::size_of_val(&addr) as _,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    stream.set_nonblocking(false)?;
    Ok(stream)
}

fn dial(path: &Path, port: u32, deadline: Instant) -> io::Result<UnixStream> {
    let mut stream = connect_unix(path)?;
    let mut io = DeadlineIo(&mut stream, deadline);
    io.write_all(format!("CONNECT {port}\n").as_bytes())?;
    // FC 1.17 returns its allocated local port, not the requested guest port.
    // Guest bytes may already follow LF on this very stream.
    let mut reply = [0; b"OK 4294967295\n".len()];
    for i in 0..reply.len() {
        if let Err(e) = io.read_exact(&mut reply[i..=i]) {
            // No guest listener: FC closes the UDS without an acknowledgement.
            if i == 0 && e.kind() == io::ErrorKind::UnexpectedEof {
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
            return Err(e);
        }
        if reply[i] == b'\n' {
            if let Some(digits) = reply[..i].strip_prefix(b"OK ")
                && digits.iter().all(u8::is_ascii_digit)
                && std::str::from_utf8(digits)
                    .ok()
                    .and_then(|s| s.parse::<u32>().ok())
                    .is_some()
            {
                return Ok(stream);
            }
            break;
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}

/// Ask Linux to kill the child when the spawning thread exits, even on SIGKILL,
/// and never to write its memory to a crash dump.
#[expect(
    unsafe_code,
    reason = "parent-death signals and limits must be set in the child before exec"
)]
fn secure_exec(command: &mut Command, control_fds: &[RawFd]) -> io::Result<libc::rlim_t> {
    let core_limit = core_dump::limit().map_err(io::Error::other)?;
    let parent = std::process::id();
    let control_fds = control_fds.to_vec();
    // SAFETY: the hook runs between fork and exec and makes only the
    // direct Linux syscalls, without allocating. Use CLOEXEC rather than
    // close: Rust needs its own private spawn-error pipe before exec.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            for &fd in &control_fds {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            if libc::setrlimit(libc::RLIMIT_CORE, &core_limit) != 0 {
                return Err(io::Error::last_os_error());
            }
            #[cfg(test)]
            confine::startup_tests::child_checkpoint(confine::startup_tests::ArmPoint::Before);
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
                return Err(io::Error::last_os_error());
            }
            #[cfg(test)]
            confine::startup_tests::child_checkpoint(confine::startup_tests::ArmPoint::After);
            // The parent may have died before the signal was armed.
            if libc::getppid() as u32 != parent {
                #[cfg(test)]
                confine::startup_tests::child_checkpoint(
                    confine::startup_tests::ArmPoint::LostParent,
                );
                // The spawning process is gone. Do not enter Rust's spawn
                // error-report path: there is no parent left to receive it.
                libc::_exit(125);
            }
            Ok(())
        });
    }
    Ok(core_limit.rlim_max)
}

/// Another thread's fork can briefly hold our new executable open for writing.
fn retry_exec<T>(mut attempt: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        match attempt() {
            Err(error)
                if error.kind() == io::ErrorKind::ExecutableFileBusy
                    && Instant::now() < deadline =>
            {
                thread::sleep(POLL);
            }
            result => return result,
        }
    }
}

/// Send the admitted app, then require the readiness message.
fn exchange(channel: &mut UnixStream, app: &App<'_>, deadline: Instant) -> io::Result<()> {
    #[cfg(test)]
    confine::negative_qualification::EXCHANGED.set(true);
    channel.set_nonblocking(false)?;
    let (magic, expected) = match app.protocol {
        BootProtocol::Mailbox => (b"TMBOOT02", b"TMREADY2"),
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let mut io = DeadlineIo(channel, deadline);
    if app.restored {
        reseed(&mut io)?;
    }
    io.write_all(magic)?;
    io.write_all(&(app.bytes.len() as u32).to_be_bytes())?;
    io.write_all(app.digest)?;
    io.write_all(app.bytes)?;
    let mut ready = [0; 8];
    io.read_exact(&mut ready)?;
    if &ready != expected {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

/// Every VM restored from one snapshot starts with the same random state and
/// clock. Replace both, and require the guest to say so, before it gets an app.
fn reseed(io: &mut (impl Read + Write)) -> io::Result<()> {
    let mut seed = [0; 48];
    File::open("/dev/urandom")?.read_exact(&mut seed)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    let nanos = u64::try_from(now.as_nanos()).map_err(io::Error::other)?;
    io.write_all(b"TMSEED01")?;
    io.write_all(&seed)?;
    io.write_all(&nanos.to_be_bytes())?;
    let mut seeded = [0; 8];
    io.read_exact(&mut seeded)?;
    if &seeded != b"TMSEEDED" {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

fn expect_finished(channel: &mut impl Read) -> io::Result<()> {
    let mut finished = [0];
    channel.read_exact(&mut finished)?;
    if finished != [FINISHED] {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

/// `read_exact` and `write_all` must not reset the deadline on short I/O or EINTR.
struct DeadlineIo<'a>(&'a mut UnixStream, Instant);

impl Read for DeadlineIo<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.set_read_timeout(Some(remaining(self.1)?))?;
        self.0.read(buf)
    }
}

impl Write for DeadlineIo<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.set_write_timeout(Some(remaining(self.1)?))?;
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

fn retry_later(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

/// Firecracker loads an ELF `vmlinux` on x86_64 and an uncompressed `Image` on arm64.
fn native_kernel(kernel: &[u8]) -> bool {
    if cfg!(target_arch = "x86_64") {
        // 64-bit little-endian ELF with e_machine EM_X86_64.
        kernel.len() >= 64 && kernel.starts_with(b"\x7fELF\x02\x01") && kernel[18..20] == [62, 0]
    } else if cfg!(target_arch = "aarch64") {
        kernel.len() >= 64 && kernel[56..60] == *b"ARM\x64"
    } else {
        false
    }
}

struct Process {
    launcher: Child,
    // For the namespace provider the direct child is the scoped reaper.
    // Cancelling its control channel must not kill it before it reaps its tree.
    guardian: Option<confine::guardian::Guardian>,
    // None only while establishing custody or in direct-child transport tests.
    namespace_init: Option<OwnedFd>,
    payload: Option<confine::PinnedPayload>,
    supervisor: Option<confine::notify::Supervisor>,
}

impl Process {
    // Never release the direct child's numeric process id while the trusted
    // supervisor can still deliver a thread-group-checked signal on its behalf.
    #[expect(
        unsafe_code,
        reason = "waitid with WNOWAIT observes but does not reap our child"
    )]
    fn has_exited(&self) -> io::Result<bool> {
        let mut status = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
        // SAFETY: writable siginfo, exact live child handle and supported flags.
        unsafe {
            if libc::waitid(
                libc::P_PID,
                self.launcher.id(),
                status.as_mut_ptr(),
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            ) < 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(status.assume_init().si_pid() != 0)
        }
    }

    /// The last line that the VMM wrote to its error stream, once it has exited.
    /// It never blocks: whatever could still write there is gone by then.
    fn last_words(&mut self) -> Option<String> {
        let stream = self.launcher.stderr.take()?;
        if !self.has_exited().ok()? {
            return None;
        }
        let mut words = Vec::new();
        stream.take(MAX_LAST_WORDS).read_to_end(&mut words).ok()?;
        let words = String::from_utf8_lossy(&words);
        let line = words.lines().rfind(|line| !line.trim().is_empty())?;
        // Quoted and escaped: it may reach a terminal, and nothing vouches for it.
        Some(format!(": {line:?}"))
    }

    /// Dial until something answers, for as long as the VMM lives.
    fn connect(
        &mut self,
        deadline: Instant,
        dial: impl Fn() -> io::Result<UnixStream>,
    ) -> Result<UnixStream, ProbeError> {
        loop {
            if !matches!(self.has_exited(), Ok(false)) {
                let reason = self.last_words().unwrap_or_default();
                return Err(ProbeError::reported(format!(
                    "Firecracker exited before guest readiness{reason}"
                )));
            }
            let timeout = |_| ProbeError::new("guest did not connect before the deadline");
            remaining(deadline).map_err(timeout)?;
            match dial() {
                Ok(channel) => return Ok(channel),
                Err(error)
                    if retry_later(&error)
                        || matches!(
                            error.kind(),
                            io::ErrorKind::NotFound
                                | io::ErrorKind::ConnectionRefused
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::BrokenPipe
                        ) => {}
                Err(_) => return Err(ProbeError::new("invalid Firecracker boot connection")),
            }
            thread::sleep(POLL.min(remaining(deadline).map_err(timeout)?));
        }
    }

    fn stop_supervising(&mut self) -> io::Result<()> {
        self.supervisor.take().map_or(Ok(()), |s| s.shutdown())
    }

    fn wait_until(&mut self, deadline: Instant) -> Option<ExitStatus> {
        loop {
            match self.has_exited() {
                Ok(true) => {
                    self.stop_supervising().ok()?;
                    return self.launcher.wait().ok();
                }
                Ok(false) if Instant::now() < deadline => thread::sleep(POLL),
                _ => return None,
            }
        }
    }

    fn destroy(&mut self) -> io::Result<()> {
        let stopped = self.stop_supervising();
        if let Some(guardian) = &self.guardian {
            // A dead namespace leader alone says nothing about setup helpers
            // adopted outside that namespace. Require the reaper's ECHILD.
            let cancel = guardian.cancel();
            let deadline = Instant::now() + STOP_TIMEOUT;
            let status = loop {
                if let Some(status) = self.launcher.try_wait()? {
                    break status;
                }
                thread::sleep(POLL.min(remaining(deadline)?));
            };
            if !matches!(status.code(), Some(0 | confine::guardian::DRAINED)) {
                return Err(io::Error::other(
                    "namespace launcher descendants not confirmed gone",
                ));
            }
            cancel?;
            if let Some(init) = &self.namespace_init {
                confine::terminate_namespace(init)?;
            }
            return stopped;
        }
        self.launcher.kill()?;
        if let Some(init) = &self.namespace_init {
            confine::terminate_namespace(init)?;
        }
        self.launcher.wait()?;
        stopped
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.destroy();
    }
}

/// New owner-only directory holding one VM's boot files and socket.
struct StateDir {
    path: PathBuf,
    staged: Vec<&'static str>,
    drive: Option<disk::Drive>,
    memory_mib: u32,
    saveable: bool,
}

impl StateDir {
    fn create(root: &Path) -> io::Result<Self> {
        let mut nonce = [0; 8];
        File::open("/dev/urandom")?.read_exact(&mut nonce)?;
        let mut name = OsString::from("fc-");
        name.push(format!("{:016x}", u64::from_ne_bytes(nonce)));
        let root = fs::canonicalize(root)?;
        confine::refuse_shared_directory(&root)?;
        let path = root.join(name);
        DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self {
            path,
            staged: Vec::new(),
            drive: None,
            memory_mib: MEMORY_MIB,
            saveable: false,
        })
    }

    fn for_boot(root: &Path) -> io::Result<Self> {
        let state = Self::create(root)?;
        // Keep the VMM's writable socket directory separate from boot inputs.
        DirBuilder::new()
            .mode(0o700)
            .create(state.path.join("sockets"))?;
        Ok(state)
    }

    fn stage_boot(
        root: &Path,
        program: &[u8],
        kernel: &[u8],
        initramfs: &[u8],
    ) -> io::Result<Self> {
        let mut state = Self::for_boot(root)?;
        state.write("firecracker", 0o500, program)?;
        state.write("kernel", 0o400, kernel)?;
        state.write("initramfs", 0o400, initramfs)?;
        Ok(state)
    }

    fn stage_saved(root: &Path, program: &[u8], memory: &[u8], devices: &[u8]) -> io::Result<Self> {
        let mut state = Self::for_boot(root)?;
        state.write("firecracker", 0o500, program)?;
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .open(state.path.join("memory"))?;
        snapshot::write_sparse(&file, memory)?;
        state.staged.push("memory");
        state.write("state", 0o400, devices)?;
        Ok(state)
    }

    fn write(&mut self, name: &'static str, mode: u32, bytes: &[u8]) -> io::Result<()> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(self.path.join(name))?
            .write_all(bytes)?;
        self.staged.push(name);
        Ok(())
    }
}

impl Drop for StateDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
