//! Host-side Firecracker protocol and process ownership, using a stand-in process.
//!
//! No VM boots here. These tests do not qualify Firecracker, KVM, or a guest.
use std::fs::{self, DirBuilder};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use super::tests::{accept, boot_image, request};
use super::{
    FirecrackerSandbox, FirecrackerVm, PreparedFirecracker, Process, retry_exec, secure_exec,
    validate,
};
use crate::{
    BootInputs, BootProtocol, ProbeError, RunningVm, SoftwareDisk, Stop, Stopped, VmBackend,
};

/// Test-only launcher. Never use the ambient shell for a production VMM.
struct StandIn(super::Firecracker);

impl StandIn {
    fn new(program: Vec<u8>, root: PathBuf) -> Self {
        Self(super::Firecracker::new(program, root))
    }

    fn preflight<'a>(&self, inputs: BootInputs<'a>) -> Result<PreparedFirecracker<'a>, ProbeError> {
        validate(inputs)
    }

    fn start<'a>(
        &self,
        prepared: PreparedFirecracker<'a>,
    ) -> Result<FirecrackerVm<'a>, ProbeError> {
        self.0.start_with(
            prepared,
            |state| {
                use std::process::Stdio;
                let root = &state.path;
                let (launcher, guardian) = retry_exec(|| {
                    let mut cmd = Command::new(root.join("firecracker"));
                    cmd.args(["--no-api", "--config-file", "vm.json"])
                        .current_dir(root)
                        .env_clear()
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::piped());
                    secure_exec(&mut cmd, &[])?;
                    super::confine::guardian::spawn(cmd)
                })?;
                Ok(Process {
                    launcher,
                    guardian: Some(guardian),
                    namespace_init: None,
                    payload: None,
                    supervisor: None,
                })
            },
            super::ApplicationGate::StandIn,
        )
    }
}

const DIGEST: [u8; 48] = [7; 48];

#[test]
#[expect(
    unsafe_code,
    reason = "install a test-only non-CLOEXEC fd before secure_exec"
)]
fn unrelated_inherited_files_are_closed_on_exec() {
    let retained = fs::File::open("/dev/null").expect("test fd");
    let fd = retained.as_raw_fd();
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "test ! -e /proc/self/fd/201"]);
    // SAFETY: the retained fd is open through spawn; dup2 is async-signal-safe.
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(fd, 201) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    secure_exec(&mut cmd, &[]).expect("prepare child");
    assert!(cmd.status().expect("spawn child").success());
}

/// Crashes a real process under this host's own `core_pattern`.
#[test]
fn a_crash_leaves_no_dump_and_the_limit_cannot_be_raised() {
    let root = Root::new("crash");
    let mut cmd = Command::new("/bin/sh");
    cmd.current_dir(&root.0).args([
        "-c",
        "ulimit -c unlimited 2>/dev/null && exit 1; kill -ABRT $$",
    ]);
    secure_exec(&mut cmd, &[]).expect("prepare child");
    let status = cmd.status().expect("spawn child");
    assert_eq!(status.signal(), Some(libc::SIGABRT));
    assert!(!status.core_dumped());
    root.assert_empty();
}

fn kernel() -> Vec<u8> {
    let mut kernel = vec![0; 64];
    if cfg!(target_arch = "x86_64") {
        kernel[..6].copy_from_slice(b"\x7fELF\x02\x01");
        kernel[18] = 62;
    } else {
        kernel[56..60].copy_from_slice(b"ARM\x64");
    }
    kernel
}

/// A script that re-runs this test binary as the child, with the scenario in the app bytes.
fn stand_in() -> Vec<u8> {
    let test = std::env::current_exe().expect("test binary path");
    format!(
        "#!/bin/sh\n[ \"$*\" = '--no-api --config-file vm.json' ] || exit 9\n\
         TM_STAND_IN=1 exec '{}' --exact backends::firecracker::cold_tests::stand_in_process\n",
        test.display()
    )
    .into_bytes()
}

struct Root(PathBuf);

impl Root {
    fn new(name: &str) -> Self {
        // Unix socket paths are limited to about 108 bytes.
        let path = std::env::temp_dir().join(format!("tm-fc-{}-{name}", std::process::id()));
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("create private root");
        Self(path)
    }

    /// Read and remove the PID recorded by the stand-in.
    fn take_pid(&self) -> String {
        let path = self.0.join("pid");
        let pid = fs::read_to_string(&path).expect("stand-in pid");
        fs::remove_file(path).expect("remove pid");
        pid
    }

    fn assert_empty(&self) {
        assert_eq!(fs::read_dir(&self.0).expect("read root").count(), 0);
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(scenario: &str, stop: Stop) -> (Result<(), ProbeError>, Result<Stopped, ProbeError>) {
    let root = Root::new(scenario);
    let backend = StandIn::new(stand_in(), root.0.clone());
    let kernel = boot_image(kernel());
    let initramfs = boot_image(*b"initramfs");
    let prepared = backend
        .preflight(BootInputs {
            protocol: BootProtocol::Mailbox,
            kernel: &kernel,
            initramfs: &initramfs,
            application: scenario.as_bytes(),
            application_digest: &DIGEST,
            software_disks: [None; 4],
            memory_mib: 128,
        })
        .expect("accept stand-in inputs");
    root.assert_empty(); // Preflight must have no launch effects.
    let mut vm = backend.start(prepared).expect("start stand-in");
    let ready = vm.wait_ready();
    let stopped = vm.stop(stop);
    root.assert_empty();
    (ready, stopped)
}

#[test]
fn acknowledged_readiness_ends_in_a_clean_exit() {
    let (ready, stopped) = run("clean", Stop::AcknowledgeReady);
    ready.expect("ready");
    assert_eq!(stopped.expect("stopped"), Stopped::GuestPoweredOff);
}

#[test]
fn abort_never_acknowledges() {
    // This scenario exits successfully only if it receives an acknowledgement.
    let (ready, stopped) = run("clean-abort", Stop::Abort);
    ready.expect("ready");
    assert_eq!(stopped.expect("stopped"), Stopped::HostDestroyed);
}

#[test]
fn a_guest_that_ignores_the_acknowledgement_is_destroyed() {
    let (ready, stopped) = run("ignore-ack", Stop::AcknowledgeReady);
    ready.expect("ready");
    assert_eq!(stopped.expect("stopped"), Stopped::FinishUnconfirmed);
}

/// Firecracker exits successfully for any guest reset, so its status proves nothing.
#[test]
fn a_reset_is_not_a_clean_exit_unless_the_guest_said_it_finished() {
    for (scenario, expected) in [
        ("reset", Stopped::FinishUnconfirmed),
        ("wrong-finish", Stopped::FinishUnconfirmed),
        ("finish-then-hang", Stopped::FinishUnconfirmed),
    ] {
        let (ready, stopped) = run(scenario, Stop::AcknowledgeReady);
        ready.expect("ready");
        assert_eq!(stopped.expect("stopped"), expected, "{scenario}");
    }
}

#[test]
fn refuses_bad_readiness_or_an_early_exit() {
    for scenario in ["wrong-ready", "early-exit", "short-ready"] {
        let (ready, stopped) = run(scenario, Stop::AcknowledgeReady);
        assert!(ready.is_err(), "{scenario}");
        assert_eq!(stopped.expect("stopped"), Stopped::FinishUnconfirmed);
    }
}

#[test]
fn an_early_exit_reports_the_last_line_that_firecracker_wrote() {
    for (words, expected) in [
        (
            "first\\nError: no \\033[31mKVM\\n\\n",
            r#": "Error: no \u{1b}[31mKVM""#,
        ),
        ("", ""),
    ] {
        let root = Root::new("last-words");
        let program = format!("#!/bin/sh\nprintf '{words}' >&2\nexit 1\n");
        let backend = StandIn::new(program.into_bytes(), root.0.clone());
        let (kernel, initramfs) = (boot_image(kernel()), boot_image(*b"initramfs"));
        let prepared = backend
            .preflight(BootInputs {
                protocol: BootProtocol::Mailbox,
                kernel: &kernel,
                initramfs: &initramfs,
                application: b"app",
                application_digest: &DIGEST,
                software_disks: [None; 4],
                memory_mib: 128,
            })
            .expect("accept stand-in inputs");
        let mut vm = backend.start(prepared).expect("start stand-in");
        let error = vm.wait_ready().expect_err("it exited").to_string();
        let message = format!("Firecracker exited before guest readiness{expected}");
        assert!(error.ends_with(&message), "{error}");
        vm.stop(Stop::Abort).expect("stopped");
        root.assert_empty();
    }
}

#[test]
fn dropping_a_running_vm_kills_it_and_removes_its_files() {
    let root = Root::new("dropped");
    let backend = StandIn::new(stand_in(), root.0.clone());
    let kernel = boot_image(kernel());
    let initramfs = boot_image(*b"initramfs");
    let mut vm = backend
        .start(
            backend
                .preflight(BootInputs {
                    protocol: BootProtocol::Mailbox,
                    kernel: &kernel,
                    initramfs: &initramfs,
                    application: b"hang",
                    application_digest: &DIGEST,
                    software_disks: [None; 4],
                    memory_mib: 128,
                })
                .expect("preflight"),
        )
        .expect("start");
    vm.wait_ready().expect("ready");
    let pid = root.take_pid();
    root.assert_empty(); // Boot files are gone once the guest is connected.
    let limits = fs::read_to_string(format!("/proc/{pid}/limits")).expect("VM limits");
    let core = limits
        .lines()
        .find_map(|line| line.strip_prefix("Max core file size"))
        .expect("core limit");
    assert!(matches!(
        core.split_whitespace().collect::<Vec<_>>()[..],
        ["1", "1", "bytes"] | ["0", "0", "bytes"]
    ));
    drop(vm);
    assert!(!PathBuf::from(format!("/proc/{pid}")).exists());
}

/// The host side of the next test, run in a process that will be killed.
#[test]
fn doomed_host() {
    let Some(root) = std::env::var_os("TM_DOOMED_HOST") else {
        return;
    };
    let backend = StandIn::new(stand_in(), root.into());
    let kernel = boot_image(kernel());
    let initramfs = boot_image(*b"initramfs");
    let prepared = backend
        .preflight(BootInputs {
            protocol: BootProtocol::Mailbox,
            kernel: &kernel,
            initramfs: &initramfs,
            application: b"hang",
            application_digest: &DIGEST,
            software_disks: [None; 4],
            memory_mib: 128,
        })
        .expect("preflight");
    let mut vm = backend.start(prepared).expect("start");
    vm.wait_ready().expect("ready");
    println!("ready");
    std::thread::sleep(Duration::from_secs(60));
}

#[test]
fn killing_the_host_kills_the_vm() {
    let root = Root::new("doomed");
    let mut host = Command::new(std::env::current_exe().expect("test binary"))
        .args([
            "--exact",
            "backends::firecracker::cold_tests::doomed_host",
            "--nocapture",
        ])
        .env("TM_DOOMED_HOST", &root.0)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("start host");
    let mut output = BufReader::new(host.stdout.take().expect("host output"));
    let mut line = String::new();
    while !line.contains("ready") {
        line.clear();
        assert_ne!(output.read_line(&mut line).expect("host output"), 0);
    }
    let vm = PathBuf::from(format!("/proc/{}", root.take_pid()));
    assert!(vm.exists());
    host.kill().expect("SIGKILL the host");
    host.wait().expect("reap host");
    // The orphan is reaped by init, which some containers do slowly or never.
    let gone = || {
        fs::read_to_string(vm.join("stat")).map_or(true, |stat| {
            stat.rsplit(')')
                .next()
                .is_some_and(|rest| rest.trim_start().starts_with('Z'))
        })
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    while !gone() {
        assert!(Instant::now() < deadline, "VM process outlived its host");
        std::thread::sleep(Duration::from_millis(5));
    }
    root.assert_empty();
}

/// A header and one program header of the given type. It has no code to run.
fn elf(segments: &[u32]) -> Vec<u8> {
    let mut image = vec![0; 64 + segments.len() * 56];
    image[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    image[16] = 2;
    image[18] = if cfg!(target_arch = "x86_64") {
        62
    } else {
        183
    };
    image[32] = 64;
    image[54] = 56;
    image[56] = segments.len() as u8;
    for (header, kind) in image[64..].chunks_mut(56).zip(segments) {
        header[..4].copy_from_slice(&kind.to_le_bytes());
    }
    image
}

#[test]
fn only_a_static_native_executable_reaches_the_sandbox() {
    const LOAD: u32 = 1;
    const INTERP: u32 = 3;
    let patched = |at: usize, value: u8| {
        let mut image = elf(&[LOAD]);
        image[at] = value;
        image
    };
    assert!(super::static_native_program(&elf(&[LOAD])));
    assert!(super::static_native_program(&elf(&[2, LOAD])));
    for (reason, image) in [
        ("empty", Vec::new()),
        ("script", stand_in()),
        ("truncated header", elf(&[LOAD])[..63].to_vec()),
        ("truncated table", elf(&[LOAD])[..119].to_vec()),
        ("32-bit", patched(4, 1)),
        ("relocatable object", patched(16, 1)),
        ("other machine", patched(18, 3)),
        ("other header size", patched(54, 32)),
        ("table past the end", patched(39, 0xff)),
        ("dynamic loader", elf(&[LOAD, INTERP])),
        ("nothing to load", elf(&[2])),
        ("no segments", elf(&[])),
    ] {
        assert!(!super::static_native_program(&image), "{reason}");
    }
}

#[test]
fn the_backend_requires_its_selected_sandbox_and_a_real_executable() {
    let root = Root::new("select");
    let kernel = boot_image(kernel());
    let initramfs = boot_image(*b"initramfs");
    let inputs = BootInputs {
        protocol: BootProtocol::Mailbox,
        kernel: &kernel,
        initramfs: &initramfs,
        application: b"app",
        application_digest: &DIGEST,
        software_disks: [None; 4],
        memory_mib: 128,
    };
    let setup = super::confine::namespace_tests::setup_program();
    for sandbox in [FirecrackerSandbox::Namespaces, FirecrackerSandbox::Builtin] {
        let backend = |program| {
            super::Firecracker::new(program, root.0.clone())
                .with_sandbox(sandbox)
                .with_setup_program(setup.clone())
        };
        assert_eq!(backend(Vec::new()).profile().vcpus, 1);
        let refusal = backend(stand_in()).preflight(inputs).err().expect("script");
        assert!(refusal.to_string().contains("native static VMM executable"));

        // A valid program is not enough: this host must also have the sandbox.
        let accepted = backend(elf(&[1])).preflight(inputs);
        let available = sandbox.probe(&root.0, &setup);
        assert_eq!(
            accepted.as_ref().map(|_| ()).map_err(|e| e.to_string()),
            available.map_err(|e| e.to_string())
        );
        if let Ok(prepared) = accepted {
            assert!(std::ptr::eq(prepared.0.kernel, inputs.kernel));
            assert!(std::ptr::eq(prepared.0.initramfs, inputs.initramfs));
            assert_eq!(prepared.0.application, inputs.application);
            assert_eq!(prepared.0.application_digest, inputs.application_digest);
            assert!(prepared.0.software_disks.iter().all(Option::is_none));
        }

        // An empty file cannot become a VMM, whether or not the sandbox works.
        let prepared = validate(inputs).expect("valid inputs");
        assert!(backend(Vec::new()).start(prepared).is_err());
        root.assert_empty();
    }
}

#[test]
fn preflight_refuses_unsupported_inputs() {
    let backend = StandIn::new(Vec::new(), "unused".into());
    let kernel = boot_image(kernel());
    let initramfs = boot_image(*b"initramfs");
    let valid = BootInputs {
        protocol: BootProtocol::Mailbox,
        kernel: &kernel,
        initramfs: &initramfs,
        application: b"app",
        application_digest: &DIGEST,
        software_disks: [None; 4],
        memory_mib: 128,
    };
    let disk = fs::File::open("/dev/null").expect("open an empty disk");
    let software = SoftwareDisk {
        name: "software",
        file: &disk,
        offset: 0,
        len: 0,
        leaves: &[],
        root: &[0; 48],
        hash: crate::SoftwareDiskHash::new(|_| [0; 48]),
    };
    let too_big = vec![0; 4 * 1024 * 1024 + 1];
    assert!(backend.preflight(valid).is_ok());
    let retained = validate(valid).expect("valid boot inputs");
    assert!(std::ptr::eq(retained.0.kernel, valid.kernel));
    assert!(std::ptr::eq(retained.0.initramfs, valid.initramfs));
    assert_eq!(retained.0.application, valid.application);
    assert_eq!(retained.0.application_digest, valid.application_digest);
    for inputs in [
        BootInputs {
            protocol: BootProtocol::BuilderProbe,
            ..valid
        },
        BootInputs {
            protocol: BootProtocol::BuilderJob,
            ..valid
        },
        BootInputs {
            software_disks: [Some(software), None, None, None],
            ..valid
        },
        BootInputs {
            kernel: &boot_image([0; 64]),
            ..valid
        },
        BootInputs {
            kernel: &boot_image(&kernel[..63]),
            ..valid
        },
        BootInputs {
            initramfs: &boot_image([]),
            ..valid
        },
        BootInputs {
            application: b"",
            ..valid
        },
        BootInputs {
            application: &too_big,
            ..valid
        },
    ] {
        assert!(backend.preflight(inputs).is_err());
    }
    let mailbox = BootInputs {
        protocol: BootProtocol::Mailbox,
        ..valid
    };
    assert!(backend.preflight(mailbox).is_ok());
    let refusal = backend
        .preflight(BootInputs {
            software_disks: [None, None, None, Some(software)],
            ..mailbox
        })
        .err()
        .expect("mailboxes must not ignore any disk slot");
    assert!(refusal.to_string().contains("do not fit one machine file"));
}

/// Child side. It is an empty test unless started through the stand-in script.
#[test]
fn stand_in_process() {
    if std::env::var_os("TM_STAND_IN").is_none() {
        return;
    }
    assert_eq!(fs::read("kernel").expect("kernel"), kernel());
    assert_eq!(fs::read("initramfs").expect("initramfs"), b"initramfs");
    let parent = std::env::current_dir().expect("VM directory");
    let parent = parent.parent().expect("root").to_owned();
    let listener = UnixListener::bind("sockets/v.sock").expect("FC listener");
    // A guest not yet listening causes a reset: no OK line, no boot bytes.
    drop(request(&listener, 4051));
    let mut finish = accept(&listener, 4051);
    let mut host = accept(&listener, 4050);
    let mut header = [0; 60];
    host.read_exact(&mut header).expect("boot header");
    assert!(UnixStream::connect("sockets/v.sock").is_err());
    assert_eq!(&header[..8], b"TMBOOT02");
    assert_eq!(header[12..], DIGEST);
    let mut app = vec![0; u32::from_be_bytes(header[8..12].try_into().expect("length")) as usize];
    host.read_exact(&mut app).expect("app");
    if app == b"hang" {
        // The working directory disappears once connected, so use its absolute parent.
        fs::write(parent.join("pid"), std::process::id().to_string()).expect("record pid");
    }
    match app.as_slice() {
        b"early-exit" => return,
        b"wrong-ready" => host.write_all(b"TMREADY1").expect("reply"),
        b"short-ready" => return host.write_all(b"TMR").expect("reply"),
        _ => host.write_all(b"TMREADY2").expect("reply"),
    }
    if app == b"hang" || app == b"ignore-ack" {
        std::thread::sleep(Duration::from_secs(60));
    }
    let mut ack = [0];
    host.read_exact(&mut ack).expect("acknowledgement");
    assert_eq!(ack, [0xad]);
    if app == b"reset" {
        return;
    }
    // A guest finishes only once the host has closed the data stream.
    assert_eq!(host.read(&mut ack).expect("host stopped carrier"), 0);
    drop(host);
    let marker: u8 = if app == b"wrong-finish" { 0xac } else { 0xae };
    finish.write_all(&[marker]).expect("finish");
    if app == b"finish-then-hang" {
        std::thread::sleep(Duration::from_secs(60));
    }
    assert_eq!(finish.read(&mut ack).expect("host closed finish"), 0);
}
