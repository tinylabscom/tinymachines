//! Our namespace sandbox on the real kernel, with a probe that tries to get out
//! in place of the VM program.

use std::io::Read;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::Command;

use super::*;

/// The example built beside this test.
pub(in super::super) fn setup_program() -> PathBuf {
    let this = std::env::current_exe().expect("this test");
    let built = this.ancestors().nth(2).expect("a profile directory");
    built.join("examples/sandbox-setup")
}

fn probe_program(root: &Path) -> Vec<u8> {
    let program = root.join("escape-probe");
    let built = Command::new("cc")
        .args(["-static", "-O2", "-Wall", "-Wextra", "-Werror", "-o"])
        .arg(&program)
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/backends/firecracker/confine/escape-probe.c"
        ))
        .status()
        .expect("a C compiler");
    assert!(built.success(), "the probe did not compile");
    fs::read(program).expect("the probe")
}

/// Without these the host cannot run the sandbox at all. A job that must test it
/// sets `TM_REQUIRE_NAMESPACES`, and then nothing is skipped.
fn available() -> bool {
    // No VM is made, so the device node is enough: it need not open.
    let ready =
        fs::metadata("/dev/kvm").is_ok() && probe(&std::env::temp_dir(), &setup_program()).is_ok();
    assert!(
        ready || std::env::var_os("TM_REQUIRE_NAMESPACES").is_none(),
        "the namespace sandbox is required here and unavailable"
    );
    ready
}

#[test]
fn a_payload_cannot_get_out_of_our_namespaces() {
    if !available() {
        return;
    }
    let root = StateDir::create(&std::env::temp_dir()).expect("private root");
    let probe = probe_program(&root.path);
    let state = StateDir::stage_boot(&root.path, &probe, b"k", b"i").expect("staged");
    // A drive and a filter, so the descriptors a payload must not keep exist.
    let mut state = state;
    let machine = root.path.join("machine");
    fs::write(&machine, b"verified").expect("written");
    let drive = fs::File::open(&machine).expect("opened");
    let drive_fd = drive.as_raw_fd();
    state.drive = Some(super::super::disk::Drive::attach(drive));
    let policy = root.path.join("policy");
    fs::write(&policy, deny_one_call()).expect("written");
    let policy = fs::File::open(&policy).expect("opened");

    let (mut report, child_report) = UnixStream::pair().expect("pipe");
    let mut cmd = setup(
        &setup_program(),
        &state,
        Payload::Firecracker,
        child_report.as_raw_fd(),
        Some(policy.as_raw_fd()),
    )
    .unwrap();
    cmd.stderr(Stdio::piped());
    let inherited = [child_report.as_raw_fd(), policy.as_raw_fd(), drive_fd];
    secure_exec(&mut cmd, &inherited).expect("hardened");
    let child = cmd.spawn().expect("spawned");
    drop(child_report);
    let mut who = String::new();
    report.read_to_string(&mut who).expect("its report");
    let output = child.wait_with_output().expect("waited");
    assert!(output.status.success(), "{output:?}");
    assert!(who.starts_with("{\"child-pid\": "), "{who}");
    let report = fs::read_to_string(state.path.join("sockets/report")).expect("probe report");
    assert_eq!(report.lines().count(), 33, "{report}");
    assert!(!report.contains("ESCAPED"), "{report}");
    let names = fs::read_to_string(state.path.join("sockets/namespaces")).expect("names");
    assert_eq!(names.lines().count(), 7, "{names}");
    for line in names.lines() {
        let (kind, inside) = line.split_once(' ').expect("kind and name");
        let outside = fs::read_link(format!("/proc/self/ns/{kind}")).expect("ours");
        assert_ne!(Path::new(inside), outside, "shares the {kind} namespace");
    }
}

/// A filter that denies `getppid` and allows everything else.
fn deny_one_call() -> Vec<u8> {
    let step = |code: u16, jt: u8, jf: u8, k: u32| {
        [&code.to_ne_bytes()[..], &[jt, jf], &k.to_ne_bytes()].concat()
    };
    [
        step(0x20, 0, 0, 0),
        step(0x15, 0, 1, libc::SYS_getppid as u32),
        step(0x06, 0, 0, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32),
        step(0x06, 0, 0, libc::SECCOMP_RET_ALLOW),
    ]
    .concat()
}

#[test]
fn a_filter_that_cannot_be_installed_stops_the_payload() {
    if !available() {
        return;
    }
    let root = StateDir::create(&std::env::temp_dir()).expect("private root");
    let state = StateDir::stage_boot(&root.path, &[], &[], &[]).expect("staged");
    let policy = root.path.join("policy");
    fs::write(&policy, b"not one").expect("written");
    let policy = fs::File::open(&policy).expect("opened");
    let (_report, child_report) = UnixStream::pair().expect("pipe");
    let mut cmd = setup(
        &setup_program(),
        &state,
        Payload::Firecracker,
        child_report.as_raw_fd(),
        Some(policy.as_raw_fd()),
    )
    .unwrap();
    cmd.stderr(Stdio::piped());
    let inherited = [child_report.as_raw_fd(), policy.as_raw_fd()];
    secure_exec(&mut cmd, &inherited).expect("hardened");
    let output = cmd.output().expect("ran");
    assert_eq!(output.status.code(), Some(125), "{output:?}");
    let why = String::from_utf8_lossy(&output.stderr);
    assert!(why.contains("system call filter"), "{why}");
}

#[test]
fn a_missing_member_stops_the_payload() {
    if !available() {
        return;
    }
    let root = StateDir::create(&std::env::temp_dir()).expect("private root");
    let state = StateDir::stage_boot(&root.path, &[], &[], &[]).expect("staged");
    fs::remove_file(state.path.join("kernel")).expect("removed");
    let (_report, child_report) = UnixStream::pair().expect("pipe");
    let mut cmd = setup(
        &setup_program(),
        &state,
        Payload::Readiness,
        child_report.as_raw_fd(),
        None,
    )
    .unwrap();
    cmd.stderr(Stdio::piped());
    secure_exec(&mut cmd, &[child_report.as_raw_fd()]).expect("hardened");
    let output = cmd.output().expect("ran");
    assert_eq!(output.status.code(), Some(125), "{output:?}");
    let why = String::from_utf8_lossy(&output.stderr);
    assert!(why.contains("sandbox setup failed"), "{why}");
}

// The drive is found again by name in the new mount namespace. A file put at
// that name in place of the verified one must be refused.
#[test]
fn a_replaced_drive_stops_the_payload() {
    if !available() {
        return;
    }
    let root = StateDir::create(&std::env::temp_dir()).expect("private root");
    let mut state = StateDir::stage_boot(&root.path, &[], &[], &[]).expect("staged");
    let path = root.path.join("machine");
    fs::write(&path, b"verified").expect("written");
    let drive = fs::File::open(&path).expect("opened");
    let drive_fd = drive.as_raw_fd();
    state.drive = Some(super::super::disk::Drive::attach(drive));
    // What the kernel now calls the descriptor's file.
    fs::remove_file(&path).expect("removed");
    fs::write(root.path.join("machine (deleted)"), b"impostor").expect("impostor");
    let (_report, child_report) = UnixStream::pair().expect("pipe");
    let mut cmd = setup(
        &setup_program(),
        &state,
        Payload::Readiness,
        child_report.as_raw_fd(),
        None,
    )
    .unwrap();
    cmd.stderr(Stdio::piped());
    secure_exec(&mut cmd, &[child_report.as_raw_fd(), drive_fd]).expect("hardened");
    let output = cmd.output().expect("ran");
    assert_eq!(output.status.code(), Some(125), "{output:?}");
    let why = String::from_utf8_lossy(&output.stderr);
    assert!(why.contains("the verified file was replaced"), "{why}");
}

#[test]
fn custody_holds_the_payload_itself_and_confirms_its_end() {
    if !available() {
        return;
    }
    let root = StateDir::create(&std::env::temp_dir()).expect("private root");
    let program = setup_program();
    let state = StateDir::stage_boot(&root.path, &[], &[], &[]).expect("staged");
    let mut child = launch(&program, &state, Payload::Readiness).expect("launched");
    let status = child.wait_until(Instant::now() + STOP_TIMEOUT);
    assert!(status.is_some_and(|status| status.success()), "{status:?}");
    child.destroy().expect("confirmed gone");
}
