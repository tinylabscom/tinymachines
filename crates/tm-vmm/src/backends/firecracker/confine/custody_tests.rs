use super::*;
use std::os::unix::process::ExitStatusExt;
use std::process::Child;
use std::time::Duration;

const CAT: &str = "/usr/bin/cat";

// Both fixtures run cat on piped stdin. Child::wait closes the writer before
// waiting, so even a failed assertion releases cat and reaps the direct child.
struct Fixture(Child);

impl Fixture {
    fn spawn(mut cmd: Command) -> Self {
        Self(
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::null())
                .spawn()
                .expect("spawn fixture"),
        )
    }

    fn pidfd(&self) -> OwnedFd {
        open_pidfd(self.0.id() as i32).expect("pidfd for our own unreaped child")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.0.wait();
    }
}

#[test]
fn wait_for_init_pins_only_the_process_running_the_executable() {
    let child = Fixture::spawn(Command::new(CAT));
    let pid = child.0.id() as i32;
    let fd = child.pidfd();
    let wait = |path, timeout| {
        wait_for_init(
            pid,
            &fd,
            &fs::File::open(path).unwrap(),
            Baseline {
                filters: 0,
                core_bytes: 1,
            },
            Instant::now() + timeout,
        )
    };
    let pinned = wait(CAT, Duration::from_secs(5)).unwrap();
    assert_eq!(pinned.pid, child.0.id());
    pinned.verify_identity().unwrap();
    assert_eq!(
        wait("/dev/null", Duration::from_millis(50))
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::TimedOut
    );
}

#[test]
fn namespace_status_requires_launcher_parent_and_innermost_pid_one() {
    assert!(is_namespace_init("PPid:\t98\nNSpid:\t103 27 1\n", 98));
    for status in [
        "PPid:\t99\nNSpid:\t103 1\n",
        "PPid:\t98\nNSpid:\t103 1 27\n",
        "PPid:\t98\n",
        "PPid:\t98\nNSpid:\n",
        "PPid:\t?\nNSpid:\t103 1\n",
        "NSpid:\t103 1\n",
    ] {
        assert!(!is_namespace_init(status, 98), "{status}");
    }
}

#[test]
fn namespace_init_rejects_ordinary_child_of_expected_launcher() {
    let child = Fixture::spawn(Command::new(CAT));
    let err = namespace_init(child.0.id() as i32, std::process::id()).unwrap_err();
    assert_eq!(err.to_string(), "unexpected sandbox PID namespace owner");
}

#[test]
fn direct_child_requires_expected_inode_and_never_substitutes_for_policy() {
    let baseline = observe_baseline(1).unwrap();
    let mut process = Process {
        launcher: Command::new(CAT).stdin(Stdio::piped()).spawn().unwrap(),
        namespace_init: None,
        guardian: None,
        payload: None,
        supervisor: None,
    };
    let deadline = Instant::now() + STOP_TIMEOUT;
    assert!(verify_application_gate(&process, false, deadline).is_err());
    assert!(
        pin_direct_payload(
            &mut process,
            &fs::File::open("/dev/null").unwrap(),
            baseline,
            Instant::now() + Duration::from_millis(25)
        )
        .is_err()
    );
    assert!(process.payload.is_none());
    pin_direct_payload(
        &mut process,
        &fs::File::open(CAT).unwrap(),
        baseline,
        deadline,
    )
    .unwrap();
    let pinned = process.payload.as_ref().unwrap();
    assert_eq!(pinned.pid, process.launcher.id());
    assert_eq!(pinned.baseline, baseline);
    assert!(verify_application_gate(&process, false, deadline).is_err());
    process.launcher.kill().unwrap();
    process.launcher.wait().unwrap();
    assert!(pinned.verify_identity().is_err());
}

#[test]
fn terminate_namespace_kills_owned_child_and_accepts_reaped_pidfd() {
    let mut child = Fixture::spawn(Command::new(CAT));
    let fd = child.pidfd();
    check_alive(&fd).unwrap();
    terminate_namespace(&fd).unwrap();
    assert!(check_alive(&fd).is_err());
    assert_eq!(child.0.wait().unwrap().signal(), Some(libc::SIGKILL));
    terminate_namespace(&fd).unwrap();
}
