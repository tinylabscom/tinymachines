use super::*;
use std::io::{BufRead, BufReader};
use std::process::Stdio;
use std::time::{Duration, Instant};

fn fixture(script: &str) -> io::Result<(Child, Guardian)> {
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    super::super::secure_exec(&mut cmd, &[])?;
    spawn(cmd)
}

fn exit(child: &mut Child) -> i32 {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status.code().unwrap();
        }
        assert!(Instant::now() < deadline, "guardian did not exit");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn clean_and_unsuccessful_providers_are_distinct() {
    for (script, code) in [("exit 0", 0), ("exit 125", DRAINED)] {
        let (mut child, guard) = fixture(script).unwrap();
        assert_ne!(child.id(), guard.provider_pid());
        assert_eq!(exit(&mut child), code);
        guard.cancel().unwrap();
    }
    let err = spawn(Command::new("/no/such/guardian-test-provider")).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
}

#[test]
fn handoff_requires_both_a_provider_pid_and_a_descriptor() -> io::Result<()> {
    use std::io::Write;
    let (mut tx, rx) = UnixStream::pair()?;
    let pin = super::super::open_pidfd(std::process::id() as i32)?;
    tx.write_all(&1_i32.to_ne_bytes())?;
    assert!(identity::receive(&rx).is_err());
    assert!(identity::send(tx.as_raw_fd(), 0, pin.as_raw_fd()));
    assert!(identity::receive(&rx).is_err());
    let pid = std::process::id() as i32;
    assert!(identity::send(tx.as_raw_fd(), pid, pin.as_raw_fd()));
    let (received, copy) = identity::receive(&rx)?;
    assert_eq!(received, pid);
    drop(pin);
    super::super::check_alive(&copy)
}

#[test]
fn residual_child_makes_successful_provider_unclean() {
    // Both the shell and the test retain a pin until we deliberately release
    // stdin. The guardian must not keep a duplicate of the parent's writer.
    let (mut child, guard) = fixture("sleep 30 & echo $!; read line; exit 0").unwrap();
    let mut pid = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut pid)
        .unwrap();
    let helper = super::super::open_pidfd(pid.trim().parse().unwrap()).unwrap();
    guard.check_provider().unwrap();
    drop(child.stdin.take());
    assert_eq!(exit(&mut child), DRAINED);
    assert!(super::super::check_alive(&helper).is_err());
    assert!(guard.check_provider().is_err());
}

/// The namespace reaper can outlast its launcher on a busy host. Exiting by
/// itself within the window is still a clean stop.
#[test]
fn a_child_that_exits_soon_after_its_provider_stays_clean() {
    let (mut child, _guard) = fixture("sleep 0.3 & exit 0").unwrap();
    assert_eq!(exit(&mut child), 0);
}

#[test]
fn explicit_cancel_and_creating_thread_exit_each_drain() {
    let (mut other, other_guard) = fixture("read line; exit 0").unwrap();
    let (mut child, guard) = fixture("exec sleep 30").unwrap();
    guard.cancel().unwrap();
    assert_eq!(exit(&mut child), DRAINED);
    // A concurrent launch from this same thread must remain independently stoppable.
    other_guard.check_provider().unwrap();
    drop(other.stdin.take());
    assert_eq!(exit(&mut other), 0);
    let (mut child, guard) = std::thread::spawn(|| fixture("exec sleep 30"))
        .join()
        .unwrap()
        .unwrap();
    assert_eq!(exit(&mut child), DRAINED);
    assert!(guard.check_provider().is_err());
}

/// An inert setup tree: the launcher has forked a helper but has not sent a
/// namespace report or run a payload. Neither descendant needs a VM or KVM.
#[test]
fn owner_death_after_setup_fork_drains_the_guardian_and_both_descendants() {
    use super::super::{StateDir, check_alive, open_pidfd};
    use std::fs;
    const CHILD: &str = "TM_TEST_GUARDED_SETUP";
    if let Some(dir) = std::env::var_os(CHILD) {
        let dir = std::path::PathBuf::from(dir);
        // The finite sleep also bounds the helper's lifetime if the test fails.
        let (mut guardian, provider) = fixture("sleep 12 & echo $!; wait").unwrap();
        let mut helper = String::new();
        BufReader::new(guardian.stdout.take().unwrap())
            .read_line(&mut helper)
            .unwrap();
        let pids = format!(
            "{} {} {}",
            guardian.id(),
            provider.provider_pid(),
            helper.trim()
        );
        fs::write(dir.join("partial"), pids).unwrap();
        fs::rename(dir.join("partial"), dir.join("ready")).unwrap();
        // Keep both control handles alive while the test kills this owner.
        let _ = guardian.wait();
        panic!("setup fixture expired before owner kill");
    }
    let dir = StateDir::create(&std::env::temp_dir()).unwrap();
    let mut owner = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            concat!(
                module_path!(),
                "::owner_death_after_setup_fork_drains_the_guardian_and_both_descendants"
            )
            .split_once("::")
            .unwrap()
            .1,
        ])
        .env(CHILD, &dir.path)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let ready = loop {
        if let Ok(pids) = fs::read_to_string(dir.path.join("ready")) {
            break pids;
        }
        assert!(
            owner.try_wait().unwrap().is_none() && Instant::now() < deadline,
            "setup handshake failed"
        );
        std::thread::sleep(Duration::from_millis(1));
    };
    let identities: Vec<_> = ready
        .split_whitespace()
        .map(|s| open_pidfd(s.parse().unwrap()).unwrap())
        .collect();
    assert_eq!(identities.len(), 3);
    for fd in &identities {
        check_alive(fd).unwrap();
    }
    owner.kill().unwrap();
    owner.wait().unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while identities.iter().any(|fd| check_alive(fd).is_ok()) {
        assert!(
            Instant::now() < deadline,
            "guarded setup survived owner death: {ready}"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}
