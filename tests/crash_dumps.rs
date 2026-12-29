//! A crash of the real program leaves no memory behind.

#![cfg(target_os = "linux")]

use std::fs::File;
use std::io::ErrorKind;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// `machine supervise` waits for its request on standard input, so it stays alive.
#[test]
fn the_running_program_cannot_be_read_or_dumped() -> Result<(), Box<dyn std::error::Error>> {
    if tm_vmm::local_peer::effective_uid() == 0 {
        eprintln!("skipped: root can read every process");
        return Ok(());
    }
    // Allow the largest dump the host permits.
    let mut program = Command::new("/bin/sh")
        .args(["-c", "ulimit -S -c \"$(ulimit -H -c)\"; exec \"$0\" \"$@\""])
        .arg(env!("CARGO_BIN_EXE_tinymachine"))
        .args(["--json", "machine", "supervise"])
        .current_dir(std::env::temp_dir())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let memory = format!("/proc/{}/mem", program.id());
    let deadline = Instant::now() + Duration::from_secs(10);
    let refused = loop {
        match File::open(&memory) {
            Err(error) if error.kind() == ErrorKind::PermissionDenied => break true,
            _ if Instant::now() >= deadline || program.try_wait()?.is_some() => break false,
            _ => std::thread::sleep(Duration::from_millis(5)),
        }
    };
    let crashed = Command::new("kill")
        .args(["-ABRT", &program.id().to_string()])
        .status()?;
    let status = program.wait()?;
    assert!(refused, "this user could read the program's memory");
    assert!(crashed.success());
    assert_eq!(status.signal(), Some(6));
    assert!(!status.core_dumped());
    Ok(())
}
