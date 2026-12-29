//! Exercise the Darwin worker process boundary without launching a VM.

#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::time::Duration;

use tm_vmm::backends::{Disk, NativeChild, ticks_to_nanos};

#[test]
fn a_named_file_may_back_a_software_disk_but_never_scratch() -> io::Result<()> {
    let (_peer, endpoint) = UnixStream::pair()?;
    // Every block of a software disk is checked as it is read, so a read-only named file is allowed.
    let named = File::open(std::env::current_exe()?)?;
    let mut child = NativeChild::spawn(
        Path::new("/bin/cat"),
        c"-",
        endpoint.as_fd(),
        [Some(Disk::Software(&named)), None],
        false,
    )?;
    child.terminate()?;
    // A software disk is never writable, and scratch must be anonymous.
    let path = std::env::temp_dir().join(format!("tm-named-disk-{}", std::process::id()));
    let writable = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)?;
    for disk in [Disk::Software(&writable), Disk::Scratch(&writable)] {
        let error = NativeChild::spawn(
            Path::new("/usr/bin/true"),
            c"-",
            endpoint.as_fd(),
            [Some(disk), None],
            false,
        )
        .err()
        .expect("refused");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
    std::fs::remove_file(path)
}

#[test]
fn native_child_rejects_invalid_or_missing_executable() -> io::Result<()> {
    let (_peer, endpoint) = UnixStream::pair()?;
    let path = Path::new(OsStr::from_bytes(b"/invalid\0path"));
    let error = NativeChild::spawn(path, c"-", endpoint.as_fd(), [None; 2], false)
        .err()
        .expect("invalid path should not create a child");
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    let error = NativeChild::spawn(
        Path::new("/dev/null/not-a-worker"),
        c"-",
        endpoint.as_fd(),
        [None; 2],
        false,
    )
    .err()
    .expect("invalid executable should not create a child");
    assert_eq!(error.kind(), io::ErrorKind::NotADirectory);
    Ok(())
}

#[test]
fn native_child_terminates_and_reaps_a_live_process_once() -> io::Result<()> {
    let (_peer, endpoint) = UnixStream::pair()?;
    let mut child = NativeChild::spawn(
        Path::new("/bin/cat"),
        c"-",
        endpoint.as_fd(),
        [None; 2],
        false,
    )?;
    assert!(
        child.try_wait()?.is_none(),
        "cat should be waiting for input"
    );
    child.terminate()?;
    let status = child.try_wait()?.expect("worker must be reaped");
    assert_eq!(status.signal(), Some(9));
    child.terminate()?;
    assert_eq!(child.try_wait()?, Some(status));
    Ok(())
}

/// Spawned workers receive none of the test runner's environment.
fn is_worker() -> bool {
    std::env::var_os("CARGO_MANIFEST_DIR").is_none()
}

#[test]
fn worker_disk_probe() {
    if !is_worker() {
        return;
    }
    // Exit status is the only report: stderr is closed to the worker.
    let mut bytes = Vec::new();
    NativeChild::inherited(0, false)
        .expect("inherited disk")
        .read_to_end(&mut bytes)
        .expect("read");
    assert_eq!(bytes, b"software");
}

#[test]
fn only_an_anonymous_read_only_disk_reaches_the_worker() -> io::Result<()> {
    let (_peer, endpoint) = UnixStream::pair()?;
    let path = std::env::temp_dir().join(format!("tm-child-disk-{}", std::process::id()));
    std::fs::write(&path, b"software")?;
    let writable = File::options().read(true).write(true).open(&path)?;
    let disk = File::open(&path)?;
    std::fs::remove_file(&path)?;
    let program = std::env::current_exe()?;
    let spawn = |file: Option<&File>| {
        NativeChild::spawn(
            &program,
            c"worker_disk_probe",
            endpoint.as_fd(),
            [file.map(Disk::Software), None],
            false,
        )
    };
    // A software disk must not be writable, and a scratch disk must be.
    for refused in [Disk::Software(&writable), Disk::Scratch(&disk)] {
        let error = NativeChild::spawn(
            &program,
            c"worker_disk_probe",
            endpoint.as_fd(),
            [Some(refused), None],
            false,
        )
        .err()
        .map(|error| error.kind());
        assert_eq!(error, Some(io::ErrorKind::InvalidInput));
    }
    // There are only two descriptors to ask for.
    let beyond = NativeChild::inherited(2, false).expect_err("no such slot");
    assert_eq!(beyond.kind(), io::ErrorKind::InvalidInput);
    // Without a disk the worker finds nothing on the reserved descriptor.
    for (software, succeeds) in [(Some(&disk), true), (None, false)] {
        let mut child = spawn(software)?;
        // Drain the shared socket until the worker's exit is observable.
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(status.success(), succeeds);
    }
    Ok(())
}

#[test]
fn dropping_a_running_worker_kills_it() -> io::Result<()> {
    let (mut peer, endpoint) = UnixStream::pair()?;
    let child = NativeChild::spawn(
        Path::new("/bin/cat"),
        c"-",
        endpoint.as_fd(),
        [None; 2],
        false,
    )?;
    // Bounds a failed assertion: macOS refuses this once the peer is closed.
    peer.set_read_timeout(Some(Duration::from_secs(10)))?;
    drop(endpoint);
    // Only the worker holds the other end now, so its death closes the stream.
    drop(child);
    assert_eq!(peer.read(&mut [0])?, 0);
    Ok(())
}

#[test]
fn counter_conversion_refuses_durations_beyond_nanosecond_range() -> io::Result<()> {
    assert_eq!(ticks_to_nanos(0)?, 0);
    assert!(ticks_to_nanos(u64::MAX).is_err());
    Ok(())
}
