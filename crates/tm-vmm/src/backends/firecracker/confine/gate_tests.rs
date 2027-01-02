use super::*;
use std::time::Duration;

#[test]
fn sandbox_routes_each_fixed_payload_through_stdin() {
    let state = StateDir::stage_boot(&std::env::temp_dir(), &[], &[], &[]).unwrap();
    for (payload, program) in [
        (
            Payload::Firecracker,
            &[
                "/vm/firecracker",
                "--no-api",
                "--config-file",
                "/proc/self/fd/0",
            ][..],
        ),
        (
            Payload::Save,
            &[
                "/vm/firecracker",
                "--api-sock",
                "sockets/api.sock",
                "--config-file",
                "/proc/self/fd/0",
            ],
        ),
        (
            Payload::Restore,
            &[
                "/vm/firecracker",
                "--api-sock",
                "sockets/api.sock",
                "--metadata",
                "/proc/self/fd/0",
            ],
        ),
        // The probe runs nothing inside.
        (Payload::Readiness, &[]),
    ] {
        let cmd = setup(
            Path::new(SELF),
            &state,
            payload,
            9,
            matches!(payload, Payload::Firecracker).then_some(10),
        )
        .unwrap();
        let args: Vec<_> = cmd.get_args().map(|arg| arg.to_str().unwrap()).collect();
        assert_eq!(args[1], "9");
        let end = args.iter().position(|arg| *arg == "--").unwrap();
        assert_eq!(&args[end + 1..], program);
    }
}

fn read_report(bytes: &[u8]) -> io::Result<i32> {
    let (mut rx, mut tx) = UnixStream::pair()?;
    tx.write_all(bytes)?;
    drop(tx);
    reported_pid(&mut rx, Instant::now() + STOP_TIMEOUT)
}

#[test]
fn vmm_launch_requires_staged_executable_before_starting_provider() {
    let program = Path::new("/usr/bin/false");
    {
        let mut root = StateDir::for_boot(&std::env::temp_dir()).unwrap();
        // false exits without an info report: EOF means we got as far as spawn.
        let attempt = |stage: &StateDir| launch(program, stage, Payload::Firecracker);
        assert_eq!(
            attempt(&root).err().unwrap().kind(),
            io::ErrorKind::NotFound
        );
        root.write("firecracker", 0o400, b"not executed").unwrap();
        assert_eq!(
            attempt(&root).err().unwrap().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}

#[test]
fn info_fd_distinguishes_truncation_from_invalid_pid_or_json() {
    for incomplete in [b"".as_slice(), br#"{"child-pid":"#] {
        assert_eq!(
            read_report(incomplete).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
    for invalid in [
        "{!",
        "null",
        "{}",
        r#"{"child-pid":"2"}"#,
        r#"{"child-pid":1.5}"#,
        r#"{"child-pid":-1}"#,
        r#"{"child-pid":0}"#,
        r#"{"child-pid":1}"#,
        r#"{"child-pid":2147483648}"#,
    ] {
        assert_eq!(
            read_report(invalid.as_bytes()).unwrap_err().kind(),
            io::ErrorKind::InvalidData,
            "{invalid}"
        );
    }
}

#[test]
fn info_fd_accepts_fragmented_report_at_limit_but_not_one_byte_over() {
    for size in [4096, 4097] {
        let mut report = br#"{"child-pid":"#.to_vec();
        report.resize(size - 3, b' ');
        report.extend_from_slice(b"42}");
        let result = read_report(&report);
        if size == 4096 {
            assert_eq!(result.unwrap(), 42);
        } else {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
    }
}

#[test]
fn info_fd_deadline_applies_to_buffered_and_stalled_reports() {
    let (mut rx, mut tx) = UnixStream::pair().unwrap();
    tx.write_all(br#"{"child-pid":42}"#).unwrap();
    assert_eq!(
        reported_pid(&mut rx, Instant::now()).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );

    let (mut rx, mut tx) = UnixStream::pair().unwrap();
    tx.write_all(br#"{"child-pid":"#).unwrap();
    // Even if the read timeout regresses, close the peer rather than hanging CI.
    let (done, stop) = std::sync::mpsc::channel::<()>();
    let peer = std::thread::spawn(move || {
        let _ = stop.recv_timeout(STOP_TIMEOUT);
        drop(tx);
    });
    let err = reported_pid(&mut rx, Instant::now() + Duration::from_millis(30)).unwrap_err();
    drop(done);
    peer.join().unwrap();
    assert!(matches!(
        err.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    ));
}

#[test]
fn rejected_custody_closes_config_without_bytes_and_reaps_launcher() {
    let launcher = Command::new("/usr/bin/cat")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = launcher.id();
    let process = Process {
        launcher,
        guardian: None,
        namespace_init: None,
        payload: None,
        supervisor: None,
    };
    // Pin the proc entry so an unrelated reuse of the numeric PID cannot
    // satisfy the cleanup check. A zombie would still have readable status.
    let mut status = fs::File::open(format!("/proc/{pid}/status")).unwrap();
    let (rx, mut tx) = UnixStream::pair().unwrap();
    write!(tx, r#"{{"child-pid":{pid}}}"#).unwrap();
    let (mut input, config) = pipe().unwrap();
    let executable = fs::File::open("/usr/bin/cat").unwrap();
    let err = finish_launch(
        process,
        rx,
        (config, b"config"),
        Payload::Firecracker,
        &executable,
        Baseline {
            filters: 0,
            core_bytes: 1,
        },
        Instant::now() + STOP_TIMEOUT,
    )
    .err()
    .expect("launcher itself cannot be its namespace child");
    assert_eq!(err.to_string(), "unexpected sandbox PID namespace owner");
    assert_eq!(input.read(&mut [0]).unwrap(), 0);
    assert_eq!(
        status.read(&mut [0]).unwrap_err().raw_os_error(),
        Some(libc::ESRCH)
    );
}

#[test]
fn config_release_writes_exact_payload_then_eof() {
    for (payload, expected) in [
        (Payload::Firecracker, b"config".as_slice()),
        (Payload::Save, b"config"),
        (Payload::Restore, b"{}"),
        (Payload::Readiness, b"probe"),
    ] {
        let (mut input, config) = pipe().unwrap();
        release_config(
            config,
            payload.input(b"config"),
            Instant::now() + STOP_TIMEOUT,
        )
        .unwrap();
        let mut bytes = Vec::new();
        input.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, expected);
    }
}

#[test]
fn config_release_fails_on_expiry_or_lost_reader() {
    let (mut input, config) = pipe().unwrap();
    assert_eq!(
        release_config(config, b"probe", Instant::now())
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(input.read(&mut [0]).unwrap(), 0);

    let (input, config) = pipe().unwrap();
    drop(input);
    // A process another test is starting holds a copy of the reader until it execs.
    while (&config).write(b"x").is_ok() {
        std::thread::sleep(POLL);
    }
    assert_eq!(
        release_config(config, b"probe", Instant::now() + STOP_TIMEOUT)
            .unwrap_err()
            .kind(),
        io::ErrorKind::BrokenPipe
    );
}
