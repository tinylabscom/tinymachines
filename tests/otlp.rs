//! Exercise the opt-in wire path without a deployed collector.

#![cfg(feature = "otlp")]

use std::error::Error;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command as ProcessCommand, Output};
use std::thread;
use std::time::{Duration, Instant};

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

fn check(endpoint: Option<&str>) -> std::io::Result<Output> {
    let mut command = ProcessCommand::new(env!("CARGO_BIN_EXE_tinymachine"));
    command.env_remove("RUST_LOG");
    // Export starts no program, so it needs none to be found.
    command.env("PATH", "");
    if let Some(endpoint) = endpoint {
        command.env("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint);
    } else {
        command.env_remove("OTEL_EXPORTER_OTLP_ENDPOINT");
    }
    command
        .args([
            "config",
            "check",
            "tests/fixtures/composed/tinymachine.toml",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
}

fn receive(listener: TcpListener) -> TestResult<String> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + Duration::from_secs(4);
    let (stream, _) = loop {
        match listener.accept() {
            Ok(connection) => break connection,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e.into()),
        }
    };
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let mut reader = BufReader::new(stream);
    let mut header = String::new();
    reader.read_line(&mut header)?;
    assert!(header.starts_with("POST /v1/traces HTTP/1.1"), "{header}");
    let mut length = None;
    let mut json = false;
    loop {
        header.clear();
        if reader.read_line(&mut header)? == 0 || header == "\r\n" {
            break;
        }
        let header = header.trim().to_ascii_lowercase();
        if let Some(value) = header.strip_prefix("content-length:") {
            length = Some(value.trim().parse::<usize>()?);
        }
        json |= header == "content-type: application/json";
    }
    assert!(json, "request must use OTLP/HTTP JSON");
    let length = length
        .filter(|len| *len <= 8192)
        .ok_or("missing or oversized OTLP request")?;
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    reader.get_mut().write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")?;
    Ok(String::from_utf8(body)?)
}

fn assert_local_result(result: &Output) -> TestResult<&str> {
    assert!(result.status.success(), "{result:?}");
    assert_eq!(
        std::str::from_utf8(&result.stdout)?.trim(),
        "configuration is valid"
    );
    let trace = std::str::from_utf8(&result.stderr)?;
    assert!(
        !trace.contains("config.load"),
        "remote opt-in must not enable local tracing: {trace}"
    );
    Ok(trace)
}

#[test]
fn export_delivers_an_otlp_request_and_reports_unavailability() -> TestResult {
    assert!(assert_local_result(&check(None)?)?.is_empty());

    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let endpoint = format!("http://{}", listener.local_addr()?);
    let worker = thread::spawn(move || receive(listener));
    let result = check(Some(&endpoint))?;
    let trace = assert_local_result(&result)?;
    assert!(trace.is_empty(), "unexpected diagnostics: {trace}");
    let body = worker.join().map_err(|_| "OTLP receiver panicked")??;
    for field in [
        "resourceSpans",
        "scopeSpans",
        "tinymachine.host",
        "config.load",
        "traceId",
        "spanId",
        "startTimeUnixNano",
        "endTimeUnixNano",
        "operation_id",
        "outcome",
    ] {
        assert!(body.contains(field), "missing {field}: {body}");
    }
    for value in ["api.example", "tinymachine.toml", "/bin/worker"] {
        assert!(!body.contains(value), "leaked {value}");
    }

    // The receiver has closed its listener, so a second export cannot connect.
    let result = check(Some(&endpoint))?;
    let trace = assert_local_result(&result)?;
    assert!(trace.contains("OTLP export failed"), "{trace}");
    Ok(())
}

#[test]
fn invalid_endpoint_does_not_stop_local_validation_or_log_userinfo() -> TestResult {
    let result = check(Some("https://sensitive-userinfo@collector.invalid"))?;
    let trace = assert_local_result(&result)?;
    assert!(trace.contains("invalid OTLP endpoint"), "{trace}");
    assert!(!trace.contains("sensitive-userinfo"), "{trace}");
    Ok(())
}

#[cfg(unix)]
#[test]
fn unusable_exporters_leave_the_command_result_unchanged() -> TestResult {
    use std::os::unix::ffi::OsStrExt;

    // Nothing listens there.
    let result = ProcessCommand::new(env!("CARGO_BIN_EXE_tinymachine"))
        .env_remove("RUST_LOG")
        .env("OTEL_EXPORTER_OTLP_ENDPOINT", "https://127.0.0.1:1")
        .args(["config", "check", "tests/fixtures/composed"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()?;
    assert!(assert_local_result(&result)?.contains("OTLP export failed"));

    let result = ProcessCommand::new(env!("CARGO_BIN_EXE_tinymachine"))
        .env_remove("RUST_LOG")
        .env(
            "OTEL_EXPORTER_OTLP_ENDPOINT",
            std::ffi::OsStr::from_bytes(b"https://\xff"),
        )
        .args(["config", "check", "tests/fixtures/composed"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()?;
    assert!(assert_local_result(&result)?.contains("invalid OTLP endpoint"));
    Ok(())
}

#[test]
#[ignore = "run explicitly with just bench-otlp"]
fn reports_release_export_timings() -> TestResult {
    const RUNS: usize = 7;
    let mut samples = [[Duration::ZERO; RUNS]; 3];
    // Warm each mode and alternate order to reduce first-invocation bias.
    for run in 0..=RUNS {
        for step in 0..3 {
            let mode = (run + step) % 3;
            let listener = TcpListener::bind(("127.0.0.1", 0))?;
            let endpoint = format!("http://{}", listener.local_addr()?);
            let receiver = if mode == 1 {
                Some(thread::spawn(move || receive(listener)))
            } else {
                drop(listener);
                None
            };
            let endpoint = (mode != 0).then_some(endpoint.as_str());
            let start = Instant::now();
            let result = check(endpoint)?;
            let elapsed = start.elapsed();
            let trace = assert_local_result(&result)?;
            assert_eq!(trace.contains("OTLP export failed"), mode == 2, "{trace}");
            if let Some(receiver) = receiver {
                receiver.join().map_err(|_| "OTLP receiver panicked")??;
            }
            if run > 0 {
                samples[mode][run - 1] = elapsed;
            }
        }
    }
    for (label, values) in ["local-only", "loopback", "unavailable"]
        .into_iter()
        .zip(&mut samples)
    {
        values.sort_unstable();
        println!(
            "{label}: median {:?}, range {:?}–{:?}, {RUNS} samples",
            values[RUNS / 2],
            values[0],
            values[RUNS - 1]
        );
    }
    Ok(())
}
