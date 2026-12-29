//! `init` reads the process environment once, so each case re-runs this binary.

use std::error::Error;
use std::process::{Command, Output};

use tracing::Level;

const CHILD: &str = "TM_TELEMETRY_TEST_CHILD";

type TestResult = Result<(), Box<dyn Error>>;

fn child(test: &str, vars: &[(&str, &str)]) -> std::io::Result<Output> {
    Command::new(std::env::current_exe()?)
        .args(["--exact", test, "--nocapture"])
        .env(CHILD, "1")
        .env_remove("RUST_LOG")
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
        .envs(vars.iter().copied())
        .output()
}

#[test]
fn init_refuses_to_replace_an_installed_subscriber() -> TestResult {
    if std::env::var_os(CHILD).is_some() {
        tracing::subscriber::set_global_default(tm_telemetry::local(std::io::sink, Level::INFO))?;
        assert!(tm_telemetry::init().is_err());
        return Ok(());
    }
    let mut cases = vec![("RUST_LOG", "info")];
    if cfg!(feature = "otlp") {
        cases.push(("OTEL_EXPORTER_OTLP_ENDPOINT", "https://127.0.0.1:1"));
    }
    for case in cases {
        let result = child("init_refuses_to_replace_an_installed_subscriber", &[case])?;
        assert!(result.status.success(), "{case:?}: {result:?}");
    }
    Ok(())
}

#[test]
fn explicit_timing_keeps_the_phase_and_result() -> TestResult {
    if std::env::var_os(CHILD).is_some() {
        tracing::subscriber::set_global_default(tm_telemetry::local(
            std::io::stderr,
            Level::DEBUG,
        ))?;
        let timing = tm_telemetry::Timing::start("launch.open_evidence");
        let result: Result<(), &str> = Err("unavailable");
        timing.finish(&result);
        assert_eq!(result, Err("unavailable"));
        return Ok(());
    }
    let output = child("explicit_timing_keeps_the_phase_and_result", &[])?;
    assert!(output.status.success(), "{output:?}");
    let trace = String::from_utf8(output.stderr)?;
    assert!(trace.contains("launch.open_evidence"), "{trace}");
    assert!(trace.contains("operation timing"), "{trace}");
    assert!(trace.contains("ok=false"), "{trace}");
    Ok(())
}

#[cfg(feature = "otlp")]
#[test]
fn export_reports_spans_beyond_its_bound_as_dropped() -> TestResult {
    if std::env::var_os(CHILD).is_some() {
        let session = tm_telemetry::init()?;
        for operation_id in 1..=20_u64 {
            drop(tracing::info_span!(
                target: "tinymachine::policy",
                "policy.resolve",
                operation_id,
                outcome = "ok"
            ));
        }
        session.finish();
        return Ok(());
    }
    // Nothing listens here, so the retained batch also fails to export.
    let result = child(
        "export_reports_spans_beyond_its_bound_as_dropped",
        &[("OTEL_EXPORTER_OTLP_ENDPOINT", "https://127.0.0.1:1")],
    )?;
    assert!(result.status.success(), "{result:?}");
    let error = String::from_utf8(result.stderr)?;
    assert!(
        error.contains("OTLP dropped 4 spans before export"),
        "{error}"
    );
    assert!(error.contains("OTLP export failed"), "{error}");
    Ok(())
}
