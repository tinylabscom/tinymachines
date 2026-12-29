//! Witness real host operation spans without a collector or global test state.

use std::error::Error;
use std::io::{self, Write};
use std::path::Path;
use std::process::Command as ProcessCommand;
use std::sync::{Arc, Mutex};

use tm_runtime::{config, policy};

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("trace capture poisoned"))?
            .write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn traces_operations_and_refusals_without_input_values() -> Result<(), Box<dyn Error>> {
    let project = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/composed");
    let capture = Capture::default();
    let writer = capture.clone();
    let subscriber = tm_telemetry::local(move || writer.clone(), tracing::Level::DEBUG);
    tracing::subscriber::with_default(subscriber, || -> Result<(), Box<dyn Error>> {
        let workload = config::load(&project)?;
        assert!(config::load(&project.join("missing-private-path")).is_err());
        let owner = policy::OwnerGrants {
            egress: workload.spec().policy.egress.clone(),
        };
        policy::resolve(&workload, &owner, &[], &policy::ResourceDefaults::default())?;
        assert!(
            policy::resolve(
                &workload,
                &policy::OwnerGrants::default(),
                &[],
                &policy::ResourceDefaults::default()
            )
            .is_err()
        );
        Ok(())
    })?;
    let bytes = capture
        .0
        .lock()
        .map_err(|_| io::Error::other("trace capture poisoned"))?;
    let trace = std::str::from_utf8(&bytes)?;
    for operation in ["config.load", "policy.resolve"] {
        for outcome in ["ok", "refused"] {
            assert!(
                trace.lines().any(|line| line.contains(operation)
                    && line.contains(&format!("outcome=\"{outcome}\""))),
                "missing {operation} {outcome}: {trace}"
            );
        }
    }
    assert!(trace.contains("missing_owner_grant"));
    assert!(trace.contains(":config.read_definition"));
    assert!(trace.contains(":config.parse_toml"));
    assert!(!trace.contains(":config.read_definition:config.parse_toml"));
    assert!(trace.contains(":policy.resources"));
    assert!(trace.contains("time.busy="));
    assert!(trace.contains("operation_id="));
    for private in [
        "api.example",
        "missing-private-path",
        "/bin/worker",
        "tinymachine.toml",
    ] {
        assert!(!trace.contains(private), "trace leaked {private}");
    }
    Ok(())
}

#[test]
fn executable_is_quiet_without_telemetry_opt_in() -> Result<(), Box<dyn Error>> {
    let result = ProcessCommand::new(env!("CARGO_BIN_EXE_tinymachine"))
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
        .env_remove("RUST_LOG")
        .args(["config", "check", "tests/fixtures/composed"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()?;
    assert!(result.status.success(), "{:?}", result);
    assert_eq!(
        std::str::from_utf8(&result.stdout)?.trim(),
        "configuration is valid"
    );
    assert!(
        result.stderr.is_empty(),
        "unexpected diagnostics: {result:?}"
    );
    Ok(())
}

#[test]
fn rust_log_filters_local_traces_and_redirected_stderr_is_plain() -> Result<(), Box<dyn Error>> {
    for (filter, expect_trace, expect_phases) in [
        ("off", false, false),
        ("info", true, false),
        ("", true, false),
        ("debug", true, true),
    ] {
        let result = ProcessCommand::new(env!("CARGO_BIN_EXE_tinymachine"))
            .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
            .env("RUST_LOG", filter)
            .args(["config", "check", "tests/fixtures/composed"])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()?;
        assert!(result.status.success(), "{:?}", result);
        let trace = std::str::from_utf8(&result.stderr)?;
        assert_eq!(
            trace.contains("config.load"),
            expect_trace,
            "{filter}: {trace}"
        );
        assert!(
            !trace.contains('\u{1b}'),
            "redirected output must not contain ANSI escapes"
        );
        assert_eq!(
            trace.contains("config.parse_toml"),
            expect_phases,
            "{filter}: {trace}"
        );
    }
    Ok(())
}

#[test]
fn invalid_rust_log_falls_back_to_info_and_says_so() -> Result<(), Box<dyn Error>> {
    let result = ProcessCommand::new(env!("CARGO_BIN_EXE_tinymachine"))
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
        .env("RUST_LOG", "a=b=c")
        .args(["config", "check", "tests/fixtures/composed"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()?;
    assert!(result.status.success(), "{result:?}");
    let trace = std::str::from_utf8(&result.stderr)?;
    assert!(
        trace.contains("invalid RUST_LOG filter; using info"),
        "{trace}"
    );
    assert!(trace.contains("config.load"), "{trace}");
    assert!(!trace.contains("config.parse_toml"), "{trace}");
    Ok(())
}

#[test]
fn help_lists_config_package_and_base_commands() -> Result<(), Box<dyn Error>> {
    for (args, expected) in [
        (&["--help"][..], "config Check a workload definition"),
        (
            &["base", "--help"][..],
            "seal-fixture Sign exact Linux boot inputs",
        ),
        (&["package", "--help"][..], "seal-fixture Seal a known"),
        (
            &["package", "--help"][..],
            "verify Verify application bytes offline",
        ),
        (
            &["config", "--help"][..],
            "check Validate a workload definition",
        ),
        (
            &["config", "check", "--help"][..],
            "Usage: tinymachine config check [OPTIONS] [PATH]",
        ),
    ] {
        let output = ProcessCommand::new(env!("CARGO_BIN_EXE_tinymachine"))
            .args(args)
            .output()?;
        assert!(output.status.success(), "{output:?}");
        assert!(
            std::str::from_utf8(&output.stdout)?
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .contains(expected),
            "{output:?}"
        );
    }
    let old = ProcessCommand::new(env!("CARGO_BIN_EXE_tinymachine"))
        .arg("check")
        .output()?;
    assert!(
        !old.status.success(),
        "do not preserve the flat check alias"
    );
    Ok(())
}

#[test]
fn config_check_accepts_an_explicit_file_path() -> Result<(), Box<dyn Error>> {
    let result = ProcessCommand::new(env!("CARGO_BIN_EXE_tinymachine"))
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
        .args([
            "config",
            "check",
            "tests/fixtures/composed/tinymachine.toml",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()?;
    assert!(result.status.success(), "{result:?}");
    assert_eq!(
        std::str::from_utf8(&result.stdout)?.trim(),
        "configuration is valid"
    );
    Ok(())
}
