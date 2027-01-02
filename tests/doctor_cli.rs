//! CLI parity for readiness checks.
use std::process::Command;

#[test]
fn refusals_agree_with_client() -> Result<(), Box<dyn std::error::Error>> {
    for backend in ["hvf", "kvm"] {
        let reason = tm_client::Client::local()
            .doctor(Some(backend))
            .unwrap_err();
        let run = |json| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_tinymachine"));
            command.args(["doctor", "--backend", backend]);
            if json {
                command.arg("--json");
            }
            command.output()
        };
        let text = run(false)?;
        let json = run(true)?;
        assert_eq!(text.status.code(), Some(1));
        assert_eq!(json.status.code(), Some(1));
        let body: serde_json::Value = serde_json::from_slice(&json.stdout)?;
        assert_eq!(body["status"], "refused");
        assert_eq!(body["reason"], reason.code());
        assert_eq!(body["message"], reason.advice());
        let text = std::str::from_utf8(&text.stderr)?;
        assert!(text.contains(reason.code()) && text.contains(reason.advice()));
        assert!(text.starts_with("tinymachine "));
        assert!(text.contains("FAIL  "));
        if reason == tm_client::ReadinessRefusal::MissingEntitlement {
            assert!(text.contains("SKIP  Hypervisor"));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn firecracker_reports_the_selected_probe() -> Result<(), Box<dyn std::error::Error>> {
    use tm_client::FirecrackerSandbox::{Builtin, Namespaces};

    for (args, provider) in [
        (&["doctor"][..], Namespaces),
        (&["doctor", "--sandbox", "namespaces"], Namespaces),
        (
            &["doctor", "--backend", "firecracker", "--sandbox", "builtin"],
            Builtin,
        ),
    ] {
        let run = Command::new(env!("CARGO_BIN_EXE_tinymachine"))
            .args(args)
            .arg("--json")
            .output()?;
        let body: serde_json::Value = serde_json::from_slice(&run.stdout)?;
        assert_eq!(body["firecracker_sandbox"], provider.as_str());
        // The AppArmor advice is for a namespace refusal, not for every refusal.
        let message = body["message"].as_str().unwrap_or_default();
        assert_eq!(
            message.contains("AppArmor"),
            message.contains("namespace confinement"),
            "{message}"
        );
        // Our sandbox is set up by the program that asks, which a test cannot be.
        if provider == Namespaces {
            continue;
        }
        match tm_client::Client::local().doctor_with_sandbox(Some("firecracker"), Some(provider)) {
            Ok(tm_client::Readiness::Firecracker(mode)) => {
                assert_eq!(mode, provider);
                assert!(run.status.success());
                assert_eq!(
                    body,
                    serde_json::json!({
                        "status": "ready", "backend": "firecracker", "firecracker_sandbox": provider.as_str(),
                        "checks": ["kvm_access", "sandbox_probe"]
                    })
                );
            }
            Ok(tm_client::Readiness::Hvf(_)) => panic!("requested Firecracker, got HVF"),
            Err(error) => {
                assert_eq!(run.status.code(), Some(1));
                assert_eq!(body["status"], "refused");
                assert_eq!(body["reason"], "firecracker_unavailable");
                assert_eq!(body["message"], error.advice());
            }
        }
    }
    Ok(())
}

#[test]
fn rejects_unknown_sandbox_before_probing() -> Result<(), Box<dyn std::error::Error>> {
    let run = Command::new(env!("CARGO_BIN_EXE_tinymachine"))
        .args(["doctor", "--sandbox", "auto"])
        .output()?;
    assert_eq!(run.status.code(), Some(2));
    let stderr = std::str::from_utf8(&run.stderr)?;
    assert!(stderr.contains("auto") && stderr.contains("namespaces") && stderr.contains("builtin"));
    Ok(())
}

#[test]
fn hvf_refuses_a_firecracker_sandbox() -> Result<(), Box<dyn std::error::Error>> {
    for sandbox in ["namespaces", "builtin"] {
        let run = Command::new(env!("CARGO_BIN_EXE_tinymachine"))
            .args(["doctor", "--backend", "hvf", "--sandbox", sandbox, "--json"])
            .output()?;
        assert_eq!(run.status.code(), Some(1), "{sandbox}");
        let body: serde_json::Value = serde_json::from_slice(&run.stdout)?;
        assert_eq!(body["status"], "refused");
        assert_eq!(body["reason"], "unsupported_backend");
    }
    Ok(())
}

#[test]
fn version_is_the_package_version() -> Result<(), Box<dyn std::error::Error>> {
    let output = Command::new(env!("CARGO_BIN_EXE_tinymachine"))
        .arg("--version")
        .output()?;
    let fips = if cfg!(feature = "fips") {
        " (fips)"
    } else {
        ""
    };
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout)?,
        format!("tinymachine {}{fips}\n", env!("CARGO_PKG_VERSION"))
    );
    Ok(())
}
