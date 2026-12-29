//! CLI rendering of the local readiness check.

use std::io::{self, IsTerminal};

use serde_json::json;
use tm_client::{Client, FirecrackerSandbox, Readiness};

use crate::{
    error::{DoctorRefused, Error},
    output::{
        Output,
        style::{Palette, Status},
    },
};

#[derive(clap::Args)]
pub(super) struct Args {
    /// Require this backend (hvf or firecracker); otherwise check the native backend.
    #[arg(long)]
    backend: Option<String>,
    /// Probe this Firecracker sandbox provider (default: namespaces).
    #[arg(long, value_enum)]
    sandbox: Option<SandboxArg>,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum SandboxArg {
    Namespaces,
    Builtin,
}

impl From<SandboxArg> for FirecrackerSandbox {
    fn from(value: SandboxArg) -> Self {
        match value {
            SandboxArg::Namespaces => Self::Namespaces,
            SandboxArg::Builtin => Self::Builtin,
        }
    }
}

impl Args {
    pub(super) fn run(self, output: Output) -> Result<(), Error> {
        let sandbox = self.sandbox.map(FirecrackerSandbox::from);
        let readiness = Client::local()
            .doctor_with_sandbox(self.backend.as_deref(), sandbox)
            .map_err(|reason| DoctorRefused(reason, sandbox.unwrap_or_default()))?;
        let palette =
            Palette::terminal(matches!(output, Output::Text) && io::stdout().is_terminal());
        let profile = match readiness {
            Readiness::Hvf(profile) => profile,
            Readiness::Firecracker(sandbox) => {
                let (text, report) = kvm_summary(palette, sandbox);
                return output.summary(format_args!("{text}"), || report);
            }
        };
        let pass = palette.label(Status::Pass);
        let info = palette.label(Status::Info);
        output.summary(format_args!(
            concat!(
                "tinymachine {}\n",
                "{pass}  Backend       HVF on Apple Silicon macOS\n",
                "{pass}  Entitlement   com.apple.security.hypervisor\n",
                "{pass}  Hypervisor    Hypervisor.framework is available\n",
                "{info}  Profile       {} vCPU, {} MiB; capabilities: {}\n\n",
                "3 passed, 0 skipped, 0 failed (no VM launched)",
            ),
            env!("CARGO_PKG_VERSION"), profile.vcpus, profile.memory_mib, profile.capabilities.join(", "), pass = pass, info = info,
        ), || json!({
            "status": "ready", "backend": "hvf", "checks": ["availability", "entitlement"],
            "vcpus": profile.vcpus, "memory_mib": profile.memory_mib, "capabilities": profile.capabilities,
        }))
    }
}

fn kvm_summary(palette: Palette, sandbox: FirecrackerSandbox) -> (String, serde_json::Value) {
    let sandbox = sandbox.as_str();
    let info = palette.label(Status::Info);
    let pass = palette.label(Status::Pass);
    let text = format!(
        "tinymachine {}\n{info}  Backend       Firecracker on Linux\n\
         {pass}  KVM           Opened /dev/kvm for reading and writing\n\
         {pass}  Sandbox       {sandbox} probe passed\n\n\
         2 passed, 0 skipped, 0 failed (no VM launched)",
        env!("CARGO_PKG_VERSION")
    );
    (
        text,
        json!({"status":"ready", "backend":"firecracker", "firecracker_sandbox":sandbox,
            "checks":["kvm_access","sandbox_probe"]}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tm_client::ReadinessRefusal;

    #[test]
    fn invalid_backend_selections_preserve_the_refusal_and_provider() {
        for (backend, sandbox, expected_provider) in [
            ("kvm", None, FirecrackerSandbox::Namespaces),
            (
                "hvf",
                Some(SandboxArg::Namespaces),
                FirecrackerSandbox::Namespaces,
            ),
            (
                "hvf",
                Some(SandboxArg::Builtin),
                FirecrackerSandbox::Builtin,
            ),
        ] {
            let error = Args {
                backend: Some(backend.into()),
                sandbox,
            }
            .run(Output::Json)
            .unwrap_err();
            let refusal = error.downcast::<DoctorRefused>().unwrap();
            assert_eq!(refusal.0, ReadinessRefusal::UnsupportedBackend);
            assert_eq!(refusal.1, expected_provider);
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn firecracker_on_an_unsupported_host_is_not_an_unknown_backend() {
        let error = Args {
            backend: Some("firecracker".into()),
            sandbox: None,
        }
        .run(Output::Text)
        .unwrap_err();
        let refusal = error.downcast::<DoctorRefused>().unwrap();
        assert_eq!(refusal.0, ReadinessRefusal::UnsupportedHost);
    }

    #[test]
    fn kvm_summary_reports_device_access_not_a_verified_launch() {
        for (sandbox, name) in [
            (FirecrackerSandbox::Builtin, "builtin"),
            (FirecrackerSandbox::Namespaces, "namespaces"),
            (FirecrackerSandbox::Namespaces, "namespaces"),
        ] {
            let (text, report) = kvm_summary(Palette::terminal(false), sandbox);
            assert!(text.contains("PASS  KVM           Opened /dev/kvm for reading and writing"));
            assert!(text.contains(&format!("PASS  Sandbox       {name} probe passed")));
            assert!(text.ends_with("2 passed, 0 skipped, 0 failed (no VM launched)"));
            assert_eq!(
                report,
                json!({
                    "status": "ready", "backend": "firecracker", "firecracker_sandbox": name,
                    "checks": ["kvm_access","sandbox_probe"]
                })
            );
        }
    }
}
