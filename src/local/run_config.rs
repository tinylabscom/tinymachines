//! Resolve explicit operator configuration for local workloads.

use std::path::{Path, PathBuf};

use serde::Deserialize;
use tm_client::{
    LaunchRequest, LaunchTrust, LocalBackend, LocalPolicy, LocalRun, ModelGrant, PackageDigest,
    TrustSource, read_bounded,
};

use crate::error::Error;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunConfig {
    expected_application: PackageDigest,
    expected_boot_bundle: Option<PackageDigest>,
    app_trust: PathBuf,
    app_publisher: String,
    app_minimum_generation: u64,
    boot_bundle: Option<PathBuf>,
    boot_trust: PathBuf,
    boot_publisher: String,
    boot_minimum_generation: u64,
    #[serde(default)]
    packs: Vec<PackTrust>,
    max_vcpus: u16,
    max_memory_mib: u32,
    evidence: PathBuf,
    evidence_key: PathBuf,
    /// Private file holding the end-user key for each invocation's model turns.
    model_credential: Option<PathBuf>,
    firecracker: Option<Firecracker>,
}

/// Selects the Linux backend and pins the exact executable to run.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Firecracker {
    program: PathBuf,
    sha384: PackageDigest,
    #[serde(default)]
    sandbox: tm_client::FirecrackerSandbox,
}

/// Resolve the operator's selection relative to the file that pins it.
/// Never search PATH or select an unpinned executable based on the host OS.
pub(crate) fn backend(selection: Option<&Firecracker>, root: &Path) -> LocalBackend {
    selection.map_or(LocalBackend::Hvf, |pinned| LocalBackend::Firecracker {
        program: root.join(&pinned.program),
        digest: pinned.sha384,
        sandbox: pinned.sandbox,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PackTrust {
    trust: PathBuf,
    publisher: String,
    minimum_generation: u64,
}

pub(crate) fn with_run_config<T>(
    application: &Path,
    config: &Path,
    run: impl FnOnce(LaunchRequest<'_>, LocalRun<'_>) -> Result<T, Error>,
) -> Result<T, Error> {
    let resolution = tracing::debug_span!("launch.resolve_config").entered();
    let raw = read_bounded(config, 64 * 1024).map_err(|_| "run configuration unavailable")?;
    let owner: RunConfig = std::str::from_utf8(&raw)
        .ok()
        .and_then(|text| toml::from_str(text).ok())
        .ok_or("invalid run configuration")?;
    let root = config.parent().ok_or("run configuration has no parent")?;
    let evidence_key = read_bounded(&root.join(owner.evidence_key), tm_client::MAX_KEY_BYTES)
        .map_err(|_| "evidence signer unavailable")?;
    let evidence = root.join(owner.evidence);
    let boot_bundle = owner.boot_bundle.map(|path| root.join(path));
    let snapshots: Vec<_> = owner
        .packs
        .iter()
        .map(|pack| root.join(&pack.trust))
        .collect();
    let packs: Vec<_> = owner
        .packs
        .iter()
        .zip(&snapshots)
        .map(|(pack, snapshot)| TrustSource {
            snapshot,
            publisher: &pack.publisher,
            minimum_generation: pack.minimum_generation,
        })
        .collect();
    drop(resolution);
    let model = owner
        .model_credential
        .map(|path| ModelGrant::anthropic(&root.join(path)))
        .transpose()?;
    run(
        LaunchRequest {
            application,
            boot_bundle: boot_bundle.as_deref(),
        },
        LocalRun {
            trust: LaunchTrust {
                packs: &packs,
                expected_application: owner.expected_application,
                expected_boot_bundle: owner.expected_boot_bundle,
                application: TrustSource {
                    snapshot: &root.join(owner.app_trust),
                    publisher: &owner.app_publisher,
                    minimum_generation: owner.app_minimum_generation,
                },
                boot_bundle: TrustSource {
                    snapshot: &root.join(owner.boot_trust),
                    publisher: &owner.boot_publisher,
                    minimum_generation: owner.boot_minimum_generation,
                },
            },
            policy: LocalPolicy {
                digest: PackageDigest::of(&raw),
                max_vcpus: owner.max_vcpus,
                max_memory_mib: owner.max_memory_mib,
                backend: backend(owner.firecracker.as_ref(), root),
            },
            evidence_root: &evidence,
            evidence_key: &evidence_key,
            worker: &std::env::current_exe()?,
            model: model.as_ref(),
            warm: Default::default(),
            ahead: Default::default(),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tm_client::FirecrackerSandbox::{Builtin, Namespaces};

    #[test]
    fn firecracker_sandbox_is_an_explicit_operator_choice() {
        let pin = PackageDigest::of(b"firecracker");
        let config = format!("program = 'bin/firecracker'\nsha384 = '{pin}'");
        let root = Path::new("/operator");
        for (name, sandbox) in [
            (None, Namespaces),
            (Some("namespaces"), Namespaces),
            (Some("builtin"), Builtin),
        ] {
            let field = name.map_or_else(String::new, |name| format!("\nsandbox = '{name}'"));
            let parsed: Firecracker = toml::from_str(&format!("{config}{field}")).unwrap();
            assert_eq!(parsed.sandbox.as_str(), name.unwrap_or("namespaces"));
            assert_eq!(
                backend(Some(&parsed), root),
                LocalBackend::Firecracker {
                    program: root.join("bin/firecracker"),
                    digest: pin,
                    sandbox,
                }
            );
        }
        // Removed providers are refused like any unknown one.
        for unknown in ["auto", "bubblewrap"] {
            let field = format!("{config}\nsandbox = '{unknown}'");
            assert!(toml::from_str::<Firecracker>(&field).is_err());
        }
    }

    #[test]
    fn example_run_config_parses() {
        let pin = "0".repeat(96);
        let text = include_str!("../../examples/config/run.toml")
            .replace("<SHA-384 of the application that `build` reports>", &pin);
        toml::from_str::<super::RunConfig>(&text).unwrap();
    }
}
