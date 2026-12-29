//! Resolve installed operator policy for a self-contained machine.

use std::path::{Path, PathBuf};

use serde::Deserialize;
use tm_client::{LaunchRequest, LaunchTrust, LocalPolicy, LocalRun};
use tm_client::{PackageDigest, TrustSource, read_bounded};

use super::Evidence;
use super::{operator_profile, run_config, trusted_file};
use crate::error::Error;

const MAX_INSTALLED_INPUT_BYTES: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Installed {
    expected_application: PackageDigest,
    expected_boot_bundle: PackageDigest,
    app: Publisher,
    base: Publisher,
    #[serde(default)]
    packs: Vec<Publisher>,
    max_vcpus: u16,
    max_memory_mib: u32,
    /// Private file holding the end-user key for each invocation's model turns.
    model_credential: Option<PathBuf>,
    firecracker: Option<run_config::Firecracker>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Publisher {
    trust: PathBuf,
    publisher: String,
    minimum_generation: u64,
}

impl Publisher {
    fn source<'a>(&'a self, snapshot: &'a Path) -> TrustSource<'a> {
        TrustSource {
            snapshot,
            publisher: &self.publisher,
            minimum_generation: self.minimum_generation,
        }
    }
}

/// The installed profile and its owner-only trust snapshot paths.
struct Profile {
    installed: Installed,
    root: PathBuf,
    digest: PackageDigest,
    app: PathBuf,
    base: PathBuf,
    packs: Vec<PathBuf>,
}

impl Profile {
    fn load() -> Result<Self, Error> {
        let profile = operator_profile("installed.toml")?;
        let root = profile
            .parent()
            .ok_or("installed trust directory unavailable")?;
        let config = read_bounded(&profile, MAX_INSTALLED_INPUT_BYTES)?;
        let installed: Installed = toml::from_str(std::str::from_utf8(&config)?)
            .map_err(|_| "invalid installed launch configuration")?;
        Ok(Self {
            root: root.to_path_buf(),
            digest: PackageDigest::of(&config),
            app: trusted_file(root, &installed.app.trust)?,
            base: trusted_file(root, &installed.base.trust)?,
            packs: installed
                .packs
                .iter()
                .map(|pack| trusted_file(root, &pack.trust))
                .collect::<Result<_, _>>()?,
            installed,
        })
    }

    fn pack_sources(&self) -> Vec<TrustSource<'_>> {
        self.installed
            .packs
            .iter()
            .zip(&self.packs)
            .map(|(pack, snapshot)| pack.source(snapshot))
            .collect()
    }
}

/// Lend the installed app and pack publishers for offline inspection.
pub(crate) fn with_publisher_trust<T>(
    inspect: impl FnOnce(TrustSource<'_>, &[TrustSource<'_>]) -> Result<T, Error>,
) -> Result<T, Error> {
    let profile = Profile::load()?;
    inspect(
        profile.installed.app.source(&profile.app),
        &profile.pack_sources(),
    )
}

pub(crate) fn with_installed_config<T>(
    application: &Path,
    warm: tm_client::WarmStart,
    run: impl FnOnce(LaunchRequest<'_>, LocalRun<'_>) -> Result<T, Error>,
) -> Result<T, Error> {
    if !cfg!(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    )) {
        return Err("installed launch requires a supported native VM backend".into());
    }
    let resolution = tracing::debug_span!("launch.resolve_installed").entered();
    if application.extension() != Some(std::ffi::OsStr::new("tinymachine")) {
        return Err("installed run takes a .tinymachine archive path".into());
    }
    // Loading the evidence key is slow, so the machine is read meanwhile.
    let ahead = tm_client::ReadAhead::start(application, &warm);
    let profile = Profile::load()?;
    let installed = &profile.installed;
    let packs = profile.pack_sources();
    let evidence = Evidence::open()?;
    let model = installed
        .model_credential
        .as_ref()
        .map(|path| tm_client::ModelGrant::anthropic(&profile.root.join(path)))
        .transpose()?;
    drop(resolution);
    run(
        LaunchRequest {
            application,
            boot_bundle: None,
        },
        LocalRun {
            trust: LaunchTrust {
                packs: &packs,
                expected_application: installed.expected_application,
                expected_boot_bundle: Some(installed.expected_boot_bundle),
                application: installed.app.source(&profile.app),
                boot_bundle: installed.base.source(&profile.base),
            },
            policy: LocalPolicy {
                digest: profile.digest,
                max_vcpus: installed.max_vcpus,
                max_memory_mib: installed.max_memory_mib,
                backend: run_config::backend(installed.firecracker.as_ref(), &profile.root),
            },
            evidence_root: &evidence.root,
            evidence_key: &evidence.key,
            worker: &std::env::current_exe()?,
            model: model.as_ref(),
            warm,
            ahead,
        },
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn example_installed_profile_parses() {
        let pin = "0".repeat(96);
        let text = include_str!("../../examples/config/installed.toml")
            .replace("<SHA-384 of the signed application>", &pin)
            .replace("<digest of the signed base>", &pin);
        let profile = toml::from_str::<super::Installed>(&text).unwrap();
        let root = std::path::Path::new("/operator");
        assert_eq!(
            super::run_config::backend(profile.firecracker.as_ref(), root),
            tm_client::LocalBackend::Hvf,
        );
        let configured =
            format!("{text}\n[firecracker]\nprogram = 'bin/firecracker'\nsha384 = '{pin}'");
        let profile = toml::from_str::<super::Installed>(&configured).unwrap();
        assert_eq!(
            super::run_config::backend(profile.firecracker.as_ref(), root),
            tm_client::LocalBackend::Firecracker {
                program: root.join("bin/firecracker"),
                digest: pin.parse().unwrap(),
                sandbox: tm_client::FirecrackerSandbox::Namespaces,
            }
        );
        assert!(
            toml::from_str::<super::Installed>(
                &configured.replace(&format!("sha384 = '{pin}'"), "sha384 = 'not a pin'")
            )
            .is_err()
        );
    }
}
