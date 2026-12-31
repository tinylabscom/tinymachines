//! The operator's `installed.toml`, which takes the place of `--config`.

use std::path::PathBuf;

use serde::Deserialize;
use tm_client::{PackageDigest, read_bounded};

use super::run_config::{Config, Firecracker, Publisher, Settings};
use super::{installed_profile, trusted_file};
use crate::error::Error;

const MAX_INSTALLED_INPUT_BYTES: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Installed {
    expected_application: Option<PackageDigest>,
    expected_boot_bundle: Option<PackageDigest>,
    app: Option<Publisher>,
    base: Option<Publisher>,
    packs: Option<Vec<Publisher>>,
    max_vcpus: Option<u16>,
    max_memory_mib: Option<u32>,
    /// Private file holding the end-user key for each invocation's model turns.
    model_credential: Option<PathBuf>,
    firecracker: Option<Firecracker>,
}

impl Installed {
    fn settings(self) -> Settings {
        Settings {
            expected_application: self.expected_application,
            expected_boot_bundle: self.expected_boot_bundle,
            app_trust: self.app,
            boot_trust: self.base,
            pack_trust: self.packs,
            max_vcpus: self.max_vcpus,
            max_memory_mib: self.max_memory_mib,
            model_credential: self.model_credential,
            firecracker: self.firecracker,
            ..Settings::default()
        }
    }
}

/// The installed profile, if this machine has one that only its owner can change.
pub(crate) fn load() -> Result<Option<Config>, Error> {
    let Some(profile) = installed_profile("installed.toml")? else {
        return Ok(None);
    };
    let root = profile
        .parent()
        .ok_or("installed trust directory unavailable")?;
    let raw = read_bounded(&profile, MAX_INSTALLED_INPUT_BYTES)?;
    let installed: Installed = toml::from_str(std::str::from_utf8(&raw)?)
        .map_err(|_| "invalid installed launch configuration")?;
    let publishers = [&installed.app, &installed.base].into_iter().flatten();
    for publisher in publishers.chain(installed.packs.iter().flatten()) {
        trusted_file(root, &publisher.trust)?;
    }
    Config::new(installed.settings(), &raw, root).map(Some)
}

#[cfg(test)]
mod tests {
    use crate::local::run_config::backend;

    #[test]
    fn example_installed_profile_parses() {
        let pin = "0".repeat(96);
        let text = include_str!("../../examples/config/installed.toml")
            .replace("<SHA-384 of the signed application>", &pin)
            .replace("<digest of the signed base>", &pin);
        let profile = toml::from_str::<super::Installed>(&text).unwrap();
        let root = std::path::Path::new("/operator");
        assert_eq!(
            backend(profile.firecracker.as_ref(), root),
            tm_client::LocalBackend::Hvf,
        );
        let configured =
            format!("{text}\n[firecracker]\nprogram = 'bin/firecracker'\nsha384 = '{pin}'");
        let profile = toml::from_str::<super::Installed>(&configured).unwrap();
        assert_eq!(
            backend(profile.firecracker.as_ref(), root),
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
