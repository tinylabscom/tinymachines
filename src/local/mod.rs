//! Local paths and private state for the local CLI.

use std::path::{Path, PathBuf};

#[cfg(unix)]
pub(crate) mod installed;
pub(crate) mod run_config;

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) use tm_client::local::warm_root;
#[cfg(unix)]
pub(crate) use tm_client::local::{
    DEVELOPER, developer_dir, enroll_developer, images_dir, installed_profile, operator_profile,
    runs_root, sender, trusted_file,
};
pub(crate) use tm_client::local::{
    Evidence, LocalTree, app_signing_key, create_output_dir, has_sender_key, keep, launch_signer,
    local_root, publish, publish_with, unused_output,
};

/// Where the host that keeps `machine` warm, if there is one, can be found.
/// `None` when there is no such file or no private state.
#[cfg(unix)]
pub(crate) fn warm_name(machine: &Path) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let machine = machine.canonicalize().ok()?;
    let name = tm_client::PackageDigest::of(machine.as_os_str().as_bytes()).to_string();
    let state = local_root(LocalTree::State).ok()?;
    Some(state.join("warm").join(name))
}
