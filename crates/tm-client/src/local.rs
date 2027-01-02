//! This user's local state: the one directory, its keys, the signed
//! operation log and durable file publication.

use std::fs::{self, Metadata};
use std::io;
use std::path::{Path, PathBuf};

use crate::{
    Operation, PackageDigest, order_directory, private_dir_builder, read_bounded, sync_directory,
    sync_ordered,
};

pub(crate) fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::other(message.into())
}

/// What a command needs from the one directory that holds every local file.
#[derive(Clone, Copy)]
pub enum LocalTree {
    /// The operator's profile and trust files, in the root itself.
    #[cfg(unix)]
    Config,
    /// Keys, evidence and run records.
    State,
    /// The managed package store.
    Packages,
}

/// Find `tree` inside `$TINYMACHINES_HOME`, or by default inside
/// `$XDG_CONFIG_HOME/tinymachines` (`~/.config/tinymachines`).
///
/// Refuses while files exist only where an earlier version kept them, so no
/// second signing identity is started and nothing is silently ignored.
pub fn local_root(tree: LocalTree) -> io::Result<PathBuf> {
    root_in(chosen_home().as_deref(), tree)
}

/// The root the operator or caller chose, if any.
pub(crate) fn chosen_home() -> Option<PathBuf> {
    std::env::var_os("TINYMACHINES_HOME")
        .filter(|root| !root.is_empty())
        .map(PathBuf::from)
}

pub(crate) fn root_in(chosen: Option<&Path>, tree: LocalTree) -> io::Result<PathBuf> {
    fn absolute_env(variable: &str) -> Option<PathBuf> {
        std::env::var_os(variable)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    }
    let home = absolute_env(if cfg!(windows) { "USERPROFILE" } else { "HOME" });
    let root = match chosen {
        Some(root) if root.is_absolute() => root.to_path_buf(),
        Some(_) => return Err(invalid("TINYMACHINES_HOME must be an absolute path")),
        None => absolute_env("XDG_CONFIG_HOME")
            .or_else(|| home.as_ref().map(|home| home.join(".config")))
            .ok_or_else(|| invalid("set TINYMACHINES_HOME or HOME to an absolute path"))?
            .join("tinymachines"),
    };
    let xdg = |variable, below_home| {
        absolute_env(variable).or_else(|| home.as_ref().map(|home| home.join(below_home)))
    };
    // Each pair is where a file or directory was, and where it belongs now.
    let (path, moved) = match tree {
        #[cfg(unix)]
        LocalTree::Config => {
            let moved = ["installed.toml", "owner-build.toml"]
                .map(|name| (Some(root.join("config").join(name)), root.join(name)));
            (root.clone(), moved.to_vec())
        }
        LocalTree::State => {
            let state = root.join("state");
            let old = chosen
                .is_none()
                .then(|| xdg("XDG_STATE_HOME", ".local/state"))
                .flatten()
                .map(|base| base.join("tinymachines"));
            (state.clone(), vec![(old, state)])
        }
        LocalTree::Packages => {
            let packages = root.join("packages");
            let old = if chosen.is_some() {
                Some(root.join("data/packages"))
            } else {
                xdg("XDG_DATA_HOME", ".local/share").map(|base| base.join("tinymachines/packages"))
            };
            (packages.clone(), vec![(old, packages)])
        }
    };
    for (old, new) in moved {
        if let Some(old) = old
            && old.symlink_metadata().is_ok()
            && new.symlink_metadata().is_err()
        {
            return Err(invalid(format!(
                "local files are still at {}; move them to {}",
                old.display(),
                new.display(),
            )));
        }
    }
    Ok(path)
}

/// The operator's file `name` in the root, if nobody else can change it.
#[cfg(unix)]
pub fn operator_profile(name: &str) -> io::Result<PathBuf> {
    let root = local_root(LocalTree::Config)?;
    let path = root.join(name);
    let unavailable = || {
        format!(
            "operator profile is unavailable at {}; provision it independently or use --config",
            path.display()
        )
    };
    fs::symlink_metadata(&root).map_err(|_| invalid(unavailable()))?;
    check_root(&root, chosen_home().is_some())?;
    trusted_file(&root, Path::new(name))
        .map_err(|error| invalid(format!("{}: {error}", unavailable())))
}

/// [`operator_profile`], or `None` when there is no such file.
///
/// # Errors
/// Refuses a root that others can write to, whether or not the file is there.
#[cfg(unix)]
pub fn installed_profile(name: &str) -> io::Result<Option<PathBuf>> {
    let root = local_root(LocalTree::Config)?;
    if fs::symlink_metadata(&root).is_ok() {
        check_root(&root, chosen_home().is_some())?;
    }
    match fs::symlink_metadata(root.join(name)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        _ => operator_profile(name).map(Some),
    }
}

/// The file `name` beside the operator's profile, if others cannot write it.
#[cfg(unix)]
pub fn trusted_file(root: &Path, name: &Path) -> io::Result<PathBuf> {
    if name.file_name() != Some(name.as_os_str()) {
        return Err(invalid(
            "installed trust inputs must be filenames alongside installed.toml",
        ));
    }
    let path = root.join(name);
    let info = fs::symlink_metadata(&path)
        .map_err(|error| invalid(format!("{}: {error}", path.display())))?;
    if !info.is_file() || !mode_is(&info, 0o022, 0) {
        return Err(invalid(
            "operator inputs must be regular files not writable by other users",
        ));
    }
    Ok(path)
}

/// This user's evidence log and the key that signs it.
pub struct Evidence {
    /// The directory holding the log and the attempts.
    pub root: PathBuf,
    /// The signing key in its stored form.
    pub key: Vec<u8>,
    /// The file holding its public key.
    pub public_key: PathBuf,
}

impl Evidence {
    /// Open this user's evidence log and its signer, creating them on first use.
    pub fn open() -> io::Result<Self> {
        Self::open_in(chosen_home().as_deref())
    }

    pub(crate) fn open_in(home: Option<&Path>) -> io::Result<Self> {
        let state = root_in(home, LocalTree::State)?;
        private_root_in(&state, home.is_some())?;
        let keys = state.join("keys");
        let root = state.join("evidence");
        private_dir(&keys)?;
        private_dir(&root)?;
        let (key, public, _) = signing_identity(&keys, "evidence", |key, created| {
            tm_audit::order_key_creation(&root, key, created).map_err(io::Error::other)
        })?;
        // Ahead of anything it signs, so no evidence outlives its key.
        order_directory(&keys)?;
        Ok(Self {
            root,
            key,
            public_key: public,
        })
    }
}

/// This user's application signing key, made and recorded on first use.
pub fn app_signing_key() -> io::Result<Vec<u8>> {
    Ok(own_key(chosen_home().as_deref(), "app")?.1)
}

/// This user's key for signing packs, made and recorded on first use, and where
/// its public half is, which the publisher gives out.
pub fn pack_signing_key() -> io::Result<(Vec<u8>, PathBuf)> {
    let (keys, key, _) = own_key(chosen_home().as_deref(), "pack")?;
    Ok((key, keys.join("pack.public")))
}

/// This user's signing key for `role` under `home`, made and recorded on first
/// use: the directory of keys, its stored form and its signer.
pub(crate) fn own_key(
    home: Option<&Path>,
    role: &str,
) -> io::Result<(PathBuf, Vec<u8>, crate::Signer)> {
    let state = root_in(home, LocalTree::State)?;
    private_root_in(&state, home.is_some())?;
    let keys = state.join("keys");
    private_dir(&keys)?;
    let (key, _, signer) = signing_identity(&keys, role, |_, created| record_in(home, created))?;
    sync_directory(&keys)?;
    Ok((keys, key, signer))
}

/// This user's sender key, which signs what is sent from here. A machine
/// started here accepts it and the senders `senders.toml` lists.
fn client_signer() -> io::Result<crate::Signer> {
    client_identity(record)
}

/// The same for a launch, which records a new key in the log the
/// launch already writes: opening the default one too would make a second
/// identity that a `--config` run never uses.
pub fn launch_signer(evidence_root: &Path, evidence_key: &[u8]) -> io::Result<crate::Signer> {
    client_identity(|created| {
        tracing::info!(operation = ?created, "recording operation");
        // A launch that cannot use its log refuses by itself; the key must
        // still be recorded somewhere.
        tm_audit::order_operation(evidence_root, evidence_key, created.clone())
            // The evidence may be on another drive than the keys, which are synced later.
            .and_then(|()| Ok(sync_directory(evidence_root)?))
            .or_else(|_| record(created))
    })
}

/// Whether this user's sender key is already made and recorded.
pub fn has_sender_key() -> bool {
    local_root(LocalTree::State).is_ok_and(|state| state.join("keys/client.public").exists())
}

/// The sender key. `record` is told of a new one before it is used.
fn client_identity(record: impl FnOnce(Operation) -> io::Result<()>) -> io::Result<crate::Signer> {
    let state = local_root(LocalTree::State)?;
    private_root(&state)?;
    let keys = state.join("keys");
    private_dir(&keys)?;
    let mut made = false;
    let (_, _, signer) = signing_identity(&keys, "client", |_, created| {
        made = true;
        record(created)
    })?;
    // Every run and call comes here, so only a new key costs a disk sync.
    if made {
        sync_directory(&keys)?;
    }
    Ok(signer)
}

/// The key this process signs messages with: this user's own, or that of the
/// sender `TINYMACHINES_SENDER` names in `senders.toml`, with that list.
#[cfg(unix)]
pub fn sender() -> io::Result<(crate::Signer, crate::SenderList)> {
    let Some(name) = std::env::var_os("TINYMACHINES_SENDER").filter(|name| !name.is_empty()) else {
        return Ok((client_signer()?, Default::default()));
    };
    let name = name
        .to_str()
        .ok_or_else(|| invalid("TINYMACHINES_SENDER is not text"))?;
    let root = local_root(LocalTree::Config)?;
    let signer = crate::SenderList::signer(&root, name, |created| {
        record(created).map_err(|error| std::io::Error::other(error.to_string()))
    })?;
    Ok((signer, crate::SenderList::load(&root)?))
}

/// Add a state change to the host's signed operation log, or fail.
pub fn record(operation: Operation) -> io::Result<()> {
    record_in(None, operation)
}

/// [`record`] under `home`, or under the environment's root when there is none.
pub(crate) fn record_in(home: Option<&Path>, operation: Operation) -> io::Result<()> {
    let home = home.map(Path::to_path_buf).or_else(chosen_home);
    let evidence = Evidence::open_in(home.as_deref())?;
    tracing::info!(?operation, "recording operation");
    crate::record_operation(&evidence.root, &evidence.key, operation).map_err(io::Error::other)?;
    Ok(())
}

#[cfg(unix)]
/// The host's private directory of managed runs.
pub fn runs_root() -> io::Result<PathBuf> {
    let state = local_root(LocalTree::State)?;
    private_root(&state)?;
    let runs = state.join("runs");
    private_dir(&runs)?;
    Ok(runs)
}

/// The host's private directory of warm machines.
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub fn warm_root() -> io::Result<PathBuf> {
    let state = local_root(LocalTree::State)?;
    private_root(&state)?;
    let warm = state.join("warm");
    private_dir(&warm)?;
    Ok(warm)
}

/// Make a signing key for the owner: the private key at `secret`, its raw public
/// half at `public`, neither over an existing file. Logged like every local key.
/// Returns the key ID and where the private key lives.
///
/// # Errors
/// Refuses an existing path, or a key that cannot be made, logged or written.
pub fn create_key(secret: &Path, public: &Path) -> io::Result<(PackageDigest, &'static str)> {
    unused_output(secret)?;
    unused_output(public)?;
    let key = crate::generate_key().map_err(io::Error::other)?;
    let signer = crate::Signer::load(&key).map_err(io::Error::other)?;
    let id = PackageDigest::of(signer.public_key().as_slice());
    record(Operation::KeyCreated {
        public_key: id.to_string(),
        storage: signer.storage().into(),
    })?;
    publish(secret, &key)?;
    publish(public, signer.public_key().as_slice())?;
    Ok((id, signer.storage()))
}

/// The publisher name this machine signs its own applications as.
pub const DEVELOPER: &str = "fixture";

/// The trust file [`enroll_developer`] wrote. Never writes one.
///
/// # Errors
/// Refuses when this machine has not signed an application yet, and a directory on
/// the way to the file that others can write to.
pub fn developer_trust() -> io::Result<PathBuf> {
    let state = local_root(LocalTree::State)?;
    let keys = state.join("keys");
    let trust = keys.join("app.trust");
    match private_file(&trust) {
        Ok(_) => {
            private_root(&state)?;
            private_dir(&keys)?;
            Ok(trust)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Err(invalid(
            "this machine has signed no application, so it trusts no publisher; name the \
             application's publisher with --app-trust or app_trust in the --config file",
        )),
        Err(error) => Err(error),
    }
}

/// Trust this machine's own application signer for development. Returns
/// that trust file and whether this call wrote it.
#[cfg(unix)]
pub fn enroll_developer() -> io::Result<(PathBuf, bool)> {
    let home = chosen_home();
    let (keys, _, signer) = own_key(home.as_deref(), "app")?;
    let trust = keys.join("app.trust");
    let written = enroll_own(home.as_deref(), &trust, DEVELOPER, &signer)?;
    Ok((trust, written))
}

/// Trust `signer`, a key [`own_key`] made, as `publisher` in the file `trust`,
/// unless the file is there. Returns whether this call wrote it.
#[cfg(unix)]
pub(crate) fn enroll_own(
    home: Option<&Path>,
    trust: &Path,
    publisher: &str,
    signer: &crate::Signer,
) -> io::Result<bool> {
    if fs::symlink_metadata(trust).is_ok() {
        private_file(trust)?;
        return Ok(false);
    }
    // `check` accepts anything: this machine made the key.
    enroll(home, trust, publisher, signer.public_key(), |_| Ok(()))?;
    Ok(true)
}

/// Write a trust file at `trust` for the holder of `public_key` as `publisher`,
/// log it, and repeat every revocation this machine accepted from that name.
/// Nothing is recorded or written unless `check` accepts the file's contents.
#[cfg(unix)]
pub(crate) fn enroll(
    home: Option<&Path>,
    trust: &Path,
    publisher: &str,
    public_key: &[u8],
    check: impl FnOnce(&str) -> io::Result<()>,
) -> io::Result<()> {
    let public: String = public_key.iter().map(|b| format!("{b:02x}")).collect();
    let mut refused = Ok(());
    let compose = |generation: u64, revoked: &[PackageDigest]| {
        // The record does not say which digests are keys, so both lists repeat them.
        let revoked: Vec<_> = revoked.iter().map(|digest| format!("'{digest}'")).collect();
        let revoked = revoked.join(", ");
        // No expiry: deleting this file withdraws the enrollment.
        let snapshot = format!(
            "version = 1\nsuite = 'tm-dev-mldsa87-sha384-v1'\ngeneration = {generation}\n\
             valid_from = 0\nvalid_until = {}\npublisher = '{publisher}'\npublic_key = '{public}'\n\
             revoked_keys = [{revoked}]\nrevoked_manifests = [{revoked}]\n",
            i64::MAX
        );
        refused = if snapshot.len() > crate::MAX_KEY_BYTES {
            Err(invalid(format!(
                "too many accepted revocations to repeat in {}",
                trust.display()
            )))
        } else {
            check(&snapshot)
        };
        refused.is_ok().then_some(snapshot)
    };
    let evidence = Evidence::open_in(home)?;
    let snapshot = crate::enroll_key(
        &evidence.root,
        &evidence.key,
        trust,
        publisher,
        PackageDigest::of(public_key),
        compose,
    )
    .map_err(io::Error::other)?;
    refused?;
    publish_if_missing(trust, snapshot.unwrap_or_default().as_bytes())
}

/// Private directory for the newest archive that `run` built.
#[cfg(unix)]
pub fn developer_dir() -> io::Result<PathBuf> {
    let state = local_root(LocalTree::State)?;
    private_root(&state)?;
    let dir = state.join("dev");
    private_dir(&dir)?;
    Ok(dir)
}

/// Where this user's pulled images are kept. The first pull makes it.
#[cfg(unix)]
pub fn images_dir() -> io::Result<PathBuf> {
    let state = local_root(LocalTree::State)?;
    private_root(&state)?;
    Ok(state.join("images"))
}

/// Load or create a local signer, returned with its stored form and, when
/// this call created it, the record of that.
///
/// Neither this call nor a concurrent initializer need have made the files
/// durable yet. The caller settles `keys` before using the identity.
fn signing_identity(
    keys: &Path,
    role: &str,
    record: impl FnOnce(&[u8], Operation) -> io::Result<()>,
) -> io::Result<(Vec<u8>, PathBuf, crate::Signer)> {
    let secret = keys.join(format!("{role}.pkcs8"));
    let public = keys.join(format!("{role}.public"));
    let key = match private_file(&secret) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // A missing private key with a pinned public key is not first use.
            match fs::symlink_metadata(&public) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    // Held by the host's security hardware when it has any.
                    order_if_missing(&secret, &crate::generate_key().map_err(io::Error::other)?)?;
                    private_file(&secret)?
                }
                Err(error) => return Err(error),
                // A concurrent initializer may have published both after our first read.
                Ok(_) => private_file(&secret).map_err(|error| {
                    if error.kind() == io::ErrorKind::NotFound {
                        io::Error::other(format!(
                            "local {role} signer missing; refusing to replace it"
                        ))
                    } else {
                        error
                    }
                })?,
            }
        }
        existing => existing?,
    };
    let signer = crate::Signer::load(&key).map_err(|_| {
        invalid(format!(
            "invalid local {role} signer; refusing to replace it"
        ))
    })?;
    match private_file(&public) {
        // The public key marks a key as recorded, so it is published second:
        // a key whose record failed is recorded by the next use of it.
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            record(
                &key,
                Operation::KeyCreated {
                    public_key: PackageDigest::of(signer.public_key().as_slice()).to_string(),
                    storage: signer.storage().into(),
                },
            )?;
            order_if_missing(&public, signer.public_key().as_slice())?;
        }
        existing => {
            existing?;
        }
    }
    if private_file(&public)? != signer.public_key().as_slice() {
        return Err(invalid(format!(
            "local {role} public key does not match its signer"
        )));
    }
    Ok((key, public, signer))
}

/// Whether the permission bits under `mask` are `want`. Windows has none.
fn mode_is(info: &Metadata, mask: u32, want: u32) -> bool {
    #[cfg(unix)]
    return std::os::unix::fs::PermissionsExt::mode(&info.permissions()) & mask == want;
    #[cfg(not(unix))]
    return {
        let _ = (info, mask, want);
        true
    };
}

pub(crate) fn private_root(path: &Path) -> io::Result<()> {
    private_root_in(path, chosen_home().is_some())
}

pub(crate) fn private_root_in(path: &Path, chosen: bool) -> io::Result<()> {
    let root = path
        .parent()
        .ok_or_else(|| io::Error::other("missing local root directory"))?;
    private_dir_builder().recursive(true).create(root)?;
    check_root(root, chosen)?;
    private_dir(path)
}

/// Operator trust files share the root, so it need not be 0700, but
/// nobody else may replace it or its entries.
fn check_root(root: &Path, chosen: bool) -> io::Result<()> {
    let unshared = |path: &Path, info: Metadata| {
        if info.is_dir() && mode_is(&info, 0o022, 0) {
            return Ok(());
        }
        Err(io::Error::other(format!(
            "{} must be a directory, not a symlink, and not writable by group/others",
            path.display()
        )))
    };
    // The operator chooses `TINYMACHINES_HOME`; the default sits in a
    // shared config directory that must not be writable by others either.
    if !chosen && let Some(base) = root.parent() {
        unshared(base, fs::metadata(base)?)?;
    }
    unshared(root, fs::symlink_metadata(root)?)
}

pub(crate) fn private_dir(path: &Path) -> io::Result<()> {
    match private_dir_builder().create(path) {
        Ok(()) => {
            // Whatever is made durable inside it takes this entry along.
            if let Some(parent) = path.parent() {
                order_directory(parent)?;
            }
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let info = fs::symlink_metadata(path)?;
    if !info.is_dir() || !mode_is(&info, 0o7777, 0o700) {
        return Err(io::Error::other(format!(
            "{} must be a private 0700 directory (not a symlink)",
            path.display(),
        )));
    }
    Ok(())
}

pub(crate) fn private_file(path: &Path) -> io::Result<Vec<u8>> {
    let info = fs::symlink_metadata(path)?;
    if !info.is_file() || !mode_is(&info, 0o7777, 0o600) {
        return Err(io::Error::other(format!(
            "{} must be a private 0600 file (not a symlink)",
            path.display(),
        )));
    }
    read_bounded(path, crate::MAX_KEY_BYTES)
}

#[cfg(unix)]
fn publish_if_missing(path: &Path, contents: &[u8]) -> io::Result<()> {
    unless_exists(publish(path, contents))
}

/// Publish unless it exists, but only ahead of later writes. The caller must
/// sync the directory before relying on the file.
fn order_if_missing(path: &Path, contents: &[u8]) -> io::Result<()> {
    unless_exists(publish_through(
        path,
        |file| io::Write::write_all(file, contents),
        sync_ordered,
        order_directory,
    ))
}

fn unless_exists(published: io::Result<()>) -> io::Result<()> {
    match published {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        result => result,
    }
}

// Sync a staged file before publishing its final name. Linking cannot overwrite
// an existing identity, including during concurrent builds or init calls.
/// Publish a new 0600 file durably, never over an existing one.
pub fn publish(path: &std::path::Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    publish_with(path, |file| file.write_all(contents))
}

/// [`publish`] with the contents written by `write`.
pub fn publish_with<T>(
    path: &std::path::Path,
    write: impl FnOnce(&mut std::fs::File) -> std::io::Result<T>,
) -> std::io::Result<T> {
    publish_through(path, write, std::fs::File::sync_all, crate::sync_directory)
}

/// Write `archive` into `dir` and remove the others there, except those another
/// run is using. This one counts as in use while the returned file is open.
pub fn keep(
    dir: &std::path::Path,
    archive: &std::path::Path,
    write: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>,
) -> std::io::Result<std::fs::File> {
    use std::{fs, fs::File, io};
    // One run at a time gets past this, so a pending file is a killed run's.
    let turn = File::create(dir.join("lock"))?;
    turn.lock()?;
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let ours = path.extension() == Some("tinymachine".as_ref())
            || path
                .file_name()
                .is_some_and(|name| name.as_encoded_bytes().starts_with(b".pending-"));
        if ours && path != archive && File::open(&path)?.try_lock().is_ok() {
            fs::remove_file(path)?;
        }
    }
    // Publishing never replaces a file, so writing one that is there is wasted.
    if archive.symlink_metadata().is_err() {
        match publish_with(archive, write) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            written => written?,
        }
    }
    let kept = File::open(archive)?;
    kept.lock_shared()?;
    Ok(kept)
}

/// Publish with the given ways to settle the file, then its directory entry.
fn publish_through<T>(
    path: &std::path::Path,
    write: impl FnOnce(&mut std::fs::File) -> std::io::Result<T>,
    settle_file: fn(&std::fs::File) -> std::io::Result<()>,
    settle_directory: fn(&std::path::Path) -> std::io::Result<()>,
) -> std::io::Result<T> {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    #[cfg(unix)]
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::{fs, io};

    let parent = publication_parent(path)?;
    let mut nonce = [0; 16];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| io::Error::other("could not allocate local staging name"))?;
    let pending = path.with_file_name(format!(".pending-{:032x}", u128::from_be_bytes(nonce)));
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&pending)?;
    let result = (|| {
        let value = write(&mut file)?;
        settle_file(&file)?;
        fs::hard_link(&pending, path)?;
        #[cfg(unix)]
        {
            let expected = file.metadata()?;
            let published = fs::symlink_metadata(path)?;
            if (expected.dev(), expected.ino()) != (published.dev(), published.ino()) {
                return Err(io::Error::other(
                    "published file does not match the staged output",
                ));
            }
        }
        Ok::<_, io::Error>(value)
    })();
    drop(file);
    let cleanup = fs::remove_file(&pending);
    let value = result?;
    cleanup?;
    settle_directory(parent)?;
    Ok(value)
}

/// Refuse an output that cannot be published, before anything is built or signed.
/// Publication itself still handles the race atomically.
pub fn unused_output(path: &std::path::Path) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    publication_parent(path)?;
    match std::fs::symlink_metadata(path) {
        Ok(_) => Err(Error::new(
            ErrorKind::AlreadyExists,
            "output already exists",
        )),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Create a new output directory that `publication_parent` accepts whatever the
/// caller's umask is.
pub fn create_output_dir(path: &std::path::Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o755);
    }
    builder.create(path)
}

/// The directory `path` would be published into, if it is safe to.
pub fn publication_parent(path: &std::path::Path) -> std::io::Result<&std::path::Path> {
    use std::{io, path::Path};
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("output has no parent directory"))?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let info = parent.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if info.permissions().mode() & 0o022 != 0 {
            return Err(io::Error::other(
                "output directory must not be writable by other users",
            ));
        }
    }
    if !info.is_dir() {
        return Err(io::Error::other("output parent is not a directory"));
    }
    Ok(parent)
}

#[cfg(test)]
mod tests {
    use super::keep;
    use std::fs;

    #[test]
    fn only_the_newest_archive_and_those_in_use_are_kept() {
        use std::io::Write as _;
        let dir = std::env::temp_dir().join(format!("tm-keep-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let names = || {
            let mut names: Vec<_> = fs::read_dir(&dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        };
        let run = |name: &str| keep(&dir, &dir.join(name), |file| file.write_all(b"x")).unwrap();
        // A machine already there is not written again.
        drop(run("z.tinymachine"));
        drop(
            keep(&dir, &dir.join("z.tinymachine"), |_| {
                panic!("written again")
            })
            .unwrap(),
        );
        fs::write(dir.join(".pending-0"), "a killed run's").unwrap();
        fs::write(dir.join("other"), "not an archive").unwrap();
        let first = run("a.tinymachine");
        // The same machine twice at once.
        let again = run("a.tinymachine");
        drop(run("b.tinymachine"));
        assert_eq!(names(), ["a.tinymachine", "b.tinymachine", "lock", "other"]);
        drop((first, again));
        drop(run("c.tinymachine"));
        assert_eq!(names(), ["c.tinymachine", "lock", "other"]);
        fs::remove_dir_all(&dir).unwrap();
    }
}
