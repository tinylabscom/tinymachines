//! Senders other than this host's own key, listed in `senders.toml`.
//!
//! The file and the keys it names are read on every use, so deleting an entry
//! takes effect on running machines at once.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

use serde::Deserialize;

use crate::ipc::random_hex;
use crate::{MAX_KEY_BYTES, Operation, PackageDigest, Signer, names, read_bounded, sync_directory};

const LIST: &str = "senders.toml";

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    sender: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    /// A file beside the list.
    key: String,
}

/// The list of other senders and the public keys of those that have one.
#[derive(Debug, Default)]
pub struct SenderList {
    keys: Vec<(String, Vec<u8>)>,
}

/// Whether there is a file at `path`. One that others can read is refused.
fn private(path: &Path) -> io::Result<bool> {
    let info = match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        info => info?,
    };
    if !info.is_file() || info.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} must be a file readable only by you (chmod 600), not a symlink",
                path.display()
            ),
        ));
    }
    Ok(true)
}

/// The entries of the list in `root`, checked. Errors never quote the file.
fn entries(root: &Path) -> io::Result<Vec<Entry>> {
    let folder = match fs::metadata(root) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        folder => folder?,
    };
    if folder.permissions().mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} must not be writable by other users", root.display()),
        ));
    }
    let path = root.join(LIST);
    if !private(&path)? {
        return Ok(Vec::new());
    }
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} is not a valid sender list: each [[sender]] has its own `name` (not \
                 `owner`, at most {MAX_NAME} characters) and its own `key`, a filename \
                 beside the list",
                path.display()
            ),
        )
    };
    let text = fs::read_to_string(&path)?;
    let file: File = toml::from_str(&text).map_err(|_| invalid())?;
    let (mut taken, mut keys) = (BTreeSet::new(), BTreeSet::new());
    for Entry { name, key } in &file.sender {
        let beside = Path::new(key).file_name() == Some(key.as_ref()) && key != LIST;
        if !names::valid(name)
            || name.len() > MAX_NAME
            || name == "owner"
            || !beside
            || !taken.insert(name)
            || !keys.insert(key)
        {
            return Err(invalid());
        }
    }
    Ok(file.sender)
}

/// The key in `path`, or `None` before it is made.
fn load_key(path: &Path) -> io::Result<Option<Signer>> {
    if !private(path)? {
        return Ok(None);
    }
    let key = read_bounded(path, MAX_KEY_BYTES)?;
    Signer::load(&key).map(Some).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is not a usable key", path.display()),
        )
    })
}

/// The longest sender name. Every message record holds its sender's name beside a
/// signature and a public key, and a record has a fixed size.
const MAX_NAME: usize = 64;

/// The record of making `signer`'s key.
fn created(signer: &Signer) -> Operation {
    Operation::KeyCreated {
        public_key: PackageDigest::of(signer.public_key()).to_string(),
        storage: signer.storage().into(),
    }
}

/// Publish a new key whole and durably, without replacing one made meanwhile.
/// It is recorded first, so no key is ever usable without its record.
fn make_key(
    root: &Path,
    path: &Path,
    record: impl FnOnce(Operation) -> io::Result<()>,
) -> io::Result<()> {
    let pending = root.join(format!(".pending-{}", random_hex::<16>()?));
    let key = crate::generate_key().map_err(|error| io::Error::other(error.to_string()))?;
    let signer = Signer::load(&key).map_err(|error| io::Error::other(error.to_string()))?;
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&pending)?;
    let written = file.write_all(&key).and_then(|()| file.sync_all());
    let published = written
        .and_then(|()| record(created(&signer)))
        .and_then(|()| fs::hard_link(&pending, path));
    fs::remove_file(&pending)?;
    match published {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
        _ => {}
    }
    sync_directory(root)
}

impl SenderList {
    /// Read `senders.toml` in `root`. No file lists nobody.
    ///
    /// # Errors
    /// Refuses a list or key that others can read, and a malformed one.
    pub fn load(root: &Path) -> io::Result<Self> {
        let mut keys: Vec<(String, Vec<u8>)> = Vec::new();
        for Entry { name, key } in entries(root)? {
            if let Some(signer) = load_key(&root.join(key))? {
                let public = signer.public_key();
                // One key under two names would be logged as the first.
                if let Some((first, _)) = keys.iter().find(|(_, known)| known == public) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("senders {first} and {name} have the same key"),
                    ));
                }
                keys.push((name, public.to_vec()));
            }
        }
        Ok(Self { keys })
    }

    /// Whether `root` holds a list at all, usable or not.
    pub(crate) fn present(root: &Path) -> bool {
        root.join(LIST).symlink_metadata().is_ok()
    }

    /// The listed sender whose public key has this ID, with that key.
    pub fn verify(&self, key_id: &PackageDigest) -> Option<(&str, &[u8])> {
        self.keys
            .iter()
            .find(|(_, public)| PackageDigest::of(public) == *key_id)
            .map(|(name, public)| (name.as_str(), public.as_slice()))
    }

    /// Each listed sender that has a key, with the key's ID.
    pub(crate) fn key_ids(&self) -> BTreeMap<String, String> {
        self.keys
            .iter()
            .map(|(name, public)| (name.clone(), PackageDigest::of(public).to_string()))
            .collect()
    }

    /// The key `name` signs with. One that is not there yet is made, and
    /// `record` is told of it before it can be used.
    ///
    /// # Errors
    /// Refuses a sender that is not listed, a key that cannot be used and one
    /// whose making cannot be recorded.
    pub fn signer(
        root: &Path,
        name: &str,
        record: impl FnOnce(Operation) -> io::Result<()>,
    ) -> io::Result<Signer> {
        let listed = entries(root)?.into_iter().find(|entry| entry.name == name);
        let Some(entry) = listed else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} lists no sender {name}", root.join(LIST).display()),
            ));
        };
        let path = root.join(entry.key);
        if !private(&path)? {
            make_key(root, &path, record)?;
        }
        load_key(&path)?.ok_or_else(|| io::Error::other("sender key vanished"))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt as _;
    use std::path::PathBuf;

    pub(crate) fn folder(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("tm-senders-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .expect("folder");
        root
    }

    pub(crate) fn write(root: &Path, text: &str, mode: u32) {
        let path = root.join("senders.toml");
        fs::write(&path, text).expect("list");
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("mode");
    }

    pub(crate) const CI: &str = "[[sender]]\nname = 'ci'\nkey = 'ci.key'\n";

    #[test]
    fn a_listed_sender_is_found_once_its_key_is_made_and_not_after_removal() {
        let root = folder("listed");
        assert!(
            SenderList::load(&root)
                .expect("no file")
                .key_ids()
                .is_empty()
        );
        write(&root, CI, 0o600);
        assert!(
            SenderList::load(&root)
                .expect("no key yet")
                .key_ids()
                .is_empty()
        );
        let signer = SenderList::signer(&root, "ci", |_| Ok(())).expect("made");
        let again = SenderList::signer(&root, "ci", |_| panic!("made twice")).expect("kept");
        assert_eq!(again.public_key(), signer.public_key());
        let id = PackageDigest::of(signer.public_key());
        let list = SenderList::load(&root).expect("list");
        assert_eq!(list.verify(&id), Some(("ci", &signer.public_key()[..])));
        assert_eq!(list.key_ids()["ci"], id.to_string());
        let mode = fs::metadata(root.join("ci.key"))
            .expect("key")
            .permissions();
        assert_eq!(mode.mode() & 0o777, 0o600);
        // A key another process made first is kept, and other failures are not.
        make_key(&root, &root.join("ci.key"), |_| Ok(())).expect("kept");
        let again = SenderList::signer(&root, "ci", |_| panic!("made twice")).expect("kept");
        assert_eq!(again.public_key(), signer.public_key());
        assert!(make_key(&root, &root.join("missing/ci.key"), |_| Ok(())).is_err());
        assert!(SenderList::load(&root.join("ci.key/below")).is_err());
        write(&root, "", 0o600);
        assert!(
            SenderList::load(&root)
                .expect("empty")
                .verify(&id)
                .is_none()
        );
        fs::remove_dir_all(root).expect("cleanup");
    }

    #[test]
    fn a_list_or_key_that_cannot_be_trusted_is_refused_without_its_contents() {
        let root = folder("refused");
        let refused = |text: &str, mode: u32| {
            write(&root, text, mode);
            SenderList::load(&root).expect_err(text).to_string()
        };
        for bad in [
            "secret-words",
            "[[sender]]\nname = 'owner'\nkey = 'o.key'\n",
            "[[sender]]\nname = '-x'\nkey = 'x.key'\n",
            "[[sender]]\nname = 'ci'\nkey = '../ci.key'\n",
            "[[sender]]\nname = 'ci'\nkey = 'senders.toml'\n",
            "[[sender]]\nname = 'ci'\nkey = 'a'\n[[sender]]\nname = 'ci'\nkey = 'b'\n",
            "[[sender]]\nname = 'ci'\nkey = 'a'\n[[sender]]\nname = 'cd'\nkey = 'a'\n",
            "[[sender]]\nname = 'ci'\nkey = 'a'\nrights = 'all'\n",
        ] {
            let message = refused(bad, 0o600);
            assert!(message.contains("not a valid sender list"), "{message}");
            assert!(!message.contains("secret-words"), "{message}");
        }
        assert!(refused(CI, 0o640).contains("readable only by you"));
        write(&root, CI, 0o600);
        SenderList::signer(&root, "ci", |_| Ok(())).expect("made");
        let key = root.join("ci.key");
        fs::set_permissions(&key, fs::Permissions::from_mode(0o604)).expect("mode");
        assert!(refused(CI, 0o600).contains("readable only by you"));
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).expect("mode");
        fs::write(&key, b"secret-words").expect("broken");
        let message = refused(CI, 0o600);
        assert!(message.contains("not a usable key"), "{message}");
        assert!(!message.contains("secret-words"), "{message}");
        assert!(SenderList::signer(&root, "cd", |_| Ok(())).is_err());
        write(&root, CI, 0o600);
        fs::set_permissions(&root, fs::Permissions::from_mode(0o777)).expect("mode");
        assert!(SenderList::load(&root).is_err());
        fs::remove_dir_all(root).expect("cleanup");
    }

    #[test]
    fn a_name_longer_than_a_record_has_room_for_is_refused() {
        let root = folder("long-name");
        let entry = |name: &str| format!("[[sender]]\nname = \"{name}\"\nkey = \"k\"\n");
        write(&root, &entry(&"a".repeat(64)), 0o600);
        SenderList::load(&root).expect("64 characters");
        write(&root, &entry(&"a".repeat(65)), 0o600);
        let message = SenderList::load(&root).expect_err("65").to_string();
        assert!(message.contains("at most 64 characters"), "{message}");
        fs::remove_dir_all(root).expect("cleanup");
    }

    #[test]
    fn a_key_that_cannot_be_recorded_is_not_kept() -> io::Result<()> {
        let root = folder("unrecorded");
        write(&root, CI, 0o600);
        let full = |_| Err(io::Error::other("log full"));
        assert!(SenderList::signer(&root, "ci", full).is_err());
        assert!(!root.join("ci.key").exists());
        assert_eq!(fs::read_dir(&root)?.count(), 1);
        let mut recorded = Vec::new();
        let signer = SenderList::signer(&root, "ci", |operation| {
            recorded.push(operation);
            Ok(())
        })?;
        let id = PackageDigest::of(signer.public_key()).to_string();
        assert!(matches!(
            &recorded[..],
            [Operation::KeyCreated { public_key, .. }] if *public_key == id
        ));
        fs::remove_dir_all(root)
    }

    #[test]
    fn two_names_for_one_key_are_refused() -> io::Result<()> {
        let root = folder("shared-key");
        let entry = |name: &str| format!("[[sender]]\nname = \"{name}\"\nkey = \"{name}.key\"\n");
        write(&root, &(entry("ci") + &entry("deploy")), 0o600);
        SenderList::signer(&root, "ci", |_| Ok(()))?;
        fs::hard_link(root.join("ci.key"), root.join("deploy.key"))?;
        let Err(error) = SenderList::load(&root) else {
            panic!("accepted");
        };
        assert!(error.to_string().contains("the same key"), "{error}");
        fs::remove_dir_all(root)
    }
}
