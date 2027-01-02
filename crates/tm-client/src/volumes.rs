//! Named volumes that outlive a machine: a sparse disk, its key and its identity.
//!
//! The `WriteLease` is an exclusive lock on `volume.toml`; whoever holds it may change
//! or remove the volume. See `specs/plans/volumes.md`.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::ipc::random_hex;
use crate::local::{LocalTree, local_root, private_dir, private_root, record};
use crate::{Operation, names, read_bounded, sync_directory};

const META: &str = "volume.toml";
const KEY: &str = "key";
const DISK: &str = "disk";
const SECTOR: u64 = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Meta {
    version: u32,
    id: String,
    size: u64,
}

/// One volume as `volume ls` shows it.
#[derive(Debug, Eq, PartialEq)]
pub struct Volume {
    /// What the operator calls it.
    pub name: String,
    /// Its identity in the operation log; a name can be used again, this cannot.
    pub id: String,
    /// Bytes its disk holds.
    pub size: u64,
}

fn folder() -> io::Result<PathBuf> {
    let state = local_root(LocalTree::State)?;
    private_root(&state)?;
    let volumes = state.join("volumes");
    private_dir(&volumes)?;
    Ok(volumes)
}

/// Make an empty volume of `size` bytes with a new key.
///
/// # Errors
/// Refuses a bad or taken name, a size that is not a positive multiple of 4096,
/// or a failure to write or record it.
pub fn create_volume(name: &str, size: u64) -> io::Result<Volume> {
    create_in(&folder()?, name, size, record)
}

/// Every volume, by name.
///
/// # Errors
/// Fails if a volume's description cannot be read.
pub fn volumes() -> io::Result<Vec<Volume>> {
    list_in(&folder()?)
}

/// Destroy a volume, its data and its key.
///
/// # Errors
/// Refuses a volume that does not exist or that another process holds.
pub fn remove_volume(name: &str) -> io::Result<Volume> {
    remove_in(&folder()?, name, record)
}

fn refused(kind: io::ErrorKind, reason: impl Into<String>) -> io::Error {
    io::Error::new(kind, reason.into())
}

fn path(volumes: &Path, name: &str) -> io::Result<PathBuf> {
    if !names::valid(name) {
        return Err(refused(
            io::ErrorKind::InvalidInput,
            "a volume name starts with a letter or digit, holds only letters, digits, `.`, \
             `_` and `-`, and is not 32 hexadecimal digits",
        ));
    }
    Ok(volumes.join(name))
}

fn read(dir: &Path, name: &str) -> io::Result<Volume> {
    let raw = read_bounded(&dir.join(META), 1024)?;
    let meta = std::str::from_utf8(&raw)
        .ok()
        .and_then(|text| toml::from_str::<Meta>(text).ok())
        .filter(|meta| meta.version == 1)
        .ok_or_else(|| {
            refused(
                io::ErrorKind::InvalidData,
                format!("volume {name} has a description this version cannot read"),
            )
        })?;
    Ok(Volume {
        name: name.to_owned(),
        id: meta.id,
        size: meta.size,
    })
}

fn write_new(path: &Path, fill: impl FnOnce(&mut File) -> io::Result<()>) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    fill(&mut file)?;
    file.sync_all()
}

fn create_in(
    volumes: &Path,
    name: &str,
    size: u64,
    record: impl FnOnce(Operation) -> io::Result<()>,
) -> io::Result<Volume> {
    let dir = path(volumes, name)?;
    if size == 0 || !size.is_multiple_of(SECTOR) {
        return Err(refused(
            io::ErrorKind::InvalidInput,
            "a volume size is a positive multiple of 4096 bytes",
        ));
    }
    let taken = || {
        refused(
            io::ErrorKind::AlreadyExists,
            format!("a volume is already named {name}"),
        )
    };
    if dir.try_exists()? {
        return Err(taken());
    }
    // Built aside and renamed, so a volume is whole or absent. A `.` starts no name.
    let pending = volumes.join(format!(".new-{}", random_hex::<16>()?));
    private_dir(&pending)?;
    let id = random_hex::<48>()?;
    let made = (|| {
        write_new(&pending.join(META), |file| {
            writeln!(file, "version = 1\nid = \"{id}\"\nsize = {size}")
        })?;
        write_new(&pending.join(KEY), |file| {
            let mut key = [0; 64];
            aws_lc_rs::rand::fill(&mut key)
                .map_err(|_| io::Error::other("host entropy unavailable"))?;
            file.write_all(&key)
        })?;
        write_new(&pending.join(DISK), |file| file.set_len(size))?;
        sync_directory(&pending)?;
        record(Operation::VolumeCreated { volume: id.clone() })?;
        // Renaming onto an existing volume fails, because that one is not empty.
        fs::rename(&pending, &dir).map_err(|error| match error.kind() {
            io::ErrorKind::DirectoryNotEmpty | io::ErrorKind::AlreadyExists => taken(),
            _ => error,
        })?;
        sync_directory(volumes)
    })();
    if made.is_err() {
        let _ = fs::remove_dir_all(&pending);
    }
    made?;
    Ok(Volume {
        name: name.to_owned(),
        id,
        size,
    })
}

fn list_in(volumes: &Path) -> io::Result<Vec<Volume>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(volumes)? {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str()
            && names::valid(name)
        {
            found.push(read(&entry.path(), name)?);
        }
    }
    found.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(found)
}

fn remove_in(
    volumes: &Path,
    name: &str,
    record: impl FnOnce(Operation) -> io::Result<()>,
) -> io::Result<Volume> {
    let dir = path(volumes, name)?;
    let lease = match File::open(dir.join(META)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(refused(
                io::ErrorKind::NotFound,
                format!("there is no volume named {name}"),
            ));
        }
        lease => lease?,
    };
    match lease.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            return Err(refused(
                io::ErrorKind::ResourceBusy,
                format!("volume {name} is in use"),
            ));
        }
        Err(TryLockError::Error(error)) => return Err(error),
    }
    let volume = read(&dir, name)?;
    record(Operation::VolumeRemoved {
        volume: volume.id.clone(),
    })?;
    // shortcut: a crash before the delete leaves `.removed-*` on disk, unlisted; sweep
    // leftovers when attach lands.
    let gone = volumes.join(format!(".removed-{}", random_hex::<16>()?));
    fs::rename(&dir, &gone)?;
    sync_directory(volumes)?;
    fs::remove_dir_all(gone)?;
    Ok(volume)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    struct Root(PathBuf);

    impl Root {
        fn new(test: &str) -> Self {
            let root = std::env::temp_dir().join(format!("tm-vol-{}-{test}", std::process::id()));
            fs::create_dir_all(&root).expect("folder");
            Self(root)
        }
    }

    impl Drop for Root {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn ok(_: Operation) -> io::Result<()> {
        Ok(())
    }

    #[test]
    fn a_volume_is_private_listed_once_and_removed() -> io::Result<()> {
        let root = Root::new("life");
        let made = create_in(&root.0, "notes", 2 * SECTOR, ok)?;
        let dir = root.0.join("notes");
        for (file, len) in [(KEY, 64), (DISK, 2 * SECTOR)] {
            let info = fs::metadata(dir.join(file))?;
            assert_eq!(
                (info.len(), info.permissions().mode() & 0o777),
                (len, 0o600)
            );
        }
        assert!(create_in(&root.0, "notes", SECTOR, ok).is_err());
        assert_eq!(list_in(&root.0)?, [made]);
        assert_eq!(remove_in(&root.0, "notes", ok)?.size, 2 * SECTOR);
        assert!(remove_in(&root.0, "notes", ok).is_err());
        assert_eq!(fs::read_dir(&root.0)?.count(), 0);
        Ok(())
    }

    #[test]
    fn bad_names_sizes_holders_and_unrecorded_changes_are_refused() -> io::Result<()> {
        let root = Root::new("refused");
        for (name, size) in [
            ("../up", SECTOR),
            (".hidden", SECTOR),
            ("a", 0),
            ("a", 4095),
        ] {
            assert!(create_in(&root.0, name, size, ok).is_err(), "{name} {size}");
        }
        let failed = |_| Err(io::Error::other("log"));
        assert!(create_in(&root.0, "a", SECTOR, failed).is_err());
        assert_eq!(fs::read_dir(&root.0)?.count(), 0);
        create_in(&root.0, "a", SECTOR, ok)?;
        assert!(remove_in(&root.0, "a", failed).is_err());
        let holder = File::open(root.0.join("a").join(META))?;
        holder.lock()?;
        let refusal = remove_in(&root.0, "a", ok).err().map(|error| error.kind());
        assert_eq!(refusal, Some(io::ErrorKind::ResourceBusy));
        assert_eq!(list_in(&root.0)?.len(), 1);
        drop(holder);
        fs::write(root.0.join("a").join(META), "version = 2\n")?;
        let refusal = list_in(&root.0).err().map(|error| error.kind());
        assert_eq!(refusal, Some(io::ErrorKind::InvalidData));
        assert!(remove_in(&root.0, "a", ok).is_err());
        assert!(root.0.join("a").join(DISK).exists());
        Ok(())
    }
}
