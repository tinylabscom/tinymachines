//! Private socket directories for host-allocated mailbox owners, and who they accept.

use std::{
    collections::BTreeMap,
    fs::{self, File},
    io,
    os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    sync::Mutex,
};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};

use crate::{Enrolled, PackageDigest, Rights, SenderList};

/// An owner-only directory for one socket, removed once the socket is gone.
/// The open handle holds a lock for as long as its owner lives.
pub(crate) struct PrivateEndpoint(pub(crate) PathBuf, File);

impl PrivateEndpoint {
    pub(crate) fn create() -> io::Result<Self> {
        loop {
            let name = random_hex::<12>()?;
            // Unix socket addresses have a much smaller bound than filesystem paths.
            // Use a short, unpredictable private directory, independent of TMPDIR.
            let dir = Path::new("/tmp").join(format!("tm-{name}"));
            fs::DirBuilder::new().mode(0o700).create(&dir)?;
            // A sweep may take the directory until it is locked.
            let held = match File::open(&dir) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                opened => opened?,
            };
            held.lock()?;
            if dir.try_exists()? {
                return Ok(Self(dir, held));
            }
        }
    }

    pub(crate) fn socket(&self) -> PathBuf {
        self.0.join("m")
    }
}

impl Drop for PrivateEndpoint {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.0);
        // Not in `create`, where a launch would wait for it.
        if let Ok(held) = self.1.metadata() {
            remove_abandoned(held.uid());
        }
    }
}

/// A killed owner cannot remove its directory, so the next one to finish does.
/// Only a directory of this user with no live owner goes, and only if nothing
/// but that owner's socket is in it.
fn remove_abandoned(uid: u32) {
    let Ok(entries) = fs::read_dir("/tmp") else {
        return;
    };
    for entry in entries.flatten() {
        let ours = entry.file_name().to_str().is_some_and(|name| {
            name.strip_prefix("tm-")
                .is_some_and(|id| id.len() == 24 && id.bytes().all(|byte| byte.is_ascii_hexdigit()))
        });
        // Checked before opening: another user's entry could block the open.
        if ours
            && entry
                .metadata()
                .is_ok_and(|info| info.is_dir() && info.uid() == uid)
            && let Ok(dir) = File::open(entry.path())
            && dir.try_lock().is_ok()
        {
            let socket = entry.path().join("m");
            if fs::symlink_metadata(&socket).is_ok_and(|info| info.file_type().is_socket()) {
                let _ = fs::remove_file(socket);
            }
            let _ = fs::remove_dir(entry.path());
        }
    }
}

/// Who this host accepts messages from: itself, and whoever `senders.toml` in
/// `root` lists at the time. The list is read for every message, and each
/// different one goes in the operation log, so a removal shows whoever sends next.
pub(crate) fn host_senders<'a>(
    owner: Vec<u8>,
    root: &'a Path,
    evidence_root: &'a Path,
    evidence_key: &'a [u8],
) -> impl Fn(&PackageDigest) -> Option<Enrolled> + Sync + 'a {
    let owner_id = PackageDigest::of(&owner);
    let owner = host_owner(owner);
    // Unread until the first message; then what the log last recorded.
    let seen: Mutex<Option<Option<BTreeMap<String, String>>>> = Mutex::new(None);
    let read = move || {
        let present = SenderList::present(root);
        // A list that cannot be read lists nobody, and is recorded as that.
        let list = SenderList::load(root).ok();
        let now = list.as_ref().map(SenderList::key_ids).unwrap_or_default();
        let mut seen = seen.lock().ok()?;
        let last = match seen.take() {
            Some(last) => last,
            None => tm_audit::recorded_senders(evidence_root, evidence_key).ok()?,
        };
        let differs = last.as_ref() != Some(&now) && (present || last.is_some());
        if differs {
            tm_audit::record_senders(evidence_root, evidence_key, now.clone()).ok()?;
        }
        *seen = Some(if differs { Some(now) } else { last });
        list
    };
    move |presented| {
        // A list that cannot be read or recorded admits nobody but the owner.
        let list = read();
        if *presented == owner_id {
            return owner(presented);
        }
        let list = list?;
        let (name, public_key) = list.verify(presented)?;
        Some(Enrolled {
            name: name.into(),
            public_key: public_key.to_vec(),
            rights: Rights {
                submit: true,
                observe: true,
                stop: false,
            },
        })
    }
}

pub(crate) fn random_hex<const BYTES: usize>() -> io::Result<String> {
    let mut random = [0; BYTES];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| io::Error::other("host entropy unavailable"))?;
    Ok(random.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Enrol this host's own client key, with every right.
pub(crate) fn host_owner(
    public_key: Vec<u8>,
) -> impl Fn(&PackageDigest) -> Option<Enrolled> + Sync {
    let key_id = PackageDigest::of(&public_key);
    move |presented| {
        (*presented == key_id).then(|| Enrolled {
            name: "owner".into(),
            public_key: public_key.clone(),
            rights: Rights {
                submit: true,
                observe: true,
                stop: true,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;

    use super::*;
    use crate::Operation;
    use crate::senders::tests::{CI, folder, write};

    #[test]
    fn a_host_reads_the_list_for_each_message_and_records_each_change() -> io::Result<()> {
        let root = folder("host");
        let evidence = folder("host-evidence");
        let signer = |key: &[u8]| tm_keys::Signer::load(key).expect("signer");
        let key = tm_keys::generate().expect("key");
        let owner = signer(&tm_keys::generate().expect("key"));
        let lookup = host_senders(owner.public_key().to_vec(), &root, &evidence, &key);
        let owner_id = PackageDigest::of(owner.public_key());
        assert_eq!(lookup(&owner_id).expect("owner").name, "owner");
        write(&root, CI, 0o600);
        let ci = SenderList::signer(&root, "ci", |_| Ok(()))?;
        let id = PackageDigest::of(ci.public_key());
        let listed = lookup(&id).expect("listed");
        assert_eq!(listed.name, "ci");
        assert!(listed.rights.submit && listed.rights.observe && !listed.rights.stop);
        assert!(lookup(&id).is_some());
        write(&root, CI, 0o644);
        assert!(lookup(&id).is_none());
        // A list that cannot be trusted never locks the owner out.
        assert!(lookup(&owner_id).is_some());
        write(&root, "", 0o600);
        assert!(lookup(&id).is_none());
        let seen: Vec<_> = tm_audit::read_operations(&evidence, signer(&key).public_key())
            .expect("log")
            .entries
            .into_iter()
            .map(|(_, operation)| operation)
            .collect();
        let changed = |senders| Operation::SendersChanged {
            senders,
            more: false,
        };
        assert_eq!(
            seen,
            [
                changed([("ci".to_owned(), id.to_string())].into()),
                changed(Default::default()),
            ]
        );
        drop(lookup);
        fs::remove_dir_all(root)?;
        fs::remove_dir_all(evidence)
    }

    #[test]
    fn a_removal_is_recorded_whoever_sends_next_and_in_a_later_run() -> io::Result<()> {
        let root = folder("removal");
        let evidence = folder("removal-evidence");
        let signer = |key: &[u8]| tm_keys::Signer::load(key).expect("signer");
        let key = tm_keys::generate().expect("key");
        let owner = signer(&tm_keys::generate().expect("key"));
        let owner_id = PackageDigest::of(owner.public_key());
        let host = || host_senders(owner.public_key().to_vec(), &root, &evidence, &key);
        let recorded = || -> Vec<Operation> {
            tm_audit::read_operations(&evidence, signer(&key).public_key())
                .map(|log| {
                    log.entries
                        .into_iter()
                        .map(|(_, operation)| operation)
                        .collect()
                })
                .unwrap_or_default()
        };
        let changed = |senders| Operation::SendersChanged {
            senders,
            more: false,
        };
        // With no list there is nothing to record.
        assert!(host()(&owner_id).is_some());
        assert_eq!(recorded(), []);
        write(&root, CI, 0o600);
        let ci = SenderList::signer(&root, "ci", |_| Ok(()))?;
        let listed = changed(
            [(
                "ci".to_owned(),
                PackageDigest::of(ci.public_key()).to_string(),
            )]
            .into(),
        );
        let first = host();
        assert!(first(&owner_id).is_some());
        assert_eq!(recorded(), std::slice::from_ref(&listed));
        write(&root, "", 0o600);
        assert!(first(&owner_id).is_some());
        assert_eq!(recorded(), [listed.clone(), changed(Default::default())]);
        // A later run that finds the same list adds nothing.
        assert!(host()(&owner_id).is_some());
        assert_eq!(recorded().len(), 2);
        drop(first);
        fs::remove_dir_all(root)?;
        fs::remove_dir_all(evidence)
    }

    #[test]
    fn only_abandoned_directories_with_at_most_a_socket_are_removed() -> io::Result<()> {
        let live = PrivateEndpoint::create()?;
        let _listener = UnixListener::bind(live.socket())?;
        let empty = PrivateEndpoint::create()?;
        let dead = PrivateEndpoint::create()?;
        let used = PrivateEndpoint::create()?;
        drop(UnixListener::bind(dead.socket())?);
        fs::write(used.socket(), b"")?;
        for endpoint in [&empty, &dead, &used] {
            endpoint.1.unlock()?;
        }
        drop(PrivateEndpoint::create()?);
        for endpoint in [&empty, &dead] {
            // Another test's sweep may hold it, and is then removing it.
            endpoint.1.lock()?;
            assert!(!endpoint.0.exists());
        }
        assert!(live.socket().exists() && used.socket().exists());
        fs::remove_file(used.socket())?;
        fs::remove_file(live.socket())
    }

    #[test]
    fn a_list_removed_while_no_machine_ran_is_recorded_by_the_next_one() -> io::Result<()> {
        let root = folder("offline");
        let evidence = folder("offline-evidence");
        let signer = |key: &[u8]| tm_keys::Signer::load(key).expect("signer");
        let key = tm_keys::generate().expect("key");
        let owner = signer(&tm_keys::generate().expect("key"));
        let owner_id = PackageDigest::of(owner.public_key());
        let host = || host_senders(owner.public_key().to_vec(), &root, &evidence, &key);
        let recorded = || {
            tm_audit::read_operations(&evidence, signer(&key).public_key())
                .expect("log")
                .entries
                .len()
        };
        write(&root, CI, 0o600);
        SenderList::signer(&root, "ci", |_| Ok(()))?;
        assert!(host()(&owner_id).is_some());
        // A later machine with the same list adds nothing.
        assert!(host()(&owner_id).is_some());
        assert_eq!(recorded(), 1);
        fs::remove_file(root.join("senders.toml"))?;
        assert!(host()(&owner_id).is_some());
        assert_eq!(
            tm_audit::recorded_senders(&evidence, &key).expect("senders"),
            Some(BTreeMap::new())
        );
        assert!(host()(&owner_id).is_some());
        assert_eq!(recorded(), 2);
        fs::remove_dir_all(root)?;
        fs::remove_dir_all(evidence)
    }
}
