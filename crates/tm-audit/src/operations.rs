//! Signed, chained record of host operations that are not attempts: sealing,
//! building, creating keys and accepting newer trust.
//!
//! Each entry commits to the one before it, so an entry cannot be altered,
//! dropped or reordered. Removing entries from the end is only detectable by
//! comparing the [`Operations::head`] with one saved elsewhere.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::Error;
use crate::merkle::Hash;
use crate::wire::{self, Signer, VERSION};

const LOG: &str = "operations.log";
const DOMAIN: &[u8] = b"tinymachines/audit/operation/v1\0";
/// What a hardware certificate for the operations log names: the log has no attempt.
const SCOPE: &str = "operations";

fn file_storage() -> String {
    "file".into()
}

/// A state change, named by hex SHA-384 digests. Never carries secrets or payloads.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Operation {
    /// The host saw a different list of senders in `senders.toml`.
    SendersChanged {
        /// Each listed sender that has a key, with its public key's digest.
        senders: BTreeMap<String, String>,
        /// The list goes on in the next entry, one entry being too small for it.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        more: bool,
    },
    /// A local signing key was created.
    KeyCreated {
        /// Digest of its public key.
        public_key: String,
        /// Where the private key lives: `file` or the security hardware's name.
        /// Entries written before this was recorded were all files.
        #[serde(default = "file_storage")]
        storage: String,
    },
    /// An application archive was sealed.
    ApplicationSealed {
        /// Digest of the sealed archive.
        application: String,
        /// The boot bundle it pins.
        base: String,
    },
    /// A boot bundle was sealed.
    BootSealed {
        /// Digest of the sealed bundle.
        boot: String,
    },
    /// A machine was built from source.
    MachineBuilt {
        /// The application sealed into it.
        application: String,
        /// The base it boots.
        base: String,
    },
    /// A headless builder's parts were sealed under a signed manifest.
    BuilderSealed {
        /// Digest of the exact manifest.
        manifest: String,
    },
    /// A pack was signed.
    PackSealed {
        /// Digest of the exact manifest.
        manifest: String,
    },
    /// A base was built from a template.
    BaseBuilt {
        /// Digest of the new base.
        base: String,
        /// The template it came from.
        template: String,
    },
    /// A boot init was compiled by a headless builder.
    InitBuilt {
        /// Digest of the archive holding it.
        init: String,
        /// The builder base that compiled it.
        builder: String,
    },
    /// A publisher's newer trust snapshot was accepted.
    TrustAccepted {
        /// Publisher named by the snapshot.
        publisher: String,
        /// Its generation.
        generation: u64,
        /// Digest of the publisher key. Older entries lack it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_id: Option<String>,
    },
    /// A clean VM was booted from a base and saved, before it had any app.
    SnapshotTaken {
        /// The base it booted.
        base: String,
        /// Digest of the saved VM, as a warm launch's receipt names it.
        snapshot: String,
    },
    /// The operator lowered the latest time this host holds expiry against.
    ClockReset {
        /// The time held before, in Unix seconds.
        from: u64,
        /// The host clock it was set to.
        to: u64,
    },
    /// This host was set up from the pinned guest files, or the setup failed.
    HostSetUp {
        /// Digest of the pin lines naming the files used.
        pins: String,
        /// Digest of the build configuration written.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        config: Option<String>,
        /// Why it failed, when it did.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        refused: Option<String>,
    },
    /// A volume was made.
    VolumeCreated {
        /// Its random identity.
        volume: String,
    },
    /// A volume, its data and its key were destroyed.
    VolumeRemoved {
        /// The identity it was made with.
        volume: String,
    },
    /// This machine's own application signer was trusted for development.
    DeveloperEnrolled {
        /// Digest of the enrolled public key.
        public_key: String,
    },
}

impl wire::Scoped for Entry {
    fn scope(&self) -> &str {
        SCOPE
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    version: u32,
    position: u64,
    predecessor: Option<Hash>,
    unix_seconds: Option<u64>,
    operation: Operation,
}

/// A verified operation log.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct Operations {
    /// Each operation with its host time, oldest first.
    pub entries: Vec<(Option<u64>, Operation)>,
    /// Digest of the newest signed entry; save it to detect truncation later.
    pub head: Option<Hash>,
}

/// Append `operation` to the log in `dir`, durably, before reporting success.
///
/// # Errors
/// Refuses an unusable key, a log this key did not wholly sign, or a failed
/// write. The existing log is never left partly written.
pub fn record_operation(dir: &Path, key: &[u8], operation: Operation) -> Result<(), Error> {
    OperationLog::open(dir, key)?.stage(operation)?;
    crate::sync_directory(dir)?;
    Ok(())
}

/// Append `operation` as [`OperationLog::stage`] does, with the certificate that a log
/// open here or [`order_key_creation`] holds, leaving it for the next to open one.
///
/// # Errors
/// As [`record_operation`].
pub fn order_operation(dir: &Path, key: &[u8], operation: Operation) -> Result<(), Error> {
    let signer = held().signer(key)?;
    OperationLog { dir, signer }.stage(operation)
}

/// [`order_operation`] for the entry that records `key` itself. Its certificate is kept
/// until the next [`OperationLog::open`] here, so that a first launch, which opens the
/// log just after, waits for a hardware key once and not twice.
///
/// # Errors
/// As [`record_operation`].
pub fn order_key_creation(dir: &Path, key: &[u8], operation: Operation) -> Result<(), Error> {
    let signer = held().signer(key)?;
    let log = OperationLog { dir, signer };
    log.stage(operation)?;
    held().kept = Some(log.signer);
    Ok(())
}

/// The signer that this process's open logs share, for one certificate between them.
struct Held {
    /// Digest of the stored key it was loaded from.
    key: Option<Hash>,
    signer: Weak<Signer>,
    /// Keeps it between recording a new key and the next [`OperationLog::open`].
    kept: Option<Arc<Signer>>,
}

static HELD: Mutex<Held> = Mutex::new(Held {
    key: None,
    signer: Weak::new(),
    kept: None,
});

fn held() -> MutexGuard<'static, Held> {
    // It is only ever replaced whole, so a panic elsewhere leaves it usable.
    HELD.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Held {
    fn signer(&mut self, key: &[u8]) -> Result<Arc<Signer>, Error> {
        let id = wire::sha384(key);
        if self.key == Some(id)
            && let Some(signer) = self.signer.upgrade()
        {
            return Ok(signer);
        }
        let signer = Arc::new(Signer::load(key, SCOPE)?);
        *self = Self {
            key: Some(id),
            signer: Arc::downgrade(&signer),
            kept: None,
        };
        Ok(signer)
    }
}

/// The log in one directory with its signer loaded, so that several entries
/// need only one certificate from a hardware key, which is slow to sign.
/// Drop it after those entries: that certificate vouches for the whole log.
pub struct OperationLog<'a> {
    dir: &'a Path,
    signer: Arc<Signer>,
}

impl<'a> OperationLog<'a> {
    /// Load `key` to sign entries for the log in `dir`.
    ///
    /// # Errors
    /// Refuses an unusable key.
    pub fn open(dir: &'a Path, key: &[u8]) -> Result<Self, Error> {
        let mut held = held();
        let signer = held.signer(key)?;
        held.kept = None;
        Ok(Self { dir, signer })
    }

    /// Append `operation`, ahead of anything written after this returns. It is
    /// durable only after a later [`crate::sync_directory`] on this filesystem,
    /// and nothing may act on it before then.
    ///
    /// # Errors
    /// As [`record_operation`].
    pub fn stage(&self, operation: Operation) -> Result<(), Error> {
        self.stage_together(vec![operation])
    }

    /// Append `operations` at once: a reader sees all of them or none.
    fn stage_together(&self, operations: Vec<Operation>) -> Result<(), Error> {
        let Self { dir, signer } = self;
        let mut options = OpenOptions::new();
        options.create(true).truncate(false).write(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let lock = options.open(dir.join("operations.lock"))?;
        lock.lock()?;
        let mut bytes = read(dir)?;
        // Never extend a history that does not verify.
        let existing = verify_operations(&bytes, signer.public_key())?;
        let (mut position, mut predecessor) = (existing.entries.len() as u64, existing.head);
        let unix_seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|time| time.as_secs());
        for operation in operations {
            let entry = Entry {
                version: VERSION,
                position,
                predecessor,
                unix_seconds,
                operation,
            };
            let signed = signer.sign(DOMAIN, &entry)?;
            position += 1;
            predecessor = Some(wire::sha384(&signed));
            wire::field(&mut bytes, &signed);
        }
        let pending = dir.join("operations.pending");
        let mut file = options.truncate(true).open(&pending)?;
        file.write_all(&bytes)?;
        crate::sync_ordered(&file)?;
        fs::rename(pending, dir.join(LOG))?;
        crate::order_directory(dir)?;
        Ok(())
    }
}

/// Record the list of senders, over several entries when one cannot hold it.
///
/// # Errors
/// As [`record_operation`].
pub fn record_senders(
    dir: &Path,
    key: &[u8],
    senders: BTreeMap<String, String>,
) -> Result<(), Error> {
    // Half an entry, which leaves room for what the text form adds.
    let room = wire::MAX_OBJECT / 2;
    let mut parts = vec![BTreeMap::new()];
    let mut used = 0;
    for (name, digest) in senders {
        let size = name.len() + digest.len() + 8;
        if used > 0 && used + size > room {
            parts.push(BTreeMap::new());
            used = 0;
        }
        used += size;
        if let Some(part) = parts.last_mut() {
            part.insert(name, digest);
        }
    }
    let last = parts.len() - 1;
    let entries = parts
        .into_iter()
        .enumerate()
        .map(|(index, senders)| Operation::SendersChanged {
            senders,
            more: index < last,
        })
        .collect();
    OperationLog::open(dir, key)?.stage_together(entries)?;
    crate::sync_directory(dir)?;
    Ok(())
}

/// The list of senders last recorded in `dir` with `key`, if one was.
///
/// # Errors
/// As [`read_operations`].
pub fn recorded_senders(dir: &Path, key: &[u8]) -> Result<Option<BTreeMap<String, String>>, Error> {
    let signer = Signer::load(key, SCOPE)?;
    let mut recorded = None;
    let mut parts = BTreeMap::new();
    for (_, operation) in read_operations(dir, signer.public_key())?.entries {
        if let Operation::SendersChanged { senders, more } = operation {
            parts.extend(senders);
            if !more {
                recorded = Some(std::mem::take(&mut parts));
            }
        }
    }
    Ok(recorded)
}

/// Read and verify the log in `dir` against an independently held public key.
///
/// # Errors
/// Refuses an unreadable, malformed, unsigned, altered or reordered log.
pub fn read_operations(dir: &Path, trust: &[u8]) -> Result<Operations, Error> {
    verify_operations(&read(dir)?, trust)
}

fn read(dir: &Path) -> Result<Vec<u8>, Error> {
    match fs::read(dir.join(LOG)) {
        Ok(bytes) => Ok(bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}

fn verify_operations(mut bytes: &[u8], trust: &[u8]) -> Result<Operations, Error> {
    let mut log = Operations::default();
    while !bytes.is_empty() {
        let signed = wire::take_field(&mut bytes)?;
        let entry: Entry = wire::authenticate(DOMAIN, signed, trust)?;
        if entry.version != VERSION {
            return Err(Error::Format);
        }
        if entry.position != log.entries.len() as u64 || entry.predecessor != log.head {
            return Err(Error::Integrity);
        }
        log.head = Some(wire::sha384(signed));
        log.entries.push((entry.unix_seconds, entry.operation));
    }
    Ok(log)
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::signature::{ML_DSA_87_SIGNING, PqdsaKeyPair};

    use super::*;

    fn key() -> Vec<u8> {
        PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
            .and_then(|key| key.to_pkcs8v1())
            .expect("key")
            .as_ref()
            .to_vec()
    }

    #[test]
    fn an_entry_without_a_key_is_written_as_it_was_before_keys_were_kept() {
        let entry = Operation::TrustAccepted {
            publisher: "p".into(),
            generation: 1,
            key_id: None,
        };
        let written = toml::to_string(&entry).expect("entry");
        assert!(!written.contains("key_id"), "{written}");
        assert_eq!(
            toml::from_str::<Operation>(&written).expect("reads back"),
            entry
        );
    }

    #[test]
    fn a_key_entry_from_before_storage_was_recorded_reads_as_a_file_key() {
        let old = "kind = \"key_created\"\npublic_key = \"ab\"\n";
        assert_eq!(
            toml::from_str::<Operation>(old).expect("reads"),
            Operation::KeyCreated {
                public_key: "ab".into(),
                storage: "file".into(),
            }
        );
    }

    #[test]
    fn a_sender_list_of_any_length_is_recorded_whole() {
        let dir = std::env::temp_dir().join(format!("tm-senders-{}", std::process::id()));
        fs::create_dir(&dir).expect("scratch");
        let key = tm_keys::generate().expect("key");
        assert_eq!(recorded_senders(&dir, &key).expect("empty"), None);
        let many: BTreeMap<_, _> = (0..500)
            .map(|n| (format!("sender-{n}"), "ab".repeat(48)))
            .collect();
        record_senders(&dir, &key, many.clone()).expect("long list");
        assert_eq!(recorded_senders(&dir, &key).expect("read"), Some(many));
        record_senders(&dir, &key, BTreeMap::new()).expect("empty list");
        assert_eq!(
            recorded_senders(&dir, &key).expect("read"),
            Some(BTreeMap::new())
        );
        fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn entries_staged_together_verify_and_share_one_certificate() {
        let dir = std::env::temp_dir().join(format!("tm-staged-{}", std::process::id()));
        fs::create_dir(&dir).expect("scratch");
        let key = tm_keys::generate().expect("key");
        let log = OperationLog::open(&dir, &key).expect("log");
        for boot in ["01", "02"] {
            log.stage(Operation::BootSealed { boot: boot.into() })
                .expect("staged");
        }
        let bytes = fs::read(dir.join(LOG)).expect("bytes");
        assert_eq!(
            verify_operations(&bytes, log.signer.public_key())
                .expect("verified")
                .entries
                .len(),
            2
        );
        let mut rest = &bytes[..];
        let first = wire::take_field(&mut rest).expect("first");
        let second = wire::take_field(&mut rest).expect("second");
        // Tag 1 is a hardware key's certificate; a file key signs directly.
        if first[0] == 1 {
            let end = 2 + SCOPE.len() + tm_keys::SIGNATURE_LEN + tm_keys::PUBLIC_KEY_LEN;
            assert_eq!(first[..end], second[..end]);
        }
        fs::remove_dir_all(dir).expect("cleanup");
    }

    /// The digest of the certificate on each entry; `None` for a key in a file.
    fn certificates(dir: &Path) -> Vec<Option<Hash>> {
        let bytes = fs::read(dir.join(LOG)).expect("bytes");
        let (mut rest, mut found) = (&bytes[..], Vec::new());
        while !rest.is_empty() {
            let entry = wire::take_field(&mut rest).expect("entry");
            let end = 2 + SCOPE.len() + tm_keys::SIGNATURE_LEN + tm_keys::PUBLIC_KEY_LEN;
            found.push((entry[0] == 1).then(|| wire::sha384(&entry[..end])));
        }
        found
    }

    #[test]
    fn a_first_launch_certifies_its_log_once_and_then_lets_go() {
        let dir = std::env::temp_dir().join(format!("tm-held-{}", std::process::id()));
        fs::create_dir(&dir).expect("scratch");
        let key = tm_keys::generate().expect("key");
        let entry = || Operation::BootSealed { boot: "01".into() };
        // Other tests here use other keys, which may take the one shared place. That
        // costs a certificate and nothing else, so try until none came between.
        let shared = (0..100).any(|_| {
            let _ = fs::remove_file(dir.join(LOG));
            order_key_creation(&dir, &key, entry()).expect("created");
            order_operation(&dir, &key, entry()).expect("beside the launch");
            let log = OperationLog::open(&dir, &key).expect("log");
            log.stage(entry()).expect("staged");
            let weak = Arc::downgrade(&log.signer);
            drop(log);
            assert!(weak.upgrade().is_none(), "the certificate outlived its log");
            record_operation(&dir, &key, entry()).expect("later");
            let made = certificates(&dir);
            assert_eq!(made.len(), 4);
            made[0] == made[1] && made[1] == made[2] && (made[0].is_none() || made[2] != made[3])
        });
        assert!(shared, "each entry was certified again");
        let public = tm_keys::Signer::load(&key).expect("signer");
        let kept = read_operations(&dir, public.public_key()).expect("verified");
        assert_eq!(kept.entries.len(), 4);
        // Another key never gets the signer that is held.
        let other = tm_keys::generate().expect("key");
        order_key_creation(&dir, &key, entry()).expect("held");
        assert!(order_operation(&dir, &other, entry()).is_err());
        fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn the_log_refuses_alteration_reordering_and_foreign_keys() {
        let dir = std::env::temp_dir().join(format!("tm-operations-{}", std::process::id()));
        fs::create_dir(&dir).expect("scratch");
        let (key, other) = (key(), self::key());
        let trust = Signer::load(&key, SCOPE)
            .expect("signer")
            .public_key()
            .to_vec();
        assert_eq!(
            read_operations(&dir, &trust).expect("empty"),
            Operations::default()
        );
        let first = Operation::BootSealed {
            boot: "01".repeat(32),
        };
        let second = Operation::TrustAccepted {
            publisher: "fixture".into(),
            generation: 2,
            key_id: None,
        };
        record_operation(&dir, &key, first.clone()).expect("first");
        let one = fs::read(dir.join(LOG)).expect("log");
        record_operation(&dir, &key, second.clone()).expect("second");
        let log = read_operations(&dir, &trust).expect("verified");
        let kept: Vec<_> = log.entries.into_iter().map(|(_, entry)| entry).collect();
        assert_eq!(kept, [first, second.clone()]);

        let two = fs::read(dir.join(LOG)).expect("log");
        let newest = &two[one.len()..];
        let mut altered = two.clone();
        *altered.last_mut().expect("byte") ^= 1;
        for damaged in [
            altered,
            [newest, &one].concat(),
            [&one[..], newest, newest].concat(),
            two[..two.len() - 1].to_vec(),
        ] {
            fs::write(dir.join(LOG), &damaged).expect("damage");
            assert!(read_operations(&dir, &trust).is_err());
            // A damaged history is never extended.
            assert!(record_operation(&dir, &key, second.clone()).is_err());
        }
        fs::write(dir.join(LOG), &two).expect("restore");
        assert!(matches!(
            record_operation(&dir, &other, second),
            Err(Error::Signature)
        ));
        // A truncated tail verifies, which is why the head is worth saving.
        fs::write(dir.join(LOG), &one).expect("truncate");
        assert_ne!(
            read_operations(&dir, &trust).expect("prefix").head,
            log.head
        );
        // An entry from a newer format is not silently read as this one.
        let signer = Signer::load(&key, SCOPE).expect("signer");
        let newer = Entry {
            version: VERSION + 1,
            position: 0,
            predecessor: None,
            unix_seconds: None,
            operation: Operation::BootSealed {
                boot: "01".repeat(32),
            },
        };
        let mut bytes = Vec::new();
        wire::field(&mut bytes, &signer.sign(DOMAIN, &newer).expect("sign"));
        fs::write(dir.join(LOG), bytes).expect("newer");
        assert!(matches!(read_operations(&dir, &trust), Err(Error::Format)));

        // Unusable keys and storage are failures, never an empty history.
        let sealed = Operation::BootSealed {
            boot: "01".repeat(32),
        };
        assert!(matches!(
            record_operation(&dir, b"not a key", sealed.clone()),
            Err(Error::Signing)
        ));
        fs::remove_file(dir.join(LOG)).expect("remove");
        fs::create_dir(dir.join(LOG)).expect("directory");
        assert!(matches!(read_operations(&dir, &trust), Err(Error::Io(_))));
        assert!(matches!(
            record_operation(&dir.join("missing"), &key, sealed),
            Err(Error::Io(_))
        ));
        fs::remove_dir_all(dir).expect("clean");
    }

    #[test]
    fn a_mutated_log_never_verifies_as_something_else() {
        let key = key();
        let signer = Signer::load(&key, SCOPE).expect("signer");
        let entry = Entry {
            version: VERSION,
            position: 0,
            predecessor: None,
            unix_seconds: Some(1),
            operation: Operation::BootSealed {
                boot: "01".repeat(32),
            },
        };
        let mut seed = Vec::new();
        wire::field(&mut seed, &signer.sign(DOMAIN, &entry).expect("sign"));
        let original = verify_operations(&seed, signer.public_key()).expect("seed");
        crate::fuzz_support::fuzz(&seed, |bytes| {
            if let Ok(log) = verify_operations(bytes, signer.public_key()) {
                // Only a shorter or repeated prefix of what was signed can pass.
                assert!(
                    log.entries.is_empty() || log == original,
                    "forged: {bytes:?}"
                );
            }
        });
    }
}
