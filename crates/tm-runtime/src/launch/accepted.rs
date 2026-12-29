//! What this host has already seen, so time and trust cannot be turned back.
//!
//! The record lives beside the launch evidence, in the operator's private
//! root. Deleting it is the deliberate way to forget.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tm_audit::{Operation, OperationLog, order_directory, record_operation, sync_directory};
use tm_package::{Error, PackageDigest, TrustEvidence, TrustPosition};

use super::TrustSource;

const RECORD: &str = "accepted-trust.toml";

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    /// The latest Unix time any launch here has run at.
    #[serde(default)]
    latest_unix_seconds: u64,
    /// The newest trust accepted from each publisher.
    #[serde(default)]
    publishers: BTreeMap<String, TrustPosition>,
    /// The key each trust file named, by the file's full path.
    #[serde(default)]
    files: BTreeMap<String, FileKey>,
}

/// The key one trust file named, and the generation it named it under.
#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct FileKey {
    generation: u64,
    key: PackageDigest,
}

/// The time to judge expiry by: `clock`, unless the host has seen a later one.
///
/// A clock turned back therefore never revives expired trust. A host that was
/// not run after an expiry cannot know of it; only a trusted time source would.
///
/// # Errors
/// [`Error::TrustEvidence`] when the record cannot be read.
pub(super) fn latest_time(root: &Path, clock: u64) -> Result<u64, Error> {
    // The time is overwritten where it is, so only the lock keeps it whole for a reader.
    let _lock = lock(root)?;
    let held = read(root)?.1.latest_unix_seconds;
    if clock < held {
        tracing::warn!(clock, held, "the host clock is behind a time already seen");
    }
    Ok(held.max(clock))
}

/// Hold the host clock as a time this host has seen, while the caller verifies.
/// Nothing may be admitted, or reported as refused, before [`time_kept`].
pub(super) fn keep_time(root: &Path) -> JoinHandle<Result<(), Error>> {
    // Verification refuses a clock from before 1970; there is no time to hold then.
    let clock = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs());
    let written = overwrite_time(root, clock);
    let root = root.to_owned();
    thread::spawn(move || match written? {
        // Even when another launch wrote this time: it may not have reached the drive yet.
        // Its data alone, or Linux also waits to store when the file was changed. And its
        // name: a launch killed just after it replaced the record did not store that.
        #[cfg(not(target_os = "macos"))]
        Some(record) => record
            .sync_data()
            .and_then(|()| order_directory(&root))
            .map_err(|_| Error::TrustEvidence),
        // Here the full flush of this launch's own commit covers the name too.
        #[cfg(target_os = "macos")]
        Some(record) => tm_audit::sync_ordered(&record).map_err(|_| Error::TrustEvidence),
        None => update(&root, order_directory, |record| {
            record.latest_unix_seconds = record.latest_unix_seconds.max(clock);
            Ok(())
        }),
    })
}

/// Write `clock` over an earlier held time, and return the record to sync. `None` when
/// there is no time of the same length to overwrite.
///
/// Replacing the record instead would make the drive commit two changes to a folder,
/// which takes an SD card eight times as long. The digits are inside the first sector, and
/// nothing else changes, so a power cut leaves the old time or the new one.
fn overwrite_time(root: &Path, clock: u64) -> Result<Option<File>, Error> {
    let _lock = lock(root)?;
    let (text, held) = read(root)?;
    let held = held.latest_unix_seconds;
    let (old, new) = (time_line(held), time_line(held.max(clock)));
    if !text.starts_with(&old) || old.len() != new.len() {
        return Ok(None);
    }
    let write = || {
        let mut record = File::options().write(true).open(root.join(RECORD))?;
        if old != new {
            record.write_all(new.as_bytes())?;
        }
        Ok(record)
    };
    write()
        .map(Some)
        .map_err(|_: io::Error| Error::TrustEvidence)
}

/// How the record begins.
fn time_line(held: u64) -> String {
    format!("latest_unix_seconds = {held}\n")
}

/// Wait until what [`keep_time`] started is ordered ahead of later writes.
///
/// # Errors
/// [`Error::TrustEvidence`] when the record could not be read or committed.
pub(super) fn time_kept(keeping: JoinHandle<Result<(), Error>>) -> Result<(), Error> {
    keeping.join().map_err(|_| Error::TrustEvidence)?
}

/// Set the held time to `clock` when it is ahead of it, keeping what was
/// accepted from every publisher. Only the operator asks for this; it is in the
/// signed operation log before it takes effect.
///
/// # Errors
/// [`Error::TrustEvidence`] when the record or the log cannot be read or committed.
pub(super) fn reset_time(
    root: &Path,
    evidence_key: &[u8],
    clock: u64,
) -> Result<Option<u64>, Error> {
    update(root, sync_directory, |record| {
        let held = record.latest_unix_seconds;
        if held <= clock {
            return Ok(None);
        }
        let reset = Operation::ClockReset {
            from: held,
            to: clock,
        };
        tracing::info!(?reset, "recording operation");
        record_operation(root, evidence_key, reset).map_err(|_| Error::TrustEvidence)?;
        record.latest_unix_seconds = clock;
        Ok(Some(held))
    })
}

/// Bind the not yet written trust file at `file` to `key`, in place of any key
/// it named before, at the generation held for `publisher`.
///
/// `compose` gets that generation and the revocations the new file must repeat.
/// If it returns `None`, nothing is recorded. Otherwise the enrollment is in the
/// signed operation log before it takes effect.
///
/// The generation is not raised: other files may share the publisher name, and
/// a higher one would make them look rolled back. Only the operator asks for this.
///
/// # Errors
/// [`Error::TrustEvidence`] when the record or the log cannot be read or committed.
pub(super) fn enroll<T>(
    root: &Path,
    evidence_key: &[u8],
    file: &Path,
    publisher: &str,
    key: PackageDigest,
    compose: impl FnOnce(u64, &[PackageDigest]) -> Option<T>,
) -> Result<Option<T>, Error> {
    let (Some(parent), Some(name)) = (file.parent(), file.file_name()) else {
        return Err(Error::TrustEvidence);
    };
    let file = fs::canonicalize(parent)
        .map_err(|_| Error::TrustEvidence)?
        .join(name)
        .to_string_lossy()
        .into_owned();
    update(root, sync_directory, |record| {
        let held = record.publishers.get(publisher);
        let generation = held.map_or(1, |held| held.generation().max(1));
        let revoked: Vec<_> = held.map_or_else(Vec::new, |held| held.revoked().collect());
        let Some(composed) = compose(generation, &revoked) else {
            return Ok(None);
        };
        let enrolled = Operation::DeveloperEnrolled {
            public_key: key.to_string(),
        };
        tracing::info!(?enrolled, "recording operation");
        record_operation(root, evidence_key, enrolled).map_err(|_| Error::TrustEvidence)?;
        record.files.insert(file, FileKey { generation, key });
        Ok(Some(composed))
    })
}

/// Remember the snapshot read from `source` before relying on it, even if
/// verification then fails: a revocation counts as soon as the host has seen it.
/// Newly accepted trust, including a key new to its file, is added to the signed
/// operation log first.
///
/// What is remembered here, and by [`keep_time`], is only ordered ahead of
/// later writes. The launch's own next commit makes it durable: its admission,
/// before a VM starts, or its refusal, before that is reported. Both are in
/// `root` too, so on macOS their full flush covers these writes.
///
/// Rollback is judged per publisher name. A key change is judged per trust file,
/// because separate files may share a name and hold different keys.
///
/// # Errors
/// [`Error::TrustRolledBack`] for older trust, [`Error::TrustKeyChanged`] for a
/// file that names another key under the same generation, and
/// [`Error::TrustEvidence`] when the record or the log cannot be read or
/// committed.
pub(super) fn remember(
    root: &Path,
    log: &OperationLog<'_>,
    source: &TrustSource<'_>,
    snapshot: &TrustEvidence,
) -> Result<(), Error> {
    let publisher = source.publisher;
    // A snapshot for someone else records nothing; verification refuses it.
    let Some(seen) = snapshot.position(publisher) else {
        return Ok(());
    };
    let file = fs::canonicalize(source.snapshot)
        .map_err(|_| Error::TrustEvidence)?
        .to_string_lossy()
        .into_owned();
    let key = snapshot.key_id();
    let named = key.map(|key| FileKey {
        generation: seen.generation(),
        key,
    });
    // Usually nothing is new, and then there is no write to wait for. Only the
    // time changes in place, and this does not use it, so reading needs no lock.
    let held = read(root)?.1;
    if held.publishers.get(publisher) == Some(&seen) && held.files.get(&file) == named.as_ref() {
        return Ok(());
    }
    update(root, order_directory, |record| {
        let before = record.files.get(&file);
        if before.is_some_and(|held| held.generation == seen.generation() && Some(held.key) != key)
        {
            return Err(Error::TrustKeyChanged);
        }
        let previous = record.publishers.get(publisher);
        if previous.is_some_and(|previous| !seen.follows(previous)) {
            return Err(Error::TrustRolledBack);
        }
        if previous == Some(&seen) && before == named.as_ref() {
            return Ok(());
        }
        let accepted = Operation::TrustAccepted {
            publisher: publisher.to_owned(),
            generation: seen.generation(),
            key_id: key.map(|key| key.to_string()),
        };
        tracing::info!(?accepted, "recording operation");
        log.stage(accepted).map_err(|_| Error::TrustEvidence)?;
        record.publishers.insert(publisher.to_owned(), seen);
        if let Some(named) = named {
            record.files.insert(file, named);
        }
        Ok(())
    })
}

/// Apply `change` to the record under its lock, writing it back if it differs
/// and settling the directory with `settle`.
fn update<T>(
    root: &Path,
    settle: fn(&Path) -> io::Result<()>,
    change: impl FnOnce(&mut Record) -> Result<T, Error>,
) -> Result<T, Error> {
    let _lock = lock(root)?;
    let (before, mut record) = read(root)?;
    let result = change(&mut record)?;
    let after = toml::to_string(&record).map_err(|_| Error::TrustEvidence)?;
    if after != before {
        replace(root, after.as_bytes())
            .and_then(|()| settle(root))
            .map_err(|_| Error::TrustEvidence)?;
    }
    Ok(result)
}

/// Hold the record's lock until the returned file is dropped.
fn lock(root: &Path) -> Result<File, Error> {
    let lock = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(root.join("accepted-trust.lock"))
        .and_then(|lock| lock.lock().map(|()| lock));
    lock.map_err(|_| Error::TrustEvidence)
}

/// The record as it was last written, with its text. Without one, nothing was seen.
fn read(root: &Path) -> Result<(String, Record), Error> {
    let text = match fs::read_to_string(root.join(RECORD)) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
        Err(_) => return Err(Error::TrustEvidence),
    };
    let record = toml::from_str(&text).map_err(|_| Error::TrustEvidence)?;
    Ok((text, record))
}

/// Replace the record. The caller holds the lock and settles the directory.
fn replace(root: &Path, bytes: &[u8]) -> io::Result<()> {
    let pending = root.join("accepted-trust.pending");
    let mut file = File::create(&pending)?;
    file.write_all(bytes)?;
    tm_audit::sync_ordered(&file)?;
    fs::rename(pending, root.join(RECORD))
}
