//! What a background machine is called beside its run ID.
//!
//! A name is one file in the run's directory, claimed under one lock on the runs
//! folder before the VM boots. A generated name is never generated again; a name the
//! caller passes is free again once its machine stops.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use tm_audit::valid_attempt_id;

use crate::ipc::random_hex;
use crate::managed::{LOCK, RECORD, RESULT};

const NAME: &str = "name";

const ADJECTIVES: [&str; 64] = [
    "able", "amber", "ancient", "azure", "bold", "brave", "bright", "brisk", "broad", "calm",
    "clear", "clever", "cool", "coral", "crisp", "curly", "dapper", "deep", "dry", "eager",
    "early", "fair", "fancy", "fast", "fine", "firm", "fleet", "fond", "fresh", "gentle", "glad",
    "golden", "grand", "green", "happy", "hardy", "honest", "humble", "jolly", "keen", "kind",
    "late", "lively", "lucky", "mellow", "merry", "mild", "misty", "modest", "neat", "noble",
    "pale", "plain", "proud", "quick", "quiet", "rapid", "rosy", "shy", "silent", "sunny", "tidy",
    "warm", "wise",
];

const NOUNS: [&str; 64] = [
    "acorn", "alder", "aspen", "badger", "bay", "beach", "beaver", "birch", "bison", "bloom",
    "brook", "canyon", "cedar", "cliff", "cloud", "clover", "comet", "cove", "crane", "creek",
    "dawn", "delta", "dune", "eagle", "elm", "falcon", "fern", "field", "finch", "fjord", "forest",
    "fox", "glade", "grove", "harbor", "hare", "hawk", "heron", "hill", "lake", "lark", "leaf",
    "lynx", "maple", "meadow", "mesa", "moon", "moss", "otter", "owl", "peak", "pine", "pond",
    "quartz", "rain", "reef", "ridge", "river", "robin", "shore", "spruce", "stone", "tide",
    "willow",
];

/// Whether `name` can be passed: it starts with a letter or digit, holds only
/// those, `.`, `_` and `-`, and could not be read as a run ID.
pub(crate) fn valid(name: &str) -> bool {
    name.starts_with(|first: char| first.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        && !(name.len() == 32 && name.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// Held while a name is claimed or looked up, or a run directory is renamed.
/// The lock is on the runs folder itself.
pub(crate) fn lock(runs: &Path) -> io::Result<File> {
    let lock = File::open(runs)?;
    lock.lock()?;
    Ok(lock)
}

/// Name the run being started in `own`: `passed`, or one from `draw`.
pub(crate) fn claim(
    runs: &Path,
    own: &Path,
    passed: Option<&str>,
    mut draw: impl FnMut() -> io::Result<String>,
) -> io::Result<String> {
    if passed.is_some_and(|name| !valid(name)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a name starts with a letter or digit, holds only letters, digits, `.`, `_` \
             and `-`, and is not 32 hexadecimal digits",
        ));
    }
    let _claims = lock(runs)?;
    let name = match passed {
        Some(name) => {
            for dir in named(runs, name)? {
                if live(&dir)? {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("a running machine is already named {name}"),
                    ));
                }
            }
            name.to_owned()
        }
        None => loop {
            let name = draw()?;
            if named(runs, &name)?.is_empty() {
                break name;
            }
        },
    };
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(own.join(NAME))?
        .write_all(name.as_bytes())?;
    Ok(name)
}

/// What `read` found, or `None` for what is not there: a refused start removes
/// its directory without the lock.
fn present<T>(read: io::Result<T>) -> io::Result<Option<T>> {
    match read {
        Ok(found) => Ok(Some(found)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// The name recorded in one run's directory; runs from before names have none.
pub(crate) fn of(dir: &Path) -> io::Result<Option<String>> {
    present(fs::read_to_string(dir.join(NAME)))
}

/// Every run directory, started or starting, that records `name`.
fn named(runs: &Path, name: &str) -> io::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(runs)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() && of(&entry.path())?.as_deref() == Some(name) {
            found.push(entry.path());
        }
    }
    Ok(found)
}

/// Whether a run's owner holds its lock. The probe is shared, so two commands
/// asking at once never take each other for the owner.
pub(crate) fn owned(lock: &File) -> io::Result<bool> {
    match lock.try_lock_shared() {
        Ok(()) => Ok(false),
        Err(TryLockError::WouldBlock) => Ok(true),
        Err(TryLockError::Error(error)) => Err(error),
    }
}

/// Whether an owner still holds this run and has recorded no result.
fn live(dir: &Path) -> io::Result<bool> {
    let Some(held) = present(File::open(dir.join(LOCK)))? else {
        return Ok(false);
    };
    Ok(owned(&held)? && !dir.join(RESULT).try_exists()?)
}

/// The published run that has `name`: the live one, else the last claimed.
pub(crate) fn latest(runs: &Path, name: &str) -> io::Result<Option<(String, PathBuf)>> {
    if !runs.try_exists()? {
        return Ok(None);
    }
    let _claims = lock(runs)?;
    let mut found: Option<((bool, SystemTime), String, PathBuf)> = None;
    for dir in named(runs, name)? {
        let id = dir.file_name().and_then(|id| id.to_str());
        let Some(id) = id.filter(|id| valid_attempt_id(id)) else {
            continue;
        };
        if !dir.join(RECORD).try_exists()? {
            continue;
        }
        let rank = (live(&dir)?, fs::metadata(dir.join(NAME))?.modified()?);
        if found.as_ref().is_none_or(|(best, ..)| rank > *best) {
            found = Some((rank, id.to_owned(), dir));
        }
    }
    Ok(found.map(|(_, id, dir)| (id, dir)))
}

/// `<adjective>-<noun>-<4 hex digits>`.
pub(crate) fn generate() -> io::Result<String> {
    let random = random_hex::<4>()?;
    let pick = |digits: &str| {
        usize::from_str_radix(digits, 16).map_err(|_| io::Error::other("host entropy unavailable"))
    };
    Ok(format!(
        "{}-{}-{}",
        ADJECTIVES[pick(&random[..2])? % ADJECTIVES.len()],
        NOUNS[pick(&random[2..4])? % NOUNS.len()],
        &random[4..],
    ))
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::fs::{self, File};
    use std::thread;

    use super::*;

    struct Runs(PathBuf);

    impl Runs {
        fn new(test: &str) -> Self {
            let root = std::env::temp_dir().join(format!("tm-names-{}-{test}", std::process::id()));
            fs::create_dir_all(&root).expect("runs folder");
            Self(root)
        }

        /// A run directory, with its lock held while the returned file lives.
        fn run(&self, id: &str) -> (PathBuf, File) {
            let dir = self.0.join(id);
            fs::create_dir(&dir).expect("run directory");
            let lock = File::create(dir.join("lock")).expect("lock");
            lock.lock().expect("held");
            (dir, lock)
        }
    }

    impl Drop for Runs {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const FIRST: &str = "11111111111111111111111111111111";
    const SECOND: &str = "22222222222222222222222222222222";

    #[test]
    fn a_started_machine_gets_a_name() {
        let name = generate().expect("name");
        let parts: Vec<_> = name.split('-').collect();
        assert_eq!(parts.len(), 3, "{name}");
        assert!(parts[2].len() == 4 && parts[2].bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(valid(&name), "{name}");
        for word in ADJECTIVES.iter().chain(&NOUNS) {
            assert!(word.bytes().all(|b| b.is_ascii_lowercase()), "{word}");
        }
        let unique: HashSet<_> = ADJECTIVES.iter().chain(&NOUNS).collect();
        assert_eq!(unique.len(), ADJECTIVES.len() + NOUNS.len());
    }

    #[test]
    fn a_passed_name_wins() {
        let runs = Runs::new("passed");
        let (own, _held) = runs.run(FIRST);
        assert_eq!(
            claim(&runs.0, &own, Some("builder"), generate).expect("claim"),
            "builder"
        );
        assert_eq!(of(&own).expect("read").as_deref(), Some("builder"));
    }

    #[test]
    fn a_passed_name_is_taken_only_while_its_machine_runs() {
        let runs = Runs::new("in-use");
        let (first, held) = runs.run(FIRST);
        claim(&runs.0, &first, Some("builder"), generate).expect("claim");
        let (second, _held) = runs.run(SECOND);
        let refused = claim(&runs.0, &second, Some("builder"), generate).expect_err("in use");
        assert_eq!(refused.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(
            refused.to_string(),
            "a running machine is already named builder"
        );
        assert_eq!(of(&second).expect("read"), None);
        // A recorded result ends it, even before its owner lets go of the lock.
        fs::write(first.join("result.json"), b"{}").expect("result");
        claim(&runs.0, &second, Some("builder"), generate).expect("free again");
        drop(held);
    }

    #[test]
    fn a_name_that_is_not_one_is_refused() {
        let runs = Runs::new("invalid");
        let (own, _held) = runs.run(FIRST);
        for name in [
            "",
            "-x",
            ".x",
            "a b",
            "a/b",
            "é",
            &"a".repeat(32),
            &"A".repeat(32),
        ] {
            let refused = claim(&runs.0, &own, Some(name), generate).expect_err(name);
            assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{name}");
        }
        claim(&runs.0, &own, Some("A.b_c-9"), generate).expect("allowed");
    }

    #[test]
    fn a_generated_name_already_recorded_is_drawn_again() {
        let runs = Runs::new("redraw");
        let (ended, held) = runs.run(FIRST);
        claim(&runs.0, &ended, Some("taken"), generate).expect("claim");
        drop(held);
        let (own, _held) = runs.run(SECOND);
        let mut draws = ["taken", "fresh"].into_iter();
        let name = claim(&runs.0, &own, None, || {
            Ok(draws.next().expect("draw").to_owned())
        });
        assert_eq!(name.expect("claim"), "fresh");
        // A draw that fails is the claim's failure.
        let failed = claim(&runs.0, &own, None, || Err(io::Error::other("no entropy")));
        assert_eq!(failed.expect_err("draw").to_string(), "no entropy");
    }

    #[test]
    fn concurrent_claims_give_different_names() {
        let runs = Runs::new("concurrent");
        let dirs: Vec<_> = (0..16).map(|n| runs.run(&format!("{n:032}"))).collect();
        let names: Vec<_> = thread::scope(|scope| {
            let claims: Vec<_> = dirs
                .iter()
                .map(|(own, _)| {
                    scope.spawn(|| {
                        let mut next = 0;
                        claim(&runs.0, own, None, || {
                            next += 1;
                            Ok(format!("n{next}"))
                        })
                        .expect("claim")
                    })
                })
                .collect();
            claims
                .into_iter()
                .map(|c| c.join().expect("claim"))
                .collect()
        });
        assert_eq!(names.iter().collect::<HashSet<_>>().len(), 16, "{names:?}");
    }

    #[test]
    fn a_half_made_run_neither_answers_to_a_name_nor_holds_it() {
        let runs = Runs::new("half");
        let starting = runs.0.join(".starting-0");
        fs::create_dir(&starting).expect("staging");
        fs::write(starting.join("name"), "builder").expect("name");
        assert!(latest(&runs.0, "builder").expect("find").is_none());
        let (own, _held) = runs.run(FIRST);
        claim(&runs.0, &own, Some("builder"), generate).expect("its owner is gone");
        // A name that cannot be read is an error, not a free name.
        fs::create_dir_all(starting.join("unreadable/name")).expect("directory");
        fs::rename(starting.join("unreadable"), runs.0.join(SECOND)).expect("run");
        assert!(latest(&runs.0, "builder").is_err());
    }

    #[test]
    fn another_commands_probe_does_not_make_a_dead_run_live() {
        let runs = Runs::new("probe");
        let (dead, held) = runs.run(FIRST);
        claim(&runs.0, &dead, Some("builder"), generate).expect("claim");
        // Closing it is not enough while another test starts a process.
        held.unlock().expect("unlock");
        let probe = File::open(dead.join("lock")).expect("lock");
        probe.try_lock_shared().expect("free");
        let (own, _held) = runs.run(SECOND);
        claim(&runs.0, &own, Some("builder"), generate).expect("its owner is gone");
    }

    #[test]
    fn a_name_finds_the_live_run_else_the_last_claimed() {
        let runs = Runs::new("latest");
        assert!(
            latest(&runs.0.join("absent"), "builder")
                .expect("no folder")
                .is_none()
        );
        let (first, held) = runs.run(FIRST);
        claim(&runs.0, &first, Some("builder"), generate).expect("claim");
        // Not published yet: there is no record to open.
        assert!(latest(&runs.0, "builder").expect("starting").is_none());
        fs::write(first.join("run.json"), b"{}").expect("record");
        drop(held);
        thread::sleep(std::time::Duration::from_millis(20));
        let (second, held) = runs.run(SECOND);
        claim(&runs.0, &second, Some("builder"), generate).expect("claim");
        fs::write(second.join("run.json"), b"{}").expect("record");
        let found = |runs: &Runs| latest(&runs.0, "builder").expect("find").expect("found").0;
        assert_eq!(found(&runs), SECOND);
        drop(held);
        assert_eq!(found(&runs), SECOND);
        // A live machine wins even if the clock made it look older.
        let live = File::open(first.join("lock")).expect("lock");
        live.lock().expect("held");
        assert_eq!(found(&runs), FIRST);
        assert!(latest(&runs.0, "nobody").expect("find").is_none());
    }
}
