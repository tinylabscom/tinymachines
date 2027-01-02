//! The list of official packs, kept in their repository.

use std::fs::{self, File};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use serde::Deserialize;
use tm_contract::workload::valid_artifact_selector;
use tm_package::PackageDigest;
use tm_package::pack::{MAX_MANIFEST_BYTES, MAX_SOFTWARE_DISK_BYTES};

use crate::local::{invalid, publish};

/// Where the official packs are listed. A list older programs cannot read is `v2`.
pub(crate) const URL: &str =
    "https://raw.githubusercontent.com/tinylabscom/tinymachines-packs/main/index-v1.toml";
/// How the config names a pack fetched by URL; no pack's own name starts so.
pub(crate) const URL_ENTRY: &str = "url-";
/// The most of a list that is read.
pub(crate) const MAX_BYTES: u64 = 64 * 1024;
pub(crate) const CHECK_EVERY: Duration = Duration::from_secs(24 * 60 * 60);
/// A check that may be skipped is not waited on for longer than this.
const CHECK_WITHIN: Duration = Duration::from_secs(2);

/// One published pack, for one architecture.
#[derive(Deserialize)]
pub(crate) struct Listed {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub url: String,
    pub size: u64,
    /// SHA-384 of the file.
    pub sha384: String,
}

/// The largest file a pack can be: a full software disk, its manifest, and room
/// for the header and signature.
pub(crate) const MAX_FILE: u64 = MAX_SOFTWARE_DISK_BYTES + 2 * MAX_MANIFEST_BYTES as u64;

impl Listed {
    /// Whether every field is safe to print and could name a pack. Anyone who can
    /// edit the list writes them.
    fn plausible(&self) -> bool {
        let word = |text: &str| {
            text.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
        };
        valid_artifact_selector(&self.name)
            && !self.name.starts_with(URL_ENTRY)
            && word(&self.version)
            && word(&self.arch)
            && self.url.starts_with("https://")
            && self.url.bytes().all(|b| b.is_ascii_graphic())
            && self.size <= MAX_FILE
            && self.sha384.parse::<PackageDigest>().is_ok()
    }
}

/// The packs a list names. An entry no pack has is skipped, so one this program
/// cannot read does not hide the others.
///
/// # Errors
/// Refuses a list that is too long or is not one.
pub(crate) fn parse(bytes: &[u8]) -> io::Result<Vec<Listed>> {
    #[derive(Deserialize)]
    struct List {
        pack: Vec<toml::Value>,
    }
    if bytes.len() as u64 > MAX_BYTES {
        return Err(invalid("the pack list is too long"));
    }
    let list =
        toml::from_slice::<List>(bytes).map_err(|_| invalid("the pack list is unreadable"))?;
    Ok(list
        .pack
        .into_iter()
        .filter_map(|entry| entry.try_into().ok())
        .filter(Listed::plausible)
        .collect())
}

/// Whether version `candidate` is higher than `installed`: their runs of digits,
/// compared as numbers of any length, left to right.
pub(crate) fn newer(candidate: &str, installed: &str) -> bool {
    fn runs(version: &str) -> Vec<(usize, &str)> {
        version
            .split(|c: char| !c.is_ascii_digit())
            .filter(|run| !run.is_empty())
            .map(|run| run.trim_start_matches('0'))
            .map(|run| (run.len(), run))
            .collect()
    }
    runs(candidate) > runs(installed)
}

/// The official list, kept at `cache`.
///
/// With nothing `installed` to fall back on, it is always fetched. Otherwise it
/// is fetched once a day, under a deadline, and any failure keeps the old one.
/// The file's time says when it was last tried.
///
/// # Errors
/// With nothing installed, a list that cannot be fetched, read or kept.
pub(crate) fn current(
    cache: &Path,
    installed: bool,
    now: SystemTime,
    get: &dyn Fn(Option<Duration>) -> io::Result<Vec<u8>>,
) -> io::Result<Vec<Listed>> {
    let tried = fs::metadata(cache).and_then(|found| found.modified()).ok();
    // A time in the future counts as due.
    let recent =
        tried.is_some_and(|tried| now.duration_since(tried).is_ok_and(|age| age < CHECK_EVERY));
    if !(installed && recent) {
        let fetched = get(installed.then_some(CHECK_WITHIN))
            .and_then(|bytes| parse(&bytes).map(|list| (bytes, list)));
        match fetched {
            Ok((bytes, list)) => {
                // Not keeping it only matters when there is no pack to fall back on.
                match replace(cache, &bytes) {
                    Err(error) if !installed => return Err(error),
                    _ => return Ok(list),
                }
            }
            Err(error) if !installed => return Err(error),
            // Untried next time at worst.
            Err(_) => drop(touch(cache, now)),
        }
    }
    let kept = fs::read(cache).unwrap_or_default();
    Ok(parse(&kept).unwrap_or_default())
}

/// Put `bytes` at `path` in one step.
pub(crate) fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    static STAGED: AtomicU64 = AtomicU64::new(0);
    let count = STAGED.fetch_add(1, Ordering::Relaxed);
    let staged = path.with_extension(format!("{}-{count}.new", std::process::id()));
    match fs::remove_file(&staged) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    publish(&staged, bytes)?;
    fs::rename(staged, path)
}

fn touch(cache: &Path, now: SystemTime) -> io::Result<()> {
    if fs::symlink_metadata(cache).is_err() {
        replace(cache, b"")?;
    }
    File::options().write(true).open(cache)?.set_modified(now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::path::PathBuf;

    const LIST: &str = "[[pack]]\nname = 'python'\nversion = '3.14.11-r3'\narch = 'aarch64'\n\
                        url = 'https://a/p'\nsize = 4\nsha384 = '000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'\n";

    struct Cache(PathBuf);

    impl Cache {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("tm-list-{}-{label}", std::process::id()));
            crate::local::private_dir(&dir).unwrap();
            Self(dir.join("pack-index.toml"))
        }

        /// Keep `body`, last tried `age` before `now`.
        fn keep(&self, body: &str, now: SystemTime, age: u64) {
            fs::write(&self.0, body).unwrap();
            let file = File::options().write(true).open(&self.0).unwrap();
            file.set_modified(now - Duration::from_secs(age)).unwrap();
        }

        /// What `current` gives when the server answers `answer`, and the
        /// deadline it was asked under, if it was asked.
        #[allow(clippy::type_complexity)]
        fn current(
            &self,
            installed: bool,
            now: SystemTime,
            answer: Option<&str>,
        ) -> (io::Result<Vec<Listed>>, Option<Option<Duration>>) {
            let asked = Cell::new(None);
            let got = current(&self.0, installed, now, &|within| {
                asked.set(Some(within));
                answer
                    .map(|body| body.as_bytes().to_vec())
                    .ok_or_else(|| io::Error::other("offline"))
            });
            (got, asked.get())
        }
    }

    impl Drop for Cache {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(self.0.parent().unwrap());
        }
    }

    const DAY: u64 = 24 * 60 * 60;

    #[test]
    fn a_higher_version_is_one_whose_numbers_are_higher() {
        assert!(newer("3.14.11-r10", "3.14.11-r9"));
        assert!(newer("3.15.0-r0", "3.14.11-r9"));
        assert!(newer("99999999999999999999999-r0", "3-r0"));
        assert!(!newer("3.14.11-r3", "3.14.11-r3"));
        assert!(!newer("3.14.11-r03", "3.14.11-r3"));
        assert!(!newer("3.14.11-r2", "3.14.11-r3"));
    }

    #[test]
    fn an_entry_no_pack_has_is_skipped_and_the_others_are_kept() {
        for (from, to) in [
            ("'python'", "\"py\\u001b[2J\""),
            ("'python'", "'url-0123456789abcdef'"),
            ("'3.14.11-r3'", "\"1\\u001b]0;x\\u0007\""),
            ("'aarch64'", "\"a\\nb\""),
            ("'https://a/p'", "\"https://a/\\u001b[1m\""),
            ("'https://a/p'", "'http://a/p'"),
            ("size = 4", "size = 1099511627776"),
            ("size = 4\n", ""),
            ("size = 4", "size = 'four'"),
        ] {
            let bad = LIST.replacen(from, to, 1);
            assert!(bad != LIST, "{to}");
            let list = parse(format!("{bad}{LIST}").as_bytes()).unwrap();
            assert_eq!(list.len(), 1, "{to}");
            assert_eq!(list[0].url, "https://a/p", "{to}");
        }
    }

    #[test]
    fn with_nothing_installed_the_list_is_fetched_without_a_deadline() {
        let (cache, now) = (Cache::new("first"), SystemTime::now());
        cache.keep("", now, 0);
        let (got, asked) = cache.current(false, now, Some(LIST));
        let list = got.unwrap();
        assert_eq!((list[0].name.as_str(), asked), ("python", Some(None)));
        assert_eq!(fs::read_to_string(&cache.0).unwrap(), LIST);
    }

    #[test]
    fn a_list_tried_within_a_day_is_not_fetched_again() {
        let (cache, now) = (Cache::new("recent"), SystemTime::now());
        cache.keep(LIST, now, DAY - 60);
        let (got, asked) = cache.current(true, now, None);
        assert_eq!((got.unwrap().len(), asked), (1, None));
        cache.keep(LIST, now, DAY + 60);
        let (_, asked) = cache.current(true, now, Some(LIST));
        assert_eq!(asked, Some(Some(Duration::from_secs(2))));
    }

    #[test]
    fn a_failed_or_unreadable_answer_keeps_the_old_list_and_counts_as_a_try() {
        let now = SystemTime::now();
        let long = format!("{LIST}#{}", "x".repeat(65536));
        for (label, answer) in [
            ("offline", None),
            ("page", Some("<html>not found</html>")),
            ("cut", Some("[[pack]]\nname = 'pyth")),
            ("long", Some(long.as_str())),
        ] {
            let cache = Cache::new(label);
            cache.keep(LIST, now, 2 * DAY);
            let list = cache.current(true, now, answer).0.unwrap();
            assert_eq!(list.len(), 1, "{label}");
            assert_eq!(fs::read_to_string(&cache.0).unwrap(), LIST, "{label}");
            assert_eq!(cache.current(true, now, answer).1, None, "{label}");
        }
        // With no list kept there is still a try to remember.
        let cache = Cache::new("never");
        assert!(cache.current(true, now, None).0.unwrap().is_empty());
        assert_eq!(cache.current(true, now, None).1, None);
    }

    #[test]
    fn a_list_that_cannot_be_kept_is_still_used_when_there_is_a_pack() {
        let now = SystemTime::now();
        let gone = Path::new("/nonexistent/pack-index.toml");
        let list = current(gone, true, now, &|_| Ok(LIST.as_bytes().to_vec()));
        assert_eq!(list.unwrap().len(), 1);
        let offline = current(gone, true, now, &|_| Err(io::Error::other("offline")));
        assert!(offline.unwrap().is_empty());
    }

    #[test]
    fn a_first_fetch_that_fails_is_an_error_and_writes_nothing() {
        let cache = Cache::new("nothing");
        assert!(cache.current(false, SystemTime::now(), None).0.is_err());
        assert!(!cache.0.exists());
    }
}
