//! Making a publisher's pack available to builds on this machine.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf, absolute};

use tm_package::TrustEvidence;
use tm_package::pack::{Application, MAX_PACKS};
use tm_runtime::input::{VerifiedPackInput, pack_claims, pack_manifest};

use crate::local::{chosen_home, enroll, invalid, private_dir, private_file, publish_with};
use crate::{PackageDigest, TrustSource};

/// A pack that builds can now select by name.
pub struct InstalledPack {
    /// The name to select it by.
    pub name: String,
    /// The publisher's version of it.
    pub version: String,
    /// Who signed it.
    pub publisher: String,
    /// The guest architecture it was made for.
    pub arch: String,
    /// Digest of the exact file.
    pub archive_pin: PackageDigest,
}

/// A publisher this machine does not trust yet, and the pack that names it.
pub struct PackPublisher {
    /// The pack's name.
    pub pack: String,
    /// The version, as the pack states it.
    pub version: String,
    /// The publisher's name, as the pack states it.
    pub publisher: String,
    /// Digest of the publisher's public key.
    pub key_id: PackageDigest,
}

/// The publisher of the official packs, trusted only under the key below.
const OFFICIAL: &str = "tinylabscom";
/// SHA-384 of its public key, so a new key needs a new release.
const OFFICIAL_KEY: &str = "0daed2c999c1bd612b2a8560cbd80ad298ee08e548224a289034193fea2d0e257154375e915f5d53c87486e09f9a504a";
/// A published pack that can be named without having its file.
struct Published<'a> {
    name: &'a str,
    arch: &'a str,
    url: &'a str,
    size: u64,
    /// SHA-384 of the file, so other bytes need a new release of this program.
    pin: &'a str,
}

/// Every pack `--pack NAME` can fetch. Updating one is an edit here.
const PUBLISHED: [Published<'static>; 2] = [
    Published {
        name: "python",
        arch: "aarch64",
        url: "https://github.com/tinylabscom/tinymachines-packs/releases/download/python/3.14.11-r3/python-aarch64.tinypack",
        size: 67_119_318,
        pin: "25e4a7d2d56dbf0fe79dcd23a9c9fc96dbfe4567b33ab8bb225a32d2dbdddc0feb22c358f8ab01b5fefed104e8d20fba",
    },
    Published {
        name: "python",
        arch: "x86_64",
        url: "https://github.com/tinylabscom/tinymachines-packs/releases/download/python/3.14.11-r3/python-x86_64.tinypack",
        size: 67_119_317,
        pin: "dab1922864737d8c564fd4862c93c61ca9d35ea6420199cd786aed01058b3822659c9da685d86e798dd6ae84abebd397",
    },
];

fn published<'a>(list: &'a [Published<'a>], name: &str) -> Option<&'a Published<'a>> {
    list.iter()
        .find(|pack| pack.name == name && pack.arch == std::env::consts::ARCH)
}

/// The name and URL of each pack `--pack NAME` can fetch on this host whose
/// name contains `query`, ignoring case. Fetches nothing.
pub fn search_packs(query: &str) -> Vec<(&'static str, &'static str)> {
    let query = query.to_lowercase();
    PUBLISHED
        .iter()
        .filter(|pack| pack.arch == std::env::consts::ARCH && pack.name.contains(&query))
        .map(|pack| (pack.name, pack.url))
        .collect()
}

/// The project's own name, which no pack may introduce.
const RESERVED: &str = "tinymachines";

/// The names `packs` will be selected by. A `.tinypack` value is a file to add,
/// for a machine this host runs; any other is a name, installed or published.
///
/// Nothing is verified or trusted: this refuses what would otherwise fail only
/// after some publisher had been.
///
/// # Errors
/// Refuses too many packs, two alike, a name neither installed nor published
/// and a file that is no pack for this host.
pub fn pack_names(owner_config: &Path, packs: &[String]) -> io::Result<Vec<String>> {
    if packs.len() > MAX_PACKS {
        return Err(invalid(format!(
            "a machine takes at most {MAX_PACKS} packs"
        )));
    }
    let text = fs::read_to_string(owner_config)
        .map_err(|error| invalid(format!("{}: {error}", owner_config.display())))?;
    let mut names = Vec::new();
    for pack in packs {
        let name = if pack.ends_with(".tinypack") {
            let claims = pack_manifest(Path::new(pack))?;
            if claims.target.arch != std::env::consts::ARCH {
                return Err(invalid(format!(
                    "{pack}: pack {} is for {}, and this host runs {}",
                    claims.name,
                    claims.target.arch,
                    std::env::consts::ARCH
                )));
            }
            claims.name
        } else if tm_build::pack_pin(&text, pack)
            .map_err(io::Error::other)?
            .is_some()
            || published(&PUBLISHED, pack).is_some()
        {
            pack.clone()
        } else {
            return Err(invalid(format!(
                "{} names no pack named {pack}, and none is published for this host; \
                 a pack file ends in .tinypack",
                owner_config.display()
            )));
        };
        if names.contains(&name) {
            return Err(invalid(format!("two packs named {name}; give one")));
        }
        names.push(name);
    }
    Ok(names)
}

/// The applications each of `packs` says it offers, for refusing a mistyped
/// command before any publisher is asked about. Nothing is verified.
///
/// # Errors
/// As [`pack_names`].
pub fn claimed_applications(
    owner_config: &Path,
    packs: &[String],
) -> io::Result<Vec<(String, Vec<Application>)>> {
    let names = pack_names(owner_config, packs)?;
    let text = fs::read_to_string(owner_config)?;
    let root = owner_config.parent().unwrap_or(Path::new("."));
    let mut offered = Vec::new();
    for (pack, name) in packs.iter().zip(names) {
        let path = if pack.ends_with(".tinypack") {
            PathBuf::from(pack)
        } else {
            let archive = tm_build::pack_archive(&text, &name).map_err(io::Error::other)?;
            root.join(archive.ok_or_else(|| invalid(format!("no pack named {name}")))?)
        };
        let claims = pack_manifest(&path)?;
        if !claims.applications.is_empty() {
            offered.push((claims.name, claims.applications));
        }
    }
    Ok(offered)
}

/// Unless `name` is already installed, download the published pack of that name
/// and add it. `announce` hears the URL and size before anything is fetched.
///
/// # Errors
/// Refuses a name not published for this host, a failed download and any file
/// but the pinned one; then as [`add_pack`]. Nothing is then installed.
pub fn add_published_pack(
    name: &str,
    owner_config: &Path,
    announce: &mut dyn FnMut(&str, u64),
) -> io::Result<()> {
    let official = OFFICIAL_KEY.parse().map_err(io::Error::other)?;
    add_listed(
        name,
        owner_config,
        &PUBLISHED,
        announce,
        tm_runtime::fetch::download,
        (chosen_home().as_deref(), official),
    )
}

/// [`add_published_pack`] from `list`, got by `download`, trusting `official`
/// under `home`.
fn add_listed(
    name: &str,
    owner_config: &Path,
    list: &[Published],
    announce: &mut dyn FnMut(&str, u64),
    download: impl FnOnce(&str, u64, &mut dyn Write) -> io::Result<()>,
    (home, official): (Option<&Path>, PackageDigest),
) -> io::Result<()> {
    let text = fs::read_to_string(owner_config)
        .map_err(|error| invalid(format!("{}: {error}", owner_config.display())))?;
    if tm_build::pack_pin(&text, name)
        .map_err(io::Error::other)?
        .is_some()
    {
        return Ok(());
    }
    let pack = published(list, name)
        .ok_or_else(|| invalid(format!("no pack named {name} is published")))?;
    announce(pack.url, pack.size);
    let pin = pack.pin.parse().map_err(io::Error::other)?;
    with_download(
        owner_config,
        name,
        pin,
        |file| download(pack.url, pack.size, file),
        |file| add(file, owner_config, &[], &mut |_| Ok(false), home, official).map(drop),
    )
    .map_err(|error| invalid(format!("pack {name} from {}: {error}", pack.url)))
}

/// Hand `use_it` what `fetch` wrote, only if it has the digest `pin`. The file
/// is removed afterwards either way.
fn with_download(
    owner_config: &Path,
    name: &str,
    pin: PackageDigest,
    fetch: impl FnOnce(&mut File) -> io::Result<()>,
    use_it: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<()> {
    let owner_config = absolute(owner_config)?;
    private_dir(&owner_config.with_file_name("packs"))?;
    let file = owner_config.with_file_name(format!("packs/{name}-{}.download", std::process::id()));
    publish_with(&file, fetch)?;
    let used = fs::read(&file).and_then(|bytes| {
        if PackageDigest::of(&bytes) != pin {
            return Err(invalid("the file is not the one this release pins"));
        }
        use_it(&file)
    });
    fs::remove_file(&file)?;
    used
}

/// Make `pack` selectable and return its name, installing it unless it already
/// is. The official publisher's built-in key is trusted; any other publisher not
/// yet trusted here needs its key in `keys` or a yes from `confirm`.
///
/// # Errors
/// As [`install_pack`]; also refuses other bytes under an installed name, a
/// reserved publisher name under another key and a no.
pub fn add_pack(
    pack: &Path,
    owner_config: &Path,
    keys: &[Vec<u8>],
    confirm: &mut dyn FnMut(&PackPublisher) -> io::Result<bool>,
) -> io::Result<String> {
    let official = OFFICIAL_KEY.parse().map_err(io::Error::other)?;
    let home = chosen_home();
    add(pack, owner_config, keys, confirm, home.as_deref(), official)
}

/// [`add_pack`], recording trust under `home`.
fn add(
    pack: &Path,
    owner_config: &Path,
    keys: &[Vec<u8>],
    confirm: &mut dyn FnMut(&PackPublisher) -> io::Result<bool>,
    home: Option<&Path>,
    official: PackageDigest,
) -> io::Result<String> {
    let (claims, pin) = pack_claims(pack)?;
    let (name, publisher) = (claims.name, claims.publisher.name);
    let key_id = claims.publisher.key_id;
    let text = fs::read_to_string(owner_config)
        .map_err(|error| invalid(format!("{}: {error}", owner_config.display())))?;
    if let Some(installed) = tm_build::pack_pin(&text, &name).map_err(io::Error::other)? {
        return if installed == pin {
            Ok(name)
        } else {
            Err(taken(owner_config, &name))
        };
    }
    let snapshot = owner_config.with_file_name(format!("packs/{publisher}-trust.toml"));
    if fs::symlink_metadata(&snapshot).is_ok() {
        let trust = TrustEvidence::parse(&private_file(&snapshot)?).map_err(io::Error::other)?;
        if trust.key_id() != Some(key_id) {
            return Err(other_key(&snapshot, &publisher));
        }
    } else if publisher == OFFICIAL || publisher == RESERVED {
        if publisher != OFFICIAL || key_id != official {
            return Err(invalid(format!(
                "the publisher name {publisher} is reserved, and this pack is not signed \
                 with the official key"
            )));
        }
    } else if !keys.iter().any(|key| PackageDigest::of(key) == key_id) {
        let asked = PackPublisher {
            pack: name.clone(),
            version: claims.version.clone(),
            publisher: publisher.clone(),
            key_id,
        };
        if !confirm(&asked)? {
            return Err(invalid(format!(
                "publisher {publisher} is not trusted; nothing was installed"
            )));
        }
    }
    // The file may have changed while we asked, so only the bytes read above
    // are installed.
    install(
        pack,
        &claims.public_key,
        key_id,
        owner_config,
        Some(pin),
        home,
    )
    .map(|installed| installed.name)
}

fn taken(owner_config: &Path, name: &str) -> io::Error {
    invalid(format!(
        "{} already names a pack {name}; to replace it, remove [pack_sources.{name}] and \
         [pack_sources.{name}.trust] there",
        owner_config.display()
    ))
}

fn other_key(snapshot: &Path, publisher: &str) -> io::Error {
    invalid(format!(
        "{} trusts another key for {publisher}",
        snapshot.display()
    ))
}

/// Open the build configuration and lock it, so writers take turns. Setup
/// replaces the file whole, so one locked after a wait may no longer be the one
/// at `path`.
pub(crate) fn locked_config(path: &Path) -> io::Result<File> {
    loop {
        let file = File::options().read(true).append(true).open(path)?;
        file.lock()?;
        let (held, named) = (file.metadata()?, fs::metadata(path)?);
        if (held.dev(), held.ino()) == (named.dev(), named.ino()) {
            return Ok(file);
        }
    }
}

/// Verify `pack` under `public_key`, then copy it beside `owner_config`, trust
/// its publisher for packs, and name it there.
///
/// `key_id` is what decides whom to trust: the operator gets it from the
/// publisher, not from wherever the pack and the key were downloaded.
///
/// # Errors
/// Refuses another key, an invalid pack, a name already installed and a
/// publisher already trusted under another key. Nothing is then installed.
pub fn install_pack(
    pack: &Path,
    public_key: &[u8],
    key_id: PackageDigest,
    owner_config: &Path,
) -> io::Result<InstalledPack> {
    let home = chosen_home();
    install(
        pack,
        public_key,
        key_id,
        owner_config,
        None,
        home.as_deref(),
    )
}

/// [`install_pack`], recording trust under `home`. With `checked`, refuses any
/// file but the one so pinned, and accepts finding it already installed.
fn install(
    pack: &Path,
    public_key: &[u8],
    key_id: PackageDigest,
    owner_config: &Path,
    checked: Option<PackageDigest>,
    home: Option<&Path>,
) -> io::Result<InstalledPack> {
    if PackageDigest::of(public_key) != key_id {
        return Err(invalid("the public key does not have the given key ID"));
    }
    let (claims, pin) = pack_claims(pack)?;
    if checked.is_some_and(|checked| checked != pin) {
        return Err(invalid(format!(
            "{} changed while it was being added",
            pack.display()
        )));
    }
    let (name, publisher) = (claims.name, claims.publisher.name);
    if claims.publisher.key_id != key_id {
        return Err(invalid(format!("pack {name} was signed with another key")));
    }
    let owner_config = absolute(owner_config)?;
    // Another install waits here, then reads what this one added.
    let mut config = locked_config(&owner_config)?;
    let mut text = String::new();
    config.read_to_string(&mut text)?;
    if let Some(installed) = tm_build::pack_pin(&text, &name).map_err(io::Error::other)? {
        // Someone else added the same file while we asked.
        return if checked == Some(installed) {
            Ok(InstalledPack {
                name,
                version: claims.version,
                publisher,
                arch: claims.target.arch,
                archive_pin: pin,
            })
        } else {
            Err(taken(&owner_config, &name))
        };
    }
    let pin_text = pin.to_string();
    let archive = format!("packs/{name}-{}.tinypack", &pin_text[..16]);
    let snapshot = format!("packs/{publisher}-trust.toml");
    let entry = format!(
        "\n[pack_sources.{name}]\narchive = '{archive}'\narchive_pin = '{pin}'\n\n\
         [pack_sources.{name}.trust]\nsnapshot = '{snapshot}'\npublisher = '{publisher}'\n\
         minimum_generation = 1\n"
    );
    tm_build::pack_pin(&format!("{text}{entry}"), &name).map_err(io::Error::other)?;

    let (archive, snapshot) = (
        owner_config.with_file_name(archive),
        owner_config.with_file_name(snapshot),
    );
    private_dir(&owner_config.with_file_name("packs"))?;
    let copied = match publish_with(&archive, |file| io::copy(&mut File::open(pack)?, file)) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => false,
        result => result.map(|_| true)?,
    };
    let verify = |trust: &[u8]| {
        let trust = TrustEvidence::parse(trust).map_err(io::Error::other)?;
        if trust.key_id() != Some(key_id) {
            return Err(other_key(&snapshot, &publisher));
        }
        VerifiedPackInput::capture_under(
            &archive,
            pin,
            &trust,
            &TrustSource {
                snapshot: &snapshot,
                publisher: &publisher,
                minimum_generation: 1,
            },
            &claims.target,
            &std::env::temp_dir(),
        )
        .map(drop)
    };
    let trusted = if fs::symlink_metadata(&snapshot).is_ok() {
        private_file(&snapshot).and_then(|trust| verify(&trust))
    } else {
        enroll(home, &snapshot, &publisher, public_key, |trust| {
            verify(trust.as_bytes())
        })
    };
    if let Err(error) = trusted {
        if copied {
            fs::remove_file(&archive)?;
        }
        return Err(error);
    }
    if let Err(error) = config
        .write_all(entry.as_bytes())
        .and_then(|()| config.sync_all())
    {
        // Half an entry would stop every build.
        config.set_len(text.len() as u64)?;
        return Err(error);
    }
    Ok(InstalledPack {
        name,
        version: claims.version,
        publisher,
        arch: claims.target.arch,
        archive_pin: pin,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn an_install_that_waited_reads_the_config_that_replaced_it() {
        let temp = Scratch::new("replaced");
        let path = temp.0.join("owner-build.toml");
        fs::write(&path, "old\n").unwrap();
        let held = File::open(&path).unwrap();
        held.lock().unwrap();
        let waiting = std::thread::spawn({
            let path = path.clone();
            move || {
                let mut text = String::new();
                locked_config(&path)
                    .unwrap()
                    .read_to_string(&mut text)
                    .unwrap();
                text
            }
        });
        // Long enough for the thread to open the old file and wait on it.
        std::thread::sleep(std::time::Duration::from_millis(200));
        let new = temp.0.join("new");
        fs::write(&new, "new\n").unwrap();
        fs::rename(&new, &path).unwrap();
        drop(held);
        assert_eq!(waiting.join().unwrap(), "new\n");
    }

    use std::os::unix::fs::PermissionsExt;
    use tm_build::{PackContents, PackSeal};
    use tm_package::GuestArch;

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    impl Scratch {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("tm-add-{}-{label}", std::process::id()));
            private_dir(&dir).unwrap();
            fs::write(dir.join("owner.toml"), owner()).unwrap();
            fs::set_permissions(dir.join("owner.toml"), fs::Permissions::from_mode(0o600)).unwrap();
            Self(dir)
        }

        fn config(&self) -> PathBuf {
            self.0.join("owner.toml")
        }

        /// A pack file holding `body` for this host, and its publisher's public key.
        fn pack(&self, name: &str, publisher: &str, key: &[u8], body: &[u8]) -> (PathBuf, Vec<u8>) {
            self.pack_for(host(), name, publisher, key, body)
        }

        fn pack_for(
            &self,
            arch: GuestArch,
            name: &str,
            publisher: &str,
            key: &[u8],
            body: &[u8],
        ) -> (PathBuf, Vec<u8>) {
            let rootfs = self.0.join("rootfs.cpio");
            let files = [
                ("opt", 0o040_755, &[][..]),
                ("opt/tinymachine", 0o040_755, &[]),
                ("opt/tinymachine/tool", 0o100_755, body),
            ];
            fs::write(&rootfs, cpio(&files)).unwrap();
            let mut sealed = tm_build::seal_pack(
                &PackSeal {
                    applications: &[],
                    name,
                    publisher,
                    arch,
                    contents: PackContents::Rootfs(&rootfs),
                    resources: Default::default(),
                    mailbox: None,
                    version: "1",
                },
                key,
            )
            .unwrap();
            let mut bytes = Vec::new();
            sealed.write(&mut bytes).unwrap();
            let path = self
                .0
                .join(format!("{name}-{}.pack", PackageDigest::of(&bytes)));
            fs::write(&path, bytes).unwrap();
            let public = pack_claims(&path).unwrap().0.public_key;
            (path, public)
        }

        /// `add_pack` answering `yes`, with how often it asked.
        fn add(&self, pack: &Path, keys: &[Vec<u8>], yes: bool) -> (io::Result<String>, usize) {
            let nobody = PackageDigest::of(b"no official key here");
            self.add_as(nobody, pack, keys, yes)
        }

        /// [`Self::add`] where `official` is the built-in publisher's key ID.
        fn add_as(
            &self,
            official: PackageDigest,
            pack: &Path,
            keys: &[Vec<u8>],
            yes: bool,
        ) -> (io::Result<String>, usize) {
            let mut asked = 0;
            let added = add(
                pack,
                &self.config(),
                keys,
                &mut |publisher| {
                    assert_eq!(publisher.version, "1");
                    asked += 1;
                    Ok(yes)
                },
                Some(&self.0),
                official,
            );
            (added, asked)
        }

        fn text(&self) -> String {
            fs::read_to_string(self.config()).unwrap()
        }
    }

    fn host() -> GuestArch {
        if cfg!(target_arch = "aarch64") {
            GuestArch::Aarch64
        } else {
            GuestArch::X86_64
        }
    }

    /// The least an operator config holds; installing a pack opens none of it.
    fn owner() -> String {
        format!(
            "workload_base = 'base'\nworkload_base_pin = '{}'\n\n\
             [workload_base_trust]\nsnapshot = 'trust'\npublisher = 'base'\nminimum_generation = 1\n",
            PackageDigest::of(b"base")
        )
    }

    pub(crate) fn cpio(entries: &[(&str, u32, &[u8])]) -> Vec<u8> {
        let mut output = Vec::new();
        for (name, mode, data) in entries.iter().chain(&[("TRAILER!!!", 0, &[][..])]) {
            let mut header = String::from("070701");
            let (size, name_len) = (data.len() as u32, name.len() as u32 + 1);
            for field in [0, *mode, 0, 0, 1, 0, size, 0, 0, 0, 0, name_len, 0] {
                header.push_str(&format!("{field:08x}"));
            }
            output.extend(header.bytes().chain(name.bytes()).chain([0]));
            output.resize(output.len().next_multiple_of(4), 0);
            output.extend_from_slice(data);
            output.resize(output.len().next_multiple_of(4), 0);
        }
        output
    }

    fn key() -> Vec<u8> {
        tm_keys::generate().unwrap()
    }

    #[test]
    fn a_yes_installs_and_the_second_time_asks_nothing() {
        let scratch = Scratch::new("yes");
        let key = key();
        let (pack, _) = scratch.pack("tools", "acme", &key, b"one");
        let (added, asked) = scratch.add(&pack, &[], true);
        assert_eq!((added.unwrap(), asked), ("tools".to_owned(), 1));
        assert!(scratch.text().contains("[pack_sources.tools]"));
        assert!(
            scratch
                .0
                .join("state/evidence/accepted-trust.toml")
                .is_file()
        );
        let (added, asked) = scratch.add(&pack, &[], false);
        assert_eq!((added.unwrap(), asked), ("tools".to_owned(), 0));
        let (other, _) = scratch.pack("more", "acme", &key, b"two");
        let (added, asked) = scratch.add(&other, &[], false);
        assert_eq!((added.unwrap(), asked), ("more".to_owned(), 0));
    }

    #[test]
    fn a_missing_owner_config_is_named() {
        let scratch = Scratch::new("unconfigured");
        let (pack, _) = scratch.pack("tools", "acme", &key(), b"one");
        fs::remove_file(scratch.config()).unwrap();
        let error = scratch.add(&pack, &[], true).0.unwrap_err().to_string();
        assert!(error.contains("owner.toml"), "{error}");
    }

    #[test]
    fn the_official_publisher_with_its_built_in_key_needs_no_answer() {
        let scratch = Scratch::new("built-in");
        let (pack, public) = scratch.pack("python", "tinylabscom", &key(), b"one");
        let official = PackageDigest::of(&public);
        let (added, asked) = scratch.add_as(official, &pack, &[], false);
        assert_eq!((added.unwrap(), asked), ("python".to_owned(), 0));
    }

    #[test]
    fn no_other_key_can_claim_the_official_publisher() {
        let scratch = Scratch::new("claimed");
        let before = scratch.text();
        for name in ["tinylabscom", "tinymachines"] {
            let (pack, public) = scratch.pack("python", name, &key(), b"one");
            let (added, asked) = scratch.add(&pack, &[public], true);
            assert!(added.is_err(), "{name}");
            assert_eq!(asked, 0, "{name}");
        }
        assert_eq!(scratch.text(), before);
    }

    #[test]
    fn only_the_pinned_download_is_used_and_none_is_kept() {
        let scratch = Scratch::new("download");
        let mut used = 0;
        let mut fetch = |sent: &[u8]| {
            with_download(
                &scratch.config(),
                "python",
                PackageDigest::of(b"pinned"),
                |file| file.write_all(sent),
                |_| {
                    used += 1;
                    Ok(())
                },
            )
        };
        assert!(fetch(b"other").is_err());
        fetch(b"pinned").unwrap();
        assert_eq!(used, 1);
        assert_eq!(fs::read_dir(scratch.0.join("packs")).unwrap().count(), 0);
    }

    #[test]
    fn a_published_name_is_fetched_once_and_a_failure_installs_nothing() {
        let scratch = Scratch::new("published");
        let (pack, public) = scratch.pack("python", "tinylabscom", &key(), b"one");
        let bytes = fs::read(&pack).unwrap();
        let pin = PackageDigest::of(&bytes).to_string();
        let list = [Published {
            name: "python",
            arch: std::env::consts::ARCH,
            url: "https://example.test/python.tinypack",
            size: bytes.len() as u64,
            pin: &pin,
        }];
        let mut announced = 0;
        let mut add = |name: &str, sent: io::Result<&[u8]>| {
            add_listed(
                name,
                &scratch.config(),
                &list,
                &mut |_, _| announced += 1,
                |_, _, file| file.write_all(sent?),
                (Some(&scratch.0), PackageDigest::of(&public)),
            )
        };
        let before = scratch.text();
        let lost = add("python", Err(io::Error::other("connection lost")));
        let lost = lost.unwrap_err().to_string();
        assert!(
            lost.contains("example.test") && lost.contains("lost"),
            "{lost}"
        );
        assert!(add("absent", Ok(&bytes)).is_err());
        assert_eq!(scratch.text(), before);
        add("python", Ok(&bytes)).unwrap();
        add("python", Err(io::Error::other("asked again"))).unwrap();
        assert_eq!(announced, 2);
        // Once installed, the public call needs no network either.
        add_published_pack("python", &scratch.config(), &mut |_, _| panic!("fetched")).unwrap();
    }

    #[test]
    fn a_copy_left_without_its_entry_is_installed_again() {
        let scratch = Scratch::new("left");
        let (pack, public) = scratch.pack("tools", "acme", &key(), b"one");
        let before = scratch.text();
        scratch
            .add(&pack, std::slice::from_ref(&public), false)
            .0
            .unwrap();
        fs::write(scratch.config(), before).unwrap();
        scratch.add(&pack, &[public], false).0.unwrap();
        assert!(scratch.text().contains("[pack_sources.tools]"));
    }

    #[test]
    fn every_published_pin_parses() {
        for pack in PUBLISHED {
            assert!(pack.pin.parse::<PackageDigest>().is_ok(), "{}", pack.url);
        }
    }

    #[test]
    fn what_would_fail_after_trusting_is_refused_first() {
        let scratch = Scratch::new("names");
        let path = |pack: (PathBuf, Vec<u8>)| {
            let file = pack.0.with_extension("tinypack");
            fs::rename(pack.0, &file).unwrap();
            file.to_str().unwrap().to_owned()
        };
        let tools = path(scratch.pack("tools", "acme", &key(), b"one"));
        let names = |packs: &[&str]| {
            let packs: Vec<_> = packs.iter().map(|pack| (*pack).to_owned()).collect();
            pack_names(&scratch.config(), &packs).map_err(|error| error.to_string())
        };
        assert_eq!(names(&[&tools]).unwrap(), ["tools"]);
        let other = match host() {
            GuestArch::Aarch64 => GuestArch::X86_64,
            _ => GuestArch::Aarch64,
        };
        let foreign = path(scratch.pack_for(other, "foreign", "acme", &key(), b"two"));
        let refused = names(&[&tools, &foreign]).unwrap_err();
        assert!(refused.contains("foreign is for"), "{refused}");
        let refused = names(&[&tools, "nosuch"]).unwrap_err();
        assert!(refused.contains("no pack named nosuch"), "{refused}");
        let refused = names(&[&tools, &tools]).unwrap_err();
        assert!(refused.contains("two packs named tools"), "{refused}");
        let refused = names(&["a", "b", "c", "d", "e"]).unwrap_err();
        assert!(refused.contains("at most 4 packs"), "{refused}");
    }

    #[test]
    fn a_no_installs_nothing_and_leaves_the_config_unchanged() {
        let scratch = Scratch::new("no");
        let (pack, _) = scratch.pack("tools", "acme", &key(), b"one");
        let (added, asked) = scratch.add(&pack, &[], false);
        assert!(added.is_err());
        assert_eq!((asked, scratch.text()), (1, owner()));
        assert!(!scratch.0.join("packs").exists());
    }

    #[test]
    fn a_supplied_key_needs_no_answer() {
        let scratch = Scratch::new("key");
        let (pack, public) = scratch.pack("tools", "acme", &key(), b"one");
        let (added, asked) = scratch.add(&pack, &[public], false);
        assert_eq!((added.unwrap(), asked), ("tools".to_owned(), 0));
    }

    #[test]
    fn a_supplied_key_that_did_not_sign_is_not_enough() {
        let scratch = Scratch::new("wrong-key");
        let (pack, _) = scratch.pack("tools", "acme", &key(), b"one");
        let (_, other) = scratch.pack("other", "else", &key(), b"two");
        let (added, asked) = scratch.add(&pack, &[other], false);
        assert!(added.is_err());
        assert_eq!(asked, 1);
    }

    #[test]
    fn a_pack_swapped_while_being_asked_about_is_refused() {
        let scratch = Scratch::new("swapped");
        let key = key();
        let (pack, _) = scratch.pack("tools", "acme", &key, b"one");
        let (official, _) = scratch.pack("tools", "tinymachines", &key, b"two");
        let added = add(
            &pack,
            &scratch.config(),
            &[],
            &mut |_| fs::copy(&official, &pack).map(|_| true),
            Some(&scratch.0),
            PackageDigest::of(b"no official key here"),
        );
        assert!(added.is_err());
        assert_eq!(scratch.text(), owner());
        assert!(!scratch.0.join("packs").exists());
    }

    #[test]
    fn the_same_name_with_other_bytes_is_refused() {
        let scratch = Scratch::new("same-name");
        let key = key();
        let (pack, _) = scratch.pack("tools", "acme", &key, b"one");
        scratch.add(&pack, &[], true).0.unwrap();
        let (rebuilt, _) = scratch.pack("tools", "acme", &key, b"two");
        let (added, asked) = scratch.add(&rebuilt, &[], true);
        let error = added.unwrap_err().to_string();
        assert!(error.contains("[pack_sources.tools]"), "{error}");
        assert_eq!(asked, 0);
    }

    #[test]
    fn removing_what_the_refusal_names_lets_a_rebuilt_pack_in() {
        let scratch = Scratch::new("replace");
        let key = key();
        let (pack, _) = scratch.pack("tools", "acme", &key, b"one");
        scratch.add(&pack, &[], true).0.unwrap();
        let (rebuilt, _) = scratch.pack("tools", "acme", &key, b"two");
        let error = scratch.add(&rebuilt, &[], true).0.unwrap_err().to_string();
        let named: Vec<_> = error
            .split_whitespace()
            .filter(|word| word.starts_with("[pack_sources."))
            .collect();
        let mut kept = true;
        let text: String = scratch
            .text()
            .lines()
            .filter(|line| {
                if line.starts_with('[') {
                    kept = !named.contains(line);
                }
                kept
            })
            .map(|line| format!("{line}\n"))
            .collect();
        fs::write(scratch.config(), text).unwrap();
        assert_eq!(scratch.add(&rebuilt, &[], false).0.unwrap(), "tools");
    }

    #[test]
    fn a_pack_added_by_someone_else_while_being_asked_about_is_not_an_error() {
        let scratch = Scratch::new("raced");
        let (pack, public) = scratch.pack("tools", "acme", &key(), b"one");
        let added = add(
            &pack,
            &scratch.config(),
            &[],
            &mut |_| {
                scratch
                    .add(&pack, std::slice::from_ref(&public), false)
                    .0
                    .map(|_| true)
            },
            Some(&scratch.0),
            PackageDigest::of(b"no official key here"),
        );
        assert_eq!(added.unwrap(), "tools");
    }

    #[test]
    fn the_official_name_is_not_trusted_on_first_use() {
        let scratch = Scratch::new("official");
        let (pack, public) = scratch.pack("tools", "tinymachines", &key(), b"one");
        let (added, asked) = scratch.add(&pack, &[public], true);
        assert!(added.is_err());
        assert_eq!((asked, scratch.text()), (0, owner()));
    }

    #[test]
    fn a_trusted_publisher_under_another_key_is_refused() {
        let scratch = Scratch::new("other-key");
        let (pack, _) = scratch.pack("tools", "acme", &key(), b"one");
        scratch.add(&pack, &[], true).0.unwrap();
        let (forged, public) = scratch.pack("more", "acme", &key(), b"two");
        let (added, asked) = scratch.add(&forged, &[public], true);
        assert!(added.is_err());
        assert_eq!(asked, 0);
    }

    #[test]
    fn applications_are_claimed_by_file_and_by_installed_name() {
        let scratch = Scratch::new("applications");
        // Enough of an ext4 superblock to be sealed: the magic and 4 KiB blocks.
        let mut disk = [0; 4096];
        disk[1024 + 56..1024 + 58].copy_from_slice(&[0x53, 0xef]);
        disk[1024 + 24] = 2;
        let image = scratch.0.join("disk.ext4");
        fs::write(&image, disk).unwrap();
        let show = crate::Application {
            name: "show".into(),
            program: "show".into(),
            args: Vec::new(),
            takes_args: false,
            env: Vec::new(),
            set: Default::default(),
        };
        let key = tm_keys::generate().unwrap();
        let mut sealed = tm_build::seal_pack(
            &PackSeal {
                name: "tools",
                publisher: "tools",
                arch: host(),
                contents: PackContents::SoftwareDisk(&image),
                resources: Default::default(),
                mailbox: None,
                applications: std::slice::from_ref(&show),
                version: "1",
            },
            &key,
        )
        .unwrap();
        let pack = scratch.0.join("tools.tinypack");
        sealed.write(fs::File::create(&pack).unwrap()).unwrap();
        let expected = vec![("tools".to_owned(), vec!["show".to_owned()])];
        let named = |value: &str| {
            let offered = claimed_applications(&scratch.config(), &[value.to_owned()])?;
            io::Result::Ok(
                offered
                    .into_iter()
                    .map(|(pack, apps)| (pack, apps.into_iter().map(|app| app.name).collect()))
                    .collect::<Vec<(String, Vec<String>)>>(),
            )
        };
        assert_eq!(named(pack.to_str().unwrap()).unwrap(), expected);
        let (added, _) = scratch.add_as(PackageDigest::of(b"official"), &pack, &[], true);
        added.unwrap();
        assert_eq!(named("tools").unwrap(), expected);
    }
}
