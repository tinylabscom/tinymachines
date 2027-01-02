//! Making a publisher's pack available to builds on this machine.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf, absolute};

use tm_package::TrustEvidence;
use tm_package::pack::{Application, MAX_PACKS};
use tm_runtime::input::{VerifiedPackInput, pack_claims, pack_manifest};

use crate::local::{
    LocalTree, chosen_home, enroll, invalid, local_root, private_dir, private_file, private_root,
    publish_with,
};
use crate::pack_list::{self, Listed};
use crate::{PackageDigest, TrustSource};
use tm_contract::workload::valid_artifact_selector;

/// What became of a newer listed pack: the versions, or why the old one stays.
pub type PackUpdate = Result<(String, String), String>;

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
/// The entry for `name` and this host in the list, which is newest first.
fn published<'a>(list: &'a [Listed], name: &str) -> Option<&'a Listed> {
    list.iter()
        .find(|pack| pack.name == name && pack.arch == std::env::consts::ARCH)
}

/// The official list as `pack_list::current` gives it; `always` fetches it.
fn official_list(installed: bool, always: bool) -> io::Result<Vec<Listed>> {
    let state = local_root(LocalTree::State)?;
    private_root(&state)?;
    let now = std::time::SystemTime::now();
    let now = if always {
        // Due, whenever it was last tried.
        std::time::SystemTime::UNIX_EPOCH
    } else {
        now
    };
    pack_list::current(
        &state.join("pack-index.toml"),
        installed,
        now,
        &|within| match within {
            Some(within) => {
                tm_runtime::fetch::download_within(pack_list::URL, pack_list::MAX_BYTES, within)
            }
            None => {
                let mut bytes = Vec::new();
                tm_runtime::fetch::download(pack_list::URL, pack_list::MAX_BYTES, &mut bytes)?;
                Ok(bytes)
            }
        },
    )
    .map_err(|error| invalid(format!("pack list {}: {error}", pack_list::URL)))
}

/// The name and URL of each published pack for this host whose name contains
/// `query`, ignoring case.
///
/// # Errors
/// A list that cannot be fetched when none is kept.
pub fn search_packs(query: &str) -> io::Result<Vec<(String, String)>> {
    let query = query.to_lowercase();
    let kept = local_root(LocalTree::State)?.join("pack-index.toml");
    let kept = fs::metadata(kept).is_ok_and(|kept| kept.len() > 0);
    Ok(official_list(kept, true)?
        .into_iter()
        .filter(|pack| pack.arch == std::env::consts::ARCH && pack.name.contains(&query))
        .map(|pack| (pack.name, pack.url))
        .collect())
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
        let name = if let Some((url, _)) = parse_url(pack)? {
            url_name(url)
        } else if pack.ends_with(".tinypack") {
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
        } else if valid_artifact_selector(pack) {
            // A config no build would accept says so itself.
            tm_build::pack_pin(&text, pack).map_err(io::Error::other)?;
            pack.clone()
        } else {
            return Err(invalid(format!(
                "{} names no pack named {pack}; a pack file ends in .tinypack",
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

/// Install the published pack `name`, or move one installed from the list to a
/// higher published version. `announce` hears the URL and size before a pack is
/// fetched. Returns what became of an update, if there was one to make.
///
/// # Errors
/// With nothing installed under `name`: a list or download that fails, a name not
/// published for this host, and any file but the listed official one. A failed
/// update is returned, not raised, and the installed pack stays.
pub fn add_published_pack(
    name: &str,
    owner_config: &Path,
    announce: &mut dyn FnMut(&str, u64),
) -> io::Result<Option<PackUpdate>> {
    let official = OFFICIAL_KEY.parse().map_err(io::Error::other)?;
    add_listed(
        name,
        owner_config,
        &|installed| official_list(installed, false),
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
    list: &dyn Fn(bool) -> io::Result<Vec<Listed>>,
    announce: &mut dyn FnMut(&str, u64),
    download: impl FnOnce(&str, u64, &mut dyn Write) -> io::Result<()>,
    (home, official): (Option<&Path>, PackageDigest),
) -> io::Result<Option<PackUpdate>> {
    let text = fs::read_to_string(owner_config)
        .map_err(|error| invalid(format!("{}: {error}", owner_config.display())))?;
    let installed = tm_build::pack_pin(&text, name).map_err(io::Error::other)?;
    let replacing = match installed {
        None => None,
        // Only an official pack this program installed from the list, and whose
        // entry nobody has edited, is updated.
        Some(pin)
            if text.contains(&entry(name, pin, OFFICIAL)) && listed(owner_config, name, pin) =>
        {
            Some(pin)
        }
        Some(_) => return Ok(None),
    };
    let list = match list(replacing.is_some()) {
        Ok(list) => list,
        Err(_) if replacing.is_some() => return Ok(None),
        Err(error) => return Err(error),
    };
    let pack = published(&list, name);
    let update = match replacing {
        None => None,
        Some(pin) => {
            let Some(pack) = pack else { return Ok(None) };
            let archive = owner_config.with_file_name(archive_name(name, pin));
            let old = pack_manifest(&archive)?.version;
            if !pack_list::newer(&pack.version, &old) || failed(owner_config, name, &pack.sha384) {
                return Ok(None);
            }
            Some((old, pack.version.clone()))
        }
    };
    let pack = pack.ok_or_else(|| {
        invalid(format!(
            "no pack named {name} is published for this host; a pack file ends in .tinypack"
        ))
    })?;
    announce(&pack.url, pack.size);
    let stopped = owner_config.with_file_name(format!("packs/{name}.failed"));
    if replacing.is_some() {
        // Ahead of the download, so a run killed during it does not block the
        // next one too. Unrecorded, it is only tried again sooner.
        let _ = pack_list::replace(&stopped, pack.sha384.as_bytes());
    }
    let got = pack
        .sha384
        .parse()
        .map_err(io::Error::other)
        .and_then(|pin| {
            with_download(
                owner_config,
                name,
                Some(pin),
                |file| download(&pack.url, pack.size, file),
                |file| {
                    let (claims, _) = pack_claims(file)?;
                    if claims.publisher.name != OFFICIAL || claims.publisher.key_id != official {
                        return Err(invalid("the pack is not signed with the official key"));
                    }
                    if claims.name != pack.name
                        || claims.version != pack.version
                        || claims.target.arch != pack.arch
                    {
                        return Err(invalid("the pack is not the one the list names"));
                    }
                    install(
                        file,
                        &claims.public_key,
                        official,
                        owner_config,
                        (Some(pin), replacing, None),
                        By::List,
                        home,
                    )
                    .map(drop)
                },
            )
        });
    match (got, update) {
        (Ok(()), update) => {
            if replacing.is_some() {
                let _ = fs::remove_file(stopped);
            }
            Ok(update.map(Ok))
        }
        (Err(error), Some(_)) => Ok(Some(Err(format!("{}: {error}", pack.url)))),
        (Err(error), None) => Err(invalid(format!("pack {name} from {}: {error}", pack.url))),
    }
}

/// The URL and publisher key ID of a pack named by URL; nothing for a name or a
/// file.
///
/// # Errors
/// Refuses plain `http` and a key ID that is not a whole one.
pub fn parse_url(spec: &str) -> io::Result<Option<(&str, Option<PackageDigest>)>> {
    if spec.starts_with("http://") {
        return Err(invalid(format!(
            "{spec}: a pack is fetched over https only"
        )));
    }
    if !spec.starts_with("https://") {
        return Ok(None);
    }
    let Some((url, id)) = spec.split_once('#') else {
        return Ok(Some((spec, None)));
    };
    let id = id.parse().map_err(|_| {
        invalid(format!(
            "{spec}: what follows # is the publisher's whole key ID"
        ))
    })?;
    Ok(Some((url, Some(id))))
}

/// The config entry for the pack at `url`.
pub fn url_name(url: &str) -> String {
    let digest = PackageDigest::of(url.as_bytes()).to_string();
    format!("{}{}", pack_list::URL_ENTRY, &digest[..16])
}

/// No pack may call itself what a URL's entry is called, or it would pass for it.
fn own_name(name: &str) -> io::Result<()> {
    if name.starts_with(pack_list::URL_ENTRY) {
        return Err(invalid(format!(
            "no pack may be named {name}: names starting url- are for packs fetched by URL"
        )));
    }
    Ok(())
}

/// Where the pack `name` with the digest `pin` is copied, beside the config.
fn archive_name(name: &str, pin: PackageDigest) -> String {
    format!("packs/{name}-{}.tinypack", &pin.to_string()[..16])
}

/// What installing adds to the config for a pack, exactly.
fn entry(name: &str, pin: PackageDigest, publisher: &str) -> String {
    format!(
        "\n[pack_sources.{name}]\narchive = '{}'\narchive_pin = '{pin}'\n\n\
         [pack_sources.{name}.trust]\nsnapshot = 'packs/{publisher}-trust.toml'\n\
         publisher = '{publisher}'\nminimum_generation = 1\n",
        archive_name(name, pin)
    )
}

/// The file saying these bytes were installed under `name` from the list. One
/// for each, so configs sharing a directory leave each other's alone.
fn listed_marker(owner_config: &Path, name: &str, pin: PackageDigest) -> PathBuf {
    let pin = pin.to_string();
    owner_config.with_file_name(format!("packs/{name}-{}.listed", &pin[..16]))
}

/// Whether these bytes came from the list and the owner has not since asked for
/// them by file. Only such a pack is updated.
fn listed(owner_config: &Path, name: &str, pin: PackageDigest) -> bool {
    fs::read_to_string(listed_marker(owner_config, name, pin))
        .is_ok_and(|listed| listed == pin.to_string())
}

/// Record who installed these bytes: the owner's choice is never updated.
fn record(owner_config: &Path, name: &str, pin: PackageDigest, by: By) -> io::Result<()> {
    let marker = listed_marker(owner_config, name, pin);
    match by {
        By::List => {
            private_dir(&owner_config.with_file_name("packs"))?;
            pack_list::replace(&marker, pin.to_string().as_bytes())
        }
        By::Owner => match fs::remove_file(marker) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        },
    }
}

/// Whether fetching the file listed as `sha384` failed within the last day.
fn failed(owner_config: &Path, name: &str, sha384: &str) -> bool {
    let marker = owner_config.with_file_name(format!("packs/{name}.failed"));
    let recent = fs::metadata(&marker)
        .and_then(|found| found.modified())
        .is_ok_and(|tried| {
            tried
                .elapsed()
                .is_ok_and(|age| age < pack_list::CHECK_EVERY)
        });
    recent && fs::read_to_string(marker).is_ok_and(|failed| failed == sha384)
}

/// Who asks for a pack to be installed.
#[derive(Clone, Copy, PartialEq)]
enum By {
    /// The owner, from a file: their choice is never updated.
    Owner,
    List,
}

/// Install the pack at the URL `spec` unless that URL is installed, and return
/// the entry's name. An installed URL is never fetched again.
///
/// # Errors
/// As [`add_pack`]; also a failed download and a publisher other than the key ID
/// in `spec`. Nothing is then installed.
pub fn add_url_pack(
    spec: &str,
    owner_config: &Path,
    keys: &[Vec<u8>],
    confirm: &mut dyn FnMut(&PackPublisher) -> io::Result<bool>,
    announce: &mut dyn FnMut(&str),
) -> io::Result<String> {
    let official = OFFICIAL_KEY.parse().map_err(io::Error::other)?;
    let home = chosen_home();
    add_url(
        spec,
        owner_config,
        keys,
        confirm,
        |url, size, file| {
            announce(url);
            tm_runtime::fetch::download(url, size, file)
        },
        (home.as_deref(), official),
    )
}

/// [`add_url_pack`], got by `download`, trusting `official` under `home`.
fn add_url(
    spec: &str,
    owner_config: &Path,
    keys: &[Vec<u8>],
    confirm: &mut dyn FnMut(&PackPublisher) -> io::Result<bool>,
    download: impl FnOnce(&str, u64, &mut dyn Write) -> io::Result<()>,
    (home, official): (Option<&Path>, PackageDigest),
) -> io::Result<String> {
    let (url, id) = parse_url(spec)?.ok_or_else(|| invalid(format!("{spec} is not a URL")))?;
    let name = url_name(url);
    let other = |key_id| id.filter(|id| *id != key_id);
    let text = fs::read_to_string(owner_config)
        .map_err(|error| invalid(format!("{}: {error}", owner_config.display())))?;
    if let Some(archive) = tm_build::pack_archive(&text, &name).map_err(io::Error::other)? {
        let installed = pack_manifest(&owner_config.with_file_name(archive))?;
        return match other(installed.publisher.key_id) {
            None => Ok(name),
            Some(_) => Err(invalid(format!(
                "{url} was installed from another publisher"
            ))),
        };
    }
    let mut added = String::new();
    with_download(
        owner_config,
        &name,
        None,
        |file| download(url, pack_list::MAX_FILE, file),
        |file| {
            let claims = pack_claims(file)?.0;
            // Refused before the publisher is asked about, as a file is.
            if claims.target.arch != std::env::consts::ARCH {
                return Err(invalid(format!(
                    "pack {} is for {}, and this host runs {}",
                    claims.name,
                    claims.target.arch,
                    std::env::consts::ARCH
                )));
            }
            let key_id = claims.publisher.key_id;
            if other(key_id).is_some() {
                return Err(invalid("the pack is not signed with the key ID given"));
            }
            added = add(
                file,
                owner_config,
                (keys, id, Some(&name)),
                confirm,
                home,
                official,
            )?;
            Ok(())
        },
    )
    .map_err(|error| invalid(format!("pack from {url}: {error}")))?;
    Ok(added)
}

/// Hand `use_it` what `fetch` wrote, only if it has the digest `pin`. The file
/// is removed afterwards either way.
fn with_download(
    owner_config: &Path,
    name: &str,
    pin: Option<PackageDigest>,
    fetch: impl FnOnce(&mut File) -> io::Result<()>,
    use_it: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<()> {
    let owner_config = absolute(owner_config)?;
    private_dir(&owner_config.with_file_name("packs"))?;
    let file = owner_config.with_file_name(format!("packs/{name}-{}.download", std::process::id()));
    publish_with(&file, fetch)?;
    let used = fs::read(&file).and_then(|bytes| {
        if pin.is_some_and(|pin| PackageDigest::of(&bytes) != pin) {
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
    let given = (keys, None, None);
    add(
        pack,
        owner_config,
        given,
        confirm,
        home.as_deref(),
        official,
    )
}

/// [`add_pack`], recording trust under `home`.
fn add(
    pack: &Path,
    owner_config: &Path,
    // The keys and key ID the owner supplied, and the entry's name if not the pack's.
    (keys, id, entry_name): (&[Vec<u8>], Option<PackageDigest>, Option<&str>),
    confirm: &mut dyn FnMut(&PackPublisher) -> io::Result<bool>,
    home: Option<&Path>,
    official: PackageDigest,
) -> io::Result<String> {
    let (claims, pin) = pack_claims(pack)?;
    let publisher = claims.publisher.name;
    own_name(&claims.name)?;
    let name = entry_name.map_or_else(|| claims.name.clone(), str::to_owned);
    let key_id = claims.publisher.key_id;
    let text = fs::read_to_string(owner_config)
        .map_err(|error| invalid(format!("{}: {error}", owner_config.display())))?;
    if let Some(installed) = tm_build::pack_pin(&text, &name).map_err(io::Error::other)? {
        return if installed == pin {
            record(owner_config, &name, pin, By::Owner)?;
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
    } else if id != Some(key_id) && !keys.iter().any(|key| PackageDigest::of(key) == key_id) {
        let asked = PackPublisher {
            pack: claims.name.clone(),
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
        (Some(pin), None, entry_name),
        By::Owner,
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
        (None, None, None),
        By::Owner,
        home.as_deref(),
    )
}

/// [`install_pack`], recording trust under `home`. With `checked`, refuses any
/// file but the one so pinned, and accepts finding it already installed. The
/// entry pinning `replacing` gives way to this one.
fn install(
    pack: &Path,
    public_key: &[u8],
    key_id: PackageDigest,
    owner_config: &Path,
    (checked, replacing, entry_name): (Option<PackageDigest>, Option<PackageDigest>, Option<&str>),
    by: By,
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
    let publisher = claims.publisher.name;
    own_name(&claims.name)?;
    let name = entry_name.map_or(claims.name, str::to_owned);
    if claims.publisher.key_id != key_id {
        return Err(invalid(format!("pack {name} was signed with another key")));
    }
    let owner_config = absolute(owner_config)?;
    // Another install waits here, then reads what this one added.
    let mut config = locked_config(&owner_config)?;
    let mut text = String::new();
    config.read_to_string(&mut text)?;
    let old = replacing.map(|old| entry(&name, old, &publisher));
    // The config without the entry being replaced.
    let rest = match old {
        Some(old) if text.contains(&old) => Some(text.replacen(&old, "", 1)),
        _ => None,
    };
    let base = rest.as_deref().unwrap_or(&text);
    if let Some(installed) = tm_build::pack_pin(base, &name).map_err(io::Error::other)? {
        // Someone else added the same file while we asked.
        return if checked == Some(installed) {
            if by == By::Owner {
                record(&owner_config, &name, pin, by)?;
            }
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
    let archive = archive_name(&name, pin);
    let snapshot = format!("packs/{publisher}-trust.toml");
    let entry = entry(&name, pin, &publisher);
    tm_build::pack_pin(&format!("{base}{entry}"), &name).map_err(io::Error::other)?;

    let (archive, snapshot) = (
        owner_config.with_file_name(archive),
        owner_config.with_file_name(snapshot),
    );
    private_dir(&owner_config.with_file_name("packs"))?;
    // Asked again now that no one else can install.
    if replacing.is_some_and(|old| !listed(&owner_config, &name, old)) {
        return Err(invalid(format!("you installed pack {name} from a file")));
    }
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
    // Before the entry, so no run finds an owner's pack marked as the list's.
    record(&owner_config, &name, pin, by)?;
    if let Some(rest) = rest {
        // Whole, so no reader sees the config with neither entry.
        // A config that is a link stays one.
        pack_list::replace(
            &fs::canonicalize(&owner_config)?,
            format!("{rest}{entry}").as_bytes(),
        )?;
    } else if let Err(error) = config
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
            self.versioned(arch, name, publisher, key, body, "1")
        }

        fn versioned(
            &self,
            arch: GuestArch,
            name: &str,
            publisher: &str,
            key: &[u8],
            body: &[u8],
            version: &str,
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
                    version,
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
                (keys, None, None),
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
                Some(PackageDigest::of(b"pinned")),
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

    /// A published pack and what lists it.
    struct Release {
        bytes: Vec<u8>,
        public: Vec<u8>,
        version: String,
        listed: String,
    }

    impl Scratch {
        /// The official `python` at `version`, signed with `key`.
        fn release(&self, version: &str, key: &[u8]) -> Release {
            let (path, public) =
                self.versioned(host(), "python", OFFICIAL, key, version.as_bytes(), version);
            let bytes = fs::read(path).unwrap();
            let listed = format!(
                "[[pack]]\nname = 'python'\nversion = '{version}'\narch = '{}'\n\
                 url = 'https://example.test/{version}'\nsize = {}\nsha384 = '{}'\n",
                std::env::consts::ARCH,
                bytes.len(),
                PackageDigest::of(&bytes)
            );
            Release {
                bytes,
                public,
                version: version.to_owned(),
                listed,
            }
        }

        /// `add_listed` from a list freshly holding `listed`, sent `bytes`,
        /// where `official` is the built-in key.
        fn fetch_listed(
            &self,
            listed: &str,
            bytes: io::Result<&[u8]>,
            official: &[u8],
        ) -> io::Result<Option<PackUpdate>> {
            add_listed(
                "python",
                &self.config(),
                &|_| pack_list::parse(listed.as_bytes()),
                &mut |_, _| {},
                |_, _, file| file.write_all(bytes?),
                (Some(&self.0), PackageDigest::of(official)),
            )
        }

        fn fetch(&self, release: &Release) -> io::Result<Option<PackUpdate>> {
            self.fetch_listed(&release.listed, Ok(&release.bytes), &release.public)
        }

        fn installed(&self) -> String {
            let archive = tm_build::pack_archive(&self.text(), "python").unwrap();
            let path = self.0.join(archive.unwrap());
            pack_claims(&path).unwrap().0.version
        }
    }

    #[test]
    fn a_listed_pack_is_installed_and_a_higher_version_replaces_it() {
        let scratch = Scratch::new("listed");
        let key = key();
        let [one, two, three] = ["1-r9", "1-r10", "1-r11"].map(|v| scratch.release(v, &key));
        assert_eq!(scratch.fetch(&one).unwrap(), None);
        let updated = scratch.fetch(&two).unwrap();
        let expected = (one.version.clone(), two.version.clone());
        assert_eq!(updated, Some(Ok(expected)));
        assert_eq!(scratch.installed(), "1-r10");
        assert_eq!(scratch.text().matches("[pack_sources.python]").count(), 1);
        // No copy is removed: another run or another config may name it.
        scratch.fetch(&three).unwrap();
        assert_eq!(archives(&scratch), 3);
    }

    fn archives(scratch: &Scratch) -> usize {
        fs::read_dir(scratch.0.join("packs"))
            .unwrap()
            .filter(|file| {
                let name = file.as_ref().unwrap().file_name();
                name.to_string_lossy().ends_with(".tinypack")
            })
            .count()
    }

    #[test]
    fn a_lower_or_equal_version_changes_nothing() {
        let scratch = Scratch::new("lower");
        let key = key();
        let [old, new] = ["1-r1", "1-r2"].map(|v| scratch.release(v, &key));
        scratch.fetch(&new).unwrap();
        let before = scratch.text();
        for release in [&old, &new] {
            assert_eq!(scratch.fetch(release).unwrap(), None);
        }
        assert_eq!(scratch.text(), before);
    }

    #[test]
    fn a_pack_the_owner_installed_or_edited_is_never_replaced() {
        let key = key();
        let scratch = Scratch::new("by-hand");
        let [one, two] = ["1-r1", "1-r2"].map(|v| scratch.release(v, &key));
        let file = scratch.0.join("by-hand.tinypack");
        fs::write(&file, &one.bytes).unwrap();
        let official = PackageDigest::of(&one.public);
        scratch.add_as(official, &file, &[], false).0.unwrap();
        assert_eq!(scratch.fetch(&two).unwrap(), None);
        assert_eq!(scratch.installed(), "1-r1");

        let scratch = Scratch::new("edited");
        let [one, two] = ["1-r1", "1-r2"].map(|v| scratch.release(v, &key));
        scratch.fetch(&one).unwrap();
        let edited = scratch
            .text()
            .replace("minimum_generation = 1\n", "minimum_generation = 1 \n");
        fs::write(scratch.config(), &edited).unwrap();
        assert_eq!(scratch.fetch(&two).unwrap(), None);
        assert_eq!(scratch.text(), edited);
    }

    #[test]
    fn a_download_that_is_not_the_listed_official_pack_is_refused() {
        let scratch = Scratch::new("refused");
        let (key, other) = (key(), self::key());
        let good = scratch.release("1-r1", &key);
        let forged = scratch.release("1-r1", &other);
        let before = scratch.text();
        let public = &good.public;
        for (listed, bytes) in [
            (forged.listed.clone(), &forged.bytes),
            (good.listed.clone(), &forged.bytes),
            (
                good.listed.replace("1-r1'\narch", "9-r9'\narch"),
                &good.bytes,
            ),
        ] {
            let refused = scratch.fetch_listed(&listed, Ok(bytes), public);
            assert!(refused.is_err(), "{listed}");
        }
        for listed in [
            good.listed.replace("name = 'python'", "name = 'ruby'"),
            good.listed.replace(std::env::consts::ARCH, "other"),
        ] {
            let refused = scratch.fetch_listed(&listed, Ok(&good.bytes), public);
            let refused = refused.unwrap_err().to_string();
            assert!(refused.contains("no pack named python"), "{refused}");
        }
        assert_eq!(scratch.text(), before);
    }

    #[test]
    fn a_failed_update_leaves_the_installed_pack() {
        let scratch = Scratch::new("failed");
        let key = key();
        let [one, two] = ["1-r1", "1-r2"].map(|v| scratch.release(v, &key));
        scratch.fetch(&one).unwrap();
        let before = scratch.text();
        let lost = Err(io::Error::other("connection lost"));
        let failed = scratch.fetch_listed(&two.listed, lost, &two.public);
        let reason = failed.unwrap().unwrap().unwrap_err();
        assert!(reason.contains("connection lost"), "{reason}");
        assert_eq!(scratch.text(), before);
    }

    #[test]
    fn one_pack_file_can_be_added_by_several_runs_at_once() {
        let scratch = Scratch::new("same-file");
        let (pack, public) = scratch.pack("tools", "acme", &key(), b"one");
        let keys = std::slice::from_ref(&public);
        scratch.add(&pack, keys, false).0.unwrap();
        std::thread::scope(|threads| {
            for _ in 0..4 {
                threads.spawn(|| {
                    for _ in 0..25 {
                        scratch.add(&pack, keys, false).0.unwrap();
                    }
                });
            }
        });
    }

    #[test]
    fn a_failed_download_waits_a_day_unless_the_list_moves_on() {
        let scratch = Scratch::new("waits");
        let key = key();
        let [one, two, three] = ["1-r1", "1-r2", "1-r3"].map(|v| scratch.release(v, &key));
        scratch.fetch(&one).unwrap();
        let lost = Err(io::Error::other("connection lost"));
        scratch
            .fetch_listed(&two.listed, lost, &two.public)
            .unwrap();
        assert_eq!(scratch.fetch(&two).unwrap(), None);
        assert!(scratch.fetch(&three).unwrap().unwrap().is_ok());
        assert_eq!(scratch.installed(), "1-r3");
    }

    #[test]
    fn a_list_that_cannot_be_had_leaves_only_an_installed_pack() {
        let scratch = Scratch::new("no-list");
        let key = key();
        let one = scratch.release("1-r1", &key);
        let without_list = || {
            add_listed(
                "python",
                &scratch.config(),
                &|_| Err(io::Error::other("no list to be had")),
                &mut |_, _| panic!("fetched"),
                |_, _, _| panic!("fetched"),
                (Some(&scratch.0), PackageDigest::of(&one.public)),
            )
        };
        let refused = without_list().unwrap_err();
        assert_eq!(refused.to_string(), "no list to be had");
        scratch.fetch(&one).unwrap();
        assert_eq!(without_list().unwrap(), None);
    }

    #[test]
    fn a_pack_the_owner_adds_during_the_download_is_not_replaced() {
        let scratch = Scratch::new("meanwhile");
        let key = key();
        let [one, two] = ["1-r1", "1-r2"].map(|v| scratch.release(v, &key));
        scratch.fetch(&one).unwrap();
        let file = scratch.0.join("mine.tinypack");
        fs::write(&file, &one.bytes).unwrap();
        let official = PackageDigest::of(&two.public);
        let update = add_listed(
            "python",
            &scratch.config(),
            &|_| pack_list::parse(two.listed.as_bytes()),
            &mut |_, _| {},
            |_, _, out| {
                scratch.add_as(official, &file, &[], false).0?;
                out.write_all(&two.bytes)
            },
            (Some(&scratch.0), official),
        );
        assert!(update.unwrap().unwrap().is_err());
        assert_eq!(scratch.installed(), "1-r1");
    }

    #[test]
    fn a_list_install_can_be_updated_after_the_owner_kept_the_same_bytes() {
        let scratch = Scratch::new("stale");
        let key = key();
        let [one, two] = ["1-r1", "1-r2"].map(|v| scratch.release(v, &key));
        let before = scratch.text();
        let file = scratch.0.join("mine.tinypack");
        fs::write(&file, &one.bytes).unwrap();
        let official = PackageDigest::of(&one.public);
        scratch.add_as(official, &file, &[], false).0.unwrap();
        fs::write(scratch.config(), before).unwrap();
        scratch.fetch(&one).unwrap();
        assert!(scratch.fetch(&two).unwrap().unwrap().is_ok());
    }

    #[test]
    fn a_config_that_cannot_be_read_is_reported_as_such() {
        let scratch = Scratch::new("broken");
        fs::write(scratch.config(), "not toml [").unwrap();
        let refused = pack_names(&scratch.config(), &["python".to_owned()]);
        let refused = refused.unwrap_err().to_string();
        assert!(!refused.contains("no pack named"), "{refused}");
    }

    /// The architecture this host does not run.
    fn other_host() -> GuestArch {
        let arm = matches!(host(), GuestArch::Aarch64);
        [GuestArch::Aarch64, GuestArch::X86_64][usize::from(arm)]
    }

    const AT: &str = "https://example.test/tools.tinypack";

    impl Scratch {
        /// `add_url` of `spec`, sent `bytes`, which must not ask anything.
        fn add_from(
            &self,
            spec: &str,
            keys: &[Vec<u8>],
            bytes: Option<&[u8]>,
        ) -> io::Result<String> {
            add_url(
                spec,
                &self.config(),
                keys,
                &mut |_| panic!("asked"),
                |_, _, file| file.write_all(bytes.expect("fetched")),
                (Some(&self.0), PackageDigest::of(b"no official key here")),
            )
        }
    }

    #[test]
    fn a_url_pack_installs_once_and_a_matching_id_asks_nothing() {
        let scratch = Scratch::new("url");
        let key = key();
        let (pack, public) = scratch.pack("python", "acme", &key, b"one");
        let bytes = fs::read(pack).unwrap();
        let spec = format!("{AT}#{}", PackageDigest::of(&public));
        let name = scratch.add_from(&spec, &[], Some(&bytes)).unwrap();
        assert_eq!(name, url_name(AT));
        // Installed: nothing is fetched or asked, with the ID or without.
        for spec in [spec.as_str(), AT] {
            assert_eq!(scratch.add_from(spec, &[], None).unwrap(), name);
        }
        // The official name stays free.
        assert!(
            tm_build::pack_pin(&scratch.text(), "python")
                .unwrap()
                .is_none()
        );
        // A publisher trusted once is not asked about again.
        let (other, _) = scratch.pack("more", "acme", &key, b"two");
        let other = fs::read(other).unwrap();
        scratch
            .add_from("https://example.test/more", &[], Some(&other))
            .unwrap();
    }

    #[test]
    fn a_wrong_id_installs_nothing_even_for_an_installed_url() {
        let scratch = Scratch::new("url-wrong");
        let (pack, public) = scratch.pack("tools", "acme", &key(), b"one");
        let bytes = fs::read(pack).unwrap();
        let wrong = format!("{AT}#{}", PackageDigest::of(b"someone else"));
        let before = scratch.text();
        let keys = std::slice::from_ref(&public);
        assert!(scratch.add_from(&wrong, keys, Some(&bytes)).is_err());
        assert_eq!(scratch.text(), before);
        scratch.add_from(AT, keys, Some(&bytes)).unwrap();
        assert!(scratch.add_from(&wrong, &[], None).is_err());
    }

    #[test]
    fn a_url_pack_that_does_not_verify_leaves_no_copy_behind() {
        let scratch = Scratch::new("url-forged");
        let (pack, public) = scratch.pack("tools", "acme", &key(), b"one");
        let mut bytes = fs::read(pack).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        let before = scratch.text();
        let keys = std::slice::from_ref(&public);
        assert!(scratch.add_from(AT, keys, Some(&bytes)).is_err());
        assert_eq!(scratch.text(), before);
        let kept = fs::read_dir(&scratch.0).unwrap().filter_map(Result::ok);
        let names: Vec<_> = kept.map(|entry| entry.file_name()).collect();
        assert!(
            !names
                .iter()
                .any(|name| name.to_string_lossy().starts_with(&url_name(AT))),
            "{names:?}"
        );
    }

    #[test]
    fn no_pack_can_take_the_entry_a_url_would_have() {
        let scratch = Scratch::new("squat");
        let (pack, public) = scratch.pack(&url_name(AT), "acme", &key(), b"one");
        let before = scratch.text();
        let (added, asked) = scratch.add(&pack, std::slice::from_ref(&public), true);
        assert!(added.unwrap_err().to_string().contains("url-"));
        let id = PackageDigest::of(&public);
        assert!(install_pack(&pack, &public, id, &scratch.config()).is_err());
        assert_eq!((asked, scratch.text()), (0, before));
    }

    #[test]
    fn a_url_pack_for_another_architecture_is_refused_before_anyone_is_asked() {
        let scratch = Scratch::new("url-arch");
        let other = other_host();
        let (pack, _) = scratch.pack_for(other, "tools", "acme", &key(), b"one");
        let bytes = fs::read(pack).unwrap();
        let before = scratch.text();
        let added = scratch.add_from(AT, &[], Some(&bytes));
        let refused = added.unwrap_err().to_string();
        assert!(refused.contains("this host runs"), "{refused}");
        assert_eq!(scratch.text(), before);
        assert!(!scratch.0.join("packs/acme-trust.toml").exists());
    }

    #[test]
    fn only_https_and_a_whole_key_id_make_a_url() {
        for spec in ["python", "./tools.tinypack"] {
            assert!(parse_url(spec).unwrap().is_none(), "{spec}");
        }
        let id = PackageDigest::of(b"key");
        let spec = format!("{AT}#{id}");
        assert_eq!(parse_url(&spec).unwrap(), Some((AT, Some(id))));
        for spec in [
            "http://example.test/x".to_owned(),
            format!("{AT}#abc"),
            format!("{AT}#{}", "g".repeat(96)),
            format!("{AT}#"),
        ] {
            assert!(parse_url(&spec).is_err(), "{spec}");
        }
    }

    #[test]
    fn a_pack_with_no_record_of_coming_from_the_list_is_never_replaced() {
        let scratch = Scratch::new("unrecorded");
        let key = key();
        let [one, two] = ["1-r1", "1-r2"].map(|v| scratch.release(v, &key));
        scratch.fetch(&one).unwrap();
        // As an earlier release left its installs, by hand or by name.
        for file in fs::read_dir(scratch.0.join("packs")).unwrap() {
            let path = file.unwrap().path();
            if path.extension() == Some("listed".as_ref()) {
                fs::remove_file(path).unwrap();
            }
        }
        assert_eq!(scratch.fetch(&two).unwrap(), None);
        assert_eq!(scratch.installed(), "1-r1");
    }

    #[test]
    fn an_update_stopped_mid_download_waits_a_day() {
        let scratch = Scratch::new("stopped");
        let key = key();
        let [one, two] = ["1-r1", "1-r2"].map(|v| scratch.release(v, &key));
        scratch.fetch(&one).unwrap();
        // A panic stands for the run being killed: nothing after it happens.
        let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            add_listed(
                "python",
                &scratch.config(),
                &|_| pack_list::parse(two.listed.as_bytes()),
                &mut |_, _| {},
                |_, _, _| panic!("killed"),
                (Some(&scratch.0), PackageDigest::of(&two.public)),
            )
        }));
        assert!(stopped.is_err());
        assert_eq!(scratch.fetch(&two).unwrap(), None);
    }

    #[test]
    fn an_update_leaves_a_symlinked_config_a_link() {
        let scratch = Scratch::new("linked");
        let key = key();
        let [one, two] = ["1-r1", "1-r2"].map(|v| scratch.release(v, &key));
        let real = scratch.0.join("real.toml");
        fs::rename(scratch.config(), &real).unwrap();
        std::os::unix::fs::symlink(&real, scratch.config()).unwrap();
        scratch.fetch(&one).unwrap();
        scratch.fetch(&two).unwrap().unwrap().unwrap();
        assert!(fs::symlink_metadata(scratch.config()).unwrap().is_symlink());
        assert_eq!(fs::read_to_string(real).unwrap(), scratch.text());
    }

    #[test]
    fn two_updates_at_once_leave_one_entry() {
        let scratch = Scratch::new("both");
        let key = key();
        let [one, two] = ["1-r1", "1-r2"].map(|v| scratch.release(v, &key));
        scratch.fetch(&one).unwrap();
        std::thread::scope(|threads| {
            for _ in 0..2 {
                threads.spawn(|| scratch.fetch(&two).unwrap());
            }
        });
        assert_eq!(scratch.installed(), "1-r2");
        assert_eq!(scratch.text().matches("[pack_sources.python]").count(), 1);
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
        let other = other_host();
        let foreign = path(scratch.pack_for(other, "foreign", "acme", &key(), b"two"));
        let refused = names(&[&tools, &foreign]).unwrap_err();
        assert!(refused.contains("foreign is for"), "{refused}");
        // A name may be one the list has; what is not a name is refused here.
        assert_eq!(names(&["nosuch"]).unwrap(), ["nosuch"]);
        let refused = names(&[&tools, "No.Such"]).unwrap_err();
        assert!(refused.contains("no pack named No.Such"), "{refused}");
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
            (&[], None, None),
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
            (&[], None, None),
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
