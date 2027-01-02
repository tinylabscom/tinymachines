//! Builds a pack's software disk from a recipe: one TOML file naming Alpine
//! packages, and a generated lock beside it holding the digest of everything
//! that goes in and of the disks that come out.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::num::NonZeroU32;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use aws_lc_rs::digest::{Context, SHA256};
use serde::Deserialize;
use tm_build::{PackContents, PackSeal};
use tm_oci::Tree;
use tm_oci::ext4::{BuildOptions, Node, Owner, emit_image};
use tm_package::GuestArch;
use tm_package::pack::{Application, MAX_SOFTWARE_DISK_BYTES, PackResources};

use crate::local::invalid;
use crate::private_dir_builder;

mod elf;

/// Most bytes one download may have.
const MAX_DOWNLOAD: u64 = 256 << 20;

/// What a pack is made from.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recipe {
    /// The pack's name; the guest mounts it at `/software/NAME`.
    pub name: String,
    /// The pack's version.
    pub version: String,
    publisher: String,
    /// Both the default memory and the least the software runs in.
    memory_mib: Option<NonZeroU32>,
    /// The Alpine release, such as `3.25`.
    alpine: String,
    /// Whether packages also come from Alpine's `community` repository, which it
    /// looks after for a shorter time than `main`.
    #[serde(default)]
    community: bool,
    /// The packages wanted. What they need comes along.
    packages: Vec<String>,
    /// Needed packages to leave out.
    #[serde(default)]
    exclude: Vec<String>,
    /// Files and directories to leave out; `*` stands for part of a name.
    #[serde(default)]
    remove: Vec<String>,
    /// License texts, relative to the recipe, to put in `/licenses`.
    #[serde(default)]
    licenses: Vec<PathBuf>,
    /// Where a package Alpine has deleted is kept, named by its SHA-256.
    mirror: Option<String>,
    /// Tarballs from elsewhere, unpacked after everything else.
    #[serde(default, rename = "source")]
    sources: Vec<Source>,
    #[serde(default, rename = "application")]
    applications: Vec<Application>,
    /// The recipe's own file.
    #[serde(skip)]
    path: PathBuf,
}

/// A `.tar.gz` from a URL, one for each architecture, unpacked into `into`. Its
/// files are not changed, and nothing of it is kept on the mirror.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    into: String,
    aarch64: String,
    x86_64: String,
}

impl Source {
    fn url(&self, arch: GuestArch) -> &str {
        match arch {
            GuestArch::Aarch64 => &self.aarch64,
            GuestArch::X86_64 => &self.x86_64,
        }
    }

    /// An absolute folder below the root, and HTTPS URLs, all of which a lock
    /// can hold.
    fn is_plain(&self) -> bool {
        let text = |text: &str| {
            text.bytes()
                .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
        };
        let folder = self.into.strip_prefix('/').is_some_and(|into| {
            into.split('/')
                .all(|part| !part.is_empty() && part != "." && part != "..")
        });
        let url = |url: &str| url.starts_with("https://") && text(url);
        folder && text(&self.into) && url(&self.aarch64) && url(&self.x86_64)
    }
}

/// What to do with the lock beside a recipe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LockUse {
    /// Build what it pins, or write it if there is none.
    Keep,
    /// Write it again, with the newest packages.
    Update,
    /// Build what it pins, and never write it.
    Check,
}

#[derive(Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Lock {
    /// What of the recipe the packages were chosen from.
    request: String,
    aarch64: Locked,
    x86_64: Locked,
}

#[derive(Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Locked {
    /// SHA-256 of the disk.
    disk: String,
    /// SHA-256 of each package, by file name.
    packages: BTreeMap<String, String>,
    /// SHA-256 of each tarball, by URL.
    #[serde(default)]
    sources: BTreeMap<String, String>,
}

/// Disks a recipe made, removed when this is dropped.
pub struct RecipeDisks {
    /// One for each guest architecture.
    pub disks: Vec<(GuestArch, PathBuf)>,
    _scratch: Scratch,
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Writes the file at a URL, of at most so many bytes.
type Download<'a> = &'a dyn Fn(&str, u64, &mut dyn Write) -> io::Result<()>;

impl Recipe {
    /// Read the recipe at `path`.
    ///
    /// # Errors
    /// Refuses an unreadable file, an unknown field and a malformed release.
    pub fn load(path: &Path) -> io::Result<Self> {
        let named = |error: &dyn std::fmt::Display| invalid(format!("{}: {error}", path.display()));
        let text = fs::read_to_string(path).map_err(|error| named(&error))?;
        let mut recipe: Self = toml::from_str(&text).map_err(|error| named(&error))?;
        let number = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
        if !recipe
            .alpine
            .split_once('.')
            .is_some_and(|(major, minor)| number(major) && number(minor))
        {
            return Err(named(&"alpine must be a release, such as 3.25"));
        }
        // It becomes part of paths before sealing would check it.
        if recipe.name.is_empty() || recipe.name.contains(['/', '.', '\0']) {
            return Err(named(&"bad pack name"));
        }
        if !recipe.sources.iter().all(Source::is_plain) {
            return Err(named(
                &"a source needs an absolute folder as into, and https URLs",
            ));
        }
        recipe.path = path.to_owned();
        Ok(recipe)
    }

    /// Build the disk for each guest architecture.
    ///
    /// # Errors
    /// Refuses a package or disk other than the lock's, a recipe that changed
    /// without it, and names in the recipe that match nothing.
    pub fn disks(&self, lock: LockUse) -> io::Result<RecipeDisks> {
        self.disks_from(lock, &|url, size, out| {
            tm_runtime::fetch::download(url, size, out)
        })
    }

    /// Whether the disk may be published. One holding a tarball from elsewhere
    /// may not: only what signs it may, and each machine builds the disk itself.
    #[must_use]
    pub fn publishes_disk(&self) -> bool {
        self.sources.is_empty()
    }

    /// What to sign, for `arch` and its disk.
    #[must_use]
    pub fn seal<'a>(&'a self, arch: GuestArch, disk: &'a Path) -> PackSeal<'a> {
        PackSeal {
            name: &self.name,
            publisher: &self.publisher,
            arch,
            contents: PackContents::SoftwareDisk(disk),
            resources: PackResources {
                default_memory_mib: self.memory_mib,
                minimum_memory_mib: self.memory_mib,
            },
            mailbox: None,
            applications: &self.applications,
            version: &self.version,
        }
    }

    fn disks_from(&self, usage: LockUse, download: Download) -> io::Result<RecipeDisks> {
        let lock_path = self.path.with_extension("lock");
        let old = match fs::read_to_string(&lock_path) {
            _ if usage == LockUse::Update => None,
            Err(error) if error.kind() == io::ErrorKind::NotFound && usage == LockUse::Keep => None,
            Err(error) => return Err(invalid(format!("{}: {error}", lock_path.display()))),
            Ok(text) => Some(
                toml::from_str::<Lock>(&text)
                    .map_err(|error| invalid(format!("{}: {error}", lock_path.display())))?,
            ),
        };
        let request = self.request();
        if old.as_ref().is_some_and(|old| old.request != request) {
            return Err(invalid(format!(
                "the recipe asks for other packages than {} holds; build it with --update",
                lock_path.display()
            )));
        }
        let scratch =
            Scratch(std::env::temp_dir().join(format!("tinymachine-pack-{:032x}", random()?)));
        private_dir_builder().create(&scratch.0)?;
        let mut disks = Vec::new();
        let build = |arch: GuestArch, pinned: Option<&Locked>| -> io::Result<(PathBuf, Locked)> {
            let dir = scratch.0.join(arch.as_str());
            fs::create_dir(&dir)?;
            let (disk, made) = self
                .disk(arch, pinned, &dir, download)
                .map_err(|error| invalid(format!("{} for {arch}: {error}", self.name)))?;
            match pinned {
                Some(pinned) if pinned.disk != made.disk => Err(invalid(format!(
                    "the disk for {arch} has SHA-256 {}, and {} has {}; if the recipe was meant \
                     to change, build it with --update",
                    made.disk,
                    lock_path.display(),
                    pinned.disk
                ))),
                _ => Ok((disk, made)),
            }
        };
        let (disk, aarch64) = build(GuestArch::Aarch64, old.as_ref().map(|old| &old.aarch64))?;
        disks.push((GuestArch::Aarch64, disk));
        let (disk, x86_64) = build(GuestArch::X86_64, old.as_ref().map(|old| &old.x86_64))?;
        disks.push((GuestArch::X86_64, disk));
        if old.is_none() {
            let new = Lock {
                request,
                aarch64,
                x86_64,
            };
            fs::write(&lock_path, new.text())?;
        }
        Ok(RecipeDisks {
            disks,
            _scratch: scratch,
        })
    }

    /// The fields that decide which packages are taken.
    fn request(&self) -> String {
        let mut request = format!("alpine {}", self.alpine);
        if self.community {
            request.push_str(" +community");
        }
        for name in &self.packages {
            let _ = write!(request, " {name}");
        }
        for name in &self.exclude {
            let _ = write!(request, " !{name}");
        }
        for source in &self.sources {
            let Source {
                into,
                aarch64,
                x86_64,
            } = source;
            let _ = write!(request, " [{into} {aarch64} {x86_64}]");
        }
        request
    }

    /// Build one disk in `dir`, from the packages `pinned` or the newest.
    fn disk(
        &self,
        arch: GuestArch,
        pinned: Option<&Locked>,
        dir: &Path,
        download: Download,
    ) -> io::Result<(PathBuf, Locked)> {
        let release = format!("https://dl-cdn.alpinelinux.org/alpine/v{}", self.alpine);
        let mut made = Locked::default();
        let wanted: Vec<(String, Option<&String>)> = match pinned {
            Some(pinned) => pinned
                .packages
                .iter()
                .map(|(name, pin)| (name.clone(), Some(pin)))
                .collect(),
            None => {
                let mut packages = Vec::new();
                for repository in ["main", "community"] {
                    if repository == "community" && !self.community {
                        continue;
                    }
                    let url = format!("{release}/{repository}/{arch}/APKINDEX.tar.gz");
                    let dir = dir.join(repository);
                    fs::create_dir(&dir)?;
                    for mut package in index(&url, &dir, download)? {
                        package.community = repository == "community";
                        packages.push(package);
                    }
                }
                let index = packages;
                resolve(&index, &self.packages, &self.exclude)?
                    .into_iter()
                    .map(|name| (name, None))
                    .collect()
            }
        };
        let spool = dir.join("spool");
        fs::create_dir(&spool)?;
        let mut tree = Tree::new(&spool);
        for (name, pin) in wanted {
            let package = dir.join("package");
            let (repository, file) = match name.strip_prefix("community/") {
                Some(file) => ("community", file),
                None => ("main", name.as_str()),
            };
            let url = format!("{release}/{repository}/{arch}/{file}");
            let digest = self
                .fetch(&url, pin, &package, download)
                .map_err(|error| invalid(format!("{name}: {error}")))?;
            tree.apply_gzip(File::open(&package)?)
                .map_err(|error| invalid(format!("{name}: {error}")))?;
            made.packages.insert(name, digest);
        }
        let mut nodes = tree.into_nodes();
        // The package's own records, which apk does not install either.
        nodes.retain(|node| !path_of(node).starts_with("/."));
        self.remove_from(&mut nodes)?;
        self.relocate(&mut nodes, arch, dir)?;
        // After the edits above, so that none of them touches a source's files.
        self.add_sources(&mut nodes, arch, pinned, dir, download, &mut made)?;
        self.add_licenses(&mut nodes)?;

        let disk = dir.join("disk.ext4");
        let file = File::create_new(&disk)?;
        let options = BuildOptions {
            max_len: Some(MAX_SOFTWARE_DISK_BYTES),
            ..BuildOptions::default()
        };
        let len = emit_image(nodes, &options, |offset, bytes| {
            file.write_all_at(bytes, offset)
        })
        .map_err(io::Error::other)?;
        file.set_len(len)?;
        made.disk = sha256(&disk)?;
        Ok((disk, made))
    }

    /// Download one package to `to`, from Alpine or else the mirror, and return
    /// its digest, which must be `pin` if there is one.
    fn fetch(
        &self,
        url: &str,
        pin: Option<&String>,
        to: &Path,
        download: Download,
    ) -> io::Result<String> {
        let first = download(url, MAX_DOWNLOAD, &mut File::create(to)?);
        if let Err(error) = first {
            let (Some(mirror), Some(pin)) = (&self.mirror, pin) else {
                return Err(error);
            };
            let url = format!("{}/{pin}", mirror.trim_end_matches('/'));
            download(&url, MAX_DOWNLOAD, &mut File::create(to)?)
                .map_err(|second| invalid(format!("{error}; from the mirror: {second}")))?;
        }
        let digest = sha256(to)?;
        match pin {
            Some(pin) if *pin != digest => Err(invalid("it does not match the lock")),
            _ => Ok(digest),
        }
    }

    fn add_sources(
        &self,
        nodes: &mut Vec<Node>,
        arch: GuestArch,
        pinned: Option<&Locked>,
        dir: &Path,
        download: Download,
        made: &mut Locked,
    ) -> io::Result<()> {
        for (number, source) in self.sources.iter().enumerate() {
            let url = source.url(arch);
            let named = |error: &dyn std::fmt::Display| invalid(format!("{url}: {error}"));
            let archive = dir.join(format!("source-{number}"));
            download(url, MAX_DOWNLOAD, &mut File::create(&archive)?)
                .map_err(|error| named(&error))?;
            let digest = sha256(&archive)?;
            if pinned.is_some_and(|pinned| pinned.sources.get(url) != Some(&digest)) {
                return Err(named(&"it does not match the lock"));
            }
            made.sources.insert(url.to_owned(), digest);
            let spool = dir.join(format!("source-{number}-spool"));
            fs::create_dir(&spool)?;
            let mut tree = Tree::new(&spool);
            tree.apply_gzip(File::open(&archive)?)
                .map_err(|error| named(&error))?;
            let mut folder = String::new();
            for part in source.into.split('/').skip(1) {
                folder = format!("{folder}/{part}");
                add_dir(nodes, &folder);
            }
            let mut taken: BTreeMap<String, bool> = nodes
                .iter()
                .map(|node| (path_of(node).to_owned(), matches!(node, Node::Dir { .. })))
                .collect();
            if taken.get(&source.into) != Some(&true) {
                return Err(named(&format!("{} is not a folder", source.into)));
            }
            for mut node in tree.into_nodes() {
                if path_of(&node) == "/" {
                    continue;
                }
                place_in(&mut node, &source.into);
                let is_dir = matches!(node, Node::Dir { .. });
                match taken.insert(path_of(&node).to_owned(), is_dir) {
                    None => nodes.push(node),
                    Some(true) if is_dir => {}
                    Some(_) => {
                        return Err(named(&format!("it would replace {}", path_of(&node))));
                    }
                }
            }
        }
        Ok(())
    }

    fn remove_from(&self, nodes: &mut Vec<Node>) -> io::Result<()> {
        for pattern in &self.remove {
            let before = nodes.len();
            nodes.retain(|node| !is_in(pattern, path_of(node)));
            if nodes.len() == before {
                return Err(invalid(format!("nothing to remove matches {pattern}")));
            }
        }
        Ok(())
    }

    /// Make programs work from where the guest mounts the disk, when nothing is
    /// at the usual paths: each names the loader on this disk, and musl finds the
    /// libraries through the path file it looks for relative to that loader.
    fn relocate(&self, nodes: &mut Vec<Node>, arch: GuestArch, dir: &Path) -> io::Result<()> {
        let root = format!("/software/{}", self.name);
        let loader = format!("/lib/ld-musl-{arch}.so.1");
        for (number, node) in nodes.iter_mut().enumerate() {
            let Node::FileFromHost {
                path, source, len, ..
            } = node
            else {
                continue;
            };
            if *len < 4 || !starts_as_elf(source)? {
                continue;
            }
            let mut program = fs::read(&*source)?;
            if elf::interpreter(&program) != Some(loader.as_bytes()) {
                continue;
            }
            elf::set_interpreter(&mut program, &format!("{root}{loader}"))
                .map_err(|why| invalid(format!("cannot move {path}: {why}")))?;
            *source = dir.join(format!("program-{number}"));
            *len = program.len() as u64;
            fs::write(source, program)?;
        }
        if nodes.iter().any(|node| path_of(node) == loader) {
            let paths = dir.join("paths");
            fs::write(&paths, format!("{root}/lib:{root}/usr/lib"))?;
            add_dir(nodes, "/etc");
            add_file(nodes, format!("/etc/ld-musl-{arch}.path"), paths)?;
        }
        Ok(())
    }

    fn add_licenses(&self, nodes: &mut Vec<Node>) -> io::Result<()> {
        if self.licenses.is_empty() {
            return Ok(());
        }
        add_dir(nodes, "/licenses");
        // A recipe may be someone else's, so it must not put our files in a pack.
        let folder = fs::canonicalize(Path::new(".").join(self.path.with_file_name("")))?;
        for license in &self.licenses {
            let source = fs::canonicalize(folder.join(license))
                .map_err(|error| invalid(format!("{}: {error}", license.display())))?;
            if !source.starts_with(&folder) {
                return Err(invalid(format!(
                    "{} is outside the recipe's folder",
                    license.display()
                )));
            }
            let name = license
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| invalid(format!("{} names no file", license.display())))?;
            add_file(nodes, format!("/licenses/{name}"), source)?;
        }
        Ok(())
    }
}

impl Lock {
    fn text(&self) -> String {
        let mut text = format!(
            "# Made by `tinymachine package build`, and renewed by its --update. Do not edit.\n\
             request = \"{}\"\n",
            self.request
        );
        for (arch, locked) in [("aarch64", &self.aarch64), ("x86_64", &self.x86_64)] {
            let _ = write!(
                text,
                "\n[{arch}]\ndisk = \"{}\"\n\n[{arch}.packages]\n",
                locked.disk
            );
            for (name, digest) in &locked.packages {
                let _ = writeln!(text, "\"{name}\" = \"{digest}\"");
            }
            if !locked.sources.is_empty() {
                let _ = write!(text, "\n[{arch}.sources]\n");
                for (url, digest) in &locked.sources {
                    let _ = writeln!(text, "\"{url}\" = \"{digest}\"");
                }
            }
        }
        text
    }
}

/// An entry of Alpine's package index.
#[derive(Debug, Default)]
struct Package {
    name: String,
    version: String,
    needs: Vec<String>,
    provides: Vec<String>,
    community: bool,
}

/// Download and read a repository's index.
///
/// shortcut: it is trusted as HTTPS serves it, and Alpine's signature on it is
/// not checked. It decides only what a new lock pins, which a person reviews.
fn index(url: &str, dir: &Path, download: Download) -> io::Result<Vec<Package>> {
    let named = |error: &dyn std::fmt::Display| invalid(format!("{url}: {error}"));
    let archive = dir.join("index");
    download(url, MAX_DOWNLOAD, &mut File::create(&archive)?).map_err(|error| named(&error))?;
    let spool = dir.join("index-spool");
    fs::create_dir(&spool)?;
    let mut tree = Tree::new(&spool);
    tree.apply_gzip(File::open(&archive)?)
        .map_err(|error| named(&error))?;
    let nodes = tree.into_nodes();
    let source = nodes.iter().find_map(|node| match node {
        Node::FileFromHost { path, source, .. } if path == "/APKINDEX" => Some(source),
        _ => None,
    });
    let text = fs::read_to_string(source.ok_or_else(|| named(&"it holds no index"))?)?;
    Ok(parse_index(&text))
}

fn parse_index(text: &str) -> Vec<Package> {
    let words = |value: &str| value.split_whitespace().map(str::to_owned).collect();
    text.split("\n\n")
        .map(|entry| {
            let mut package = Package::default();
            for (key, value) in entry.lines().filter_map(|line| line.split_once(':')) {
                match key {
                    "P" => package.name = value.to_owned(),
                    "V" => package.version = value.to_owned(),
                    "D" => package.needs = words(value),
                    "p" => package.provides = words(value),
                    _ => {}
                }
            }
            package
        })
        .filter(|package| !package.name.is_empty())
        .collect()
}

/// A dependency or provision without its version.
///
/// shortcut: versions are not compared, as one release's packages are built to
/// go together. Compare them if packages ever come from more than one.
fn bare(name: &str) -> &str {
    name.split(['<', '>', '=', '~']).next().unwrap_or(name)
}

/// The file names of the packages `wanted` and all they need, less `exclude`.
fn resolve(
    index: &[Package],
    wanted: &[String],
    exclude: &[String],
) -> io::Result<BTreeSet<String>> {
    let mut chosen: BTreeMap<&str, &Package> = BTreeMap::new();
    let mut unused: BTreeSet<&str> = exclude.iter().map(String::as_str).collect();
    let mut open: Vec<&str> = wanted.iter().map(String::as_str).collect();
    while let Some(need) = open.pop() {
        // A conflict, not a need.
        if need.starts_with('!') {
            continue;
        }
        let need = bare(need);
        let named = index.iter().find(|package| package.name == need);
        let offers: Vec<&Package> = match named {
            Some(package) => vec![package],
            None => index
                .iter()
                .filter(|package| package.provides.iter().any(|name| bare(name) == need))
                .collect(),
        };
        if offers.is_empty() {
            return Err(invalid(format!("no package provides {need}")));
        }
        let (left_out, mut offers): (Vec<&Package>, Vec<&Package>) = offers
            .into_iter()
            .partition(|package| exclude.contains(&package.name));
        for package in left_out {
            unused.remove(package.name.as_str());
        }
        // Of several, the recipe decides by naming one.
        if offers.len() > 1 && offers.iter().any(|package| wanted.contains(&package.name)) {
            offers.retain(|package| wanted.contains(&package.name));
        }
        match offers[..] {
            [] => {}
            [package] => {
                if chosen.insert(&package.name, package).is_none() {
                    open.extend(package.needs.iter().map(String::as_str));
                }
            }
            _ => {
                let names: Vec<&str> = offers.iter().map(|offer| offer.name.as_str()).collect();
                return Err(invalid(format!(
                    "{need} is provided by {}; name one of them in packages",
                    names.join(", ")
                )));
            }
        }
    }
    if let Some(name) = unused.first() {
        return Err(invalid(format!(
            "nothing needs the excluded package {name}"
        )));
    }
    Ok(chosen
        .values()
        .map(|package| {
            let from = if package.community { "community/" } else { "" };
            format!("{from}{}-{}.apk", package.name, package.version)
        })
        .collect())
}

/// Move an unpacked node below `folder`, and make it root's.
fn place_in(node: &mut Node, folder: &str) {
    let below = |path: &mut String| *path = format!("{folder}{path}");
    match node {
        Node::Dir { path, owner, .. }
        | Node::FileFromHost { path, owner, .. }
        | Node::Symlink { path, owner, .. } => {
            below(path);
            *owner = Owner::ROOT;
        }
        Node::HardLink { path, target } => {
            below(path);
            below(target);
        }
    }
}

/// Write what of the pack at `pack` comes before its disk: the part that names
/// and signs the disk, and holds none of it.
///
/// # Errors
/// Refuses a pack that does not end with `disk`, writing nothing.
pub fn write_prefix(pack: &Path, disk: &Path, out: &mut dyn Write) -> io::Result<()> {
    let mut whole = File::open(pack)?;
    let mut disk = File::open(disk)?;
    let not_its_end = || invalid("the pack does not end with its disk");
    let prefix = whole
        .metadata()?
        .len()
        .checked_sub(disk.metadata()?.len())
        .ok_or_else(not_its_end)?;
    whole.seek(SeekFrom::Start(prefix))?;
    let (mut ours, mut theirs) = (vec![0; 1 << 16], vec![0; 1 << 16]);
    loop {
        let read = disk.read(&mut ours)?;
        if read == 0 {
            break;
        }
        whole.read_exact(&mut theirs[..read])?;
        if ours[..read] != theirs[..read] {
            return Err(not_its_end());
        }
    }
    whole.seek(SeekFrom::Start(0))?;
    io::copy(&mut whole.take(prefix), out)?;
    Ok(())
}

fn path_of(node: &Node) -> &str {
    match node {
        Node::Dir { path, .. }
        | Node::FileFromHost { path, .. }
        | Node::Symlink { path, .. }
        | Node::HardLink { path, .. } => path,
    }
}

fn add_dir(nodes: &mut Vec<Node>, path: &str) {
    if !nodes.iter().any(|node| path_of(node) == path) {
        nodes.push(Node::Dir {
            path: path.to_owned(),
            mode: 0o755,
            owner: Owner::ROOT,
        });
    }
}

fn add_file(nodes: &mut Vec<Node>, path: String, source: PathBuf) -> io::Result<()> {
    let len = fs::metadata(&source)
        .map_err(|error| invalid(format!("{}: {error}", source.display())))?
        .len();
    nodes.push(Node::FileFromHost {
        path,
        mode: 0o644,
        source,
        len,
        owner: Owner::ROOT,
    });
    Ok(())
}

/// Whether `path` is what `pattern` names, or is inside it.
fn is_in(pattern: &str, path: &str) -> bool {
    let mut path = path.trim_start_matches('/').split('/');
    pattern
        .trim_matches('/')
        .split('/')
        .all(|pattern| path.next().is_some_and(|name| matches(pattern, name)))
}

/// Whether `name` is `pattern`, in which each `*` stands for any characters.
fn matches(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == name,
        Some((start, rest)) => name.strip_prefix(start).is_some_and(|name| {
            name.char_indices()
                .map(|(at, _)| at)
                .chain([name.len()])
                .any(|at| matches(rest, &name[at..]))
        }),
    }
}

fn starts_as_elf(path: &Path) -> io::Result<bool> {
    let mut magic = [0; 4];
    File::open(path)?.read_exact(&mut magic)?;
    Ok(&magic == b"\x7fELF")
}

fn random() -> io::Result<u128> {
    let mut bytes = [0; 16];
    aws_lc_rs::rand::fill(&mut bytes).map_err(|_| invalid("no random numbers"))?;
    Ok(u128::from_le_bytes(bytes))
}

fn sha256(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hash = Context::new(&SHA256);
    let mut buffer = vec![0; 1 << 16];
    loop {
        match file.read(&mut buffer)? {
            0 => break,
            read => hash.update(&buffer[..read]),
        }
    }
    let mut text = String::new();
    for byte in hash.finish().as_ref() {
        let _ = write!(text, "{byte:02x}");
    }
    Ok(text)
}

#[cfg(test)]
mod tests;
