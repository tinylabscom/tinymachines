//! Merges image layers, in memory, into the nodes the ext4 writer takes.
//!
//! Layers are hostile. Paths exist only as map keys: the host sees numbered
//! files in the spool directory and nothing else.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use tar::EntryType;

use crate::Error;
use crate::ext4::{BLOCK_SIZE, Node, Owner};

const MAX_ENTRIES: u64 = 2_000_000;
const MAX_BYTES: u64 = 1 << 30;
/// Longest long-name or PAX record. Each is held in memory whole.
const MAX_RECORD: u64 = 1 << 20;
/// `PATH_MAX`, less its NUL.
const MAX_PATH: usize = 4095;
const MAX_NAME: usize = 255;
/// The writer keeps a target in one block.
const MAX_TARGET: usize = 4095;
/// ext4 keeps a target shorter than this in the inode.
const INLINE_TARGET: usize = 60;
const BLOCK: u64 = BLOCK_SIZE as u64;
/// Linux's own limit on links followed for one path.
const MAX_LINKS_FOLLOWED: u32 = 40;
/// Most bytes [`Tree::read`] loads.
const MAX_READ: u64 = 1 << 20;

#[derive(Clone)]
enum Entry {
    Dir {
        mode: u16,
        owner: Owner,
    },
    /// Contents are in the spool file of this number. Entries with the same
    /// number are names of one file, and are equal.
    File {
        mode: u16,
        owner: Owner,
        spooled: u64,
        len: u64,
    },
    Symlink {
        target: String,
        owner: Owner,
    },
}

impl Entry {
    /// What [`Tree::charge`] counts for it, besides its path.
    fn cost(&self) -> u64 {
        match self {
            // shortcut: one block, though a long listing takes more; the names in
            // it are charged with their paths. Count them if disks outgrow the limit.
            Entry::Dir { .. } => BLOCK,
            // Its blocks were charged before its body was read, and another name
            // for it takes none.
            Entry::File { .. } => 0,
            Entry::Symlink { target, .. } if target.len() < INLINE_TARGET => target.len() as u64,
            Entry::Symlink { .. } => BLOCK,
        }
    }
}

type Entries = BTreeMap<String, Entry>;

/// The merged file tree of the layers applied so far.
///
/// Keys are `/`-rooted with no `.`, `..` or link in them; the root itself is
/// not stored. Each path is in one of the two maps, and every parent of a path
/// is there as a directory. Parents of a path in `upper` are in `upper`.
pub struct Tree {
    spool: PathBuf,
    /// What earlier layers left. Whiteouts remove from here only, so they spare
    /// their own layer's entries and never step over them.
    lower: Entries,
    /// What the current layer wrote.
    upper: Entries,
    spooled: u64,
    entries: u64,
    bytes: u64,
    max_entries: u64,
    max_bytes: u64,
}

/// What the members before an entry say about it.
#[derive(Default)]
struct Records {
    /// GNU long name and long link, which win over the PAX ones.
    long_path: Option<Vec<u8>>,
    long_link: Option<Vec<u8>>,
    pax: Option<Pax>,
}

/// The PAX records that change how an entry is read. The tar crate's own parser
/// splits at newlines, which an attribute's value may hold, so it is not used.
#[derive(Default)]
struct Pax {
    path: Option<Vec<u8>>,
    link: Option<Vec<u8>>,
    uid: Option<u64>,
    gid: Option<u64>,
    size: Option<u64>,
}

impl Records {
    fn any(&self) -> bool {
        self.long_path.is_some() || self.long_link.is_some() || self.pax.is_some()
    }

    /// Takes the records in `member`, if it is one that describes the next.
    fn take(&mut self, member: &mut tar::Entry<'_, impl Read>) -> Result<bool, Error> {
        let kind = member.header().entry_type();
        let known = match kind {
            EntryType::GNULongName => self.long_path.is_some(),
            EntryType::GNULongLink => self.long_link.is_some(),
            EntryType::XHeader => self.pax.is_some(),
            _ => return Ok(false),
        };
        if known {
            return Err(bad_layer("two records of one kind for one entry"));
        }
        let size = member.size();
        if size > MAX_RECORD {
            return Err(bad_layer("an oversized record"));
        }
        let mut data = Vec::new();
        member.read_to_end(&mut data).map_err(Error::BadLayer)?;
        if data.len() as u64 != size {
            return Err(Error::BadLayer(io::ErrorKind::UnexpectedEof.into()));
        }
        if kind == EntryType::XHeader {
            self.pax = Some(Pax::parse(&data)?);
            return Ok(true);
        }
        if data.last() == Some(&0) {
            data.pop();
        }
        if kind == EntryType::GNULongName {
            self.long_path = Some(data);
        } else {
            self.long_link = Some(data);
        }
        Ok(true)
    }
}

impl Pax {
    /// Parses `LENGTH KEY=VALUE\n` records, where the length is the whole record's.
    fn parse(mut data: &[u8]) -> Result<Self, Error> {
        let mut pax = Pax::default();
        while !data.is_empty() {
            let malformed = || bad_layer("a malformed PAX record");
            let space = data.iter().position(|&b| b == b' ').ok_or_else(malformed)?;
            let len = number(&data[..space])?;
            let (record, rest) = usize::try_from(len)
                .ok()
                .and_then(|len| data.split_at_checked(len))
                .ok_or_else(malformed)?;
            let body = record
                .get(space + 1..)
                .and_then(|body| body.strip_suffix(b"\n"))
                .ok_or_else(malformed)?;
            let equals = body.iter().position(|&b| b == b'=').ok_or_else(malformed)?;
            let (key, value) = (&body[..equals], &body[equals + 1..]);
            let twice = match key {
                b"path" => pax.path.replace(value.to_vec()).is_some(),
                b"linkpath" => pax.link.replace(value.to_vec()).is_some(),
                b"uid" => pax.uid.replace(number(value)?).is_some(),
                b"gid" => pax.gid.replace(number(value)?).is_some(),
                b"size" => pax.size.replace(number(value)?).is_some(),
                _ if key.starts_with(b"GNU.sparse.") => return Err(bad_layer("a sparse file")),
                _ => false,
            };
            if twice {
                return Err(bad_layer("a PAX record given twice"));
            }
            data = rest;
        }
        Ok(pax)
    }
}

impl Tree {
    /// An empty tree that keeps file contents in `spool`, an existing directory
    /// only this process writes to. It must outlive the nodes.
    #[must_use]
    pub fn new(spool: &Path) -> Self {
        Self {
            spool: spool.to_path_buf(),
            lower: Entries::new(),
            upper: Entries::new(),
            spooled: 0,
            entries: 0,
            bytes: 0,
            max_entries: MAX_ENTRIES,
            max_bytes: MAX_BYTES,
        }
    }

    /// Applies the next layer, an uncompressed tar, over the earlier ones.
    /// Reading stops at the end-of-archive marker. After an error the tree is
    /// half changed and must be dropped.
    pub fn apply(&mut self, layer: impl Read) -> Result<(), Error> {
        let mut archive = tar::Archive::new(layer);
        let mut records = Records::default();
        for member in archive.entries().map_err(Error::BadLayer)?.raw(true) {
            let mut member = member.map_err(Error::BadLayer)?;
            // Before anything of the body is read, kept or skipped.
            let size = match member.header().entry_type() {
                EntryType::Regular => whole_blocks(member.size()),
                _ => member.size(),
            };
            self.charge(0, size)?;
            if !records.take(&mut member)? {
                self.charge(1, 0)?;
                self.add(&mut member, std::mem::take(&mut records))?;
            }
        }
        if records.any() {
            return Err(bad_layer("a record that describes no entry"));
        }
        // Not `append`, which rebuilds the whole map for the smallest layer.
        self.lower.extend(std::mem::take(&mut self.upper));
        Ok(())
    }

    /// [`Self::apply`] for a gzip layer, in one part or several.
    pub fn apply_gzip(&mut self, layer: impl Read) -> Result<(), Error> {
        crate::pull::apply(self, layer, true, &mut { crate::pull::MAX_UNPACKED })
    }

    fn add(
        &mut self,
        member: &mut tar::Entry<'_, impl Read>,
        records: Records,
    ) -> Result<(), Error> {
        let kind = member.header().entry_type();
        if kind.is_pax_global_extensions() {
            // Readers disagree on which entry records before this one describe.
            return match records.any() {
                true => Err(bad_layer("a global header inside an entry's records")),
                false => Ok(()),
            };
        }
        let pax = records.pax.unwrap_or_default();
        let raw = records
            .long_path
            .or(pax.path)
            .unwrap_or_else(|| member.path_bytes().into_owned());
        let path = match kind {
            EntryType::Directory if raw == b"/" => String::new(),
            _ => normalize(&raw)?,
        };
        self.charge(0, path.len() as u64)?;
        let refuse = |why| Err(bad_entry(&path, why));
        // Before any return: raw mode takes its extension headers for entries.
        if kind == EntryType::GNUSparse {
            return refuse("a sparse file");
        }
        let len = member.size();
        if kind != EntryType::Regular && len != 0 {
            return refuse("a body on an entry that is not a file");
        }
        // Writers put a size here only when the header cannot hold it, which is
        // past every limit.
        if pax.size.is_some_and(|size| size != len) {
            return refuse("a PAX size that is not the header's");
        }
        let (mode, owner) = metadata(member.header(), pax.uid, pax.gid, &path)?;

        let Some((parent, name)) = path.rsplit_once('/') else {
            // The writer makes the root itself, as root's with mode 0755.
            return match kind {
                EntryType::Directory => Ok(()),
                _ => Err(Error::BadPath("/".into())),
            };
        };
        // AUFS's own bookkeeping, which some old layers still hold.
        // shortcut: the link sources in `.wh..wh.plnk` are not kept, so a very old
        // image that links to them is refused. Keep them if such an image matters.
        if path
            .split('/')
            .any(|name| name.starts_with(".wh..wh.") && name != ".wh..wh..opq")
        {
            return Ok(());
        }
        if kind != EntryType::Directory
            && let Some(hidden) = name.strip_prefix(".wh.")
        {
            let (parent, work) = self.resolve(parent)?;
            self.charge(0, work)?;
            match hidden {
                ".wh..opq" => remove_below(&mut self.lower, &parent),
                "" | "." | ".." => return refuse("a whiteout that names nothing"),
                _ => {
                    let hidden = format!("{parent}/{hidden}");
                    remove_below(&mut self.lower, &hidden);
                    self.lower.remove(&hidden);
                }
            }
            return Ok(());
        }

        let link_name = || {
            records
                .long_link
                .or(pax.link)
                .or_else(|| member.link_name_bytes().map(|name| name.into_owned()))
                .unwrap_or_default()
        };
        let entry = match kind {
            EntryType::Directory => Entry::Dir { mode, owner },
            EntryType::Regular if raw.ends_with(b"/") => {
                return refuse("a file whose name ends in a slash");
            }
            EntryType::Regular => {
                let spooled = self.spooled;
                self.spooled += 1;
                let mut file = File::create_new(self.spool.join(spooled.to_string()))?;
                if io::copy(member, &mut file)? != len {
                    return Err(Error::BadLayer(io::ErrorKind::UnexpectedEof.into()));
                }
                Entry::File {
                    mode,
                    owner,
                    spooled,
                    len,
                }
            }
            EntryType::Symlink => {
                let target = link_name();
                let len = target.len();
                if len == 0 || len > MAX_TARGET || target.contains(&0) {
                    return Err(Error::BadSymlinkTarget { len });
                }
                match String::from_utf8(target) {
                    Ok(target) => Entry::Symlink { target, owner },
                    Err(_) => return refuse("a link target that is not UTF-8"),
                }
            }
            EntryType::Link => {
                let target = normalize(&link_name())?;
                self.charge(0, target.len() as u64)?;
                let (parent, name) = target.rsplit_once('/').unwrap_or_default();
                let (parent, work) = self.resolve(parent)?;
                self.charge(0, work)?;
                match self.get(&format!("{parent}/{name}")) {
                    // The same file by its spool number; a symlink is copied.
                    Some(entry @ (Entry::File { .. } | Entry::Symlink { .. })) => entry.clone(),
                    _ => return refuse("a hard link to no earlier file or symbolic link"),
                }
            }
            EntryType::Char | EntryType::Block => {
                // Not stored, but it does replace what was there.
                let (parent, work) = self.resolve(parent)?;
                self.charge(0, work)?;
                self.remove(&format!("{parent}/{name}"));
                return Ok(());
            }
            _ => return refuse("not a file, directory, link or device"),
        };
        self.charge(0, entry.cost())?;
        let (parent, work) = self.resolve(parent)?;
        self.charge(0, work)?;
        self.insert(format!("{parent}/{name}"), entry)
    }

    /// Reads the file at `path`, following links inside the tree only. `None`
    /// when nothing, or no regular file, is there; over 1 MiB is refused. For
    /// use between layers.
    pub fn read(&self, path: &str) -> Result<Option<Vec<u8>>, Error> {
        let (path, _) = self.resolve(path)?;
        match self.get(&path) {
            Some(&Entry::File { len, .. }) if len > MAX_READ => Err(Error::FileTooLarge { len }),
            Some(Entry::File { spooled, .. }) => {
                Ok(Some(std::fs::read(self.spool.join(spooled.to_string()))?))
            }
            _ => Ok(None),
        }
    }

    /// Makes the directory `path` as Docker does, unless it is there: root's, mode
    /// 0755, parents too, and links followed inside the tree. Returns where it
    /// is. For use between layers.
    pub(crate) fn make_dir(&mut self, path: &str) -> Result<String, Error> {
        let (path, work) = self.resolve(path)?;
        self.charge(0, work)?;
        if path.is_empty() {
            return Ok("/".to_owned());
        }
        match self.get(&path) {
            Some(Entry::Dir { .. }) => return Ok(path),
            Some(_) => return Err(Error::NotADirectory(format!("{path}/"))),
            None => {}
        }
        let dir = Entry::Dir {
            mode: 0o755,
            owner: Owner::ROOT,
        };
        self.charge(1, path.len() as u64 + dir.cost())?;
        self.insert(path.clone(), dir)?;
        self.lower.extend(std::mem::take(&mut self.upper));
        Ok(path)
    }

    /// The tree as nodes for [`crate::ext4::emit_image`], without the root.
    #[must_use]
    pub fn into_nodes(self) -> Vec<Node> {
        // The shortest name of each file, and whether it has others. With the
        // shortest as target, targets are no longer than the links' own paths.
        let mut names: BTreeMap<u64, (&str, bool)> = BTreeMap::new();
        for (path, entry) in &self.lower {
            if let Entry::File { spooled, .. } = entry {
                names
                    .entry(*spooled)
                    .and_modify(|(shortest, linked)| {
                        *linked = true;
                        if path.len() < shortest.len() {
                            *shortest = path;
                        }
                    })
                    .or_insert((path, false));
            }
        }
        let linked: BTreeMap<u64, String> = names
            .into_iter()
            .filter(|(_, (_, linked))| *linked)
            .map(|(spooled, (shortest, _))| (spooled, shortest.to_owned()))
            .collect();
        let spool = self.spool;
        self.lower
            .into_iter()
            .map(|(path, entry)| match entry {
                Entry::Dir { mode, owner } => Node::Dir { path, mode, owner },
                Entry::File {
                    mode,
                    owner,
                    spooled,
                    len,
                } => match linked.get(&spooled) {
                    Some(target) if *target != path => Node::HardLink {
                        path,
                        target: target.clone(),
                    },
                    _ => Node::FileFromHost {
                        path,
                        mode,
                        source: spool.join(spooled.to_string()),
                        len,
                        owner,
                    },
                },
                Entry::Symlink { target, owner } => Node::Symlink {
                    path,
                    target,
                    owner,
                },
            })
            .collect()
    }

    /// Counts towards the limits. Nothing is ever given back, so they bound the
    /// work done and the scratch space, not only the final tree.
    fn charge(&mut self, entries: u64, bytes: u64) -> Result<(), Error> {
        self.entries += entries;
        self.bytes = self.bytes.saturating_add(bytes);
        if self.entries > self.max_entries {
            return Err(Error::TooManyEntries {
                limit: self.max_entries,
            });
        }
        if self.bytes > self.max_bytes {
            return Err(Error::TooManyBytes {
                limit: self.max_bytes,
            });
        }
        Ok(())
    }

    fn get(&self, path: &str) -> Option<&Entry> {
        self.upper.get(path).or_else(|| self.lower.get(path))
    }

    /// `path` with every link in it followed, and the bytes read and looked up
    /// to do so, for [`Tree::charge`]: links make a short path costly. `..`
    /// stops at the root. Names that do not exist are kept.
    fn resolve<'a>(&'a self, path: &'a str) -> Result<(String, u64), Error> {
        // A stored directory has no link above it.
        if path.is_empty() || matches!(self.get(path), Some(Entry::Dir { .. })) {
            return Ok((path.to_owned(), path.len() as u64));
        }
        let mut at = String::new();
        let mut work = path.len() as u64;
        let mut links = 0;
        let mut todo = Vec::new();
        push_names(&mut todo, path);
        while let Some(name) = todo.pop() {
            let parent = at.len();
            if name == ".." {
                at.truncate(at.rfind('/').unwrap_or(0));
                // Costs time but no bytes, so count it as a short name.
                work += 8;
                continue;
            }
            at.push('/');
            at.push_str(name);
            work += at.len() as u64;
            if at.len() > MAX_PATH {
                return Err(Error::PathTooLong { len: at.len() });
            }
            match self.get(&at) {
                Some(Entry::Symlink { target, .. }) => {
                    links += 1;
                    if links > MAX_LINKS_FOLLOWED {
                        return Err(bad_entry(path, "too many symbolic links"));
                    }
                    at.truncate(if target.starts_with('/') { 0 } else { parent });
                    work += target.len() as u64;
                    push_names(&mut todo, target);
                }
                Some(Entry::File { .. }) if !todo.is_empty() => {
                    return Err(Error::NotADirectory(format!("{at}/")));
                }
                _ => {}
            }
        }
        Ok((at, work))
    }

    /// Puts `entry` at a resolved path, making or bringing up its parents.
    fn insert(&mut self, path: String, entry: Entry) -> Result<(), Error> {
        if path.len() > MAX_PATH {
            return Err(Error::PathTooLong { len: path.len() });
        }
        let mut parents = Vec::new();
        let mut child = path.as_str();
        while let Some((parent, _)) = child.rsplit_once('/')
            && !parent.is_empty()
        {
            match self.get(parent) {
                Some(Entry::Dir { .. }) | None => {}
                Some(_) => return Err(Error::NotADirectory(path)),
            }
            if self.upper.contains_key(parent) {
                break;
            }
            parents.push(parent);
            child = parent;
        }
        for parent in parents {
            let dir = match self.lower.remove(parent) {
                Some(dir) => dir,
                None => {
                    let dir = Entry::Dir {
                        mode: 0o755,
                        owner: Owner::ROOT,
                    };
                    self.charge(1, parent.len() as u64 + dir.cost())?;
                    dir
                }
            };
            self.upper.insert(parent.to_owned(), dir);
        }

        let merges = matches!(entry, Entry::Dir { .. })
            && matches!(self.get(&path), Some(Entry::Dir { .. }));
        if !merges {
            self.remove(&path);
        }
        self.lower.remove(&path);
        self.upper.insert(path, entry);
        Ok(())
    }

    /// Removes what is at a resolved path, whichever layer it is from.
    fn remove(&mut self, path: &str) {
        for entries in [&mut self.lower, &mut self.upper] {
            remove_below(entries, path);
            entries.remove(path);
        }
    }
}

/// Removes everything under the directory `path`, touching nothing else.
fn remove_below(entries: &mut Entries, path: &str) {
    // `0` is the character after `/`.
    entries
        .extract_if(format!("{path}/")..format!("{path}0"), |_, _| true)
        .for_each(drop);
}

/// Pushes the names in `path` so that the first is popped first.
fn push_names<'a>(todo: &mut Vec<&'a str>, path: &'a str) {
    todo.extend(path.rsplit('/').filter(|name| !matches!(*name, "" | ".")));
}

fn whole_blocks(len: u64) -> u64 {
    len.div_ceil(BLOCK).saturating_mul(BLOCK)
}

/// A PAX number: decimal digits and nothing else.
fn number(text: &[u8]) -> Result<u64, Error> {
    std::str::from_utf8(text)
        .ok()
        .filter(|text| text.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|text| text.parse().ok())
        .ok_or_else(|| bad_layer("a PAX number that is not one"))
}

fn bad_layer(why: &'static str) -> Error {
    Error::BadLayer(io::Error::other(why))
}

fn bad_entry(path: &str, why: &'static str) -> Error {
    Error::BadEntry {
        path: path.to_owned(),
        why,
    }
}

/// A layer's own path as a key: `/a/b`, or empty for the root.
fn normalize(raw: &[u8]) -> Result<String, Error> {
    if raw.len() > MAX_PATH {
        return Err(Error::PathTooLong { len: raw.len() });
    }
    let Ok(text) = std::str::from_utf8(raw) else {
        let path = String::from_utf8_lossy(raw);
        return Err(bad_entry(&path, "a name that is not UTF-8"));
    };
    if text.is_empty() || text.starts_with('/') || text.contains('\0') {
        return Err(Error::BadPath(text.into()));
    }
    let mut path = String::with_capacity(text.len() + 1);
    for name in text.split('/') {
        match name {
            "" | "." => continue,
            ".." => return Err(Error::BadPath(text.into())),
            _ if name.len() > MAX_NAME => return Err(Error::NameTooLong { len: name.len() }),
            _ => {}
        }
        path.push('/');
        path.push_str(name);
    }
    Ok(path)
}

/// The mode and owner an entry declares; PAX ids win over the header's.
fn metadata(
    header: &tar::Header,
    uid: Option<u64>,
    gid: Option<u64>,
    path: &str,
) -> Result<(u16, Owner), Error> {
    let old = header.as_old();
    // A field left blank is zero.
    let field = |raw: &[u8], parsed: io::Result<u64>| {
        if raw.iter().all(|byte| matches!(byte, 0 | b' ')) {
            Ok(0)
        } else {
            parsed.map_err(Error::BadLayer)
        }
    };
    let id = |pax: Option<u64>, raw: &[u8], parsed| {
        let id = pax.map_or_else(|| field(raw, parsed), Ok)?;
        u32::try_from(id).map_err(|_| bad_entry(path, "an owner past 32 bits"))
    };
    let mode = field(&old.mode, header.mode().map(u64::from))? & 0o7777;
    let owner = Owner::new(
        id(uid, &old.uid, header.uid())?,
        id(gid, &old.gid, header.gid())?,
    );
    Ok((mode as u16, owner))
}

#[cfg(test)]
pub(crate) mod tests {
    use tar::EntryType as Kind;

    use super::Tree;
    use crate::Error;
    use crate::ext4::tests::Spool;
    use crate::ext4::{BuildOptions, Node, Owner, emit_image};

    /// A layer under construction. Names go into the header unchecked.
    pub(crate) struct Layer(tar::Builder<Vec<u8>>);

    impl Layer {
        pub(crate) fn new() -> Self {
            Self(tar::Builder::new(Vec::new()))
        }

        fn add(
            mut self,
            kind: Kind,
            path: impl AsRef<[u8]>,
            link: &str,
            body: &[u8],
            change: impl FnOnce(&mut tar::Header),
        ) -> Self {
            let mut header = tar::Header::new_gnu();
            let path = path.as_ref();
            header.as_old_mut().name[..path.len()].copy_from_slice(path);
            header.as_old_mut().linkname[..link.len()].copy_from_slice(link.as_bytes());
            header.set_entry_type(kind);
            header.set_mode(0o644);
            header.set_uid(0);
            header.set_gid(0);
            header.set_size(body.len() as u64);
            change(&mut header);
            header.set_cksum();
            self.0.append(&header, body).expect("tar entry");
            self
        }

        pub(crate) fn file(self, path: &str, body: &str) -> Self {
            self.add(Kind::Regular, path, "", body.as_bytes(), |_| {})
        }

        fn dir(self, path: &str) -> Self {
            self.add(Kind::Directory, path, "", b"", |h| h.set_mode(0o755))
        }

        pub(crate) fn symlink(self, path: &str, target: &str) -> Self {
            self.add(Kind::Symlink, path, target, b"", |_| {})
        }

        fn hardlink(self, path: &str, target: &str) -> Self {
            self.add(Kind::Link, path, target, b"", |_| {})
        }

        /// PAX records for the entry added next.
        pub(crate) fn pax(mut self, records: &[(&str, &[u8])]) -> Self {
            self.0
                .append_pax_extensions(records.iter().copied())
                .expect("pax records");
            self
        }

        pub(crate) fn bytes(self) -> Vec<u8> {
            self.0.into_inner().expect("tar")
        }
    }

    /// Applies `layers` in order; the spool goes when the test ends.
    fn tree(name: &str, layers: Vec<Layer>) -> (Spool, Result<Tree, Error>) {
        let spool = Spool::new(&format!("flatten-{name}"));
        let mut tree = Tree::new(&spool.0);
        for layer in layers {
            if let Err(error) = tree.apply(layer.bytes().as_slice()) {
                return (spool, Err(error));
            }
        }
        (spool, Ok(tree))
    }

    /// One line per node: `d /path`, `f /path contents`, `l /path target` or,
    /// for another name of a file, `h /path target`.
    /// Also checks that the ext4 writer takes the tree.
    fn listing(name: &str, layers: Vec<Layer>) -> Vec<String> {
        let (_spool, tree) = tree(name, layers);
        let nodes = tree.expect("layers apply").into_nodes();
        emit_image(nodes.clone(), &BuildOptions::default(), |_, _| Ok(())).expect("ext4 image");
        nodes
            .iter()
            .map(|node| match node {
                Node::Dir { path, .. } => format!("d {path}"),
                Node::FileFromHost { path, source, .. } => format!(
                    "f {path} {}",
                    std::fs::read_to_string(source).expect("spooled file")
                ),
                Node::Symlink { path, target, .. } => format!("l {path} {target}"),
                Node::HardLink { path, target } => format!("h {path} {target}"),
            })
            .collect()
    }

    fn refused(name: &str, layers: Vec<Layer>) -> Error {
        match tree(name, layers).1 {
            Ok(_) => panic!("{name} was accepted"),
            Err(error) => error,
        }
    }

    fn metadata(name: &str, layers: Vec<Layer>) -> Vec<(String, u16, Owner)> {
        let (_spool, tree) = tree(name, layers);
        tree.expect("layers apply")
            .into_nodes()
            .into_iter()
            .filter_map(|node| match node {
                Node::Dir { path, mode, owner }
                | Node::FileFromHost {
                    path, mode, owner, ..
                } => Some((path, mode, owner)),
                Node::Symlink { path, owner, .. } => Some((path, 0o777, owner)),
                Node::HardLink { .. } => None,
            })
            .collect()
    }

    #[test]
    fn a_gzip_layer_in_parts_is_applied_whole_or_refused() {
        use std::io::Write as _;
        let spool = Spool::new("flatten-gzip-parts");
        let layer = Layer::new().file("a", "1").file("b", "2").bytes();
        // Alpine compresses a package's records and its files apart.
        let (first, second) = layer.split_at(1024);
        let gzip: Vec<u8> = [first, second]
            .into_iter()
            .flat_map(|part| {
                let mut gzip = flate2::write::GzEncoder::new(Vec::new(), Default::default());
                gzip.write_all(part).expect("gzip");
                gzip.finish().expect("gzip")
            })
            .collect();
        let mut tree = Tree::new(&spool.0);
        tree.apply_gzip(gzip.as_slice()).expect("layer");
        for (path, body) in [("/a", b"1"), ("/b", b"2")] {
            assert_eq!(tree.read(path).expect("read").as_deref(), Some(&body[..]));
        }
        let cut = &gzip[..gzip.len() - 4];
        let spool = Spool::new("flatten-gzip-cut");
        let error = Tree::new(&spool.0).apply_gzip(cut).expect_err("cut short");
        assert!(matches!(error, Error::BadLayer(_)), "{error}");
    }

    #[test]
    fn a_later_layer_replaces_and_whiteouts_remove() {
        let base = || {
            Layer::new()
                .dir("a/")
                .file("a/keep", "1")
                .file("a/gone", "1")
                .dir("a/sub/")
                .file("a/sub/x", "1")
                .file("a.txt", "1")
                .dir("b/")
                .file("b/old", "1")
                .file("b/changed", "1")
        };
        assert_eq!(
            listing(
                "whiteout",
                vec![
                    base(),
                    Layer::new()
                        .file("a/.wh.gone", "")
                        .file("a/.wh.sub", "")
                        .file("a/.wh.never-there", "")
                        .file("no/such/.wh.dir", "")
                        .file("b/changed", "2")
                        .file("b/.wh..wh..opq", ""),
                ]
            ),
            [
                "d /a",
                "f /a.txt 1",
                "f /a/keep 1",
                "d /b",
                "f /b/changed 2"
            ]
        );
        assert_eq!(
            listing(
                "whiteout-root",
                vec![base(), Layer::new().file("n", "2").file(".wh..wh..opq", "")]
            ),
            ["f /n 2"]
        );
    }

    #[test]
    fn a_whiteout_spares_its_own_layer_wherever_it_stands() {
        let base = || Layer::new().dir("d/").dir("d/e/").file("d/e/old", "1");
        for (name, marker) in [("d/.wh..wh..opq", ".wh..wh..opq"), (".wh.d", ".wh.d")] {
            for first in [true, false] {
                let mut layer = Layer::new();
                if first {
                    layer = layer.file(name, "");
                }
                layer = layer.dir("d/").dir("d/e/").file("d/e/new", "2");
                if !first {
                    layer = layer.file(name, "");
                }
                assert_eq!(
                    listing(&format!("order-{marker}-{first}"), vec![base(), layer]),
                    ["d /d", "d /d/e", "f /d/e/new 2"]
                );
            }
        }
        // Without its own entries for the directories, they stay for the new file.
        assert_eq!(
            listing(
                "order-implicit",
                vec![base(), Layer::new().file("d/e/new", "2").file(".wh.d", "")]
            ),
            ["d /d", "d /d/e", "f /d/e/new 2"]
        );
    }

    #[test]
    fn a_whiteout_of_a_symlink_removes_the_link_only() {
        assert_eq!(
            listing(
                "whiteout-link",
                vec![
                    Layer::new().file("t/f", "1").symlink("l", "t"),
                    Layer::new().file(".wh.l", ""),
                ]
            ),
            ["d /t", "f /t/f 1"]
        );
        // Under a linked directory it acts where the link points.
        assert_eq!(
            listing(
                "whiteout-through-link",
                vec![
                    Layer::new().file("t/f", "1").symlink("l", "t"),
                    Layer::new().file("l/.wh.f", ""),
                ]
            ),
            ["l /l t", "d /t"]
        );
    }

    #[test]
    fn only_a_leading_wh_in_the_last_name_is_a_whiteout() {
        assert_eq!(
            listing(
                "wh-names",
                vec![Layer::new().file("a.wh.b", "1").file(".wh.dir/f", "1")]
            ),
            ["d /.wh.dir", "f /.wh.dir/f 1", "f /a.wh.b 1"]
        );
        for name in [".wh.", ".wh..", ".wh...", "a/.wh..", "../.wh.x"] {
            refused("wh-bad", vec![Layer::new().file(name, "")]);
        }
    }

    #[test]
    fn changing_kind_replaces_the_whole_subtree() {
        let dir = || Layer::new().dir("x/").file("x/in", "1").file("x-y", "1");
        for (layer, lines) in [
            (Layer::new().file("x", "2"), ["f /x 2", "f /x-y 1"]),
            (Layer::new().symlink("x", "x-y"), ["l /x x-y", "f /x-y 1"]),
            (Layer::new().hardlink("x", "x-y"), ["f /x 1", "h /x-y /x"]),
        ] {
            assert_eq!(listing("dir-to-other", vec![dir(), layer]), lines);
        }
        for old in [Layer::new().file("x", "1"), Layer::new().symlink("x", "/")] {
            assert_eq!(
                listing(
                    "other-to-dir",
                    vec![old, Layer::new().dir("x/").file("x/in", "2")]
                ),
                ["d /x", "f /x/in 2"]
            );
        }
        // A directory named again keeps its contents and takes the new mode.
        let again = Layer::new().add(Kind::Directory, "x", "", b"", |h| h.set_mode(0o700));
        assert_eq!(
            metadata("dir-again", vec![dir(), again]),
            [
                ("/x".into(), 0o700, Owner::ROOT),
                ("/x-y".into(), 0o644, Owner::ROOT),
                ("/x/in".into(), 0o644, Owner::ROOT),
            ]
        );
        // Within one layer the last entry wins too.
        assert_eq!(
            listing("same-layer", vec![dir().file("x", "2")]),
            ["f /x 2", "f /x-y 1"]
        );
    }

    #[test]
    fn modes_and_owners_are_kept() {
        let owned = |mode, id| {
            move |h: &mut tar::Header| {
                h.set_mode(mode);
                h.set_uid(id);
                h.set_gid(id + 1);
            }
        };
        let layer = Layer::new()
            .add(Kind::Directory, "./", "", b"", owned(0o700, 7))
            .add(Kind::Directory, "home/", "", b"", owned(0o700, 1000))
            .add(Kind::Symlink, "link", "tmp", b"", owned(0o777, 5))
            .add(Kind::Regular, "su", "", b"x", owned(0o4755, 0))
            .add(Kind::Directory, "tmp/", "", b"", owned(0o1777, 0))
            .file("var/lib/f", "");
        let own = Owner::new;
        assert_eq!(
            metadata("modes", vec![layer]),
            [
                ("/home".into(), 0o700, own(1000, 1001)),
                ("/link".into(), 0o777, own(5, 6)),
                ("/su".into(), 0o4755, own(0, 1)),
                ("/tmp".into(), 0o1777, own(0, 1)),
                // Never listed, so made as root's.
                ("/var".into(), 0o755, Owner::ROOT),
                ("/var/lib".into(), 0o755, Owner::ROOT),
                ("/var/lib/f".into(), 0o644, Owner::ROOT),
            ]
        );
    }

    #[test]
    fn owners_come_from_pax_and_bad_ones_are_refused() {
        let pax = |uid: &[u8]| Layer::new().pax(&[("uid", uid)]).file("f", "");
        assert_eq!(
            metadata("pax-owner", vec![pax(b"3000000000")])[0].2,
            Owner::new(3_000_000_000, 0)
        );
        for uid in [&b"4294967296"[..], b"-1", b"+1", b"x", b""] {
            refused("pax-owner-bad", vec![pax(uid)]);
        }
        let header = |uid: [u8; 8]| {
            Layer::new().add(Kind::Regular, "f", "", b"", |h| h.as_old_mut().uid = uid)
        };
        assert_eq!(
            metadata("blank-owner", vec![header([0; 8])])[0].2,
            Owner::ROOT
        );
        refused("garbled-owner", vec![header(*b"garbled\0")]);
    }

    #[test]
    fn parent_and_absolute_paths_are_refused() {
        for path in ["../x", "a/../../x", "a/../x", "/etc/x", "..", "/", "a\0b"] {
            // A header name ends at its first NUL, so names go in a PAX record.
            for kind in [Kind::Regular, Kind::Directory, Kind::Symlink, Kind::Char] {
                if (path, kind) == ("/", Kind::Directory) {
                    continue; // The root, like `./`.
                }
                let layer =
                    Layer::new()
                        .pax(&[("path", path.as_bytes())])
                        .add(kind, "f", "t", b"", |_| {});
                let error = refused("bad-path", vec![layer]);
                assert!(matches!(error, Error::BadPath(_)), "{path:?}: {error}");
            }
            let layer = Layer::new()
                .file("x", "")
                .pax(&[("linkpath", path.as_bytes())])
                .hardlink("h", "x");
            refused("bad-link-path", vec![layer]);
        }
        // Harmless spellings are one path; a file cannot be the root or end in `/`.
        assert_eq!(
            listing("spellings", vec![Layer::new().file("./a//./b", "1")]),
            ["d /a", "f /a/b 1"]
        );
        refused("root-file", vec![Layer::new().file("./", "")]);
        refused("slash-file", vec![Layer::new().file("a/", "")]);
    }

    #[test]
    fn writing_through_a_symlink_stays_inside() {
        assert_eq!(
            listing(
                "link-root",
                vec![
                    Layer::new().file("etc/passwd", "1").symlink("link", "/"),
                    Layer::new().file("link/etc/passwd", "2"),
                ]
            ),
            ["d /etc", "f /etc/passwd 2", "l /link /"]
        );
        // `..` stops at the root, also through a chain of links.
        assert_eq!(
            listing(
                "link-up",
                vec![
                    Layer::new()
                        .dir("a/b/")
                        .symlink("a/b/up", "../../../../../../etc")
                        .symlink("chain", "/a/./b//up/")
                        .file("chain/new/f", "1")
                ]
            ),
            [
                "d /a",
                "d /a/b",
                "l /a/b/up ../../../../../../etc",
                "l /chain /a/./b//up/",
                "d /etc",
                "d /etc/new",
                "f /etc/new/f 1",
            ]
        );
        // The last name is never followed: the link itself is replaced.
        assert_eq!(
            listing(
                "link-last",
                vec![Layer::new().file("t", "1").symlink("l", "t").file("l", "2")]
            ),
            ["f /l 2", "f /t 1"]
        );
    }

    #[test]
    fn symlink_loops_and_long_chains_are_refused() {
        let loops = Layer::new().symlink("a", "b").symlink("b", "a");
        refused("loop", vec![loops.file("a/f", "")]);
        refused(
            "self",
            vec![Layer::new().symlink("s", "s/s").file("s/f", "")],
        );
        let chain = |links: usize| {
            let mut layer = Layer::new().dir("l0/");
            for i in 1..=links {
                layer = layer.symlink(&format!("l{i}"), &format!("l{}", i - 1));
            }
            layer.file(&format!("l{links}/f"), "")
        };
        listing("chain-40", vec![chain(40)]);
        refused("chain-41", vec![chain(41)]);
        // Each hop adds a long tail, so the resolved path outgrows PATH_MAX.
        let tail = "/x".repeat(2000);
        let mut layer = Layer::new();
        for i in 0..5 {
            let target = format!("l{}{tail}", i + 1);
            layer = layer
                .pax(&[("linkpath", target.as_bytes())])
                .symlink(&format!("l{i}"), "");
        }
        let error = refused("long-chain", vec![layer.file("l0/f", "")]);
        assert!(matches!(error, Error::PathTooLong { .. }), "{error}");
    }

    #[test]
    fn a_file_is_not_a_parent() {
        for path in ["f/x", "f/x/y", "l/x", "f/.wh.x/y"] {
            let layer = Layer::new().file("f", "").symlink("l", "f");
            let error = refused("file-parent", vec![layer, Layer::new().file(path, "")]);
            assert!(matches!(error, Error::NotADirectory(_)), "{error}");
        }
    }

    #[test]
    fn hardlink_needs_an_earlier_file_or_symlink() {
        let base = || Layer::new().dir("d/").file("d/f", "1").symlink("s", "d");
        for target in ["none", "d", "h", ""] {
            refused(
                "hardlink-bad",
                vec![base(), Layer::new().hardlink("h", target)],
            );
        }
        // Removed by this layer before the link names it.
        refused(
            "hardlink-gone",
            vec![base(), Layer::new().file(".wh.d", "").hardlink("h", "d/f")],
        );
        // Across layers and through a linked directory; later changes to one
        // name leave the other alone.
        assert_eq!(
            listing(
                "hardlink",
                vec![
                    base(),
                    Layer::new().hardlink("h", "s/f").hardlink("h", "h"),
                    Layer::new().file("d/f", "2"),
                ]
            ),
            ["d /d", "f /d/f 2", "f /h 1", "l /s d"]
        );
        // A link to a symlink is another symlink, not another name of its target.
        assert_eq!(
            listing(
                "hardlink-symlink",
                vec![base(), Layer::new().hardlink("h", "s").file(".wh.s", "")]
            ),
            ["d /d", "f /d/f 1", "l /h d"]
        );
    }

    #[test]
    fn device_nodes_are_skipped_and_fifos_refused() {
        let device = |kind, path| {
            Layer::new()
                .add(kind, path, "", b"", |_| {})
                .file("after", "1")
        };
        for kind in [Kind::Char, Kind::Block] {
            assert_eq!(
                listing("device", vec![device(kind, "dev/null")]),
                ["f /after 1"]
            );
        }
        for kind in [Kind::Fifo, Kind::Continuous, Kind::new(b'?')] {
            let error = refused("fifo", vec![device(kind, "p")]);
            assert!(matches!(error, Error::BadEntry { .. }), "{error}");
        }
    }

    #[test]
    fn more_than_two_million_entries_or_1_gib_is_refused() {
        let spool = Spool::new("flatten-limits");
        let limited = |entries, bytes| {
            let dir = spool.0.join(format!("{entries}-{bytes}"));
            std::fs::create_dir(&dir).expect("spool");
            let mut tree = Tree::new(&dir);
            assert_eq!((tree.max_entries, tree.max_bytes), (2_000_000, 1 << 30));
            (tree.max_entries, tree.max_bytes) = (entries, bytes);
            tree
        };
        let layer = |layer: Layer| layer.bytes();
        // Four: the file, its two parents, and a whiteout in a second layer.
        for (limit, ok) in [(4, true), (3, false)] {
            let mut tree = limited(limit, 1 << 20);
            tree.apply(&*layer(Layer::new().file("a/b/c", "")))
                .expect("three entries");
            let second = tree.apply(&*layer(Layer::new().file(".wh.none", "")));
            assert_eq!(second.is_ok(), ok);
            if let Err(error) = second {
                assert!(matches!(error, Error::TooManyEntries { limit: 3 }));
            }
        }
        // Contents and names count, across layers, and replacing refunds nothing.
        for (limit, ok) in [(8196, true), (8195, false)] {
            let mut tree = limited(9, limit);
            let file = layer(Layer::new().file("f", "123456789"));
            tree.apply(&*file).expect("one block and a name");
            let second = tree.apply(&*file);
            assert_eq!(second.is_ok(), ok);
            if let Err(error) = second {
                assert!(matches!(error, Error::TooManyBytes { limit: 8195 }));
            }
        }
        // A declared size over the limit is refused before anything is spooled.
        let mut huge = Layer::new()
            .add(Kind::Regular, "f", "", b"", |h| h.set_size(1 << 40))
            .bytes();
        huge.resize(4096, 0);
        let mut tree = limited(9, 1 << 30);
        assert!(matches!(
            tree.apply(&*huge),
            Err(Error::TooManyBytes { .. })
        ));
        let mut spooled = std::fs::read_dir(&tree.spool).expect("spool");
        assert!(spooled.next().is_none());
    }

    #[test]
    fn huge_records_are_refused_without_being_read() {
        /// `head`, then zeros without end, counting what is taken.
        struct Endless<'a>(&'a [u8], u64);
        impl std::io::Read for Endless<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let mut n = std::io::Read::read(&mut self.0, buf)?;
                if n == 0 {
                    buf.fill(0);
                    n = buf.len();
                }
                self.1 += n as u64;
                Ok(n)
            }
        }
        let spool = Spool::new("flatten-huge");
        // The last one has a body nobody reads, which must not be skipped over.
        for kind in [
            Kind::XHeader,
            Kind::GNULongName,
            Kind::GNULongLink,
            Kind::XGlobalHeader,
        ] {
            let mut head = Layer::new()
                .add(kind, "x", "", b"", |h| h.set_size(1 << 40))
                .bytes();
            head.truncate(512);
            let mut layer = Endless(&head, 0);
            let error = Tree::new(&spool.0).apply(&mut layer).expect_err("huge");
            assert!(
                matches!(error, Error::BadLayer(_) | Error::TooManyBytes { .. }),
                "{error}"
            );
            assert!(layer.1 <= 2 << 20, "{kind:?} read {}", layer.1);
        }
        let target = "t".repeat(4096);
        let link = |len: usize| {
            Layer::new()
                .pax(&[("linkpath", &target.as_bytes()[..len])])
                .symlink("l", "")
        };
        listing("target-4095", vec![link(4095)]);
        for bad in [link(4096), Layer::new().symlink("l", "")] {
            let error = refused("target", vec![bad]);
            assert!(matches!(error, Error::BadSymlinkTarget { .. }), "{error}");
        }
        refused(
            "target-nul",
            vec![Layer::new().pax(&[("linkpath", b"a\0b")]).symlink("l", "")],
        );
    }

    #[test]
    fn long_names_and_sizes_come_from_pax_and_gnu_records() {
        let long = format!("{0}/{0}", "n".repeat(200));
        let mut gnu = long.clone().into_bytes();
        gnu.push(0);
        let expected = [format!("d /{}", "n".repeat(200)), format!("f /{long} body")];
        assert_eq!(
            listing(
                "pax-name",
                vec![
                    Layer::new()
                        .add(
                            Kind::XGlobalHeader,
                            "/g",
                            "",
                            b"19 comment=ignored\n",
                            |_| {}
                        )
                        .pax(&[("path", long.as_bytes()), ("size", b"4")])
                        .add(Kind::Regular, "short", "", b"body", |_| {})
                ]
            ),
            expected
        );
        assert_eq!(
            listing(
                "gnu-name",
                vec![
                    Layer::new()
                        .add(Kind::GNULongName, "././@LongLink", "", &gnu, |_| {})
                        .file("short", "body")
                ]
            ),
            expected
        );
        // Records two readers could take differently.
        for records in [
            &[("path", &b"a"[..]), ("path", b"b")][..],
            &[("size", b"x")],
            &[("size", b"+0")],
            &[("GNU.sparse.major", b"1")],
            &[("size", b"1")],
        ] {
            refused("pax-odd", vec![Layer::new().pax(records).file("f", "")]);
        }
    }

    #[test]
    fn a_name_that_is_not_utf8_or_over_255_bytes_is_refused() {
        let named = |path: &[u8]| Layer::new().pax(&[("path", path)]).file("f", "");
        listing("name-255", vec![named(&[b'n'; 255])]);
        let error = refused("name-256", vec![named(&[b'n'; 256])]);
        assert!(matches!(error, Error::NameTooLong { len: 256 }), "{error}");
        refused(
            "name-utf8",
            vec![Layer::new().add(Kind::Regular, b"\xff", "", b"", |_| {})],
        );
        refused(
            "target-utf8",
            vec![Layer::new().pax(&[("linkpath", b"\xff")]).symlink("l", "")],
        );
        // With its leading slash, a path of 4095 bytes is the most Linux can open.
        let deep = "d/".repeat(2046);
        listing("path-4095", vec![named(format!("{deep}ff").as_bytes())]);
        let error = refused("path-4096", vec![named(format!("{deep}fff").as_bytes())]);
        assert!(matches!(error, Error::PathTooLong { len: 4096 }), "{error}");
    }

    #[test]
    fn a_record_needs_an_entry_and_a_size_that_fits() {
        let gnu = |kind| Layer::new().add(kind, "././@LongLink", "", b"n\0", |_| {});
        for layer in [
            gnu(Kind::GNULongName),
            gnu(Kind::GNULongLink),
            Layer::new().pax(&[("path", b"a")]),
        ] {
            refused("lone-record", vec![layer]);
        }
        let target = "t".repeat(200);
        let linked = Layer::new()
            .add(
                Kind::GNULongLink,
                "././@LongLink",
                "",
                format!("{target}\0").as_bytes(),
                |_| {},
            )
            .symlink("l", "short");
        assert_eq!(
            listing("gnu-link", vec![linked]),
            [format!("l /l {target}")]
        );
        // A record of exactly 1 MiB: its length, `comment=`, the value, a newline.
        for (len, ok) in [(1_048_559, true), (1_048_560, false)] {
            let value = vec![b'c'; len];
            let layer = Layer::new().pax(&[("comment", &value)]).file("f", "");
            assert_eq!(tree("record-size", vec![layer]).1.is_ok(), ok, "{len}");
        }
        let grouped = Layer::new().pax(&[("gid", b"3000000000")]).file("f", "");
        assert_eq!(
            metadata("pax-group", vec![grouped])[0].2,
            Owner::new(0, 3_000_000_000)
        );
    }

    #[test]
    fn a_path_is_resolved_up_to_the_limits_and_charged() {
        let body = "x".repeat(1 << 20);
        let base = Layer::new().dir("a/").dir("a/b/").file("f", &body);
        let (_spool, tree) = tree("resolve-limits", vec![base]);
        let mut tree = tree.expect("base");
        assert_eq!(
            tree.read("/f").expect("1 MiB").expect("file").len(),
            1 << 20
        );
        // A stored directory costs its path once, not each step of it.
        assert_eq!(tree.resolve("/a/b").expect("dir").1, 4);
        assert!(tree.resolve(&"n".repeat(4094)).is_ok());
        assert!(matches!(
            tree.resolve(&"n".repeat(4095)),
            Err(Error::PathTooLong { len: 4096 })
        ));
        let before = tree.bytes;
        tree.make_dir("x").expect("made");
        // 3 to resolve it, then the path and a block.
        assert_eq!(tree.bytes - before, 3 + 2 + 4096);
    }

    #[test]
    fn a_truncated_or_corrupt_layer_is_refused() {
        let spool = Spool::new("flatten-truncated");
        let whole = Layer::new().file("f", &"x".repeat(2000)).bytes();
        for cut in [100, 512, 1000, 2100] {
            assert!(Tree::new(&spool.0).apply(&whole[..cut]).is_err(), "{cut}");
        }
        let mut corrupt = whole;
        corrupt[0] ^= 1;
        assert!(matches!(
            Tree::new(&spool.0).apply(&*corrupt),
            Err(Error::BadLayer(_))
        ));
    }

    #[test]
    fn read_follows_links_inside_the_tree_only() {
        let (_spool, tree) = tree(
            "read",
            vec![
                Layer::new()
                    .file("usr/etc/passwd", "image")
                    .symlink("etc", "../../usr/etc")
                    .symlink("abs", "/etc/passwd")
                    .symlink("out", "/etc/hosts")
                    .symlink("loop", "loop")
                    .add(Kind::Regular, "big", "", &vec![0; (1 << 20) + 1], |_| {}),
            ],
        );
        let tree = tree.expect("layers apply");
        for path in ["/etc/passwd", "/abs", "etc/passwd", "/../usr/etc/passwd"] {
            let found = tree.read(path).expect(path);
            assert_eq!(found.as_deref(), Some(&b"image"[..]), "{path}");
        }
        for path in ["/out", "/etc", "/etc/hosts", "/", ""] {
            assert_eq!(tree.read(path).expect(path), None, "{path}");
        }
        for path in ["/loop", "/abs/x", "/big"] {
            assert!(tree.read(path).is_err(), "{path}");
        }
    }

    #[test]
    fn nothing_is_written_outside_the_spool() {
        let outer = Spool::new("flatten-outside");
        let spool = outer.0.join("spool");
        std::fs::create_dir(&spool).expect("spool");
        let mut tree = Tree::new(&spool);
        let host = outer.0.to_str().expect("utf-8 path");
        let layer = Layer::new()
            .symlink("up", "../..")
            .file("up/escaped", "x")
            .pax(&[("linkpath", host.as_bytes())])
            .symlink("host", "")
            .file("host/escaped", "x")
            .dir("made/");
        tree.apply(&*layer.bytes()).expect("links stay inside");
        for path in ["../escaped", "/escaped"] {
            tree.apply(&*Layer::new().file(path, "x").bytes())
                .expect_err(path);
        }
        let names = |dir: &std::path::Path| {
            let mut names: Vec<_> = std::fs::read_dir(dir)
                .expect("list")
                .map(|entry| entry.expect("entry").file_name())
                .collect();
            names.sort();
            names
        };
        assert_eq!(names(&outer.0), ["spool"]);
        assert_eq!(names(&spool), ["0", "1"]);
        assert!(!std::path::Path::new("/escaped").exists());
    }

    #[test]
    fn an_attribute_value_may_hold_anything() {
        // Read line by line, the value would hold a second name for the file.
        let layer = Layer::new()
            .pax(&[
                (
                    "SCHILY.xattr.security.capability",
                    b"\x01\n9 path=b\n\n\xff\0",
                ),
                ("uid", b"7"),
            ])
            .file("f", "1");
        assert_eq!(
            metadata("xattr", vec![layer]),
            [("/f".into(), 0o644, Owner::new(7, 0))]
        );
        for body in [
            &b"11 path=ab"[..],
            b"10 path=ab\nx",
            b"99 path=ab\n",
            b"0 path=ab\n",
            b"+11 path=ab\n",
            b"5 ab\n",
            b"path=ab\n",
        ] {
            let layer = Layer::new().add(Kind::XHeader, "x", "", body, |_| {});
            refused("pax-malformed", vec![layer.file("f", "")]);
        }
        // Records must describe an entry.
        refused("pax-last", vec![Layer::new().pax(&[("path", b"f")])]);
        let split = Layer::new().pax(&[("path", b"f")]);
        let split = split.add(Kind::XGlobalHeader, "g", "", b"", |_| {});
        refused("pax-split", vec![split.file("x", "")]);
    }

    #[test]
    fn only_a_regular_file_has_a_body() {
        for kind in [
            Kind::Link,
            Kind::Symlink,
            Kind::Directory,
            Kind::Char,
            Kind::Block,
            Kind::Fifo,
        ] {
            // To a reader that takes these as bodiless, the body is an entry.
            let mut body = Layer::new().file("smuggled", "").bytes();
            body.truncate(512);
            for path in ["x", ".wh.x", ".wh..wh.plnk", "./"] {
                let layer = Layer::new()
                    .file("t", "")
                    .add(kind, path, "t", &body, |_| {});
                let error = refused("body", vec![layer]);
                assert!(
                    matches!(error, Error::BadEntry { why, .. } if why.contains("body")),
                    "{kind:?} {path}: {error}"
                );
            }
        }
    }

    #[test]
    fn entries_that_store_nothing_are_checked_too() {
        for (kind, path) in [
            (Kind::Regular, ".wh.x"),
            (Kind::Regular, ".wh..wh..opq"),
            (Kind::Regular, ".wh..wh.aufs"),
            (Kind::Directory, "./"),
            (Kind::Char, "null"),
        ] {
            for records in [
                &[("size", &b"0"[..]), ("size", b"0")][..],
                &[("size", b"+0")],
                &[("uid", b"4294967296")],
            ] {
                let layer = Layer::new().pax(records);
                refused("checked", vec![layer.add(kind, path, "", b"", |_| {})]);
            }
            let layer = Layer::new().add(kind, path, "", b"", |h| {
                h.as_old_mut().gid = *b"garbled\0";
            });
            refused("checked-header", vec![layer]);
        }
    }

    #[test]
    fn following_links_is_charged_by_what_is_read() {
        for pad in ["./", "/", "../"] {
            let target = format!("{}d", pad.repeat(4000 / pad.len()));
            let base = Layer::new()
                .dir("d/")
                .symlink("plain", "d")
                .pax(&[("linkpath", target.as_bytes())])
                .symlink("padded", "");
            let (_spool, tree) = tree("link-charge", vec![base]);
            let mut tree = tree.expect("base");
            tree.max_bytes = tree.bytes + 3000;
            tree.apply(&*Layer::new().symlink("plain/f", "x").bytes())
                .expect("a short target is cheap");
            let result = tree.apply(&*Layer::new().symlink("padded/f", "x").bytes());
            assert!(
                matches!(result, Err(Error::TooManyBytes { .. })),
                "{pad}: {result:?}"
            );
            // The path asked for counts as well as what it leads through.
            let path = "/.".repeat(1000);
            assert!(tree.resolve(&path).expect("root").1 >= 2000);
        }
    }

    #[test]
    fn whole_blocks_are_charged() {
        let cost = |layer: Layer| {
            let (_spool, tree) = tree("blocks", vec![Layer::new().file("one", "1"), layer]);
            let tree = tree.expect("layers");
            tree.bytes - 4096 - "/one".len() as u64
        };
        let blocks = |layer| cost(layer) / 4096;
        assert_eq!(blocks(Layer::new().file("f", "")), 0);
        assert_eq!(blocks(Layer::new().file("f", &"x".repeat(4096))), 1);
        assert_eq!(blocks(Layer::new().file("f", &"x".repeat(4097))), 2);
        assert_eq!(blocks(Layer::new().dir("a/")), 1);
        assert_eq!(blocks(Layer::new().file("a/b/c", "")), 2);
        let long = "t".repeat(60);
        assert_eq!(blocks(Layer::new().symlink("s", &long[1..])), 0);
        assert_eq!(blocks(Layer::new().symlink("s", &long)), 1);
        let copies = Layer::new().symlink("s", &long).hardlink("h", "s");
        assert_eq!(blocks(copies), 2);
    }

    #[test]
    fn a_device_removes_what_it_replaces() {
        let base = || {
            Layer::new()
                .file("a/f", "1")
                .file("b", "1")
                .symlink("l", "a")
        };
        let device = |path| Layer::new().add(Kind::Char, path, "", b"", |_| {});
        for (path, left) in [
            ("a", &["f /b 1", "l /l a"][..]),
            ("b", &["d /a", "f /a/f 1", "l /l a"]),
            ("l", &["d /a", "f /a/f 1", "f /b 1"]),
            ("l/f", &["d /a", "f /b 1", "l /l a"]),
            ("none/x", &["d /a", "f /a/f 1", "f /b 1", "l /l a"]),
        ] {
            assert_eq!(listing("device-over", vec![base(), device(path)]), left);
            let same = base().add(Kind::Block, path, "", b"", |_| {});
            assert_eq!(listing("device-same", vec![same]), left);
        }
    }

    /// `/a`, `/b` and `/c`, one setuid file of owner 7:8.
    fn three_names() -> Layer {
        Layer::new()
            .add(Kind::Regular, "a", "", b"1", |h| {
                h.set_mode(0o4755);
                h.set_uid(7);
                h.set_gid(8);
            })
            .hardlink("b", "a")
            .hardlink("c", "a")
    }

    #[test]
    fn removing_the_first_name_keeps_the_others() {
        assert_eq!(
            listing("names", vec![three_names()]),
            ["f /a 1", "h /b /a", "h /c /a"]
        );
        let removals = || {
            [
                Layer::new().file(".wh.a", ""),
                Layer::new().add(Kind::Char, "a", "", b"", |_| {}),
            ]
        };
        for removal in removals() {
            let left = listing("names-removed", vec![three_names(), removal]);
            assert_eq!(left, ["f /b 1", "h /c /b"]);
        }
        for removal in removals() {
            assert_eq!(
                metadata("names-metadata", vec![three_names(), removal]),
                [("/b".into(), 0o4755, Owner::new(7, 8))]
            );
        }
        // In the layer that made them, too.
        let same = three_names().add(Kind::Char, "a", "", b"", |_| {});
        assert_eq!(listing("names-same", vec![same]), ["f /b 1", "h /c /b"]);
    }

    #[test]
    fn replacing_one_name_does_not_change_the_others() {
        for (name, left) in [
            ("a", ["f /a 2", "f /b 1", "h /c /b"]),
            ("b", ["f /a 1", "f /b 2", "h /c /a"]),
        ] {
            let layers = || vec![three_names(), Layer::new().file(name, "2")];
            assert_eq!(listing("names-replaced", layers()), left);
            let kept = if name == "a" { "/b" } else { "/a" };
            assert!(metadata("names-kept", layers()).contains(&(
                kept.into(),
                0o4755,
                Owner::new(7, 8)
            )),);
        }
    }

    #[test]
    fn read_through_a_link() {
        let (_spool, tree) = tree(
            "read-link",
            vec![three_names(), Layer::new().file("a", "2")],
        );
        let tree = tree.expect("layers apply");
        for (path, contents) in [("/a", b"2"), ("/b", b"1"), ("/c", b"1")] {
            let found = tree.read(path).expect(path);
            assert_eq!(found.as_deref(), Some(&contents[..]), "{path}");
        }
    }

    #[test]
    fn a_link_to_a_link_shares_the_same_file() {
        assert_eq!(
            listing(
                "link-link",
                vec![
                    Layer::new().file("a", "1").hardlink("b", "a"),
                    Layer::new().hardlink("c", "b").file(".wh.b", ""),
                ]
            ),
            ["f /a 1", "h /c /a"]
        );
        // The shortest name is the target, so targets take no more memory than
        // the links' own paths, which were charged.
        assert_eq!(
            listing(
                "link-shortest",
                vec![Layer::new().file("a/long", "1").hardlink("b", "a/long")]
            ),
            ["d /a", "h /a/long /b", "f /b 1"]
        );
    }

    #[test]
    fn a_linked_file_is_charged_once() {
        let (_spool, tree) = tree(
            "charged-once",
            vec![Layer::new().file("f", &"x".repeat(5000))],
        );
        let mut tree = tree.expect("file");
        let (entries, bytes) = (tree.entries, tree.bytes);
        tree.apply(&*Layer::new().hardlink("g", "f").bytes())
            .expect("link");
        assert_eq!(tree.entries, entries + 1);
        // The link's path and its target's, and no block.
        let cost = tree.bytes - bytes;
        assert!((4..100).contains(&cost), "{cost}");
    }

    #[test]
    fn a_sparse_entry_is_refused() {
        for path in ["f", ".wh.f", ".wh..wh..opq", ".wh..wh.aufs"] {
            let layer = Layer::new().add(Kind::GNUSparse, path, "", b"", |_| {});
            let error = refused("sparse", vec![layer]);
            assert!(
                matches!(error, Error::BadEntry { why, .. } if why.contains("sparse")),
                "{path}: {error}"
            );
        }
    }

    #[test]
    fn the_root_and_aufs_entries_are_skipped() {
        let layer = Layer::new()
            .add(Kind::Directory, "/", "", b"", |h| h.set_mode(0o700))
            .dir(".wh..wh.plnk/")
            .file(".wh..wh.plnk/12.34", "x")
            .file(".wh..wh.aufs", "x")
            .dir("./.wh..wh.orph/")
            .file("f", "1");
        assert_eq!(listing("aufs", vec![layer]), ["f /f 1"]);
        let old = Layer::new().file("old", "1");
        let opaque = Layer::new().file(".wh..wh..opq", "");
        assert!(listing("aufs-opaque", vec![old, opaque]).is_empty());
    }

    /// Gives each header its right checksum again, so that damage to the other
    /// fields reaches the code that reads them.
    fn seal(layer: &mut [u8]) {
        for header in layer.as_chunks_mut::<512>().0 {
            if &header[257..262] == b"ustar" {
                header[148..156].fill(b' ');
                let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
                header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            }
        }
    }

    #[test]
    fn a_damaged_layer_is_refused_or_makes_a_disk() {
        let under = Layer::new()
            .dir("etc")
            .file("etc/passwd", "root:x:0:0::/root:/bin/sh\n")
            .dir("a")
            .file("a/b", "1")
            .symlink("l", "a")
            .bytes();
        let long = "n".repeat(120);
        let over = Layer::new()
            .file("a/.wh.b", "")
            .file("a/.wh..wh..opq", "")
            .file("l/c", "2")
            .hardlink("h", "a/c")
            .pax(&[("path", b"p/q"), ("linkpath", b"a"), ("uid", b"7")])
            .symlink("s", "t")
            .add(
                Kind::GNULongName,
                "././@LongLink",
                "",
                long.as_bytes(),
                |_| {},
            )
            .dir("x")
            .bytes();
        let spool = Spool::new("flatten-fuzz");
        // Trees are files, so only every twentieth case is run.
        let mut case = 0_u32;
        let mut check = |layer: &[u8]| {
            case += 1;
            if !case.is_multiple_of(20) {
                return;
            }
            let mut tree = Tree::new(&spool.0);
            tree.apply(under.as_slice()).unwrap();
            if tree.apply(layer).is_ok() {
                // What the merge accepts, the writer must take or refuse.
                let _ = emit_image(tree.into_nodes(), &BuildOptions::default(), |_, _| Ok(()));
            }
            for entry in std::fs::read_dir(&spool.0).unwrap() {
                std::fs::remove_file(entry.unwrap().path()).unwrap();
            }
        };
        let mut layer = Vec::new();
        crate::fuzz_support::fuzz(&over, |bytes| {
            layer.clear();
            layer.extend_from_slice(bytes);
            seal(&mut layer);
            check(&layer);
        });
        let gzipped = {
            let mut gzip = flate2::write::GzEncoder::new(Vec::new(), Default::default());
            std::io::Write::write_all(&mut gzip, &over).unwrap();
            gzip.finish().unwrap()
        };
        crate::fuzz_support::fuzz(&gzipped, |bytes| {
            layer.clear();
            let limit = 1 << 20;
            let mut decoder = std::io::Read::take(flate2::read::MultiGzDecoder::new(bytes), limit);
            if std::io::Read::read_to_end(&mut decoder, &mut layer).is_ok() {
                check(&layer);
            }
        });
    }
}
