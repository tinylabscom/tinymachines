//! Turns an image name into a disk and a launch record, kept in a cache.
//!
//! The cache holds, under [`FORMAT`], `<manifest digest>/{root.ext4,record}`, where `tm-client` adds
//! the disk it signed as `root.tinypack`, and in `refs` the
//! digest each name and architecture last led to. Both are renamed into place
//! whole. `partial` is the pull under way, by whoever holds `lock`.

use std::fs::{self, DirBuilder, File};
use std::io::{self, BufReader, Read, Seek};
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use flate2::bufread::MultiGzDecoder;

use crate::ext4::{BuildOptions, emit_image};
use crate::reference::validate_digest;
use crate::registry::sha256;
use crate::{Error, ImageReference, PlatformDescriptor, Registry, Tree, launch_record};

/// The cache's directory for what this converter makes. Raise it after a fix that
/// must reach images already cached.
const FORMAT: &str = "v1";
/// The longest disk [`pull`] makes: `tm-client` checks it is what a machine takes.
pub const MAX_DISK: u64 = 512 << 20;
/// Most bytes all layers may unpack to. Over what [`Tree`] accepts, headers
/// included: it stops what a layer holds after its tar ends.
pub(crate) const MAX_UNPACKED: u64 = 4 << 30;

/// An image ready to boot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    /// The ext4 disk, a whole number of 4096-byte blocks. The cache owns it.
    pub disk: PathBuf,
    /// What to run, as [`crate::launch_record`] writes it.
    pub record: Vec<u8>,
    /// Digest of the image's manifest.
    pub digest: String,
}

/// Downloads and converts the Linux image `reference` names for `arch` (`amd64`
/// or `arm64`), or finds it in the directory `cache`. A name pulled before uses
/// no network, unless `fresh` asks the registry what it leads to now. `asking`
/// is called once if the registry is about to be asked.
///
/// # Errors
/// Fails if the image is refused or cannot be downloaded, and if `cache` exists
/// and belongs to another user or lets one in. The cache then holds what it held
/// before.
pub fn pull(
    reference: &str,
    arch: &str,
    cache: &Path,
    fresh: bool,
    asking: impl FnOnce(),
) -> Result<Image, Error> {
    let image = ImageReference::parse(reference)?;
    let registry = Registry::new();
    pull_from(&registry, &image, arch, cache, fresh, MAX_DISK, asking)
}

fn pull_from(
    registry: &Registry,
    image: &ImageReference,
    arch: &str,
    cache: &Path,
    fresh: bool,
    max_disk: u64,
    asking: impl FnOnce(),
) -> Result<Image, Error> {
    make_private(cache)?;
    let cache = &cache.join(FORMAT);
    make_private(cache)?;
    let refs = cache.join("refs");
    private_dir(&refs)?;
    let name = refs.join(sha256(format!("{image} {arch}")));
    let named = || match fresh {
        true => None,
        false => entry(cache, &fs::read_to_string(&name).ok()?),
    };
    if let Some(found) = named() {
        return Ok(found);
    }
    // shortcut: one pull at a time for the whole cache, so a slow one holds up
    // the rest. Lock each digest if different images are pulled side by side.
    let lock = File::create(cache.join("lock"))?;
    lock.lock()?;
    // Another pull may have finished meanwhile.
    if let Some(found) = named() {
        return Ok(found);
    }
    let partial = cache.join("partial");
    // A killed pull leaves its files.
    remove(&partial)?;
    private_dir(&partial)?;
    asking();
    let result = fetch(registry, image, arch, cache, &partial, max_disk).and_then(|found| {
        let new = partial.join("ref");
        fs::write(&new, &found.digest)?;
        fs::rename(&new, &name)?;
        Ok(found)
    });
    // What stays is removed by the next pull.
    let _ = remove(&partial);
    result
}

/// Asks the registry, and converts the image unless the cache has it.
fn fetch(
    registry: &Registry,
    image: &ImageReference,
    arch: &str,
    cache: &Path,
    partial: &Path,
    max_disk: u64,
) -> Result<Image, Error> {
    let resolved = registry.manifest(image, arch)?;
    let mut layers = Vec::new();
    for layer in &resolved.layers {
        layers.push((layer, is_gzip(&layer.media_type)?));
    }
    let mut config = Vec::new();
    registry.blob(image, &resolved.config, &mut config)?;
    // A manifest named without an index says its platform nowhere else.
    let platform: PlatformDescriptor = serde_json::from_slice(&config)
        .map_err(|_| Error::BadConfig("no operating system and architecture"))?;
    if !platform.is_linux(arch) {
        return Err(Error::NoPlatform { arch: arch.into() });
    }
    if let Some(found) = entry(cache, &resolved.digest) {
        return Ok(found);
    }

    let spool = partial.join("spool");
    private_dir(&spool)?;
    let mut tree = Tree::new(&spool);
    let mut left = MAX_UNPACKED;
    let download = partial.join("layer");
    for (layer, gzip) in layers {
        let mut file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&download)?;
        // Nothing of it is read unless all of it is what the digest names.
        registry.blob(image, layer, &mut file)?;
        file.rewind()?;
        apply(&mut tree, file, gzip, &mut left)?;
        fs::remove_file(&download)?;
    }

    let record = launch_record(&config, &mut tree)?;
    let done = partial.join("entry");
    private_dir(&done)?;
    let disk = File::create_new(done.join("root.ext4"))?;
    // Synced, so the rename does not reach the host's disk before what it names.
    write_disk(tree, &disk, max_disk)?;
    let mut file = File::create_new(done.join("record"))?;
    io::Write::write_all(&mut file, &record)?;
    file.sync_all()?;
    let place = cache.join(&resolved.digest);
    // An entry with a file missing; `entry` above did not take it.
    remove(&place)?;
    fs::rename(&done, &place)?;
    Ok(Image {
        disk: place.join("root.ext4"),
        record,
        digest: resolved.digest,
    })
}

/// Writes `tree` into the new file `disk`, returning its length. It is on the
/// host's disk when this returns.
pub(crate) fn write_disk(tree: Tree, disk: &File, max_disk: u64) -> Result<u64, Error> {
    let options = BuildOptions {
        max_len: Some(max_disk),
        ..BuildOptions::default()
    };
    let len = emit_image(tree.into_nodes(), &options, |offset, bytes| {
        disk.write_all_at(bytes, offset)
    })?;
    disk.set_len(len)?;
    disk.sync_all()?;
    Ok(len)
}

/// The cache's entry for `digest`, if it is one and is whole. A link, or a
/// directory of another user than the cache's, is not one.
fn entry(cache: &Path, digest: &str) -> Option<Image> {
    validate_digest(digest).ok()?;
    let place = cache.join(digest);
    let disk = place.join("root.ext4");
    let found = fs::symlink_metadata(&place).ok()?;
    if !found.is_dir() || found.uid() != fs::metadata(cache).ok()?.uid() {
        return None;
    }
    // An earlier version left what the umask gave, and `tm-client` publishes only
    // into a private directory. Nobody else came past the cache's own mode.
    if found.mode() & 0o077 != 0 {
        fs::set_permissions(&place, PermissionsExt::from_mode(0o700)).ok()?;
    }
    let record = fs::read(place.join("record")).ok()?;
    disk.is_file().then(|| Image {
        disk,
        record,
        digest: digest.to_owned(),
    })
}

/// Applies one layer and reads it to its end, where gzip keeps its checksum.
/// `left` is how many more bytes the image may unpack to.
pub(crate) fn apply(
    tree: &mut Tree,
    layer: impl Read,
    gzip: bool,
    left: &mut u64,
) -> Result<(), Error> {
    let layer = BufReader::new(layer);
    let unpacked: Box<dyn Read + '_> = if gzip {
        Box::new(MultiGzDecoder::new(layer))
    } else {
        Box::new(layer)
    };
    let mut tar = unpacked.take(*left);
    let result = tree.apply(&mut tar).and_then(|()| {
        io::copy(&mut tar, &mut io::sink())
            .map(drop)
            .map_err(Error::BadLayer)
    });
    *left = tar.limit();
    // Stopped at the limit, the tar may look whole or cut short.
    if *left == 0 {
        return Err(Error::TooManyBytes {
            limit: MAX_UNPACKED,
        });
    }
    result
}

/// Whether a layer is a gzip tar; `false` is a plain one.
fn is_gzip(media_type: &str) -> Result<bool, Error> {
    match media_type {
        "application/vnd.oci.image.layer.v1.tar+gzip"
        | "application/vnd.docker.image.rootfs.diff.tar.gzip" => Ok(true),
        "application/vnd.oci.image.layer.v1.tar"
        | "application/vnd.docker.image.rootfs.diff.tar" => Ok(false),
        _ => Err(Error::UnsupportedLayer {
            media_type: media_type.chars().take(100).collect(),
        }),
    }
}

/// Makes the directory `path`, if it is missing, for this user only.
fn private_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(path)
}

/// Makes the directory `path` for this user only. One that others may enter is
/// refused, not changed: it may not be meant as a cache.
fn make_private(path: &Path) -> Result<(), Error> {
    private_dir(path)?;
    if fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
        return Err(Error::Io(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{path:?} is open to other users; make its mode 0700"),
        )));
    }
    check_owner(path)
}

/// Refuses a directory of another user, who could change what is in it. Only
/// root gets this far into a private one.
fn check_owner(path: &Path) -> Result<(), Error> {
    // A file made now is this user's; one found there, such as `lock`, may not be.
    let mut nonce = [0; 16];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| io::Error::other("no random name for a file"))?;
    let probe = path.join(format!(".owner-{:032x}", u128::from_be_bytes(nonce)));
    let own = File::create_new(&probe)?.metadata()?.uid();
    fs::remove_file(&probe)?;
    if fs::metadata(path)?.uid() != own {
        return Err(Error::Io(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{path:?} belongs to another user"),
        )));
    }
    Ok(())
}

/// Removes a directory, if it is there.
fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use serde_json::{Value, json};

    use super::*;
    use crate::ext4::tests::Spool;
    use crate::flatten::tests::Layer;
    use crate::registry::sha256;
    use crate::registry::tests::Server;

    const GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
    const PLAIN: &str = "application/vnd.oci.image.layer.v1.tar";
    const LIMIT: u64 = 1 << 20;

    type Files = BTreeMap<String, Vec<u8>>;

    /// A registry whose files a test can change, and an empty cache.
    struct World {
        files: Arc<Mutex<Files>>,
        server: Server,
        cache: Spool,
        /// Pulls that said they would ask the registry.
        asked: AtomicUsize,
    }

    impl World {
        fn new(name: &str, files: Files) -> Self {
            let files = Arc::new(Mutex::new(files));
            let served = files.clone();
            let server = Server::start(move |head, stream| {
                let name = head.split(' ').nth(1).unwrap().rsplit('/').next().unwrap();
                let Some(body) = served.lock().unwrap().get(name).cloned() else {
                    return stream.write_all(b"HTTP/1.1 404 No\r\n\r\n");
                };
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n",
                    body.len()
                )?;
                stream.write_all(&body)
            });
            let cache = Spool::new(&format!("pull-{name}"));
            // The cache makes its own directory.
            std::fs::remove_dir_all(&cache.0).unwrap();
            Self {
                files,
                server,
                cache,
                asked: AtomicUsize::new(0),
            }
        }

        fn pull(&self, name: &str, arch: &str, fresh: bool) -> Result<Image, Error> {
            pull_from(
                &self.server.registry(),
                &self.server.image(name),
                arch,
                &self.cache.0,
                fresh,
                LIMIT,
                || {
                    self.asked.fetch_add(1, Ordering::Relaxed);
                },
            )
        }

        fn root(&self) -> PathBuf {
            self.cache.0.join(FORMAT)
        }

        fn requests(&self) -> usize {
            self.server.requests.lock().unwrap().len()
        }

        /// Names in the cache, apart from its two fixed ones.
        fn entries(&self) -> Vec<String> {
            std::fs::read_dir(self.root())
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .filter(|name| name != "lock" && name != "refs")
                .collect()
        }
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut out = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        out.write_all(bytes).unwrap();
        out.finish().unwrap()
    }

    fn config() -> Value {
        json!({ "os": "linux", "architecture": "arm64", "config": { "Cmd": ["/f"], "WorkingDir": "/w" } })
    }

    /// The files of an image tagged `latest`, and its digest.
    fn image(config: &Value, layers: &[(&str, Vec<u8>)]) -> (Files, String) {
        let mut files = Files::new();
        let mut blob = |media: &str, bytes: Vec<u8>| {
            let (digest, size) = (sha256(&bytes), bytes.len());
            files.insert(digest.clone(), bytes);
            json!({ "mediaType": media, "digest": digest, "size": size })
        };
        let config = blob("c", config.to_string().into_bytes());
        let layers: Vec<Value> = layers
            .iter()
            .map(|(media, bytes)| blob(media, bytes.clone()))
            .collect();
        let manifest = json!({ "config": config, "layers": layers }).to_string();
        let digest = sha256(&manifest);
        files.insert("latest".into(), manifest.clone().into_bytes());
        files.insert(digest.clone(), manifest.into_bytes());
        (files, digest)
    }

    fn simple(text: &str) -> (Files, String) {
        let layer = gzip(&Layer::new().file("f", text).bytes());
        image(&config(), &[(GZIP, layer)])
    }

    #[test]
    fn disk_starts_with_an_ext4_superblock_of_4096_byte_blocks() {
        use std::os::unix::fs::PermissionsExt;
        let layers = [
            (GZIP, gzip(&Layer::new().file("f", "first").bytes())),
            (PLAIN, Layer::new().file("g", "second").bytes()),
            (
                "application/vnd.docker.image.rootfs.diff.tar.gzip",
                gzip(&Layer::new().file("h", "third").bytes()),
            ),
        ];
        let (files, digest) = image(&config(), &layers);
        let world = World::new("disk", files);
        let got = world.pull("a/b", "arm64", false).unwrap();
        let disk = std::fs::read(&got.disk).unwrap();
        assert_eq!(disk[1024 + 0x38..][..2], 0xef53u16.to_le_bytes());
        assert_eq!(disk[1024 + 0x18..][..4], 2u32.to_le_bytes());
        assert_eq!(disk.len() % 4096, 0);
        let blocks = u32::from_le_bytes(disk[1024 + 4..][..4].try_into().unwrap());
        assert_eq!(disk.len(), blocks as usize * 4096);
        for text in ["first", "second", "third"] {
            assert!(disk.windows(text.len()).any(|at| at == text.as_bytes()));
        }
        assert!(got.record.starts_with(b"TMIMAGE1"));
        assert!(got.record[20..].starts_with(b"/w\0/f\0"));
        assert_eq!(got.digest, digest);
        assert_eq!(got.disk, world.root().join(&digest).join("root.ext4"));
        assert_eq!(world.entries(), [digest]);
        for dir in [&world.cache.0, &world.root()] {
            let mode = std::fs::metadata(dir).unwrap().permissions();
            assert_eq!(mode.mode() & 0o777, 0o700);
        }
    }

    #[test]
    fn second_pull_needs_no_network() {
        let world = World::new("second", simple("1").0);
        let first = world.pull("a/b", "arm64", false).unwrap();
        let requests = world.requests();
        for name in ["a/b", "a/b:latest"] {
            assert_eq!(world.pull(name, "arm64", false).unwrap(), first);
        }
        assert_eq!(world.requests(), requests);
        assert_eq!(world.asked.load(Ordering::Relaxed), 1);
        // By another name only the manifest and configuration are fetched.
        let by_digest = format!("a/b@{}", first.digest);
        assert_eq!(world.pull(&by_digest, "arm64", false).unwrap(), first);
        assert_eq!(world.requests(), requests + 2);
        assert_eq!(world.asked.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn fresh_resolves_again() {
        let world = World::new("fresh", simple("1").0);
        let old = world.pull("a/b", "arm64", false).unwrap();
        assert_eq!(world.pull("a/b", "arm64", true).unwrap(), old);
        let (files, digest) = simple("2");
        *world.files.lock().unwrap() = files;
        assert_eq!(world.pull("a/b", "arm64", false).unwrap(), old);
        let new = world.pull("a/b", "arm64", true).unwrap();
        assert_eq!(new.digest, digest);
        assert_eq!(world.pull("a/b", "arm64", false).unwrap(), new);
        // A machine may still be running from the old disk.
        assert!(old.disk.exists());
        // A registry that fails does not lose what is cached.
        world.files.lock().unwrap().clear();
        world.pull("a/b", "arm64", true).unwrap_err();
        assert_eq!(world.pull("a/b", "arm64", false).unwrap(), new);
    }

    #[test]
    fn a_failed_pull_leaves_no_entry() {
        let good = gzip(&Layer::new().file("f", "1").bytes());
        let (files, digest) = image(&config(), &[(GZIP, good.clone()), (PLAIN, vec![0; 1024])]);
        let world = World::new("failed", files);
        // The same length, and neither the blob nor a readable tar.
        let evil = world
            .files
            .lock()
            .unwrap()
            .insert(sha256([0; 1024]), vec![b'x'; 1024]);
        let got = world.pull("a/b", "arm64", false);
        assert!(matches!(got, Err(Error::WrongDigest { .. })), "{got:?}");
        assert_eq!(world.entries(), [""; 0]);
        assert_eq!(
            std::fs::read_dir(world.root().join("refs"))
                .unwrap()
                .count(),
            0
        );

        world
            .files
            .lock()
            .unwrap()
            .insert(sha256([0; 1024]), evil.unwrap());
        world.pull("a/b", "arm64", false).unwrap();
        assert_eq!(world.entries(), [digest]);
    }

    #[test]
    fn what_a_killed_pull_or_a_damaged_cache_left_is_replaced() {
        let (files, digest) = simple("1");
        let world = World::new("killed", files);
        let good = world.pull("a/b", "arm64", false).unwrap();
        let partial = world.root().join("partial/spool");
        std::fs::create_dir_all(&partial).unwrap();
        std::fs::write(partial.join("0"), "stale").unwrap();
        std::fs::remove_file(&good.disk).unwrap();
        assert_eq!(world.pull("a/b", "arm64", false).unwrap(), good);
        assert!(good.disk.exists());
        assert_eq!(world.entries(), [digest]);
        // A reference is used as a path only if it is a digest.
        for file in std::fs::read_dir(world.root().join("refs")).unwrap() {
            std::fs::write(file.unwrap().path(), "../elsewhere").unwrap();
        }
        assert_eq!(world.pull("a/b", "arm64", false).unwrap(), good);
    }

    #[test]
    fn concurrent_pulls_of_one_image_agree() {
        let world = World::new("concurrent", simple("1").0);
        let images: Vec<Image> = std::thread::scope(|scope| {
            let pulls: Vec<_> = (0..8)
                .map(|at| {
                    let world = &world;
                    scope.spawn(move || world.pull("a/b", "arm64", at % 2 == 0).unwrap())
                })
                .collect();
            pulls.into_iter().map(|pull| pull.join().unwrap()).collect()
        });
        assert!(images.iter().all(|image| *image == images[0]));
        assert_eq!(world.entries(), [images[0].digest.clone()]);
        // One layer download between them.
        let layer = sha256(gzip(&Layer::new().file("f", "1").bytes()));
        let seen = world.server.requests.lock().unwrap();
        assert_eq!(seen.iter().filter(|head| head.contains(&layer)).count(), 1);
    }

    #[test]
    fn an_image_over_the_disk_limit_is_refused_with_both_sizes() {
        let (files, _) = simple(&"x".repeat(LIMIT as usize));
        let world = World::new("limit", files);
        let error = world.pull("a/b", "arm64", false).unwrap_err();
        let Error::DiskTooLarge { len, limit: LIMIT } = error else {
            panic!("{error}");
        };
        assert!(len > LIMIT);
        let text = error.to_string();
        assert!(
            text.contains(&len.to_string()) && text.contains("1048576"),
            "{text}"
        );
        assert_eq!(world.entries(), [""; 0]);
    }

    #[test]
    fn a_zstd_layer_is_refused() {
        for media in [
            "application/vnd.oci.image.layer.v1.tar+zstd",
            "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip",
            "",
        ] {
            let good = gzip(&Layer::new().file("f", "1").bytes());
            let (files, _) = image(&config(), &[(GZIP, good), (media, vec![1])]);
            let world = World::new("zstd", files);
            let got = world.pull("a/b", "arm64", false);
            assert!(
                matches!(&got, Err(Error::UnsupportedLayer { media_type }) if media_type == media),
                "{got:?}"
            );
            assert_eq!(world.requests(), 1);
        }
    }

    #[test]
    fn an_image_for_another_platform_is_refused() {
        let world = World::new("platform", simple("1").0);
        // The entry an arm64 pull leaves is not given to amd64 either.
        for _ in 0..2 {
            let got = world.pull("a/b", "amd64", false);
            assert!(matches!(got, Err(Error::NoPlatform { .. })), "{got:?}");
            world.pull("a/b", "arm64", false).unwrap();
        }
        let requests = world.requests();
        for (key, value) in [
            ("os", json!("windows")),
            ("os", json!(null)),
            ("architecture", json!(null)),
        ] {
            let mut config = config();
            config[key] = value;
            *world.files.lock().unwrap() = image(&config, &[(PLAIN, vec![0; 1024])]).0;
            world.pull("a/b", "arm64", true).unwrap_err();
        }
        // Two requests each: no layer is asked for.
        assert_eq!(world.requests(), requests + 6);
        assert_eq!(world.entries().len(), 1);
    }

    #[test]
    fn a_shared_cache_directory_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let world = World::new("shared", simple("1").0);
        std::fs::create_dir(&world.cache.0).unwrap();
        for mode in [0o755, 0o710, 0o701] {
            std::fs::set_permissions(&world.cache.0, PermissionsExt::from_mode(mode)).unwrap();
            let got = world.pull("a/b", "arm64", false);
            assert!(matches!(got, Err(Error::Io(_))), "{got:?}");
        }
        std::fs::set_permissions(&world.cache.0, PermissionsExt::from_mode(0o700)).unwrap();
        std::fs::create_dir(world.root()).unwrap();
        std::fs::set_permissions(world.root(), PermissionsExt::from_mode(0o755)).unwrap();
        let got = world.pull("a/b", "arm64", false);
        assert!(matches!(got, Err(Error::Io(_))), "{got:?}");
        assert_eq!(world.requests(), 0);
    }

    #[test]
    fn an_entry_is_private_whatever_the_umask_was() {
        let world = World::new("mode", simple("1").0);
        let got = world.pull("a/b", "arm64", false).unwrap();
        let entry = got.disk.parent().unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().mode() & 0o777;
        assert_eq!(mode(entry), 0o700);
        assert_eq!(mode(&world.root().join("refs")), 0o700);
        // As an earlier pull under umask 002 left it, found by name and by digest.
        let requests = world.requests();
        for fresh in [false, true] {
            std::fs::set_permissions(entry, PermissionsExt::from_mode(0o775)).unwrap();
            assert_eq!(world.pull("a/b", "arm64", fresh).unwrap(), got);
            assert_eq!(mode(entry), 0o700);
        }
        // The manifest and the configuration, and no layer.
        assert_eq!(world.requests(), requests + 2);
    }

    #[test]
    fn a_linked_entry_is_not_used_and_what_it_leads_to_is_left_alone() {
        let world = World::new("link", simple("1").0);
        let got = world.pull("a/b", "arm64", false).unwrap();
        let entry = got.disk.parent().unwrap();
        let outside = Spool::new("link-outside");
        let moved = outside.0.join("entry");
        std::fs::rename(entry, &moved).unwrap();
        std::fs::set_permissions(&moved, PermissionsExt::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(&moved, entry).unwrap();
        assert_eq!(world.pull("a/b", "arm64", false).unwrap(), got);
        assert!(std::fs::symlink_metadata(entry).unwrap().is_dir());
        assert_eq!(std::fs::metadata(&moved).unwrap().mode() & 0o777, 0o755);
        assert!(moved.join("root.ext4").exists());
    }

    #[test]
    fn a_directory_of_another_user_is_refused() {
        let own = Spool::new("owner");
        check_owner(&own.0).unwrap();
        assert_eq!(std::fs::read_dir(&own.0).unwrap().count(), 0);
        // Root's, and anyone may write in it. The mode check comes before this one.
        let shared = Path::new("/tmp");
        let uid = |path: &Path| std::fs::metadata(path).unwrap().uid();
        if uid(shared) != uid(&own.0) {
            let error = check_owner(shared).unwrap_err().to_string();
            assert!(error.contains("another user"), "{error}");
        }
    }

    #[test]
    fn only_a_missing_directory_is_nothing_to_remove() {
        let spool = Spool::new("pull-remove");
        super::remove(&spool.0.join("gone")).unwrap();
        let file = spool.0.join("file");
        std::fs::write(&file, "").unwrap();
        assert!(super::remove(&file).is_err());
    }

    #[test]
    fn too_many_bytes_names_the_disk_limit_too() {
        let text = Error::TooManyBytes { limit: 1 << 30 }.to_string();
        assert!(
            text.contains("1073741824") && text.contains("536870912"),
            "{text}"
        );
    }

    /// The names in a layer read with room for `left` unpacked bytes.
    fn unpack(name: &str, bytes: &[u8], gzipped: bool, mut left: u64) -> Result<usize, Error> {
        let spool = Spool::new(&format!("unpack-{name}"));
        let mut tree = Tree::new(&spool.0);
        apply(&mut tree, bytes, gzipped, &mut left)?;
        Ok(tree.into_nodes().len())
    }

    #[test]
    fn a_gzip_layer_is_read_to_its_end() {
        let tar = Layer::new().file("f", "1").file("g", "2").bytes();
        let whole = gzip(&tar);
        let run = |bytes: &[u8]| unpack("whole", bytes, true, 1 << 20);
        assert_eq!(run(&whole).unwrap(), 2);
        // Split inside the second entry, and inside the padding after the end.
        for at in [1500, tar.len() - 100] {
            let members = [gzip(&tar[..at]), gzip(&tar[at..])].concat();
            assert_eq!(run(&members).unwrap(), 2, "{at}");
        }
        for from_end in 1..=8 {
            let mut bad = whole.clone();
            let at = bad.len() - from_end;
            bad[at] ^= 1;
            let got = run(&bad);
            assert!(
                matches!(got, Err(Error::BadLayer(_))),
                "{from_end}: {got:?}"
            );
            assert!(run(&whole[..at]).is_err(), "{from_end}");
        }
        assert!(run(&[whole.as_slice(), b"junk"].concat()).is_err());
        assert!(run(&[whole.as_slice(), &gzip(b"x")[..12]].concat()).is_err());
        assert!(run(b"").is_err());
        assert!(run(&tar).is_err());
    }

    #[test]
    fn unpacked_bytes_are_bounded_after_the_tar_ends_too() {
        let mut tar = Layer::new().file("f", "1").bytes();
        let len = tar.len() as u64;
        for (gzipped, tar) in [(false, tar.clone()), (true, gzip(&tar))] {
            unpack("bound", &tar, gzipped, len + 1).unwrap();
            // Ends at the limit, between entries: no error of the tar's own.
            for left in [len, 1024, 512] {
                let got = unpack("bound", &tar, gzipped, left);
                assert!(matches!(got, Err(Error::TooManyBytes { .. })), "{got:?}");
            }
        }
        tar.resize(8 << 20, 0);
        let got = unpack("bomb", &gzip(&tar), true, 1 << 20);
        assert!(matches!(got, Err(Error::TooManyBytes { .. })), "{got:?}");
    }
}
