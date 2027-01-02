//! Builds a disk from gzip tar files on this host.

use std::fs::{self, File};
use std::path::Path;

use crate::pull::{MAX_UNPACKED, apply, write_disk};
use crate::{Error, MAX_DISK, Tree};

/// Applies the gzip tar `layers` in order, as an image's layers are, and writes
/// the result as a new ext4 file at `disk`, returning its length. The bytes are a
/// function of what the layers unpack to, on every host. `spool` is an existing
/// empty directory that only this process writes to.
///
/// # Errors
/// Fails if a layer is refused, the disk would pass [`MAX_DISK`] or `disk` is
/// already there. No disk is left behind.
pub fn assemble(layers: &[&Path], spool: &Path, disk: &Path) -> Result<u64, Error> {
    assemble_within(layers, spool, disk, MAX_DISK)
}

fn assemble_within(
    layers: &[&Path],
    spool: &Path,
    disk: &Path,
    max_disk: u64,
) -> Result<u64, Error> {
    let mut tree = Tree::new(spool);
    let mut left = MAX_UNPACKED;
    for layer in layers {
        apply(&mut tree, File::open(layer)?, true, &mut left)?;
    }
    let file = File::create_new(disk)?;
    write_disk(tree, &file, max_disk).inspect_err(|_| {
        // The failure to report is the first one.
        let _ = fs::remove_file(disk);
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write as _;
    use std::path::{Path, PathBuf};

    use aws_lc_rs::digest::{SHA384, digest};
    use flate2::{Compression, write::GzEncoder};
    use tar::EntryType as Kind;

    use super::*;
    use crate::ext4::tests::Spool;
    use crate::flatten::tests::Layer;

    /// SHA-384 of the disk [`layers`] give. Published pins depend on the bytes, so
    /// a writer change that alters this breaks packs already published.
    const DISK: &str = "460bf2d1c6ca41ff679c499f726e8ea66d87636e77339f1cd2eea6543b38dde74149a9050f8299b344e3c3208ea83cb1";

    fn gzip(dir: &Path, name: &str, tar: &[u8]) -> PathBuf {
        let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
        gzip.write_all(tar).expect("gzip");
        let path = dir.join(name);
        fs::write(&path, gzip.finish().expect("gzip")).expect("layer");
        path
    }

    /// One layer with directory entries, and one, as npm packs, with none.
    fn layers(dir: &Path) -> [PathBuf; 2] {
        let parts = Layer::new()
            .add(Kind::Directory, "bin/", "", b"", |h| h.set_mode(0o755))
            .add(Kind::Regular, "bin/run", "", b"#!/bin/sh\n", |h| {
                h.set_mode(0o755)
            })
            .symlink("bin/also", "run")
            .file("licenses/NOTICE", "notice\n");
        let npm = Layer::new()
            .add(Kind::Regular, "package/program", "", &[7; 10_000], |h| {
                h.set_mode(0o755)
            })
            .file("package/package.json", "{}\n");
        [
            gzip(dir, "parts.tar.gz", &parts.bytes()),
            gzip(dir, "npm.tgz", &npm.bytes()),
        ]
    }

    /// A directory for the inputs and an empty one for the spool.
    fn world(name: &str) -> (Spool, Spool) {
        (
            Spool::new(&format!("assemble-{name}")),
            Spool::new(&format!("assemble-{name}-spool")),
        )
    }

    #[test]
    fn the_same_layers_give_the_same_disk() {
        let (dir, spool) = world("same");
        let [parts, npm] = layers(&dir.0);
        let disk = dir.0.join("disk.ext4");
        let len = assemble(&[&parts, &npm], &spool.0, &disk).expect("disk");
        let bytes = fs::read(&disk).expect("disk");
        assert_eq!((len % 4096, bytes.len() as u64), (0, len));
        let sha: String = digest(&SHA384, &bytes)
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(sha, DISK);
    }

    #[test]
    fn a_failed_assembly_leaves_no_disk() {
        let (dir, spool) = world("failed");
        let [parts, npm] = layers(&dir.0);
        let whole = fs::read(&npm).expect("layer");
        fs::write(&npm, &whole[..whole.len() - 4]).expect("truncate");
        let disk = dir.0.join("disk.ext4");
        let error = assemble(&[&parts, &npm], &spool.0, &disk).expect_err("truncated");
        assert!(matches!(error, Error::BadLayer(_)), "{error}");
        assert!(!disk.exists());

        // Refused once the disk's file is there.
        let (_, spool) = world("long");
        let error = assemble_within(&[&parts], &spool.0, &disk, 4096).expect_err("too long");
        assert!(matches!(error, Error::DiskTooLarge { .. }), "{error}");
        assert!(!disk.exists());

        // A file already there is not this call's to remove.
        let (_, spool) = world("taken");
        fs::write(&disk, b"kept").expect("file");
        assemble(&[&parts], &spool.0, &disk).expect_err("taken");
        assert_eq!(fs::read(&disk).expect("file"), b"kept");
    }
}
