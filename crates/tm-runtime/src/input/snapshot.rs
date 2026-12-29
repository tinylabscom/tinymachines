//! File-backed custody for large, independently authenticated members.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use tm_package::PackageDigest;

/// An anonymous, read-only copy of an exact, authenticated member.
///
/// The descriptor cannot acquire replacement bytes by reopening the source
/// path. The owning VM must retain it until teardown is confirmed.
#[derive(Debug)]
pub struct VerifiedFile {
    file: File,
    tree: crate::disk::Tree,
}

impl VerifiedFile {
    /// Stream one member into private file custody with bounded working memory.
    ///
    /// `expected` and `length` must come from verified metadata. The caller
    /// supplies an independent policy limit and a trusted staging directory
    /// with enough space. This consumes exactly `length` bytes, leaving any
    /// next framed member unread.
    ///
    /// # Errors
    /// Refuses an empty, oversized, truncated, or mismatched member, or
    /// failure to establish private file custody.
    pub fn capture(
        mut input: impl Read,
        length: u64,
        limit: u64,
        expected: PackageDigest,
        staging: &Path,
    ) -> io::Result<Self> {
        if length == 0 || length > limit {
            return Err(invalid("software member length is outside its bound"));
        }
        let staged = StagedFile::create(staging)?;
        let mut writer = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(staged.path())?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(staged.path())?;
        let written = writer.metadata()?;
        let retained = file.metadata()?;
        if (written.dev(), written.ino()) != (retained.dev(), retained.ino()) {
            return Err(invalid("software staging file changed during capture"));
        }
        fs::remove_file(staged.path())?;
        if file.metadata()?.nlink() != 0 {
            return Err(invalid("software staging file is not anonymous"));
        }
        // One pass yields the block hashes a machine stores and the root the publisher signed.
        if !length.is_multiple_of(tm_vmm::DISK_BLOCK_BYTES) {
            return Err(invalid("software member is not whole 4096-byte blocks"));
        }
        let mut leaves = Vec::new();
        let mut buffer = [0; tm_vmm::DISK_READ_BYTES as usize];
        let mut remaining = length;
        while remaining != 0 {
            let count = remaining.min(buffer.len() as u64) as usize;
            let chunk = &mut buffer[..count];
            input.read_exact(chunk)?;
            writer.write_all(chunk)?;
            for block in chunk.chunks(tm_vmm::DISK_BLOCK_BYTES as usize) {
                leaves.extend_from_slice(&crate::disk::hash(block));
            }
            remaining -= count as u64;
        }
        let tree = crate::disk::Tree::from_leaves(leaves);
        if tree.root() != expected {
            return Err(invalid("software member digest mismatch"));
        }
        drop(writer);
        Ok(Self { file, tree })
    }

    /// The block hashes of this member, for sealing and writing a machine.
    pub fn tree(&self) -> &crate::disk::Tree {
        &self.tree
    }

    /// Borrow the retained read-only descriptor for positional block reads.
    pub fn file(&self) -> &File {
        &self.file
    }
}

struct StagedFile(PathBuf);

impl StagedFile {
    fn create(parent: &Path) -> io::Result<Self> {
        let meta = parent.metadata()?;
        if !meta.is_dir() || (meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0) {
            return Err(invalid(
                "software staging needs a private or sticky temporary directory",
            ));
        }
        let mut random = [0; 16];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| io::Error::other("software staging entropy unavailable"))?;
        let directory = parent.join(format!(".payload-{:032x}", u128::from_ne_bytes(random)));
        fs::DirBuilder::new().mode(0o700).create(&directory)?;
        Ok(Self(directory.join("member")))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        if let Some(directory) = self.0.parent() {
            let _ = fs::remove_dir(directory);
        }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
