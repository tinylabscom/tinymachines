//! The dm-verity hash tree that binds a read-only software disk to a signed root.
//!
//! A machine stores the disk followed by its tree: SHA-384, 4 KiB blocks, no
//! salt, top level first — what `veritysetup format --no-superblock` writes, so
//! a Linux guest kernel can check the same bytes. The signed base carries the
//! disk's length and the root. Launch hashes the tree, not the disk; the VMM
//! or the guest kernel then checks each block as the guest reads it.

use std::io::{self, Read};

use aws_lc_rs::digest::{SHA384, digest};
use tm_package::PackageDigest;
pub use tm_vmm::DISK_BLOCK_BYTES;
use tm_vmm::{DISK_HASH_BYTES, DISK_READ_BYTES};

/// A digest's place in a hash block: dm-verity pads it to a power of two.
const SLOT: usize = DISK_HASH_BYTES.next_power_of_two();
/// Digests in one hash block.
const FANOUT: u64 = DISK_BLOCK_BYTES / SLOT as u64;

/// SHA-384 of one block, in the form the VMM expects.
pub fn hash(bytes: &[u8]) -> [u8; DISK_HASH_BYTES] {
    let mut out = [0; DISK_HASH_BYTES];
    out.copy_from_slice(digest(&SHA384, bytes).as_ref());
    out
}

// Keep the function value behind the opaque cryptographic proof boundary.
fn software_hash() -> tm_vmm::SoftwareDiskHash {
    tm_vmm::SoftwareDiskHash::new(hash)
}

/// Bytes of hash tree that follow a disk of `len` bytes.
pub const fn tree_len(len: u64) -> u64 {
    let mut blocks = len.div_ceil(DISK_BLOCK_BYTES);
    let mut total = 0;
    while blocks > 1 {
        blocks = blocks.div_ceil(FANOUT);
        total += blocks * DISK_BLOCK_BYTES;
    }
    total
}

/// Bytes a machine stores for a disk of `len` bytes: the disk, then its tree.
pub const fn member_len(len: u64) -> u64 {
    len + tree_len(len)
}

/// The hashes of one disk and the root a signer commits to.
#[derive(Clone, Debug)]
pub struct Tree {
    leaves: Vec<u8>,
    hashes: Vec<u8>,
    root: PackageDigest,
}

impl Tree {
    /// Hash `len` bytes of a disk in one streaming pass.
    ///
    /// # Errors
    /// Refuses a length that is not whole blocks, and a disk shorter than it.
    pub fn of(mut disk: impl Read, len: u64) -> io::Result<Self> {
        if !len.is_multiple_of(DISK_BLOCK_BYTES) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "software disk is not a whole number of 4096-byte blocks",
            ));
        }
        let mut leaves = Vec::with_capacity((len / DISK_BLOCK_BYTES) as usize * DISK_HASH_BYTES);
        let mut piece = vec![0; DISK_READ_BYTES as usize];
        let mut remaining = len;
        while remaining != 0 {
            let take = remaining.min(DISK_READ_BYTES) as usize;
            disk.read_exact(&mut piece[..take])?;
            for block in piece[..take].chunks(DISK_BLOCK_BYTES as usize) {
                leaves.extend_from_slice(&hash(block));
            }
            remaining -= take as u64;
        }
        Ok(Self::from_leaves(leaves))
    }

    /// Build the tree over one digest per block; the caller checks its root
    /// against a signed one.
    pub fn from_leaves(leaves: Vec<u8>) -> Self {
        let mut levels: Vec<Vec<u8>> = Vec::new();
        let mut digests = leaves.clone();
        while digests.len() > DISK_HASH_BYTES {
            let mut level = Vec::new();
            for group in digests.chunks(FANOUT as usize * DISK_HASH_BYTES) {
                for child in group.chunks(DISK_HASH_BYTES) {
                    level.extend_from_slice(child);
                    level.resize(level.len() + SLOT - child.len(), 0);
                }
                level.resize(level.len().next_multiple_of(DISK_BLOCK_BYTES as usize), 0);
            }
            digests = level
                .chunks(DISK_BLOCK_BYTES as usize)
                .flat_map(hash)
                .collect();
            levels.push(level);
        }
        // One digest is left: of the top hash block, or of a one-block disk.
        let mut root = [0; DISK_HASH_BYTES];
        let top = digests.len().min(DISK_HASH_BYTES);
        root[..top].copy_from_slice(&digests[..top]);
        levels.reverse();
        Self {
            leaves,
            hashes: levels.concat(),
            root: PackageDigest::from_bytes(root),
        }
    }

    /// The value a signer commits to for this disk.
    pub fn root(&self) -> PackageDigest {
        self.root
    }

    /// One hash per data block, in order.
    pub fn leaves(&self) -> &[u8] {
        &self.leaves
    }

    /// The tree as stored after the disk.
    pub fn hashes(&self) -> &[u8] {
        &self.hashes
    }
}

/// A software disk inside a retained file, with hashes checked against a signed root.
#[cfg(unix)]
#[derive(Debug)]
pub struct VerifiedDisk {
    file: std::fs::File,
    offset: u64,
    len: u64,
    root: PackageDigest,
    tree: Tree,
}

#[cfg(unix)]
impl VerifiedDisk {
    /// Read the tree after the disk at `offset` and require it to match `root`.
    ///
    /// The disk bytes are not read here; the VMM checks each block when the guest reads it.
    ///
    /// # Errors
    /// Refuses a file too short for the disk and its hashes, or hashes that do not match `root`.
    pub fn open(
        file: std::fs::File,
        offset: u64,
        len: u64,
        root: PackageDigest,
    ) -> io::Result<Self> {
        use std::os::unix::fs::FileExt;
        let mut stored = vec![0; tree_len(len) as usize];
        file.read_exact_at(&mut stored, offset + len)?;
        let blocks = len.div_ceil(DISK_BLOCK_BYTES) as usize;
        // The lowest level comes last. A one-block disk has none, so hash it.
        let leaves = if blocks == 1 {
            let mut block = vec![0; DISK_BLOCK_BYTES as usize];
            file.read_exact_at(&mut block, offset)?;
            hash(&block).to_vec()
        } else {
            let lowest = blocks.div_ceil(FANOUT as usize) * DISK_BLOCK_BYTES as usize;
            stored[stored.len().saturating_sub(lowest)..]
                .as_chunks::<SLOT>()
                .0
                .iter()
                .take(blocks)
                .flat_map(|slot| &slot[..DISK_HASH_BYTES])
                .copied()
                .collect()
        };
        let tree = Tree::from_leaves(leaves);
        if !len.is_multiple_of(DISK_BLOCK_BYTES) || tree.root() != root || tree.hashes != stored {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "software disk hashes do not match the signed root",
            ));
        }
        Ok(Self {
            file,
            offset,
            len,
            root,
            tree,
        })
    }

    /// The disk as the VMM reads it.
    pub fn vmm<'a>(&'a self, name: &'a str) -> tm_vmm::SoftwareDisk<'a> {
        tm_vmm::SoftwareDisk {
            name,
            file: &self.file,
            offset: self.offset,
            len: self.len,
            leaves: self.tree.leaves(),
            root: self.root.as_bytes(),
            hash: software_hash(),
        }
    }

    /// The retained backing file, for a worker process to inherit.
    pub fn file(&self) -> &std::fs::File {
        &self.file
    }

    /// Where the disk starts in the file.
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// Exact disk bytes.
    pub fn disk_len(&self) -> u64 {
        self.len
    }

    /// The root the hashes were checked against.
    pub fn root(&self) -> PackageDigest {
        self.tree.root()
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::FileExt;

    const BLOCK: usize = DISK_BLOCK_BYTES as usize;

    fn pattern(blocks: usize) -> Vec<u8> {
        (0..blocks * BLOCK).map(|n| (n % 251) as u8).collect()
    }

    fn tree(disk: &[u8]) -> Tree {
        Tree::of(disk, disk.len() as u64).expect("tree")
    }

    #[test]
    fn the_tree_has_the_dm_verity_shape_and_binds_every_block() {
        // One block needs no tree; 64 fill one hash block; 65 need a second level.
        for (blocks, hash_blocks) in [(1, 0), (2, 1), (64, 1), (65, 3), (4097, 68)] {
            let disk = pattern(blocks);
            let built = tree(&disk);
            assert_eq!(built.hashes().len(), hash_blocks * BLOCK, "{blocks}");
            assert_eq!(tree_len(disk.len() as u64), (hash_blocks * BLOCK) as u64);
            let mut changed = disk.clone();
            changed[(blocks - 1) * BLOCK] ^= 1;
            assert_ne!(tree(&changed).root(), built.root(), "{blocks}");
        }
        let one = pattern(1);
        assert_eq!(tree(&one).root().as_bytes(), &hash(&one));
        let two = pattern(2);
        let mut top = vec![0; BLOCK];
        top[..48].copy_from_slice(&hash(&two[..BLOCK]));
        top[64..112].copy_from_slice(&hash(&two[BLOCK..]));
        assert_eq!(tree(&two).hashes(), top);
        assert_eq!(tree(&two).root().as_bytes(), &hash(&top));
        assert_eq!(
            Tree::of(&one[..10], BLOCK as u64).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_eq!(
            Tree::of(&one[..], 512).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn a_disk_opens_only_with_a_tree_matching_its_signed_root() -> io::Result<()> {
        for blocks in [1, 65] {
            let disk = pattern(blocks);
            let built = tree(&disk);
            let len = disk.len() as u64;
            let path = std::env::temp_dir()
                .join(format!("tm-verified-disk-{blocks}-{}", std::process::id()));
            let mut bytes = vec![0_u8; 7];
            bytes.extend_from_slice(&disk);
            bytes.extend_from_slice(built.hashes());
            std::fs::write(&path, &bytes)?;
            let open = |root| VerifiedDisk::open(std::fs::File::open(&path)?, 7, len, root);
            let opened = open(built.root())?;
            assert_eq!((opened.offset(), opened.disk_len()), (7, len));
            assert_eq!(opened.root(), built.root());
            assert_eq!(opened.vmm("software").leaves, built.leaves());
            assert!(opened.file().metadata()?.is_file());
            // Wrong root; then any changed tree byte, padding included; then a short file.
            assert!(open(PackageDigest::of(b"other")).is_err());
            if blocks > 1 {
                let writer = std::fs::OpenOptions::new().write(true).open(&path)?;
                writer.write_all_at(&[0xff], 7 + len + 60)?;
                assert!(open(built.root()).is_err());
                writer.set_len(7 + len + 10)?;
                assert!(open(built.root()).is_err());
            }
            std::fs::remove_file(&path)?;
        }
        Ok(())
    }
}
