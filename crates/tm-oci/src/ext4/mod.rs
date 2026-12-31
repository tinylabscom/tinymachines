// Copied from mvm (crates/mvm-fs/src/ext4/mod.rs) at revision 4b76f41246dc and modified.
// Copyright 2025-2026 Ari Lerner. Licensed under Apache-2.0.

//! Minimal, deterministic ext4 writer for read-only root disks, with no
//! `mkfs` and no subprocess.
//!
//! Extents and filetype only: no journal, no `metadata_csum`, no htree, no
//! extended attributes. Integrity comes from the signature over the whole disk.
//! Inode order, zeroed timestamps and sequential allocation make the bytes a
//! function of the tree. Images span block groups, and a fragmented file grows
//! a depth-1 extent tree.

mod host_file;
mod layout;

use layout::{Layout, RegionAllocator};

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::Error;

/// Bytes in one filesystem block.
pub const BLOCK_SIZE: u32 = 4096;
/// Longest directory entry name: the dirent's `name_len` is one byte.
const MAX_NAME_LEN: usize = 255;
/// ext4's `EXT4_LINK_MAX`, without the `dir_nlink` feature.
const MAX_LINKS: u16 = 65_000;
/// A longer file needs the `large_file` feature.
const MAX_FILE_LEN: u64 = i32::MAX as u64;
const BLOCK_SIZE_USIZE: usize = BLOCK_SIZE as usize;
const INODE_SIZE: u16 = 256;
const EXT4_MAGIC: u16 = 0xEF53;
/// No inode has this number.
const NO_INO: u32 = 0;
const ROOT_INO: u32 = 2;
const FIRST_INO: u32 = 11;
const EXTENT_MAGIC: u16 = 0xF30A;
const EXTENTS_FL: u32 = 0x0008_0000;
const INCOMPAT_FILETYPE_EXTENTS: u32 = 0x2 | 0x40;
const BLOCKS_PER_GROUP: u32 = BLOCK_SIZE * 8; // 32768 at 4 KiB (block-bitmap bound)
// Inodes are floored at 16 per group so the inode table is a whole block and
// the reserved inodes (1..=10) + root live in group 0.
const MIN_INODES_PER_GROUP: u32 = 16;
// Sanity ceiling on group count: 4096 groups × 128 MiB ≈ 512 GiB, far past any
// rootfs. Hitting it means a pathologically large input, not a real image.
const MAX_GROUPS: u32 = 4096;
// An inode's 60-byte i_block holds an extent header (12 B) + four 12-byte
// entries — either data extents (a leaf inode) or index entries (a depth-1
// tree root).
const MAX_INLINE_EXTENTS: usize = 4;
// A 4 KiB leaf block holds a header (12 B) + `(4096 - 12) / 12` = 340 extents.
const LEAF_MAX_EXTENTS: usize = (BLOCK_SIZE as usize - 12) / 12;
// Depth-1 ceiling: four inline index entries, each pointing to one leaf of up
// to LEAF_MAX_EXTENTS extents. Beyond this a depth-2 tree would be needed — a
// >170 GiB single file, far past any rootfs, so it stays an error.
const MAX_TREE_EXTENTS: usize = MAX_INLINE_EXTENTS * LEAF_MAX_EXTENTS;

// File-type byte in a directory entry (ext4 filetype feature).
const FT_FILE: u8 = 1;
const FT_DIR: u8 = 2;
const FT_SYMLINK: u8 = 7;

// Mode type bits.
const S_IFDIR: u16 = 0o040000;
const S_IFREG: u16 = 0o100000;
const S_IFLNK: u16 = 0o120000;

/// A filesystem node to place in the image. Paths are absolute (`/`-rooted);
/// `/` (the root) is implicit and always present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    /// A directory.
    Dir {
        /// Path inside the image.
        path: String,
        /// Permission bits.
        mode: u16,
        /// Owning uid and gid.
        owner: Owner,
    },
    /// A regular file whose bytes stay on the host until the image is emitted.
    FileFromHost {
        /// Path inside the image.
        path: String,
        /// Permission bits.
        mode: u16,
        /// Host file holding the contents.
        source: PathBuf,
        /// Length the layout is planned for; `source` must still have it.
        len: u64,
        /// Owning uid and gid.
        owner: Owner,
    },
    /// A symbolic link.
    Symlink {
        /// Path inside the image.
        path: String,
        /// What the link points at, stored as given.
        target: String,
        /// Owning uid and gid.
        owner: Owner,
    },
    /// Another name for a regular file: one inode, one copy of the contents.
    HardLink {
        /// Path inside the image.
        path: String,
        /// Path of the file's own node, which is not another hard link.
        target: String,
    },
}

/// The uid and gid an inode is owned by. ext4 splits each into two 16-bit
/// fields; [`Owner::ROOT`] leaves all of them zero.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Owner {
    /// User id.
    pub uid: u32,
    /// Group id.
    pub gid: u32,
}

impl Owner {
    /// uid 0, gid 0.
    pub const ROOT: Owner = Owner::new(0, 0);

    /// An owner with these ids.
    #[must_use]
    pub const fn new(uid: u32, gid: u32) -> Self {
        Self { uid, gid }
    }
}

/// Deterministic superblock metadata to stamp into a built image.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BuildOptions {
    /// Filesystem UUID.
    pub uuid: [u8; 16],
    /// Volume label, zero-padded.
    pub volume_name: [u8; 16],
    /// Longest image to write, in bytes; `None` is as long as the format allows.
    pub max_len: Option<u64>,
}

impl BuildOptions {
    /// Sets the filesystem UUID.
    #[must_use]
    pub fn with_uuid(mut self, uuid: [u8; 16]) -> Self {
        self.uuid = uuid;
        self
    }

    /// Sets the volume label, truncated to 16 bytes.
    #[must_use]
    pub fn with_volume_name(mut self, volume_name: &[u8]) -> Self {
        let len = volume_name.len().min(self.volume_name.len());
        self.volume_name[..len].copy_from_slice(&volume_name[..len]);
        self
    }
}

impl Node {
    fn path(&self) -> &str {
        match self {
            Node::Dir { path, .. }
            | Node::FileFromHost { path, .. }
            | Node::Symlink { path, .. }
            | Node::HardLink { path, .. } => path,
        }
    }
}

/// One contiguous run of physical blocks backing a logical range of a file
/// (or the data blocks of a directory / long symlink). `len` is in blocks and
/// never exceeds a group's data region, so it always fits ext4's 15-bit
/// initialized-extent length.
#[derive(Debug, Clone, Copy)]
struct Extent {
    logical: u32,
    len: u32,
    phys: u32,
}

/// A little-endian byte writer over a fixed image buffer. Bounds-checked by
/// block-local slices (a bug returns/panics, never corrupts memory). Untouched
/// blocks are implicit zeros, so callers can emit only the sparse ranges they
/// actually wrote.
struct Image {
    total_blocks: u32,
    blocks: BTreeMap<u32, Box<[u8; BLOCK_SIZE_USIZE]>>,
}

impl Image {
    fn new(blocks: u32) -> Self {
        Self {
            total_blocks: blocks,
            blocks: BTreeMap::new(),
        }
    }
    fn put_u8(&mut self, off: usize, v: u8) {
        self.put_bytes(off, &[v]);
    }
    fn put_u16(&mut self, off: usize, v: u16) {
        self.put_bytes(off, &v.to_le_bytes());
    }
    fn put_u32(&mut self, off: usize, v: u32) {
        self.put_bytes(off, &v.to_le_bytes());
    }
    fn put_bytes(&mut self, off: usize, v: &[u8]) {
        let mut cursor = off;
        let mut remaining = v;
        while !remaining.is_empty() {
            let block = (cursor / BLOCK_SIZE_USIZE) as u32;
            let in_block = cursor % BLOCK_SIZE_USIZE;
            let take = (BLOCK_SIZE_USIZE - in_block).min(remaining.len());
            self.block_mut(block)[in_block..in_block + take].copy_from_slice(&remaining[..take]);
            cursor += take;
            remaining = &remaining[take..];
        }
    }
    fn block_off(&self, block: u32) -> usize {
        block as usize * BLOCK_SIZE_USIZE
    }
    fn read_bytes(&self, off: usize, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut cursor = off;
        let mut written = 0usize;
        while written < len {
            let block = (cursor / BLOCK_SIZE_USIZE) as u32;
            let in_block = cursor % BLOCK_SIZE_USIZE;
            let take = (BLOCK_SIZE_USIZE - in_block).min(len - written);
            if let Some(bytes) = self.blocks.get(&block) {
                out[written..written + take].copy_from_slice(&bytes[in_block..in_block + take]);
            }
            cursor += take;
            written += take;
        }
        out
    }
    fn set_bit(&mut self, base: usize, bit: usize) {
        let off = base + bit / 8;
        let block = (off / BLOCK_SIZE_USIZE) as u32;
        let in_block = off % BLOCK_SIZE_USIZE;
        self.block_mut(block)[in_block] |= 1u8 << (bit % 8);
    }
    fn emit_chunks<E, F>(&self, emit: &mut F) -> Result<(), E>
    where
        F: FnMut(u64, &[u8]) -> Result<(), E>,
    {
        let mut current_start: Option<u64> = None;
        let mut current_block = 0u32;
        let mut current_bytes = Vec::new();

        for (&block, bytes) in &self.blocks {
            if let Some(start) = current_start {
                if block == current_block + 1 {
                    current_block = block;
                    current_bytes.extend_from_slice(bytes.as_ref());
                    continue;
                }
                emit(start, &current_bytes)?;
                current_bytes.clear();
            }
            current_start = Some(self.block_off(block) as u64);
            current_block = block;
            current_bytes.extend_from_slice(bytes.as_ref());
        }

        if let Some(start) = current_start {
            emit(start, &current_bytes)?;
        }
        Ok(())
    }
    fn total_bytes(&self) -> u64 {
        self.total_blocks as u64 * BLOCK_SIZE as u64
    }
    fn block_mut(&mut self, block: u32) -> &mut [u8; BLOCK_SIZE_USIZE] {
        assert!(block < self.total_blocks, "write past the image");
        self.blocks
            .entry(block)
            .or_insert_with(|| Box::new([0u8; BLOCK_SIZE_USIZE]))
    }
}

// One parent→child link, recorded while the node list is consumed and wired
// into the parent's directory entries once every inode number is known.
struct ChildEdge {
    parent: u32,
    name: String,
    child: u32,
    ft: u8,
    // The child's normalized path, kept for the parent-is-not-a-directory
    // refusal so it can name the offending path rather than just the leaf.
    path: String,
}

// A planned inode: its number, kind, and the data blocks assigned to it.
struct Planned {
    ino: u32,
    kind: Kind,
    mode: u16,
    owner: Owner,
    parent: u32,
    // Physical extents backing this inode's data; empty for fast symlinks and
    // the (never-materialized) empty root. Directories carry exactly one.
    extents: Vec<Extent>,
    // Physical block numbers of the depth-1 extent-tree leaves, in logical
    // order. Empty when `extents` fits inline (≤ MAX_INLINE_EXTENTS); otherwise
    // one per LEAF_MAX_EXTENTS-sized chunk of `extents`.
    leaf_blocks: Vec<u32>,
    block_count: u32,
    size: u64,
    // A regular file's host path and length.
    source: Option<(PathBuf, usize)>,
    symlink_target: Option<String>,
    // Directory children: (name, child_ino, child_ft). Filled after planning.
    children: Vec<(String, u32, u8)>,
    links: u16,
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Dir,
    File,
    Symlink,
}

/// Emits a deterministic ext4 image containing `nodes`, plus the implicit root
/// directory, as sparse `(offset, bytes)` chunks. Returns the image length, so
/// the caller can size the destination file; bytes never emitted are zero.
pub fn emit_image<F>(nodes: Vec<Node>, options: &BuildOptions, mut emit: F) -> Result<u64, Error>
where
    F: FnMut(u64, &[u8]) -> std::io::Result<()>,
{
    // 1. Deterministic order: sort by path so inode numbers + block layout are
    //    a pure function of the input set.
    let mut sorted: Vec<(String, Node)> = nodes
        .into_iter()
        .map(|n| normalize(n.path()).map(|p| (p, n)))
        .collect::<Result<_, Error>>()?;
    sorted.sort_by(|a, b| a.0.cmp(&b.0));

    // 2. Assign inode numbers: root=2, then FIRST_INO.. in sorted order. A hard
    //    link has none of its own, so nothing can link to it or be inside it.
    let mut ino_of: BTreeMap<String, u32> = BTreeMap::new();
    ino_of.insert("/".to_string(), ROOT_INO);
    let mut next = FIRST_INO;
    for (path, node) in &sorted {
        let linked = matches!(node, Node::HardLink { .. });
        let ino = if linked { NO_INO } else { next };
        // `ino_of` already holds "/" → ROOT_INO, so a node re-claiming root or
        // any repeated path collides here and is refused before layout.
        if ino_of.insert(path.clone(), ino).is_some() {
            return Err(Error::DuplicatePath(path.clone()));
        }
        next += u32::from(!linked);
    }
    let inode_high = next;

    // 3. Build planned inodes (root first).
    let mut planned: Vec<Planned> = Vec::new();
    planned.push(Planned {
        ino: ROOT_INO,
        kind: Kind::Dir,
        mode: S_IFDIR | 0o755,
        owner: Owner::ROOT,
        parent: ROOT_INO,
        extents: Vec::new(),
        leaf_blocks: Vec::new(),
        block_count: 0,
        size: 0,
        source: None,
        symlink_target: None,
        children: Vec::new(),
        links: 2,
    });
    // Collected here so step 4 can validate and wire the tree without
    // re-walking the node list, which step 3 consumes.
    let mut child_edges: Vec<ChildEdge> = Vec::with_capacity(sorted.len());
    let mut links: Vec<(String, u32, String)> = Vec::new();
    for (path, node) in sorted {
        let ino = ino_of[&path];
        let parent_ino = *ino_of
            .get(&parent_of(&path))
            .ok_or_else(|| Error::MissingParent(path.clone()))?;
        let (kind, mode, owner, source, symlink_target, size, ft) = match node {
            Node::HardLink { target, .. } => {
                links.push((path, parent_ino, target));
                continue;
            }
            Node::Dir { mode, owner, .. } => (
                Kind::Dir,
                S_IFDIR | (mode & 0o7777),
                owner,
                None,
                None,
                0u64,
                FT_DIR,
            ),
            Node::FileFromHost { len, .. } if len > MAX_FILE_LEN => {
                return Err(Error::FileTooLarge { len });
            }
            Node::FileFromHost {
                mode,
                source,
                len,
                owner,
                ..
            } => (
                Kind::File,
                S_IFREG | (mode & 0o7777),
                owner,
                Some((source, len as usize)),
                None,
                len,
                FT_FILE,
            ),
            Node::Symlink { target, .. }
                if target.is_empty()
                    || target.len() >= BLOCK_SIZE_USIZE
                    || target.contains('\0') =>
            {
                return Err(Error::BadSymlinkTarget { len: target.len() });
            }
            Node::Symlink { target, owner, .. } => {
                let size = target.len() as u64;
                (
                    Kind::Symlink,
                    S_IFLNK | 0o777,
                    owner,
                    None,
                    Some(target),
                    size,
                    FT_SYMLINK,
                )
            }
        };
        child_edges.push(ChildEdge {
            parent: parent_ino,
            name: leaf_name(&path),
            child: ino,
            ft,
            path,
        });
        planned.push(Planned {
            ino,
            kind,
            mode,
            owner,
            parent: parent_ino,
            extents: Vec::new(),
            leaf_blocks: Vec::new(),
            block_count: 0,
            size,
            source,
            symlink_target,
            children: Vec::new(),
            links: if kind == Kind::Dir { 2 } else { 1 },
        });
    }

    // 4. Wire directory children + link counts. A dir's link count is
    //    2 (self "." + its entry in the parent) + one per child directory
    //    (each child's ".."). Order children by name for determinism.
    let index: BTreeMap<u32, usize> = planned
        .iter()
        .enumerate()
        .map(|(i, p)| (p.ino, i))
        .collect();
    for (path, parent, target) in links {
        let file = ino_of
            .get(&normalize(&target)?)
            .and_then(|ino| index.get(ino))
            .map(|&i| &mut planned[i])
            .filter(|file| file.kind == Kind::File);
        let Some(file) = file else {
            return Err(Error::BadHardLink(path));
        };
        if file.links >= MAX_LINKS {
            return Err(Error::TooManyNames { ino: file.ino });
        }
        file.links += 1;
        child_edges.push(ChildEdge {
            parent,
            name: leaf_name(&path),
            child: file.ino,
            ft: FT_FILE,
            path,
        });
    }
    for edge in child_edges {
        // The parent must be a directory. A file/symlink parent would leave this
        // node orphaned (no dirent references it), so refuse rather than emit an
        // unreachable inode. Root (ROOT_INO) is always a directory.
        let parent = index.get(&edge.parent).copied();
        let Some(pi) = parent.filter(|&pi| planned[pi].kind == Kind::Dir) else {
            return Err(Error::NotADirectory(edge.path));
        };
        planned[pi].children.push((edge.name, edge.child, edge.ft));
        if edge.ft == FT_DIR {
            if planned[pi].links >= MAX_LINKS {
                return Err(Error::TooManySubdirectories {
                    ino: planned[pi].ino,
                });
            }
            planned[pi].links += 1;
        }
    }
    for p in planned.iter_mut() {
        p.children.sort_by(|a, b| a.0.cmp(&b.0));
    }

    // 5. Compute data blocks per node.
    let mut data_blocks_total: u64 = 0;
    for p in planned.iter_mut() {
        let nblocks = match p.kind {
            Kind::Dir => {
                // Linear (non-htree) directory: "." + ".." + children pack into
                // as many blocks as they need, none crossing a block boundary.
                // The kernel and the fs_ext4 reader read this without an htree
                // index. A directory large enough to fragment past the extent
                // tree fails as `FileTooFragmented`, same as an oversized file.
                let nblocks = dir_block_count(&p.children);
                p.size = nblocks as u64 * BLOCK_SIZE as u64;
                nblocks
            }
            Kind::File => file_blocks(p.size),
            Kind::Symlink => {
                // Fast symlink: a target that fits strictly inside the 60-byte
                // i_block lives there with no data block. The boundary is `< 60`,
                // not `<= 60`: a 60-byte target fills i_block exactly, and readers
                // treat `i_size >= 60` as a slow symlink read from a data block —
                // so an inline 60-byte target reads back truncated.
                if p.size < 60 { 0 } else { file_blocks(p.size) }
            }
        };
        p.block_count = nblocks;
        data_blocks_total += nblocks as u64;
    }

    // 6. Resolve geometry. A file whose data fragments past the four inline
    //    extents needs depth-1 extent-tree leaf blocks, which occupy
    //    data-region blocks of their own and so feed back into the sizing.
    //    Growing the image can also reduce the leaves needed, so the
    //    reservation only ever grows and a surplus block is left free.
    let mut meta_blocks: u64 = 0;
    let layout = loop {
        let mut layout = Layout::plan(inode_high, data_blocks_total + meta_blocks)?;
        let mut alloc = RegionAllocator::new(&layout);
        let mut needed = 0u64;
        for p in &planned {
            if p.block_count > 0 {
                needed += leaves_for(alloc.take(p.block_count).len()) as u64;
            }
        }
        if needed <= meta_blocks {
            layout.used_data_blocks = data_blocks_total + needed;
            break layout;
        }
        meta_blocks = needed;
    };

    let len = u64::from(layout.total_blocks) * u64::from(BLOCK_SIZE);
    if let Some(limit) = options.max_len.filter(|limit| len > *limit) {
        return Err(Error::DiskTooLarge { len, limit });
    }

    // 7. Allocate for real from one shared cursor: every inode's data extents
    //    first (inode order), then the extent-tree leaf blocks for the files
    //    that need them. Leaves land right after the data — exactly the
    //    `data_blocks_total + meta_blocks` the layout was sized for.
    let mut alloc = RegionAllocator::new(&layout);
    for p in planned.iter_mut() {
        if p.block_count > 0 {
            p.extents = alloc.take(p.block_count);
        }
    }
    for p in planned.iter_mut() {
        if p.extents.len() <= MAX_INLINE_EXTENTS {
            continue;
        }
        if p.extents.len() > MAX_TREE_EXTENTS {
            // Would need a depth-2 tree (>170 GiB single file) — not supported.
            return Err(Error::FileTooFragmented {
                ino: p.ino,
                extents: p.extents.len(),
            });
        }
        for _ in 0..leaves_for(p.extents.len()) {
            p.leaf_blocks.push(alloc.take(1)[0].phys);
        }
    }

    // 8. Emit.
    let mut img = Image::new(layout.total_blocks);
    write_superblock(&mut img, &layout, options);
    write_group_descs(&mut img, &layout, &planned);
    write_bitmaps(&mut img, &layout);
    write_backups(&mut img, &layout);

    // Inode writes stay sequential: multiple inodes share a 4 KiB inode-table
    // block, so parallel writers would race on the same block.
    for p in &planned {
        write_inode(&mut img, &layout, p);
    }

    for p in &planned {
        match p.kind {
            Kind::Dir => write_dir_blocks(&mut img, p),
            Kind::Symlink => {
                // A fast symlink has no extent; its target is in the inode.
                if let (Some(ext), Some(target)) = (p.extents.first(), &p.symlink_target) {
                    let off = img.block_off(ext.phys);
                    img.put_bytes(off, target.as_bytes());
                }
            }
            Kind::File => {}
        }
    }

    img.emit_chunks(&mut emit)?;
    for p in &planned {
        if let Some((source, len)) = &p.source {
            host_file::emit_host_file_blocks(&mut emit, &img, p, source, *len)?;
        }
    }
    Ok(img.total_bytes())
}

fn ceil_div_u32(a: u32, b: u32) -> u32 {
    a.div_ceil(b)
}

fn round_up_8(x: u32) -> u32 {
    (x + 7) & !7
}

/// Extent-tree leaf blocks needed to hold `num_extents`: zero when they fit
/// inline in the inode (≤ MAX_INLINE_EXTENTS), else one leaf per
/// LEAF_MAX_EXTENTS-sized chunk (a depth-1 tree).
fn leaves_for(num_extents: usize) -> usize {
    if num_extents <= MAX_INLINE_EXTENTS {
        0
    } else {
        num_extents.div_ceil(LEAF_MAX_EXTENTS)
    }
}

/// Block index (0-based) each ordered dirent lands in for a linear directory:
/// "." , "..", then `children` in order. An entry never crosses a block
/// boundary, so a block that can't fit the next entry pads out and the entry
/// starts the following block. The returned vec is parallel to the entry
/// sequence [`write_dir_blocks`] emits, so sizing and writing never disagree.
fn dir_block_layout(children: &[(String, u32, u8)]) -> Vec<u32> {
    // "." and ".." lead every directory; both encode to a 12-byte dirent.
    let name_lens = [1usize, 2]
        .into_iter()
        .chain(children.iter().map(|(name, _, _)| name.len()));
    let mut blocks = Vec::new();
    let mut blk = 0u32;
    let mut used = 0usize;
    for nl in name_lens {
        let need = dirent_len(nl);
        if used + need > BLOCK_SIZE as usize {
            blk += 1;
            used = 0;
        }
        used += need;
        blocks.push(blk);
    }
    blocks
}

/// Number of 4 KiB blocks a linear directory of `children` occupies.
fn dir_block_count(children: &[(String, u32, u8)]) -> u32 {
    dir_block_layout(children)
        .last()
        .map_or(1, |&last| last + 1)
}

/// Data blocks a file of at most [`MAX_FILE_LEN`] bytes, or a slow symlink,
/// occupies.
fn file_blocks(size: u64) -> u32 {
    size.div_ceil(BLOCK_SIZE as u64) as u32
}

fn dirent_len(name_len: usize) -> usize {
    // 8-byte header + name, rounded up to 4.
    (8 + name_len + 3) & !3
}

fn write_superblock(img: &mut Image, layout: &Layout, options: &BuildOptions) {
    let sb = 1024usize;
    let free_inodes = layout.inode_slots - layout.used_inodes;

    img.put_u32(sb, layout.inode_slots); // s_inodes_count
    img.put_u32(sb + 0x04, layout.total_blocks); // s_blocks_count_lo
    let free_blocks: u32 = (0..layout.groups).map(|g| layout.free_data_blocks(g)).sum();
    img.put_u32(sb + 0x0C, free_blocks); // s_free_blocks_count_lo
    img.put_u32(sb + 0x10, free_inodes); // s_free_inodes_count
    img.put_u32(sb + 0x14, 0); // s_first_data_block (0 for 4 KiB)
    img.put_u32(sb + 0x18, 2); // s_log_block_size: 1024<<2 = 4096
    img.put_u32(sb + 0x1C, 2); // s_log_cluster_size
    img.put_u32(sb + 0x20, BLOCKS_PER_GROUP); // s_blocks_per_group
    img.put_u32(sb + 0x24, BLOCKS_PER_GROUP); // s_clusters_per_group
    img.put_u32(sb + 0x28, layout.inodes_per_group); // s_inodes_per_group
    img.put_u16(sb + 0x38, EXT4_MAGIC);
    img.put_u16(sb + 0x3A, 1); // s_state: cleanly unmounted
    img.put_u16(sb + 0x3C, 1); // s_errors: continue
    img.put_u16(sb + 0x36, 0xFFFF); // s_max_mnt_count = -1
    img.put_u32(sb + 0x4C, 1); // s_rev_level: dynamic
    img.put_u32(sb + 0x54, FIRST_INO); // s_first_ino
    img.put_u16(sb + 0x58, INODE_SIZE); // s_inode_size
    img.put_u16(sb + 0x5A, 0); // s_block_group_nr (primary)
    img.put_u32(sb + 0x60, INCOMPAT_FILETYPE_EXTENTS); // s_feature_incompat
    img.put_bytes(sb + 0x68, &options.uuid);
    img.put_bytes(sb + 0x78, &options.volume_name);
    // s_feature_ro_compat left 0 (no sparse_super: SB+GDT backups sit at the
    // start of every group).
}

fn write_group_descs(img: &mut Image, layout: &Layout, planned: &[Planned]) {
    for g in 0..layout.groups {
        let gd = img.block_off(1) + g as usize * 32; // 32-byte descriptors in the GDT
        img.put_u32(gd, layout.block_bitmap(g));
        img.put_u32(gd + 0x04, layout.inode_bitmap(g));
        img.put_u32(gd + 0x08, layout.inode_table(g));
        img.put_u16(gd + 0x0C, layout.free_data_blocks(g) as u16); // bg_free_blocks_count_lo
        img.put_u16(gd + 0x0E, group_free_inodes(layout, g) as u16);
        img.put_u16(gd + 0x10, group_used_dirs(layout, planned, g) as u16);
    }
}

/// Count inode slots in group `g` that are past `used_inodes` (hence free).
fn group_free_inodes(layout: &Layout, g: u32) -> u32 {
    let base = g * layout.inodes_per_group; // ino = base + local + 1
    (0..layout.inodes_per_group)
        .filter(|local| base + local + 1 > layout.used_inodes)
        .count() as u32
}

fn group_used_dirs(layout: &Layout, planned: &[Planned], g: u32) -> u32 {
    planned
        .iter()
        .filter(|p| p.kind == Kind::Dir && layout.locate_inode(p.ino).0 == g)
        .count() as u32
}

fn write_bitmaps(img: &mut Image, layout: &Layout) {
    for g in 0..layout.groups {
        // Block bitmap: every block in the group is in use (metadata + data,
        // plus padding past the image end in the final partial group) except
        // any unused tail of its data region.
        let bb = img.block_off(layout.block_bitmap(g));
        let free = layout.free_data_blocks(g);
        let free_start = layout.group_end(g) - free - layout.group_start(g);
        for b in 0..BLOCKS_PER_GROUP {
            if !(free_start..free_start + free).contains(&b) {
                img.set_bit(bb, b as usize);
            }
        }
        // Inode bitmap: mark occupied inode slots used, pad the rest of the
        // bitmap block used (bits past inodes_per_group are not real inodes).
        let ib = img.block_off(layout.inode_bitmap(g));
        let base = g * layout.inodes_per_group;
        for local in 0..layout.inodes_per_group {
            if base + local < layout.used_inodes {
                img.set_bit(ib, local as usize);
            }
        }
        for pad in layout.inodes_per_group..(BLOCK_SIZE * 8) {
            img.set_bit(ib, pad as usize);
        }
    }
}

/// Copy the primary superblock + group-descriptor table into the backup slot at
/// the start of every group past 0 (no sparse_super feature is set, so a reader
/// expects a backup in each group). Kernel read-only mounts trust the primary;
/// the backups keep the image self-consistent for offline tools.
fn write_backups(img: &mut Image, layout: &Layout) {
    let sb_primary = img.read_bytes(1024, 1024);
    let gdt_bytes = layout.gdt_blocks as usize * BLOCK_SIZE_USIZE;
    let gdt_primary = img.read_bytes(img.block_off(1), gdt_bytes);
    for g in 1..layout.groups {
        let sb_off = img.block_off(layout.group_start(g));
        img.put_bytes(sb_off, &sb_primary);
        img.put_u16(sb_off + 0x5A, g as u16); // s_block_group_nr in the backup
        let gdt_off = img.block_off(layout.group_start(g) + 1);
        img.put_bytes(gdt_off, &gdt_primary);
    }
}

fn write_inode(img: &mut Image, layout: &Layout, p: &Planned) {
    let (g, local) = layout.locate_inode(p.ino);
    let off = img.block_off(layout.inode_table(g)) + local as usize * INODE_SIZE as usize;
    img.put_u16(off, p.mode);
    img.put_u16(off + 0x02, p.owner.uid as u16); // i_uid (low 16 bits)
    img.put_u32(off + 0x04, (p.size & 0xFFFF_FFFF) as u32); // size_lo
    // atime/ctime/mtime/dtime = 0 (determinism).
    img.put_u16(off + 0x18, p.owner.gid as u16); // i_gid (low 16 bits)
    img.put_u16(off + 0x1A, p.links);
    // i_blocks counts data blocks + extent-tree leaf blocks (both occupy disk).
    let sectors = (p.block_count + p.leaf_blocks.len() as u32) * (BLOCK_SIZE / 512);
    img.put_u32(off + 0x1C, sectors); // i_blocks_lo
    // osd2.linux2: l_i_blocks_high (0x74) and l_i_file_acl_high (0x76) stay
    // zero; the high halves of the ids follow them.
    img.put_u16(off + 0x78, (p.owner.uid >> 16) as u16); // l_i_uid_high
    img.put_u16(off + 0x7A, (p.owner.gid >> 16) as u16); // l_i_gid_high
    img.put_u16(off + 0x80, 32); // i_extra_isize

    if p.kind == Kind::Symlink && p.extents.is_empty() {
        // Fast symlink: raw target in i_block, no extents flag.
        let target = p.symlink_target.clone().unwrap_or_default();
        img.put_bytes(off + 0x28, target.as_bytes());
        return;
    }

    img.put_u32(off + 0x20, EXTENTS_FL);
    let eh = off + 0x28;
    if p.leaf_blocks.is_empty() {
        // Leaf inode: header (depth 0) + up to four inline data extents.
        write_extent_header(
            img,
            eh,
            p.extents.len() as u16,
            MAX_INLINE_EXTENTS as u16,
            0,
        );
        for (i, ext) in p.extents.iter().enumerate() {
            write_extent(img, eh + 12 + i * 12, ext);
        }
    } else {
        // Depth-1 root: header (depth 1) + up to four inline index entries; the
        // data extents live in the leaf blocks.
        write_extent_header(
            img,
            eh,
            p.leaf_blocks.len() as u16,
            MAX_INLINE_EXTENTS as u16,
            1,
        );
        write_extent_leaves(img, eh, p);
    }
}

/// Write an `ext4_extent_header` (12 bytes) at `off`.
fn write_extent_header(img: &mut Image, off: usize, entries: u16, max: u16, depth: u16) {
    img.put_u16(off, EXTENT_MAGIC); // eh_magic
    img.put_u16(off + 0x02, entries); // eh_entries
    img.put_u16(off + 0x04, max); // eh_max
    img.put_u16(off + 0x06, depth); // eh_depth
    img.put_u32(off + 0x08, 0); // eh_generation
}

/// Write an `ext4_extent` (12 bytes) at `off`.
fn write_extent(img: &mut Image, off: usize, ext: &Extent) {
    img.put_u32(off, ext.logical); // ee_block
    img.put_u16(off + 0x04, ext.len as u16); // ee_len (<= 32768, always initialized)
    img.put_u16(off + 0x06, 0); // ee_start_hi
    img.put_u32(off + 0x08, ext.phys); // ee_start_lo
}

/// Fill a depth-1 tree: one `ext4_extent_idx` in the inode per leaf, and each
/// leaf block's own header + its slice of `p.extents`.
fn write_extent_leaves(img: &mut Image, inode_header: usize, p: &Planned) {
    for (li, &leaf_phys) in p.leaf_blocks.iter().enumerate() {
        let start = li * LEAF_MAX_EXTENTS;
        let end = ((li + 1) * LEAF_MAX_EXTENTS).min(p.extents.len());
        let chunk = &p.extents[start..end];

        // Index entry inline in the inode: the leaf's first logical block +
        // its physical block number.
        let idx = inode_header + 12 + li * 12;
        img.put_u32(idx, chunk[0].logical); // ei_block
        img.put_u32(idx + 0x04, leaf_phys); // ei_leaf_lo
        img.put_u16(idx + 0x08, 0); // ei_leaf_hi
        img.put_u16(idx + 0x0A, 0); // ei_unused

        // The leaf block: its own header (depth 0) + the chunk's extents.
        let lo = img.block_off(leaf_phys);
        write_extent_header(img, lo, chunk.len() as u16, LEAF_MAX_EXTENTS as u16, 0);
        for (i, ext) in chunk.iter().enumerate() {
            write_extent(img, lo + 12 + i * 12, ext);
        }
    }
}

fn write_dir_blocks(img: &mut Image, p: &Planned) {
    // Physical blocks backing this directory, in logical order.
    let phys: Vec<u32> = p
        .extents
        .iter()
        .flat_map(|ext| (0..ext.len).map(move |i| ext.phys + i))
        .collect();
    if phys.is_empty() {
        return;
    }
    // Entries in the exact order `dir_block_layout` assumed: "." , "..", children.
    let mut entries: Vec<(u32, &str, u8)> = Vec::with_capacity(2 + p.children.len());
    entries.push((p.ino, ".", FT_DIR));
    entries.push((p.parent, "..", FT_DIR));
    entries.extend(
        p.children
            .iter()
            .map(|(name, ino, ft)| (*ino, name.as_str(), *ft)),
    );
    let layout = dir_block_layout(&p.children);
    debug_assert_eq!(entries.len(), layout.len());

    let mut cur = 0u32;
    let mut pos = 0usize;
    for (i, (ino, name, ft)) in entries.iter().enumerate() {
        let blk = layout[i];
        if blk != cur {
            cur = blk;
            pos = 0;
        }
        // The last entry in each block pads its rec_len to the block end, so no
        // dirent straddles a block boundary (an ext4 linear-directory invariant).
        let last_in_block = i + 1 == entries.len() || layout[i + 1] != blk;
        let base = img.block_off(phys[blk as usize]);
        pos += put_dirent(img, base + pos, *ino, name, *ft, last_in_block);
    }
}

/// Write a directory entry; if `last`, its rec_len spans to the block end.
/// Returns the rec_len consumed.
fn put_dirent(img: &mut Image, off: usize, ino: u32, name: &str, ft: u8, last: bool) -> usize {
    let block_start = off - (off % BLOCK_SIZE as usize);
    let used = off - block_start;
    let rec_len = if last {
        BLOCK_SIZE_USIZE - used
    } else {
        dirent_len(name.len())
    };
    img.put_u32(off, ino);
    img.put_u16(off + 0x04, rec_len as u16);
    img.put_u8(off + 0x06, name.len() as u8);
    img.put_u8(off + 0x07, ft);
    img.put_bytes(off + 0x08, name.as_bytes());
    rec_len
}

// ── path helpers ────────────────────────────────────────────────────────────

fn normalize(path: &str) -> Result<String, Error> {
    if !path.starts_with('/') {
        return Err(Error::BadPath(path.to_string()));
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok("/".to_string());
    }
    // Every component must be a valid directory-entry name: no empty segment
    // (`//`), no `.`/`..` (would alias another path or escape), and no NUL
    // (un-representable in an ext4 dirent). `trimmed[1..]` drops the leading '/'.
    for seg in trimmed[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains('\0') {
            return Err(Error::BadPath(path.to_string()));
        }
        if seg.len() > MAX_NAME_LEN {
            return Err(Error::NameTooLong { len: seg.len() });
        }
    }
    Ok(trimmed.to_string())
}

fn parent_of(path: &str) -> String {
    match path.rfind('/') {
        Some(0) => "/".to_string(),
        Some(i) => path[..i].to_string(),
        None => "/".to_string(),
    }
}

fn leaf_name(path: &str) -> String {
    match path.rfind('/') {
        Some(i) => path[i + 1..].to_string(),
        None => path.to_string(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::{Path, PathBuf};

    use super::{BuildOptions, Node, Owner, emit_image};
    use crate::Error;

    /// The whole image in memory.
    fn build_image(nodes: Vec<Node>, options: &BuildOptions) -> Result<Vec<u8>, Error> {
        let mut image = Vec::new();
        let total = emit_image(nodes, options, |offset, bytes| {
            let end = offset as usize + bytes.len();
            if image.len() < end {
                image.resize(end, 0);
            }
            image[offset as usize..end].copy_from_slice(bytes);
            Ok(())
        })?;
        image.resize(total as usize, 0);
        Ok(image)
    }

    /// A directory of host files, removed on drop.
    pub(crate) struct Spool(pub(crate) PathBuf);

    impl Spool {
        pub(crate) fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("tm-oci-{}-{name}", std::process::id()));
            std::fs::create_dir_all(&dir).expect("spool");
            Self(dir)
        }

        fn file(&self, path: &str, data: &[u8]) -> Node {
            let source = self.0.join(path.trim_start_matches('/'));
            std::fs::write(&source, data).expect("spool file");
            host(path, &source, data.len() as u64)
        }
    }

    impl Drop for Spool {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn host(path: &str, source: &Path, len: u64) -> Node {
        Node::FileFromHost {
            path: path.into(),
            mode: 0o644,
            source: source.into(),
            len,
            owner: Owner::ROOT,
        }
    }

    #[test]
    fn build_options_stamp_superblock_uuid_and_volume_name() {
        let uuid = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let image = build_image(
            Vec::new(),
            &BuildOptions::default()
                .with_uuid(uuid)
                .with_volume_name(b"oci-rootfs"),
        )
        .expect("build image");

        assert_eq!(&image[1024 + 0x68..1024 + 0x78], &uuid);
        assert_eq!(&image[1024 + 0x78..1024 + 0x82], b"oci-rootfs");
    }

    fn u16_at(image: &[u8], off: usize) -> u32 {
        u32::from(u16::from_le_bytes([image[off], image[off + 1]]))
    }

    fn u32_at(image: &[u8], off: usize) -> u32 {
        u32::from_le_bytes(image[off..off + 4].try_into().unwrap())
    }

    /// `(superblock free blocks, per-group (descriptor free, bitmap zero bits))`.
    fn free_block_accounting(image: &[u8]) -> (u32, Vec<(u32, u32)>) {
        let block = super::BLOCK_SIZE_USIZE;
        let blocks = u32_at(image, 1024 + 0x04);
        let groups = blocks.div_ceil(super::BLOCKS_PER_GROUP);
        let per_group = (0..groups)
            .map(|g| {
                let gd = block + g as usize * 32;
                let bitmap = u32_at(image, gd) as usize * block;
                let zero_bits = (0..super::BLOCKS_PER_GROUP as usize)
                    .filter(|bit| image[bitmap + bit / 8] & (1 << (bit % 8)) == 0)
                    .count() as u32;
                (u16_at(image, gd + 0x0C), zero_bits)
            })
            .collect();
        (u32_at(image, 1024 + 0x0C), per_group)
    }

    #[test]
    fn a_default_image_is_deterministic_and_sized_to_its_tree() {
        let spool = Spool::new("deterministic");
        let files: Vec<Node> = (0..300u32)
            .map(|i| spool.file(&format!("/f{i}"), &vec![i as u8; 5_000]))
            .collect();
        let tree = || files.clone();
        let a = build_image(tree(), &BuildOptions::default()).expect("image");
        let b = build_image(tree(), &BuildOptions::default()).expect("image");
        assert_eq!(a, b, "two builds of one tree must be byte-identical");
        // 300 files of 2 blocks each, plus the metadata of the one group.
        let data_blocks = 300 * 2;
        let blocks = a.len() / super::BLOCK_SIZE_USIZE;
        assert!(
            blocks >= data_blocks,
            "{blocks} blocks < {data_blocks} of data"
        );
        assert!(
            blocks < data_blocks + 200,
            "{blocks} blocks: the image carries slack beyond its metadata"
        );
        let inodes = u32_at(&a, 1024);
        assert!(inodes >= 300 + 11, "{inodes} inode slots for 300 files");
        assert_eq!(
            u32_at(&a, 1024 + 0x0C),
            0,
            "a default image has no free blocks"
        );
    }

    #[test]
    fn a_default_image_has_no_free_space() {
        let spool = Spool::new("no-free-space");
        let image = build_image(
            vec![spool.file("/data", &[7; 10_000])],
            &BuildOptions::default(),
        )
        .expect("image");
        let (sb_free, groups) = free_block_accounting(&image);
        assert_eq!(sb_free, 0);
        assert!(
            groups.iter().all(|&(gd, bits)| gd == 0 && bits == 0),
            "{groups:?}"
        );
    }

    #[test]
    fn a_file_lands_in_its_extent_with_its_mode_and_owner() {
        let spool = Spool::new("contents");
        let data: Vec<u8> = (0..super::BLOCK_SIZE_USIZE + 31).map(|i| i as u8).collect();
        let Node::FileFromHost { source, len, .. } = spool.file("/hello", &data) else {
            unreachable!()
        };
        let nodes = vec![Node::FileFromHost {
            path: "/hello".into(),
            mode: 0o4755,
            source,
            len,
            owner: Owner::new(70_000, 1000),
        }];
        let image = build_image(nodes, &BuildOptions::default()).expect("image");
        let block = super::BLOCK_SIZE_USIZE;
        let inode = u32_at(&image, block + 0x08) as usize * block
            + (super::FIRST_INO as usize - 1) * super::INODE_SIZE as usize;
        assert_eq!(u16_at(&image, inode), 0o104755);
        assert_eq!(u16_at(&image, inode + 0x02), 70_000 & 0xFFFF);
        assert_eq!(u16_at(&image, inode + 0x78), 70_000 >> 16);
        assert_eq!(u16_at(&image, inode + 0x18), 1000);
        assert_eq!(u32_at(&image, inode + 0x04) as usize, data.len());
        let start = u32_at(&image, inode + 0x28 + 12 + 8) as usize * block;
        assert_eq!(&image[start..start + data.len()], &data[..]);
    }

    #[test]
    fn a_host_file_that_is_gone_or_changed_length_fails_the_image() {
        let spool = Spool::new("changed");
        let Node::FileFromHost { source, .. } = spool.file("/f", &[1; 100]) else {
            unreachable!()
        };
        let missing = spool.0.join("missing");
        for (source, len) in [(&source, 101), (&source, 99), (&missing, 100)] {
            let got = build_image(vec![host("/f", source, len)], &BuildOptions::default());
            assert!(
                matches!(got, Err(Error::HostFileChanged { .. })),
                "{source:?} {len}: {got:?}"
            );
        }
    }

    #[test]
    fn a_sink_error_is_returned() {
        let got = emit_image(Vec::new(), &BuildOptions::default(), |_, _| {
            Err(std::io::Error::other("synthetic sink failure"))
        });
        let err = got.expect_err("sink error must surface");
        assert_eq!(err.to_string(), "synthetic sink failure");
    }

    fn dir(path: String) -> super::Node {
        super::Node::Dir {
            path,
            mode: 0o755,
            owner: super::Owner::ROOT,
        }
    }

    #[test]
    fn a_path_component_past_the_dirent_name_limit_is_refused() {
        let at_limit = vec![dir(format!("/{}", "a".repeat(255)))];
        build_image(at_limit, &BuildOptions::default()).expect("255 bytes is valid");

        let over = vec![dir(format!("/{}", "a".repeat(256)))];
        let err = build_image(over, &BuildOptions::default()).expect_err("256 bytes is refused");
        assert!(matches!(err, Error::NameTooLong { len: 256 }));
        assert!(!err.to_string().contains("aaaa"), "the name is not echoed");
    }

    /// Adding the one extent-tree leaf here grows the image to six groups,
    /// whose smaller inode tables then fit `/a` in four extents: no leaf.
    #[test]
    fn a_leaf_that_stops_being_needed_at_a_group_boundary_stays_free() {
        let spool = Spool::new("fixpoint");
        let sparse = |path: &str, blocks: u64| {
            let source = spool.0.join(&path[1..]);
            let len = blocks * super::BLOCK_SIZE_USIZE as u64;
            std::fs::File::create(&source)
                .and_then(|file| file.set_len(len))
                .expect("sparse file");
            host(path, &source, len)
        };
        // With the three root directory blocks, exactly five groups of data.
        let (a, b) = (131_005, 32_747);
        let mut nodes = vec![sparse("/a", a), sparse("/b", b)];
        nodes.extend((0..1000).map(|i| Node::Symlink {
            path: format!("/s{i:03}"),
            target: "a".into(),
            owner: Owner::ROOT,
        }));
        // Zero chunks are dropped: the file contents are all zero.
        let mut chunks = std::collections::BTreeMap::new();
        emit_image(nodes, &BuildOptions::default(), |offset, bytes| {
            if bytes.iter().any(|&b| b != 0) {
                chunks.insert(offset, bytes.to_vec());
            }
            Ok(())
        })
        .expect("image");
        let block = super::BLOCK_SIZE_USIZE as u64;
        let at = |offset: u64| {
            chunks
                .range(..=offset)
                .next_back()
                .and_then(|(start, bytes)| bytes.get((offset - start) as usize))
                .copied()
                .unwrap_or(0)
        };
        let word = |offset: u64| u32::from_le_bytes(std::array::from_fn(|i| at(offset + i as u64)));
        let total = word(1024 + 0x04);
        assert_eq!(total.div_ceil(super::BLOCKS_PER_GROUP), 6);
        let zero_bits: u32 = (0..6)
            .map(|g| {
                let bitmap = u64::from(word(block + g * 32)) * block;
                (0..block)
                    .map(|i| at(bitmap + i).count_zeros())
                    .sum::<u32>()
            })
            .sum();
        let prefix = 15;
        let free = total - 6 * prefix - (3 + a + b) as u32;
        assert_eq!((word(1024 + 0x0C), zero_bits), (free, free));
    }

    fn link(target: &str) -> Vec<Node> {
        vec![Node::Symlink {
            path: "/l".into(),
            target: target.into(),
            owner: Owner::ROOT,
        }]
    }

    #[test]
    fn a_symlink_target_that_is_empty_has_nul_or_fills_a_block_is_refused() {
        for target in [
            String::new(),
            "a\0b".into(),
            "x".repeat(4096),
            "x".repeat(1 << 20),
        ] {
            let got = build_image(link(&target), &BuildOptions::default());
            assert!(
                matches!(got, Err(Error::BadSymlinkTarget { len }) if len == target.len()),
                "{} bytes: {:?}",
                target.len(),
                got.map(|image| image.len())
            );
        }
        build_image(link(&"x".repeat(4095)), &BuildOptions::default()).expect("4095 bytes");
    }

    #[test]
    #[should_panic(expected = "past the image")]
    fn writing_past_the_image_panics() {
        super::Image::new(1).put_u8(super::BLOCK_SIZE_USIZE, 1);
    }

    #[test]
    fn a_file_needing_the_large_file_feature_is_refused() {
        let largest = i32::MAX as u64;
        let build = |len| {
            let nodes = vec![host("/f", Path::new("/nonexistent"), len)];
            emit_image(nodes, &BuildOptions::default(), |_, _| Ok(()))
        };
        for len in [largest + 1, 1 << 50] {
            let got = build(len);
            assert!(
                matches!(got, Err(Error::FileTooLarge { len: l }) if l == len),
                "{got:?}"
            );
        }
        // The largest allowed length gets as far as opening the file.
        assert!(matches!(build(largest), Err(Error::HostFileChanged { .. })));
    }

    #[test]
    fn a_directory_takes_64998_subdirectories_and_no_more() {
        let tree = |subdirectories| {
            let mut nodes = vec![dir("/d".into())];
            nodes.extend((0..subdirectories).map(|i| dir(format!("/d/{i}"))));
            emit_image(nodes, &BuildOptions::default(), |_, _| Ok(()))
        };
        tree(64_998).expect("65000 links");
        let got = tree(64_999);
        assert!(
            matches!(got, Err(Error::TooManySubdirectories { .. })),
            "{got:?}"
        );
    }

    fn hardlink(path: &str, target: &str) -> Node {
        Node::HardLink {
            path: path.into(),
            target: target.into(),
        }
    }

    /// Where an inode of the first group is in the image.
    fn inode_at(image: &[u8], ino: u32) -> usize {
        let block = super::BLOCK_SIZE_USIZE;
        u32_at(image, block + 0x08) as usize * block
            + (ino as usize - 1) * super::INODE_SIZE as usize
    }

    /// The first block of an inode with inline extents.
    fn first_block(image: &[u8], ino: u32) -> usize {
        u32_at(image, inode_at(image, ino) + 0x28 + 12 + 8) as usize * super::BLOCK_SIZE_USIZE
    }

    /// `(name, inode, type)` of each entry in a one-block directory, less the dots.
    fn entries(image: &[u8], ino: u32) -> Vec<(String, u32, u8)> {
        let block = first_block(image, ino);
        let mut found = Vec::new();
        let mut at = block;
        while at < block + super::BLOCK_SIZE_USIZE {
            let name = &image[at + 8..at + 8 + image[at + 6] as usize];
            let name = String::from_utf8(name.to_vec()).expect("utf-8 name");
            found.push((name, u32_at(image, at), image[at + 7]));
            at += u16_at(image, at + 4) as usize;
        }
        found.split_off(2)
    }

    #[test]
    fn two_names_share_one_inode_and_its_data() {
        let spool = Spool::new("two-names");
        let data = [7; 3 * super::BLOCK_SIZE_USIZE];
        let file = spool.file("/m", &data);
        let alone = build_image(vec![file.clone()], &BuildOptions::default()).expect("one name");
        // One name sorts before the file, one after.
        let mut nodes = vec![hardlink("/a", "/m"), file, hardlink("/z", "/m")];
        let image = build_image(nodes.clone(), &BuildOptions::default()).expect("three names");
        assert_eq!(image.len(), alone.len());
        let ino = super::FIRST_INO;
        assert_eq!(
            entries(&image, super::ROOT_INO),
            ["a", "m", "z"].map(|name| (name.to_owned(), ino, super::FT_FILE))
        );
        let start = first_block(&image, ino);
        assert_eq!(&image[start..start + data.len()], &data);
        nodes.reverse();
        let reversed = build_image(nodes, &BuildOptions::default()).expect("reversed");
        assert_eq!(image, reversed);
    }

    #[test]
    fn link_count_matches_names() {
        let spool = Spool::new("link-count");
        let nodes = vec![
            spool.file("/linked", b"1"),
            spool.file("/single", b"2"),
            dir("/d".into()),
            hardlink("/d/x", "/linked"),
            hardlink("/y", "/linked"),
        ];
        let image = build_image(nodes, &BuildOptions::default()).expect("image");
        let links: Vec<_> = entries(&image, super::ROOT_INO)
            .into_iter()
            .map(|(name, ino, _)| (name, u16_at(&image, inode_at(&image, ino) + 0x1A)))
            .collect();
        let expected = [("d", 2), ("linked", 3), ("single", 1), ("y", 3)];
        assert_eq!(
            links,
            expected.map(|(name, count)| (name.to_owned(), count))
        );
        // The file and 64,999 links are 65,000 names, the most ext4 counts.
        for (links, ok) in [(64_999, true), (65_000, false)] {
            let mut nodes = vec![spool.file("/f", b"1")];
            nodes.extend((0..links).map(|i| hardlink(&format!("/{i}"), "/f")));
            let got = emit_image(nodes, &BuildOptions::default(), |_, _| Ok(()));
            match got {
                Err(Error::TooManyNames { .. }) => assert!(!ok),
                got => assert!(ok && got.is_ok(), "{got:?}"),
            }
        }
    }

    #[test]
    fn writer_refuses_a_missing_or_directory_target() {
        let spool = Spool::new("bad-target");
        let build = |path: &str, target: &str| {
            let mut nodes = vec![
                spool.file("/f", b"1"),
                dir("/d".into()),
                hardlink("/a", "/f"),
                hardlink(path, target),
            ];
            nodes.extend(link("f"));
            build_image(nodes, &BuildOptions::default()).map(|image| image.len())
        };
        build("/h", "/f").expect("a file");
        for target in ["/none", "/d", "/", "/l", "/a", "/h", "/f/x"] {
            let got = build("/h", target);
            assert!(
                matches!(&got, Err(Error::BadHardLink(path)) if path == "/h"),
                "{target}: {got:?}"
            );
        }
        // The link's own path follows the rules of any other node's.
        for (path, target) in [("/f", "/f"), ("/d", "/f"), ("/a", "/f"), ("/", "/f")] {
            let got = build(path, target);
            assert!(
                matches!(got, Err(Error::DuplicatePath(_))),
                "{path}: {got:?}"
            );
        }
        for path in ["/f/x", "/a/x"] {
            let got = build(path, "/f");
            assert!(
                matches!(got, Err(Error::NotADirectory(_))),
                "{path}: {got:?}"
            );
        }
        assert!(matches!(build("/no/x", "/f"), Err(Error::MissingParent(_))));
        assert!(matches!(build("/h", "f"), Err(Error::BadPath(_))));
    }

    #[test]
    fn an_image_over_the_limit_is_refused_before_anything_is_written() {
        let spool = Spool::new("limit");
        let run = |max_len: Option<u64>| {
            let mut writes = 0;
            let options = BuildOptions {
                max_len,
                ..BuildOptions::default()
            };
            let got = emit_image(vec![spool.file("/f", &[1; 9000])], &options, |_, _| {
                writes += 1;
                Ok(())
            });
            (got, writes)
        };
        let len = run(None).0.expect("no limit");
        assert_eq!(run(Some(len)).0.expect("at the limit"), len);
        let (got, writes) = run(Some(len - 1));
        assert!(
            matches!(got, Err(Error::DiskTooLarge { len: l, limit }) if l == len && limit == len - 1),
            "{got:?}"
        );
        assert_eq!(writes, 0);
    }

    #[test]
    fn errors_quote_image_paths_and_keep_the_cause() {
        let escape = dir("/no/\u{1b}[2J".into());
        let err = build_image(vec![escape], &BuildOptions::default()).expect_err("no parent");
        assert!(!err.to_string().contains('\u{1b}'), "{err}");
        let gone = vec![host("/f", Path::new("/nonexistent"), 1)];
        let err = build_image(gone, &BuildOptions::default()).expect_err("no source");
        assert!(err.to_string().contains("No such file"), "{err}");
    }

    #[test]
    fn a_path_that_names_no_single_place_is_refused() {
        for bad in ["a", "/a//b", "/a/./b", "/a/../b", "/a\0b"] {
            let got = build_image(vec![directory(bad)], &BuildOptions::default());
            assert!(matches!(got, Err(Error::BadPath(_))), "{bad:?}");
        }
        let long = format!("/{}", "x".repeat(256));
        let got = build_image(vec![directory(&long)], &BuildOptions::default());
        assert!(matches!(got, Err(Error::NameTooLong { len: 256 })));
    }

    fn directory(path: &str) -> Node {
        Node::Dir {
            path: path.into(),
            mode: 0o755,
            owner: Owner::new(0, 0),
        }
    }

    /// A tree that uses each thing the writer can lay out: two block groups,
    /// a directory of several blocks, both kinds of symlink, hard links, and
    /// ids and mode bits that need their high halves.
    fn varied(spool: &Spool) -> Vec<Node> {
        let large: Vec<u8> = (0..3 * super::BLOCK_SIZE_USIZE + 5)
            .map(|i| (i % 251) as u8)
            .collect();
        let zeros = spool.0.join("zeros");
        let len = 130 << 20;
        std::fs::File::create(&zeros)
            .and_then(|file| file.set_len(len))
            .expect("sparse file");
        let mut nodes = vec![
            dir("/d".into()),
            dir("/d/e".into()),
            Node::Dir {
                path: "/owned".into(),
                mode: 0o1777,
                owner: Owner::new(70_000, 80_000),
            },
            spool.file("/empty", b""),
            spool.file("/large", &large),
            host("/zeros", &zeros, len),
            hardlink("/d/again", "/large"),
            Node::Symlink {
                path: "/short".into(),
                target: "s".repeat(59),
                owner: Owner::new(7, 8),
            },
            Node::Symlink {
                path: "/long".into(),
                target: "l".repeat(60),
                owner: Owner::ROOT,
            },
        ];
        // Names long enough that the directory takes more than one block.
        nodes.extend((0..100).map(|i| dir(format!("/d/e/{i:03}{}", "n".repeat(90)))));
        nodes
    }

    /// One file over five block groups: more extents than an inode holds, so it
    /// needs a leaf block. The marks tell its first and last blocks from zeros.
    fn fragmented(spool: &Spool) -> Vec<Node> {
        use std::io::{Seek, Write};
        let source = spool.0.join("big");
        let len = 600 << 20;
        let mut file = std::fs::File::create(&source).expect("file");
        file.set_len(len).expect("sparse file");
        file.write_all(b"first").expect("mark");
        file.seek(std::io::SeekFrom::Start(len - 4)).expect("seek");
        file.write_all(b"last").expect("mark");
        vec![host("/big", &source, len)]
    }

    fn options() -> BuildOptions {
        BuildOptions::default()
            .with_uuid(*b"0123456789abcdef")
            .with_volume_name(b"golden")
    }

    /// Every byte the writer puts out that is not in a run of zeros, and where.
    /// A change here changes the disk that images are sealed from: check the new
    /// one with `e2fsck` below, then update the digest.
    fn digest_of(nodes: Vec<Node>) -> (u64, String) {
        let mut written = Vec::new();
        let len = emit_image(nodes, &options(), |offset, bytes| {
            if bytes.iter().any(|&byte| byte != 0) {
                written.extend_from_slice(&offset.to_le_bytes());
                written.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
                written.extend_from_slice(bytes);
            }
            Ok(())
        })
        .expect("image");
        (len, crate::registry::sha256(&written))
    }

    /// Runs `e2fsck` on the disk for `nodes`, where it is installed.
    fn checked(spool: &Spool, nodes: Vec<Node>) {
        use std::io::{Seek, Write};
        let path = spool.0.join("disk.ext4");
        let mut disk = std::fs::File::create(&path).expect("disk");
        let len = emit_image(nodes, &options(), |offset, bytes| {
            // Holes read as zeros, so the large file takes no space here.
            if bytes.iter().any(|&byte| byte != 0) {
                disk.seek(std::io::SeekFrom::Start(offset))?;
                disk.write_all(bytes)?;
            }
            Ok(())
        })
        .expect("image");
        disk.set_len(len).expect("length");
        drop(disk);
        let run = [
            "e2fsck",
            "/sbin/e2fsck",
            "/opt/homebrew/opt/e2fsprogs/sbin/e2fsck",
        ]
        .iter()
        .find_map(|program| {
            std::process::Command::new(program)
                .args(["-fn"])
                .arg(&path)
                .output()
                .ok()
        });
        let Some(output) = run else {
            eprintln!("e2fsck is not installed");
            return;
        };
        assert!(output.status.success(), "{output:?}");
    }

    #[test]
    fn a_directory_block_is_filled_to_its_last_byte() {
        // After `.` and `..`: fifteen entries of 264 bytes, then 112 are left.
        let size = |last: usize| {
            let mut nodes = vec![dir("/d".into())];
            nodes.extend((0..15).map(|i| dir(format!("/d/{i:0255}"))));
            nodes.push(dir(format!("/d/{}", "z".repeat(last))));
            digest_of(nodes).0
        };
        // 104 bytes of name take all 112; 100 leave four over.
        assert_eq!(size(104), size(100));
    }

    #[test]
    fn one_block_group_holds_thousands_of_inodes() {
        let nodes = (0..5000)
            .map(|i| Node::Symlink {
                path: format!("/{i}"),
                target: "t".into(),
                owner: Owner::ROOT,
            })
            .collect();
        assert!(digest_of(nodes).0 < 32768 * 4096);
    }

    #[test]
    fn the_disk_for_a_varied_tree_does_not_change() {
        let spool = Spool::new("golden");
        assert_eq!(
            digest_of(varied(&spool)),
            (
                136_835_072,
                "sha256:87961521429b3bc6a8a6d83377deeb37a9d8a51ebd86e58c57eed3818d964767".into()
            )
        );
    }

    #[test]
    fn the_disk_for_a_fragmented_file_does_not_change() {
        let spool = Spool::new("golden-big");
        assert_eq!(
            digest_of(fragmented(&spool)),
            (
                629_256_192,
                "sha256:48ba34e3ff528cc0bc7beac3d850a452e28bbc3c57db6292c8686e5c6cff96bc".into()
            )
        );
    }

    #[test]
    fn e2fsck_accepts_the_disk_for_a_varied_tree() {
        let spool = Spool::new("e2fsck");
        checked(&spool, varied(&spool));
    }

    #[test]
    fn e2fsck_accepts_the_disk_for_a_fragmented_file() {
        let spool = Spool::new("e2fsck-big");
        checked(&spool, fragmented(&spool));
    }
}
