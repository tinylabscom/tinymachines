//! Sign one pack's contents as a `.tinypack` file.
//!
//! Sealing grants no trust: an operator enrolls the publisher's key and pins
//! the file independently, and `build` verifies both before using the pack.

use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::num::NonZeroU64;
use std::path::Path;

use aws_lc_rs::digest::{Context, SHA384};
use tm_package::pack::{
    Application, Contribution, MAX_SOFTWARE_DISK_BYTES, MailboxContract, PackDeclaration,
    PackResources, SoftwareDisk,
};
use tm_package::{GuestArch, GuestTarget, PackageDigest};
use tm_runtime::disk::{DISK_BLOCK_BYTES, Tree};
use tm_runtime::input::{open_regular, read_bounded};

use super::BuildEvidenceError;
use super::rootfs::{MAX_ROOTFS_BYTES, validate_contribution};

/// The one file a pack contributes.
#[derive(Clone, Copy, Debug)]
pub enum PackContents<'a> {
    /// An uncompressed newc archive of files under `opt/tinymachine`.
    Rootfs(&'a Path),
    /// A raw read-only disk image, mounted in the guest at `/software/NAME`.
    SoftwareDisk(&'a Path),
}

/// What to sign.
#[derive(Clone, Copy, Debug)]
pub struct PackSeal<'a> {
    /// Pack name.
    pub name: &'a str,
    /// The publisher name the operator will enroll.
    pub publisher: &'a str,
    /// The guest the contents were made for.
    pub arch: GuestArch,
    /// The software itself.
    pub contents: PackContents<'a>,
    /// Memory default and minimum.
    pub resources: PackResources,
    /// Types of a mailbox call's input and reply, if the pack fixes them.
    pub mailbox: Option<MailboxContract>,
    /// Programs offered by name; software disks only.
    pub applications: &'a [Application],
    /// The publisher's version of this pack.
    pub version: &'a str,
}

enum Body {
    Rootfs(Vec<u8>),
    Disk(File, SoftwareDisk),
}

/// A signed pack, ready to be written.
pub struct SealedPack {
    prefix: Vec<u8>,
    body: Body,
    /// Digest of the signed manifest, as a trust snapshot revokes it.
    pub manifest: PackageDigest,
    /// Fingerprint of the publisher's public key, for the trust snapshot.
    pub key_id: PackageDigest,
}

/// Check a pack's contents as `build` will, and sign them with `key`.
///
/// # Errors
/// Refuses invalid names, unsafe or oversized contents, declarations no build
/// would accept and an unusable signing key.
pub fn seal_pack(seal: &PackSeal<'_>, key: &[u8]) -> Result<SealedPack, BuildEvidenceError> {
    let (contribution, body) = match seal.contents {
        PackContents::Rootfs(path) => {
            let bytes = read_bounded(path, MAX_ROOTFS_BYTES).map_err(BuildEvidenceError::Io)?;
            validate_contribution(&bytes).map_err(BuildEvidenceError::Rootfs)?;
            (Contribution::rootfs(&bytes), Body::Rootfs(bytes))
        }
        PackContents::SoftwareDisk(path) => {
            let (file, len) =
                open_regular(path, MAX_SOFTWARE_DISK_BYTES).map_err(BuildEvidenceError::Io)?;
            let len = NonZeroU64::new(len)
                .ok_or(BuildEvidenceError::ArtifactTrust(tm_package::Error::Format))?;
            if !len.get().is_multiple_of(DISK_BLOCK_BYTES) {
                return Err(BuildEvidenceError::ArtifactTrust(tm_package::Error::Limit));
            }
            if !ext4_with_whole_blocks(&file).map_err(BuildEvidenceError::Io)? {
                return Err(BuildEvidenceError::DiskFilesystem);
            }
            let disk = SoftwareDisk {
                len,
                digest: Tree::of(&file, len.get())
                    .map_err(BuildEvidenceError::Io)?
                    .root(),
            };
            (Contribution::SoftwareDisk(disk), Body::Disk(file, disk))
        }
    };
    let signed = PackDeclaration {
        name: seal.name,
        publisher: seal.publisher,
        target: GuestTarget::fixture(seal.arch),
        contribution,
        resources: seal.resources,
        mailbox: seal.mailbox,
        applications: seal.applications,
        version: seal.version,
    }
    .sign(key)
    .map_err(BuildEvidenceError::ArtifactTrust)?;
    Ok(SealedPack {
        prefix: signed.prefix,
        body,
        manifest: signed.manifest,
        key_id: signed.key_id,
    })
}

/// The Linux guest reads a disk through dm-verity in 4096-byte blocks, and ext4
/// will not mount with blocks smaller than its device's. Refused when a pack is
/// sealed and when a build takes one in, so it behaves the same on every backend.
pub(crate) fn ext4_with_whole_blocks(mut disk: &File) -> io::Result<bool> {
    // The ext4 superblock starts at byte 1024; these are its first 64 bytes.
    let mut superblock = [0; 64];
    disk.seek(io::SeekFrom::Start(1024))?;
    disk.read_exact(&mut superblock)?;
    disk.rewind()?;
    // s_magic, and s_log_block_size: 1024 << 2 == 4096.
    Ok(superblock[56..58] == [0x53, 0xef] && superblock[24..28] == 2u32.to_le_bytes())
}

impl SealedPack {
    /// Write the complete `.tinypack` and return its digest, which an operator pins.
    ///
    /// # Errors
    /// Refuses a disk that changed since it was signed. On any error the caller
    /// must discard the output.
    pub fn write(&mut self, output: impl Write) -> io::Result<PackageDigest> {
        let mut output = DigestWriter::new(output);
        output.write_all(&self.prefix)?;
        match &mut self.body {
            Body::Rootfs(bytes) => output.write_all(bytes)?,
            Body::Disk(file, disk) => {
                file.rewind()?;
                let copied = Tree::of(
                    Tee {
                        input: file,
                        output: &mut output,
                    },
                    disk.len.get(),
                )?;
                if copied.root() != disk.digest {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "the disk changed while it was being sealed",
                    ));
                }
            }
        }
        output.flush()?;
        Ok(output.finish())
    }
}

/// Hashes exactly what it writes.
pub(crate) struct DigestWriter<W> {
    output: W,
    hash: Context,
}

impl<W> DigestWriter<W> {
    pub(crate) fn new(output: W) -> Self {
        Self {
            output,
            hash: Context::new(&SHA384),
        }
    }

    pub(crate) fn finish(self) -> PackageDigest {
        let mut digest = [0; 48];
        digest.copy_from_slice(self.hash.finish().as_ref());
        PackageDigest::from_bytes(digest)
    }
}

impl<W: Write> Write for DigestWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.output.write(bytes)?;
        self.hash.update(&bytes[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

/// Writes whatever is read from it, so one pass both copies and checks a disk.
struct Tee<R, W> {
    input: R,
    output: W,
}

impl<R: Read, W: Write> Read for Tee<R, W> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let read = self.input.read(bytes)?;
        self.output.write_all(&bytes[..read])?;
        Ok(read)
    }
}
