//! Bounded framing for a machine's prepared application, base, and optional software.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use tm_package::{Error, MAX_ARCHIVE_BYTES};

use crate::boot::MAX_BOOT_BUNDLE_BYTES;
use crate::input::open_regular;

const MAGIC: &[u8; 8] = b"TMACH01\0";
const SOFTWARE_MAGIC: &[u8; 8] = b"TMACH03\0";
const HEADER: usize = MAGIC.len() + 4;
const SOFTWARE_HEADER: usize = HEADER + 4;

/// Zero bytes between the base and the first disk, so that every disk and tree
/// starts on a block of the file and a guest can map it in place.
fn padding(app_len: usize, base_len: usize) -> usize {
    let prefix = SOFTWARE_HEADER + app_len + base_len;
    prefix.next_multiple_of(tm_vmm::DISK_BLOCK_BYTES as usize) - prefix
}

const MAX_SOFTWARE_MEMBER_BYTES: u64 =
    crate::disk::member_len(tm_vmm::MAX_SOFTWARE_DISK_BYTES) * tm_vmm::MAX_SOFTWARE_DISKS as u64;
const MAX_FILE_BYTES: u64 = (SOFTWARE_HEADER + MAX_ARCHIVE_BYTES + MAX_BOOT_BUNDLE_BYTES) as u64
    + tm_vmm::DISK_BLOCK_BYTES
    + MAX_SOFTWARE_MEMBER_BYTES;

/// Inspect the signed application bytes without reading the base or software payload.
///
/// # Errors
/// Refuses invalid or out-of-bounds frames, invalid files, and short reads.
/// This only parses framing and does not verify any signature or admit a run.
pub fn read_application(path: &Path) -> io::Result<Vec<u8>> {
    let (mut file, len) = open_regular(path, MAX_FILE_BYTES)?;
    let mut magic = [0; 8];
    file.read_exact(&mut magic)?;
    if magic == *MAGIC || magic == *SOFTWARE_MAGIC {
        return MachineFile::parse(file, len, magic)?.read_application();
    }
    if len > MAX_ARCHIVE_BYTES as u64 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, Error::Limit));
    }
    file.seek(SeekFrom::Start(0))?;
    read_to_end_bounded(&mut file, len as usize)
}

pub(crate) struct MachineFile {
    file: File,
    app_len: usize,
    base_len: usize,
    software_len: u64,
}

impl MachineFile {
    pub(crate) fn open(path: &Path) -> io::Result<(File, u64)> {
        open_regular(path, MAX_FILE_BYTES)
    }

    pub(crate) fn read(mut file: File, len: u64) -> io::Result<Self> {
        let mut magic = [0; 8];
        file.read_exact(&mut magic)?;
        Self::parse(file, len, magic)
    }

    fn parse(mut file: File, total: u64, magic: [u8; 8]) -> io::Result<Self> {
        let invalid = |error| io::Error::new(io::ErrorKind::InvalidData, error);
        if &magic != MAGIC && &magic != SOFTWARE_MAGIC {
            return Err(invalid(Error::Format));
        }
        let mut len = [0; 4];
        file.read_exact(&mut len)?;
        let app_len = app_length(len).map_err(invalid)?;
        let (base_len, software_len) = if &magic == SOFTWARE_MAGIC {
            file.read_exact(&mut len)?;
            let base_len = u32::from_be_bytes(len) as usize;
            let software_len = total
                .checked_sub(
                    (SOFTWARE_HEADER + app_len + base_len + padding(app_len, base_len)) as u64,
                )
                .filter(|&len| len != 0 && len <= MAX_SOFTWARE_MEMBER_BYTES)
                .ok_or_else(|| invalid(Error::Limit))?;
            (base_len, software_len)
        } else {
            let base_len = total
                .checked_sub(HEADER as u64 + app_len as u64)
                .ok_or_else(|| invalid(Error::Format))?;
            (base_len as usize, 0)
        };
        check_lengths(app_len, base_len).map_err(invalid)?;
        Ok(Self {
            file,
            app_len,
            base_len,
            software_len,
        })
    }

    // Members are consumed in framing order from the original open descriptor.
    pub(crate) fn read_application(&mut self) -> io::Result<Vec<u8>> {
        read_exact(&mut self.file, self.app_len)
    }

    /// The file where the boot bundle starts, sharing this one's position, and the
    /// bundle's length.
    pub(crate) fn base(&self) -> io::Result<(File, u64)> {
        Ok((self.file.try_clone()?, self.base_len as u64))
    }

    /// Step over the padding after the boot bundle, once that has been consumed.
    pub(crate) fn end_base(&mut self) -> io::Result<()> {
        if self.software_len != 0 {
            let gap = read_exact(&mut self.file, padding(self.app_len, self.base_len))?;
            if gap.iter().any(|&byte| byte != 0) {
                return Err(invalid(Error::Format));
            }
        }
        Ok(())
    }

    pub(crate) fn software_len(&self) -> u64 {
        self.software_len
    }

    #[cfg(unix)]
    pub(crate) fn software(&mut self) -> &mut File {
        &mut self.file
    }

    pub(crate) fn finish(mut self) -> io::Result<()> {
        require_eof(&mut self.file)
    }
}

fn app_length(len: [u8; 4]) -> Result<usize, Error> {
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_ARCHIVE_BYTES {
        return Err(Error::Format);
    }
    Ok(len)
}

fn read_exact(file: &mut File, len: usize) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; len];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn read_to_end_bounded(file: &mut File, len: usize) -> io::Result<Vec<u8>> {
    let bytes = read_exact(file, len)?;
    require_eof(file)?;
    Ok(bytes)
}

fn require_eof(file: &mut impl Read) -> io::Result<()> {
    if file.read(&mut [0])? == 0 {
        return Ok(());
    }
    Err(io::Error::new(io::ErrorKind::InvalidData, Error::Format))
}

/// One software disk to write into a machine file.
pub struct DiskSource<'a> {
    /// Exactly the disk's bytes.
    pub bytes: &'a mut dyn Read,
    /// Exact disk length.
    pub len: u64,
    /// The block hashes whose root the base signs.
    pub tree: &'a crate::disk::Tree,
}

/// Borrowed members of a machine archive, not verified artifacts.
#[derive(Debug)]
pub struct MachineMembers<'archive> {
    /// The independently signed application archive.
    pub application: &'archive [u8],
    /// The independently signed boot base named by the application.
    pub boot_base: &'archive [u8],
}

impl<'archive> MachineMembers<'archive> {
    /// Read a small two-member frame without copying or interpreting payloads.
    ///
    /// # Errors
    /// Refuses unknown framing, empty members, and members beyond their limits.
    pub fn read(bytes: &'archive [u8]) -> Result<Self, Error> {
        let (length, payload) = bytes
            .strip_prefix(MAGIC)
            .and_then(<[u8]>::split_first_chunk)
            .ok_or(Error::Format)?;
        let length = app_length(*length)?;
        let (application, boot_base) = payload.split_at_checked(length).ok_or(Error::Format)?;
        let members = Self {
            application,
            boot_base,
        };
        members.check_lengths()?;
        Ok(members)
    }

    /// Frame existing signed bytes without modifying or re-signing them.
    ///
    /// The caller must independently verify signatures and the app's exact base pin.
    ///
    /// # Errors
    /// Refuses empty or oversized members.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.check_lengths()?;
        let mut bytes = Vec::with_capacity(HEADER + self.application.len() + self.boot_base.len());
        self.write_prefix(&mut bytes, MAGIC, &[])
            .map_err(|_| Error::Format)?;
        Ok(bytes)
    }

    /// Stream a two-member frame into a caller-owned sink.
    ///
    /// # Errors
    /// Refuses invalid member sizes and incomplete writes.
    pub fn write_to(&self, output: impl Write) -> io::Result<()> {
        self.check_lengths().map_err(invalid)?;
        self.write_prefix(output, MAGIC, &[])
    }

    /// Write the software disks and their block hashes after the small signed app and base.
    ///
    /// The signed base must bind the root of each tree, in this order. Each
    /// block is checked against its tree as it is copied. This writes a frame,
    /// not a signature or a verification decision; discard the destination on
    /// error.
    ///
    /// # Errors
    /// Refuses no disks or too many, malformed lengths, short or overlong
    /// input, a block that does not match its tree, and I/O errors.
    pub fn write_with_software(
        &self,
        mut output: impl Write,
        disks: &mut [DiskSource<'_>],
    ) -> io::Result<()> {
        self.check_lengths().map_err(invalid)?;
        if disks.is_empty()
            || disks.len() > tm_vmm::MAX_SOFTWARE_DISKS
            || disks
                .iter()
                .any(|disk| disk.len == 0 || disk.len > tm_vmm::MAX_SOFTWARE_DISK_BYTES)
        {
            return Err(io::Error::new(io::ErrorKind::InvalidData, Error::Limit));
        }
        self.write_prefix(
            &mut output,
            SOFTWARE_MAGIC,
            &(self.boot_base.len() as u32).to_be_bytes(),
        )?;
        let mut block = vec![0; tm_vmm::DISK_BLOCK_BYTES as usize];
        output.write_all(&block[..padding(self.application.len(), self.boot_base.len())])?;
        for disk in disks {
            let blocks = disk.len / tm_vmm::DISK_BLOCK_BYTES;
            if !disk.len.is_multiple_of(tm_vmm::DISK_BLOCK_BYTES)
                || disk.tree.leaves().len() as u64 != blocks * tm_vmm::DISK_HASH_BYTES as u64
            {
                return Err(io::Error::new(io::ErrorKind::InvalidData, Error::Format));
            }
            for leaf in disk
                .tree
                .leaves()
                .as_chunks::<{ tm_vmm::DISK_HASH_BYTES }>()
                .0
                .iter()
            {
                disk.bytes.read_exact(&mut block)?;
                if crate::disk::hash(&block) != *leaf {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, Error::Digest));
                }
                output.write_all(&block)?;
            }
            output.write_all(disk.tree.hashes())?;
            require_eof(&mut disk.bytes)?;
        }
        Ok(())
    }

    fn check_lengths(&self) -> Result<(), Error> {
        check_lengths(self.application.len(), self.boot_base.len())
    }

    fn write_prefix(
        &self,
        mut output: impl Write,
        magic: &[u8; 8],
        extra: &[u8],
    ) -> io::Result<()> {
        output.write_all(magic)?;
        output.write_all(&(self.application.len() as u32).to_be_bytes())?;
        output.write_all(extra)?;
        output.write_all(self.application)?;
        output.write_all(self.boot_base)
    }
}

fn invalid(error: Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

fn check_lengths(app_len: usize, base_len: usize) -> Result<(), Error> {
    if app_len == 0 || base_len == 0 {
        return Err(Error::Format);
    }
    if app_len > MAX_ARCHIVE_BYTES || base_len > MAX_BOOT_BUNDLE_BYTES {
        return Err(Error::Limit);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_both_members() -> Result<(), Error> {
        let members = MachineMembers {
            application: b"app bytes",
            boot_base: b"base bytes",
        };
        let archive = members.encode()?;
        let decoded = MachineMembers::read(&archive)?;
        assert_eq!(decoded.application, members.application);
        assert_eq!(decoded.boot_base, members.boot_base);
        Ok(())
    }

    #[test]
    fn refuses_missing_members_and_invalid_headers() -> Result<(), Error> {
        let members = MachineMembers {
            application: b"app",
            boot_base: b"base",
        };
        let mut archive = members.encode()?;
        assert_eq!(
            MachineMembers::read(&archive[..HEADER + 3]).unwrap_err(),
            Error::Format
        );
        archive[0] = 0;
        assert_eq!(MachineMembers::read(&archive).unwrap_err(), Error::Format);
        Ok(())
    }

    #[test]
    fn refuses_a_truncated_header_or_a_length_past_the_payload() -> Result<(), Error> {
        let mut archive = MachineMembers {
            application: b"app",
            boot_base: b"base",
        }
        .encode()?;
        assert_eq!(
            MachineMembers::read(&archive[..HEADER - 1]).unwrap_err(),
            Error::Format
        );
        archive[MAGIC.len()..HEADER].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(MachineMembers::read(&archive).unwrap_err(), Error::Format);
        Ok(())
    }

    #[test]
    fn disks_start_on_a_block_after_zero_padding() -> io::Result<()> {
        let members = MachineMembers {
            application: b"app",
            boot_base: b"base",
        };
        let disk = [7_u8; 4096];
        let tree = crate::disk::Tree::of(&disk[..], 4096)?;
        let mut archive = Vec::new();
        members.write_with_software(
            &mut archive,
            &mut [DiskSource {
                bytes: &mut &disk[..],
                len: 4096,
                tree: &tree,
            }],
        )?;
        assert_eq!(archive[4096..], disk);

        let path = std::env::temp_dir().join(format!("tm-machine-gap-{}", std::process::id()));
        for (byte, accepted) in [(0, true), (1, false)] {
            archive[4095] = byte;
            std::fs::write(&path, &archive)?;
            let (file, len) = MachineFile::open(&path)?;
            let mut machine = MachineFile::read(file, len)?;
            assert_eq!(machine.software_len(), 4096);
            machine.read_application()?;
            let (mut base, len) = machine.base()?;
            assert_eq!(read_exact(&mut base, len as usize)?, b"base");
            assert_eq!(machine.end_base().is_ok(), accepted);
        }
        std::fs::remove_file(path)
    }

    #[test]
    fn disk_writer_refuses_missing_excess_and_truncated_bytes() {
        let members = MachineMembers {
            application: b"app",
            boot_base: b"base",
        };
        let tree = |bytes: &[u8]| crate::disk::Tree::of(bytes, bytes.len() as u64).unwrap();
        let disk = [7_u8; 8192];
        let other = [8_u8; 8192];
        let empty = crate::disk::Tree::from_leaves(Vec::new());
        for (bytes, len, tree, kind) in [
            (b"".as_slice(), 0, &empty, io::ErrorKind::InvalidData),
            (
                b"",
                tm_vmm::MAX_SOFTWARE_DISK_BYTES + 1,
                &empty,
                io::ErrorKind::InvalidData,
            ),
            // The tree must hold exactly one hash per block.
            (&disk[..], 8192, &empty, io::ErrorKind::InvalidData),
            // Short, overlong and altered input.
            (
                &disk[..4096],
                8192,
                &tree(&disk),
                io::ErrorKind::UnexpectedEof,
            ),
            (
                &disk[..],
                4096,
                &tree(&disk[..4096]),
                io::ErrorKind::InvalidData,
            ),
            (&other[..], 8192, &tree(&disk), io::ErrorKind::InvalidData),
        ] {
            let mut bytes = bytes;
            let mut one = [DiskSource {
                bytes: &mut bytes,
                len,
                tree,
            }];
            assert_eq!(
                members
                    .write_with_software(io::sink(), &mut one)
                    .unwrap_err()
                    .kind(),
                kind
            );
        }
        assert!(members.write_with_software(io::sink(), &mut []).is_err());
        // Two disks follow each other, each with its own hashes.
        let mut written = Vec::new();
        let (first, second) = (tree(&disk), tree(&other[..4096]));
        let (mut a, mut b) = (&disk[..], &other[..4096]);
        members
            .write_with_software(
                &mut written,
                &mut [
                    DiskSource {
                        bytes: &mut a,
                        len: 8192,
                        tree: &first,
                    },
                    DiskSource {
                        bytes: &mut b,
                        len: 4096,
                        tree: &second,
                    },
                ],
            )
            .unwrap();
        let expected = [&disk[..], first.hashes(), &other[..4096], second.hashes()].concat();
        assert!(written.ends_with(&expected));
    }
}
