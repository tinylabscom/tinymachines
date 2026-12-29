//! Virtio-blk for read-only boot and software disks and disposable builder scratch.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;

use super::split_queue::{MAX_QUEUE, Queue};
use super::verified_disk::ReadAhead;

const SECTOR: usize = 512;
const MAX_REQUEST_BYTES: usize = 128 * 1024;
const SIZE_MAX: u32 = 1 << 1;
const SEG_MAX: u32 = 1 << 2;
const READ_ONLY: u32 = 1 << 5;
const FLUSH: u32 = 1 << 9;
const MAX_SCRATCH_BYTES: u64 = 16 << 30;
const FEATURES_OK: u32 = 8;
const DRIVER_OK: u32 = 4;

/// Anonymous, bounded backing for one builder job's writable disk.
///
/// The host must provision sufficient free space. This size bounds file
/// offsets; it is not a reservation of the host filesystem's free space.
pub struct BuilderScratch {
    file: File,
    size: u64,
}

impl BuilderScratch {
    /// Create and unlink a fresh sparse disk in a caller-owned private directory.
    ///
    /// The path must be exclusive to this call, never an existing file. Both
    /// success and VM failure drop the last OS handle without retaining state.
    ///
    /// # Errors
    /// Refuses invalid capacities, an existing path, or inability to open, unlink or size the file.
    pub fn create(path: &Path, capacity: u64) -> io::Result<Self> {
        check_capacity(capacity)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        fs::remove_file(path)?;
        file.set_len(capacity)?;
        Ok(Self {
            file,
            size: capacity,
        })
    }

    /// Take over a disk another process created with [`Self::create`].
    ///
    /// # Errors
    /// Refuses a file whose size is not a valid capacity.
    pub fn inherited(file: File) -> io::Result<Self> {
        let size = file.metadata()?.len();
        check_capacity(size)?;
        Ok(Self { file, size })
    }

    /// The disk, to hand to the worker that runs the guest.
    #[must_use]
    pub fn file(&self) -> &File {
        &self.file
    }

    /// Read one sector after teardown for a development scratch witness.
    ///
    /// # Errors
    /// Refuses an out-of-bounds sector or an incomplete read.
    pub fn read_sector(&self, sector: u64, output: &mut [u8; SECTOR]) -> io::Result<()> {
        let backing = Backing::Scratch {
            file: &self.file,
            size: self.size,
        };
        let offset = backing.byte_offset(sector, output.len()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "builder scratch sector out of bounds",
            )
        })?;
        self.file.read_exact_at(output, offset)
    }
}

fn check_capacity(capacity: u64) -> io::Result<()> {
    if capacity == 0 || capacity > MAX_SCRATCH_BYTES || !capacity.is_multiple_of(SECTOR as u64) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "builder scratch capacity out of bounds",
        ));
    }
    Ok(())
}

/// The block the guest is reading, verified by the workers that read ahead.
/// Requests inside it are answered from these bytes, never from the file.
#[derive(Default)]
pub(in crate::backends) struct Window {
    current: Option<(u64, Box<[u8]>)>,
    ahead: Option<ReadAhead>,
}

impl Window {
    pub(in crate::backends) fn for_disk(disk: &crate::SoftwareDisk<'_>) -> io::Result<Self> {
        Ok(Self {
            current: None,
            ahead: Some(ReadAhead::new(disk)?),
        })
    }
}

/// Fill `output` from the disk, refusing any block that does not match its hash.
fn read_verified(offset: u64, output: &mut [u8], window: &mut Window, len: u64) -> bool {
    let block_len = crate::DISK_READ_BYTES;
    let Some(ahead) = &window.ahead else {
        return false;
    };
    let mut done = 0;
    while done < output.len() {
        let at = offset + done as u64;
        let index = at / block_len;
        let start = index * block_len;
        if window
            .current
            .as_ref()
            .is_none_or(|(held, _)| *held != index)
        {
            window.current = None;
            let Some(bytes) = ahead.block(index) else {
                return false;
            };
            window.current = Some((index, bytes));
        }
        let Some((_, bytes)) = &window.current else {
            return false;
        };
        let length = block_len.min(len - start) as usize;
        let from = (at - start) as usize;
        let count = (length - from).min(output.len() - done);
        output[done..done + count].copy_from_slice(&bytes[from..from + count]);
        done += count;
    }
    true
}

#[derive(Clone, Copy)]
enum Backing<'a> {
    Base(&'a [u8]),
    Software(crate::SoftwareDisk<'a>),
    Scratch { file: &'a File, size: u64 },
}

impl Backing<'_> {
    fn size(self) -> u64 {
        match self {
            Self::Base(bytes) => bytes.len() as u64,
            Self::Software(disk) => disk.len,
            Self::Scratch { size, .. } => size,
        }
    }

    fn features(self) -> u32 {
        match self {
            Self::Base(_) | Self::Software(_) => READ_ONLY,
            Self::Scratch { .. } => FLUSH,
        }
    }

    fn byte_offset(self, sector: u64, length: usize) -> Option<u64> {
        if length == 0 || !length.is_multiple_of(SECTOR) {
            return None;
        }
        let offset = sector.checked_mul(SECTOR as u64)?;
        (offset.checked_add(length as u64)? <= self.size()).then_some(offset)
    }

    fn read_at(self, sector: u64, output: &mut [u8], window: &mut Window) -> bool {
        let Some(offset) = self.byte_offset(sector, output.len()) else {
            return false;
        };
        match self {
            Self::Base(bytes) => {
                let start = offset as usize;
                output.copy_from_slice(&bytes[start..start + output.len()]);
                true
            }
            Self::Software(disk) => read_verified(offset, output, window, disk.len),
            Self::Scratch { file, .. } => file.read_exact_at(output, offset).is_ok(),
        }
    }

    fn write_at(self, sector: u64, input: &[u8]) -> u8 {
        let Self::Scratch { file, .. } = self else {
            return 2;
        };
        let Some(offset) = self.byte_offset(sector, input.len()) else {
            return 1;
        };
        u8::from(file.write_all_at(input, offset).is_err())
    }

    fn flush(self) -> u8 {
        match self {
            Self::Base(_) | Self::Software(_) => 2,
            Self::Scratch { file, .. } => u8::from(file.sync_data().is_err()),
        }
    }
}

/// Seven words for the device, then seven for its queue.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(in crate::backends) const SAVED_WORDS: usize = 14;

pub(in crate::backends) struct BuilderBlock<'a> {
    backing: Backing<'a>,
    queue: Queue,
    selector: u32,
    device_page: u32,
    driver_page: u32,
    features: [u32; 2],
    status: u32,
    irq: bool,
    refused: bool,
    window: Window,
}

impl<'a> BuilderBlock<'a> {
    pub(in crate::backends) fn new(bytes: &'a [u8]) -> Result<Self, &'static str> {
        if bytes.is_empty() || !bytes.len().is_multiple_of(SECTOR) {
            return Err("builder disk must contain complete sectors");
        }
        Ok(Self::from_backing(Backing::Base(bytes)))
    }

    pub(in crate::backends) fn scratch(scratch: &'a BuilderScratch) -> Self {
        Self::from_backing(Backing::Scratch {
            file: &scratch.file,
            size: scratch.size,
        })
    }

    pub(in crate::backends) fn software(
        disk: crate::SoftwareDisk<'a>,
    ) -> Result<Self, &'static str> {
        let blocks = disk.len.div_ceil(crate::DISK_BLOCK_BYTES);
        if disk.len == 0
            || disk.len > crate::MAX_SOFTWARE_DISK_BYTES
            || !disk.len.is_multiple_of(crate::DISK_BLOCK_BYTES)
            || disk.leaves.len() as u64 != blocks * crate::DISK_HASH_BYTES as u64
        {
            return Err(
                "software disk must contain bounded complete blocks and one hash per block",
            );
        }
        let window = Window::for_disk(&disk).map_err(|_| "software disk readahead unavailable")?;
        let mut block = Self::from_backing(Backing::Software(disk));
        block.window = window;
        Ok(block)
    }

    fn from_backing(backing: Backing<'a>) -> Self {
        Self {
            backing,
            queue: Queue::default(),
            selector: 0,
            device_page: 0,
            driver_page: 0,
            features: [0; 2],
            status: 0,
            irq: false,
            refused: false,
            window: Window::default(),
        }
    }

    /// What the guest has configured. Requests finish before the guest runs on,
    /// so there is never one to save.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(in crate::backends) fn save(&self) -> [u64; SAVED_WORDS] {
        let mut words = [0; SAVED_WORDS];
        let [features_low, features_high] = self.features;
        words[..7].copy_from_slice(
            &[
                self.selector,
                self.device_page,
                self.driver_page,
                features_low,
                features_high,
                self.status,
                u32::from(self.irq),
            ]
            .map(u64::from),
        );
        words[7..].copy_from_slice(&self.queue.save());
        words
    }

    /// Take over the configuration of a saved device; `self` keeps its own disk.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(in crate::backends) fn restore(
        &mut self,
        words: &[u64; SAVED_WORDS],
        ram: &[u8],
        base: u64,
    ) -> Result<(), &'static str> {
        let (device, queue) = words.split_at(7);
        let word = |index: usize| u32::try_from(device[index]).map_err(|_| "invalid saved disk");
        self.selector = word(0)?;
        self.device_page = word(1)?;
        self.driver_page = word(2)?;
        self.features = [word(3)?, word(4)?];
        self.status = word(5)?;
        self.irq = word(6)? != 0;
        let queue = queue.first_chunk().ok_or("invalid saved disk")?;
        self.queue.restore(queue, ram, base)
    }

    /// True once a block of a software disk failed its hash or could not be read.
    pub(in crate::backends) fn refused(&self) -> bool {
        self.refused
    }

    /// A guest reset of the virtio device. What the host has seen stays seen: a
    /// refused block is still refused, and the verified window is kept.
    fn reset(&mut self) {
        self.queue = Queue::default();
        self.selector = 0;
        self.device_page = 0;
        self.driver_page = 0;
        self.features = [0; 2];
        self.status = 0;
        self.irq = false;
    }

    pub(in crate::backends) fn interrupt(&self) -> bool {
        self.irq
    }

    pub(in crate::backends) fn read(&self, offset: u64) -> u32 {
        let sectors = self.backing.size() / SECTOR as u64;
        match offset {
            0 => 0x7472_6976,
            4 => 2,
            8 => 2,
            12 => 0x544d,
            0x10 if self.device_page == 0 => self.backing.features() | SIZE_MAX | SEG_MAX,
            0x10 if self.device_page == 1 => 1, // VIRTIO_F_VERSION_1
            0x34 if self.selector == 0 => u32::from(MAX_QUEUE),
            0x44 if self.selector == 0 => u32::from(self.queue.ready),
            0x60 => u32::from(self.irq),
            0x70 => self.status,
            0x100 => sectors as u32,
            0x104 => (sectors >> 32) as u32,
            0x108 => MAX_REQUEST_BYTES as u32,
            0x10c => 1, // At most one bounded data segment per request.
            _ => 0,
        }
    }

    pub(in crate::backends) fn write(
        &mut self,
        offset: u64,
        value: u32,
        ram: &mut [u8],
        base: u64,
    ) -> Result<(), &'static str> {
        match offset {
            0x14 => self.device_page = value,
            0x24 => self.driver_page = value,
            0x20 if self.status & FEATURES_OK == 0 => {
                if let Some(feature) = self.features.get_mut(self.driver_page as usize) {
                    *feature = value;
                } else if value != 0 {
                    return Err("unsupported block feature page");
                }
            }
            0x30 => self.selector = value,
            0x38 if self.selector == 0 && !self.queue.ready => {
                self.queue.size = u16::try_from(value).map_err(|_| "invalid block queue size")?;
            }
            0x44 if self.selector == 0 && !self.queue.ready && value == 1 => {
                self.queue.activate(ram, base)?
            }
            0x44 if self.selector == 0 && value == 0 && self.status & DRIVER_OK == 0 => {
                self.queue = Queue::default()
            }
            0x80 | 0x84 | 0x90 | 0x94 | 0xa0 | 0xa4 if self.selector == 0 && !self.queue.ready => {
                let address = match offset & !4 {
                    0x80 => &mut self.queue.desc,
                    0x90 => &mut self.queue.avail,
                    _ => &mut self.queue.used,
                };
                let shift = if offset & 4 == 0 { 0 } else { 32 };
                *address =
                    (*address & !(u64::from(u32::MAX) << shift)) | (u64::from(value) << shift);
            }
            0x50 if value == 0 && self.status & DRIVER_OK != 0 => self.pump(ram, base)?,
            0x64 => self.irq &= value & 1 == 0,
            0x70 if value == 0 => self.reset(),
            0x70 if value & self.status == self.status && value & !0xf == 0 => {
                let offered = self.backing.features() | SIZE_MAX | SEG_MAX;
                let accepted = self.features[1] == 1
                    && self.features[0] & !offered == 0
                    && self.features[0] & READ_ONLY == self.backing.features() & READ_ONLY;
                self.status = if value & FEATURES_OK != 0 && !accepted {
                    value & !FEATURES_OK
                } else {
                    value
                };
                if self.status & DRIVER_OK != 0 && (self.status != 0xf || !self.queue.ready) {
                    return Err("block driver started before feature and queue negotiation");
                }
            }
            _ => return Err("unexpected block MMIO write"),
        }
        Ok(())
    }

    fn pump(&mut self, ram: &mut [u8], base: u64) -> Result<(), &'static str> {
        for _ in 0..MAX_QUEUE {
            let Some((input, output)) = self.queue.pop_directions(ram, base, None)? else {
                break;
            };
            let input_limit = if matches!(self.backing, Backing::Scratch { .. }) {
                16 + MAX_REQUEST_BYTES
            } else {
                16
            };
            let request = input.read(ram, input_limit)?;
            let (header, data) = request
                .split_first_chunk::<16>()
                .ok_or("invalid block request header")?;
            let length = output
                .len()
                .checked_sub(1)
                .ok_or("missing block request status byte")?;
            if length > MAX_REQUEST_BYTES {
                return Err("block response exceeds its limit");
            }
            let mut bytes = vec![0; length + 1];
            let [k0, k1, k2, k3, _, _, _, _, sector @ ..] = *header;
            let kind = u32::from_le_bytes([k0, k1, k2, k3]);
            let sector = u64::from_le_bytes(sector);
            bytes[length] = match kind {
                0 if data.is_empty() => {
                    let read = self
                        .backing
                        .read_at(sector, &mut bytes[..length], &mut self.window);
                    // A guest asking past the end is its own mistake, not a bad disk.
                    self.refused |= !read
                        && matches!(self.backing, Backing::Software(_))
                        && self.backing.byte_offset(sector, length).is_some();
                    u8::from(!read)
                }
                1 if length == 0 => self.backing.write_at(sector, data),
                4 if data.is_empty() && length == 0 => self.backing.flush(),
                0 | 1 | 4 => 1,
                _ => 2,
            };
            output.write(ram, &bytes)?;
            self.irq |= self
                .queue
                .complete(ram, base, output, (length + 1) as u32)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(kind: u32, sector: u64) -> [u8; 1024] {
        let mut ram = [0; 1024];
        for (index, address, length, flags, next) in [
            (0, 128_u64, 16_u32, 1_u16, 1_u16),
            (1, 256, 512, 3, 2),
            (2, 768, 1, 2, 0),
        ] {
            let offset = index * 16;
            ram[offset..offset + 8].copy_from_slice(&address.to_le_bytes());
            ram[offset + 8..offset + 12].copy_from_slice(&length.to_le_bytes());
            ram[offset + 12..offset + 14].copy_from_slice(&flags.to_le_bytes());
            ram[offset + 14..offset + 16].copy_from_slice(&next.to_le_bytes());
        }
        ram[66] = 1; // One available descriptor chain at index 0.
        ram[128..132].copy_from_slice(&kind.to_le_bytes());
        ram[136..144].copy_from_slice(&sector.to_le_bytes());
        ram
    }

    #[test]
    fn reads_verified_sectors_and_refuses_writes_and_overflow() -> Result<(), &'static str> {
        let disk = [42; SECTOR];
        assert!(BuilderBlock::new(&disk[..SECTOR - 1]).is_err());
        for (kind, sector, status) in [(0, 0, 0), (0, 1, 1), (0, u64::MAX, 1), (9, 0, 2)] {
            let mut ram = request(kind, sector);
            let mut block = BuilderBlock::new(&disk)?;
            for (offset, value) in [
                (0x20, READ_ONLY),
                (0x24, 1),
                (0x20, 1),
                (0x38, 4),
                (0x90, 64),
                (0xa0, 80),
                (0x44, 1),
                (0x70, 15),
                (0x50, 0),
            ] {
                block.write(offset, value, &mut ram, 0)?;
            }
            assert_eq!(block.read(0x100), 1);
            assert_eq!(ram[768], status);
            assert_eq!(ram[256..768], [if status == 0 { 42 } else { 0 }; SECTOR]);
            assert!(block.interrupt());
            block.write(0x64, 1, &mut ram, 0)?;
            assert!(!block.interrupt());
        }
        Ok(())
    }

    #[test]
    fn refuses_unnegotiated_features_and_mutation_of_an_active_queue() -> Result<(), &'static str> {
        let disk = [0; SECTOR];
        let mut ram = request(0, 0);
        let mut block = BuilderBlock::new(&disk)?;
        assert_eq!(block.read(0), 0x7472_6976);
        assert_eq!(block.read(4), 2);
        assert_eq!(block.read(8), 2);
        assert_eq!(block.read(12), 0x544d);
        assert_eq!(block.read(0x10), READ_ONLY | SIZE_MAX | SEG_MAX);
        assert_eq!(block.read(0x108), MAX_REQUEST_BYTES as u32);
        assert_eq!(block.read(0x10c), 1);
        block.write(0x14, 1, &mut ram, 0)?;
        assert_eq!(block.read(0x10), 1);
        assert!(block.write(0x50, 0, &mut ram, 0).is_err());
        block.write(0x24, 2, &mut ram, 0)?;
        assert_eq!(
            block.write(0x20, 1, &mut ram, 0),
            Err("unsupported block feature page")
        );
        block.write(0x20, 0, &mut ram, 0)?;
        block.write(0x70, 11, &mut ram, 0)?;
        assert_eq!(block.read(0x70), 3);
        assert!(block.write(0x70, 15, &mut ram, 0).is_err());
        block.write(0x70, 0, &mut ram, 0)?;
        block.write(0x30, 1, &mut ram, 0)?;
        assert_eq!(block.read(0x34), 0);
        assert!(block.write(0x38, 4, &mut ram, 0).is_err());
        block.write(0x30, 0, &mut ram, 0)?;
        assert!(block.write(0x38, u32::MAX, &mut ram, 0).is_err());
        block.write(0x38, 4, &mut ram, 0)?;
        block.write(0x80, 0, &mut ram, 0)?;
        block.write(0x90, 64, &mut ram, 0)?;
        block.write(0xa0, 80, &mut ram, 0)?;
        block.write(0x44, 1, &mut ram, 0)?;
        assert!(block.write(0x84, 1, &mut ram, 0).is_err());
        block.write(0x44, 0, &mut ram, 0)?;
        assert!(!block.interrupt());
        Ok(())
    }

    #[test]
    fn scratch_is_anonymous_fixed_capacity_and_never_overwrites_a_file()
    -> Result<(), Box<dyn std::error::Error>> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let dir =
            Path::new("/tmp").join(format!("tm-builder-scratch-{}-{now}", std::process::id()));
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let path = dir.join("disk");
        assert!(BuilderScratch::create(&path, MAX_SCRATCH_BYTES + SECTOR as u64).is_err());
        assert!(BuilderScratch::create(&path, SECTOR as u64 - 1).is_err());
        fs::write(&path, b"do not overwrite")?;
        assert_eq!(
            BuilderScratch::create(&path, SECTOR as u64)
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::AlreadyExists)
        );
        assert_eq!(fs::read(&path)?, b"do not overwrite");
        fs::remove_file(&path)?;
        let scratch = BuilderScratch::create(&path, SECTOR as u64)?;
        assert!(!path.exists());
        fs::remove_dir(&dir)?;
        let mut sector = [0xff; SECTOR];
        scratch.read_sector(0, &mut sector)?;
        assert_eq!(sector, [0; SECTOR]);

        for (kind, position, expected) in [(1, 0, 0), (1, 1, 1), (4, 0, 0), (0, 0, 0), (0, 1, 1)] {
            let mut ram = request(kind, position);
            if kind == 1 {
                ram[28] = 1; // The data segment is device-readable for a write.
                ram[256..768].fill(0x5a);
            } else if kind == 4 {
                ram[14] = 2; // Flush has no data segment.
            }
            let mut block = BuilderBlock::scratch(&scratch);
            assert_eq!(block.read(0x10), FLUSH | SIZE_MAX | SEG_MAX);
            for (offset, value) in [
                (0x20, FLUSH),
                (0x24, 1),
                (0x20, 1),
                (0x38, 4),
                (0x90, 64),
                (0xa0, 80),
                (0x44, 1),
                (0x70, 15),
                (0x50, 0),
            ] {
                block.write(offset, value, &mut ram, 0)?;
            }
            assert_eq!(ram[768], expected);
            if kind == 0 && expected == 0 {
                assert_eq!(ram[256..768], [0x5a; SECTOR]);
            }
        }
        let backing = Backing::Scratch {
            file: &scratch.file,
            size: scratch.size,
        };
        assert!(!backing.read_at(u64::MAX, &mut sector, &mut Window::default()));
        assert_eq!(backing.write_at(0, b"unaligned"), 1);
        assert_eq!(Backing::Base(&sector).write_at(0, &[0; SECTOR]), 2);
        assert_eq!(Backing::Base(&sector).flush(), 2);
        scratch.read_sector(0, &mut sector)?;
        assert_eq!(sector, [0x5a; SECTOR]);
        assert!(scratch.read_sector(1, &mut sector).is_err());
        assert_eq!(scratch.file.metadata()?.len(), SECTOR as u64);
        Ok(())
    }

    /// Negotiate, publish one queue and notify it, as the block driver would.
    fn drive(block: &mut BuilderBlock<'_>, ram: &mut [u8]) -> Result<(), &'static str> {
        let features = block.read(0x10) & (READ_ONLY | FLUSH);
        for (offset, value) in [
            (0x20, features),
            (0x24, 1),
            (0x20, 1),
            (0x38, 4),
            (0x90, 64),
            (0xa0, 80),
            (0x44, 1),
            (0x70, 15),
            (0x50, 0),
        ] {
            block.write(offset, value, ram, 0)?;
        }
        Ok(())
    }

    #[test]
    fn malformed_block_requests_are_refused_without_completion() {
        let disk = [42; SECTOR];
        // (patched byte, value, refusal): each breaks one part of the request chain.
        for (offset, value, error) in [
            (8, 8, "invalid block request header"),
            (8, 24, "virtqueue chain exceeds the packet limit"),
            (66, 9, "guest advanced the virtqueue beyond its size"),
            (12, 8, "unsupported virtqueue descriptor flags or direction"),
        ] {
            let mut ram = request(0, 0);
            ram[offset] = value;
            let mut block = BuilderBlock::new(&disk).expect("disk");
            assert_eq!(drive(&mut block, &mut ram), Err(error));
            assert!(!block.interrupt());
        }
        let mut ram = request(0, 0);
        ram[12] = 0; // The header is the whole chain: nowhere to write status.
        let mut block = BuilderBlock::new(&disk).expect("disk");
        assert_eq!(
            drive(&mut block, &mut ram),
            Err("missing block request status byte")
        );

        let mut ram = vec![0; MAX_REQUEST_BYTES + 2048];
        ram[..1024].copy_from_slice(&request(0, 0));
        ram[24..28].copy_from_slice(&(MAX_REQUEST_BYTES as u32 + 1).to_le_bytes());
        ram[16..24].copy_from_slice(&1024_u64.to_le_bytes());
        let mut block = BuilderBlock::new(&disk).expect("disk");
        assert_eq!(
            drive(&mut block, &mut ram),
            Err("block response exceeds its limit")
        );

        let mut ram = request(0, 0);
        let mut block = BuilderBlock::new(&disk).expect("disk");
        block.write(0x38, 3, &mut ram, 0).expect("size");
        assert_eq!(
            block.write(0x44, 1, &mut ram, 0),
            Err("invalid virtqueue size or alignment")
        );
        assert_eq!(block.read(0x44), 0);
    }

    #[test]
    fn read_only_disks_report_io_and_unsupported_operations() {
        let disk = [42; SECTOR];
        // A write or a flush that asks for response data is refused with status IOERR.
        for kind in [1, 4] {
            let mut ram = request(kind, 0);
            let mut block = BuilderBlock::new(&disk).expect("disk");
            drive(&mut block, &mut ram).expect("completed request");
            assert_eq!(ram[768], 1, "kind {kind}");
        }
        // The last sector whose byte offset fits cannot overflow into a valid range.
        assert!(!Backing::Base(&disk).read_at(
            u64::MAX / SECTOR as u64,
            &mut [0; 2 * SECTOR],
            &mut Window::default()
        ));
    }

    // A stand-in for SHA-384 that still changes with every byte of its block.
    fn fold(bytes: &[u8]) -> [u8; crate::DISK_HASH_BYTES] {
        let mut out = [0_u8; crate::DISK_HASH_BYTES];
        for (index, byte) in bytes.iter().enumerate() {
            out[index % out.len()] = out[index % out.len()]
                .rotate_left(3)
                .wrapping_add(*byte)
                .wrapping_add(index as u8);
        }
        out
    }

    #[test]
    fn software_disks_check_every_block_they_read() -> Result<(), Box<dyn std::error::Error>> {
        const BLOCK: usize = crate::DISK_READ_BYTES as usize;
        let path = std::env::temp_dir().join(format!("tm-software-disk-{}", std::process::id()));
        let disk: Vec<u8> = (0..3 * BLOCK).map(|n| (n % 251) as u8).collect();
        let leaves: Vec<u8> = disk
            .chunks(crate::DISK_BLOCK_BYTES as usize)
            .flat_map(fold)
            .collect();
        // The disk starts after a prefix, as it does inside a machine file.
        fs::write(&path, [&[9_u8; 100][..], &disk].concat())?;
        let file = File::open(&path)?;
        let make = |leaves: &'static [u8], len: u64| crate::SoftwareDisk {
            name: "software",
            file: &file,
            offset: 100,
            len,
            leaves,
            root: &[0; 48],
            hash: crate::SoftwareDiskHash::new(fold),
        };
        let leaves: &'static [u8] = Box::leak(leaves.into_boxed_slice());
        let fresh = || Window::for_disk(&make(leaves, disk.len() as u64)).expect("readahead");
        let block = BuilderBlock::software(make(leaves, disk.len() as u64))?;
        assert_eq!(block.read(0x10), READ_ONLY | SIZE_MAX | SEG_MAX);
        assert_eq!(block.read(0x100), (disk.len() / SECTOR) as u32);
        assert_eq!(block.backing.write_at(0, &[0; SECTOR]), 2);
        assert_eq!(block.backing.flush(), 2);
        // One read crossing two block boundaries, one at the very end.
        let mut crossing = vec![0; BLOCK + 2 * SECTOR];
        assert!(block.backing.read_at(
            ((BLOCK - SECTOR) / SECTOR) as u64,
            &mut crossing,
            &mut fresh()
        ));
        assert_eq!(crossing, disk[BLOCK - SECTOR..2 * BLOCK + SECTOR]);
        let mut last = [0; SECTOR];
        assert!(block.backing.read_at(
            ((3 * BLOCK - SECTOR) / SECTOR) as u64,
            &mut last,
            &mut fresh()
        ));
        assert_eq!(last, disk[3 * BLOCK - SECTOR..]);
        // A byte changed in the file after verification never reaches the guest.
        let writer = OpenOptions::new().write(true).open(&path)?;
        writer.write_all_at(&[0xee], 100 + BLOCK as u64 + 5)?;
        assert!(block.backing.read_at(0, &mut [0; SECTOR], &mut fresh()));
        assert!(
            !block
                .backing
                .read_at((BLOCK / SECTOR) as u64, &mut [0; SECTOR], &mut fresh())
        );
        // Without its workers a software disk answers nothing.
        assert!(
            !block
                .backing
                .read_at(0, &mut [0; SECTOR], &mut Window::default())
        );
        // A verified block answers later requests from the same verified bytes, so a
        // change in the file after the check is neither read nor hashed again.
        let mut window = fresh();
        let (mut first, mut again) = ([0; SECTOR], [0; SECTOR]);
        let sector = (BLOCK / SECTOR) as u64;
        writer.write_all_at(&[disk[BLOCK + 5]], 100 + BLOCK as u64 + 5)?;
        assert!(block.backing.read_at(sector, &mut first, &mut window));
        writer.write_all_at(&[0xee], 100 + BLOCK as u64 + 5)?;
        assert!(block.backing.read_at(sector, &mut again, &mut window));
        assert_eq!(first, again);
        assert_eq!(again, disk[BLOCK..BLOCK + SECTOR]);
        // Moving to another block drops it; coming back checks the file again.
        assert!(block.backing.read_at(0, &mut first, &mut window));
        assert!(!block.backing.read_at(sector, &mut again, &mut window));
        // Through the device, a good read leaves no mark; a bad block and only it does.
        let ask = |sector: u64| -> Result<(bool, u8), &'static str> {
            let mut asked = BuilderBlock::software(make(leaves, disk.len() as u64))?;
            let mut ram = request(0, sector);
            drive(&mut asked, &mut ram)?;
            let answer = (asked.refused(), ram[768]);
            // A guest resetting the device does not wash out what the host saw.
            asked.write(0x70, 0, &mut ram, 0)?;
            assert_eq!(asked.refused(), answer.0);
            assert_eq!(asked.read(0x70), 0);
            Ok(answer)
        };
        assert_eq!(ask(0)?, (false, 0));
        assert_eq!(ask(u64::MAX / SECTOR as u64)?, (false, 1), "past the end");
        assert_eq!(ask((BLOCK / SECTOR) as u64)?, (true, 1));
        // Capacity, whole sectors, and one hash per block are required.
        for (len, hashes) in [
            (0, leaves),
            (SECTOR as u64 + 1, &leaves[..48]),
            (crate::MAX_SOFTWARE_DISK_BYTES + 512, leaves),
            (disk.len() as u64, &leaves[..96]),
        ] {
            assert!(BuilderBlock::software(make(hashes, len)).is_err(), "{len}");
        }
        fs::remove_file(&path)?;
        Ok(())
    }

    #[test]
    fn hostile_guest_memory_never_panics() {
        let disk = [42; SECTOR];
        crate::fuzz_support::fuzz(&request(0, 0), |bytes| {
            let mut ram = [0; 1024];
            let len = bytes.len().min(ram.len());
            ram[..len].copy_from_slice(&bytes[..len]);
            let mut block = BuilderBlock::new(&disk).expect("disk");
            for (offset, value) in [
                (0x20, READ_ONLY),
                (0x24, 1),
                (0x20, 1),
                (0x38, 4),
                (0x90, 64),
                (0xa0, 80),
                (0x44, 1),
                (0x70, 15),
                (0x50, 0),
            ] {
                if block.write(offset, value, &mut ram, 0).is_err() {
                    break;
                }
            }
        });
    }
}
