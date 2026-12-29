//! Split virtqueue access while the sole vCPU is stopped on the owning thread.

use std::ops::Range;

pub(super) const MAX_QUEUE: u16 = 64;
const NEXT: u16 = 1;
const WRITE: u16 = 2;

#[derive(Default)]
pub(super) struct Queue {
    pub(super) size: u16,
    pub(super) ready: bool,
    pub(super) desc: u64,
    pub(super) avail: u64,
    pub(super) used: u64,
    last_avail: u16,
    last_used: u16,
}

pub(super) struct Chain {
    head: u16,
    segments: Vec<Range<usize>>,
}

impl Chain {
    pub(super) fn len(&self) -> usize {
        self.segments.iter().map(Range::len).sum()
    }

    pub(super) fn read(&self, ram: &[u8], limit: usize) -> Result<Vec<u8>, &'static str> {
        if self.len() > limit {
            return Err("virtqueue chain exceeds the packet limit");
        }
        let mut packet = Vec::with_capacity(self.len());
        for segment in &self.segments {
            packet.extend_from_slice(&ram[segment.clone()]);
        }
        Ok(packet)
    }

    pub(super) fn write(&self, ram: &mut [u8], packet: &[u8]) -> Result<(), &'static str> {
        if self.len() < packet.len() {
            return Err("virtqueue buffer too short for packet");
        }
        let mut remaining = packet;
        for segment in &self.segments {
            let (bytes, rest) = remaining.split_at(remaining.len().min(segment.len()));
            ram[segment.start..segment.start + bytes.len()].copy_from_slice(bytes);
            remaining = rest;
        }
        Ok(())
    }
}

fn range(base: u64, total: usize, addr: u64, len: usize) -> Result<Range<usize>, &'static str> {
    let start = addr
        .checked_sub(base)
        .and_then(|offset| usize::try_from(offset).ok())
        .ok_or("virtqueue address outside guest RAM")?;
    let end = start
        .checked_add(len)
        .filter(|end| *end <= total)
        .ok_or("virtqueue range outside guest RAM")?;
    Ok(start..end)
}

fn intersects(a: &Range<usize>, b: &Range<usize>) -> bool {
    a.start < b.end && b.start < a.end
}

/// Read a ring field. Callers index only inside ranges that `Queue::layout` bounded.
fn word<const N: usize>(ram: &[u8], offset: usize) -> [u8; N] {
    let mut bytes = [0; N];
    bytes.copy_from_slice(&ram[offset..offset + N]);
    bytes
}

impl Queue {
    fn layout(&self, ram: &[u8], base: u64) -> Result<[Range<usize>; 3], &'static str> {
        if !self.size.is_power_of_two()
            || self.size > MAX_QUEUE
            || !self.desc.is_multiple_of(16)
            || !self.avail.is_multiple_of(2)
            || !self.used.is_multiple_of(4)
        {
            return Err("invalid virtqueue size or alignment");
        }
        let count = usize::from(self.size);
        let desc = range(base, ram.len(), self.desc, 16 * count)?;
        let avail = range(base, ram.len(), self.avail, 4 + 2 * count)?;
        let used = range(base, ram.len(), self.used, 4 + 8 * count)?;
        if intersects(&desc, &avail) || intersects(&desc, &used) || intersects(&avail, &used) {
            return Err("virtqueue rings overlap");
        }
        Ok([desc, avail, used])
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(super) fn save(&self) -> [u64; 7] {
        [
            self.size.into(),
            self.ready.into(),
            self.desc,
            self.avail,
            self.used,
            self.last_avail.into(),
            self.last_used.into(),
        ]
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(super) fn restore(
        &mut self,
        words: &[u64; 7],
        ram: &[u8],
        base: u64,
    ) -> Result<(), &'static str> {
        let &[size, ready, desc, avail, used, last_avail, last_used] = words;
        let short = |value| u16::try_from(value).map_err(|_| "invalid saved virtqueue");
        *self = Self {
            size: short(size)?,
            ready: false,
            desc,
            avail,
            used,
            last_avail: short(last_avail)?,
            last_used: short(last_used)?,
        };
        if ready != 0 {
            self.activate(ram, base)?;
        }
        Ok(())
    }

    pub(super) fn activate(&mut self, ram: &[u8], base: u64) -> Result<(), &'static str> {
        self.layout(ram, base)?;
        self.ready = true;
        Ok(())
    }

    pub(super) fn pop(
        &mut self,
        ram: &[u8],
        base: u64,
        writable: bool,
    ) -> Result<Option<Chain>, &'static str> {
        self.pop_directions(ram, base, Some(writable))
            .map(|chains| chains.map(|(read, write)| if writable { write } else { read }))
    }

    pub(super) fn pop_directions(
        &mut self,
        ram: &[u8],
        base: u64,
        direction: Option<bool>,
    ) -> Result<Option<(Chain, Chain)>, &'static str> {
        if !self.ready {
            return Ok(None);
        }
        let [desc, avail, used] = self.layout(ram, base)?;
        let pending = u16::from_le_bytes(word(ram, avail.start + 2)).wrapping_sub(self.last_avail);
        if pending == 0 {
            return Ok(None);
        }
        if pending > self.size {
            return Err("guest advanced the virtqueue beyond its size");
        }
        let slot = usize::from(self.last_avail & (self.size - 1));
        let head = u16::from_le_bytes(word(ram, avail.start + 4 + 2 * slot));
        let mut index = head;
        let mut visited = [false; MAX_QUEUE as usize];
        let mut reads = Vec::new();
        let mut writes = Vec::new();
        let mut seen_write = false;
        loop {
            if index >= self.size || std::mem::replace(&mut visited[usize::from(index)], true) {
                return Err("virtqueue descriptor index or cycle");
            }
            let start = desc.start + usize::from(index) * 16;
            let addr = u64::from_le_bytes(word(ram, start));
            let len = u32::from_le_bytes(word(ram, start + 8)) as usize;
            let flags = u16::from_le_bytes(word(ram, start + 12));
            let writable = flags & WRITE != 0;
            if flags & !(NEXT | WRITE) != 0
                || direction.is_some_and(|required| writable != required)
                || (seen_write && !writable)
            {
                return Err("unsupported virtqueue descriptor flags or direction");
            }
            seen_write |= writable;
            if len != 0 {
                let segment = range(base, ram.len(), addr, len)?;
                if [&desc, &avail, &used]
                    .into_iter()
                    .any(|ring| intersects(&segment, ring))
                    || reads
                        .iter()
                        .chain(&writes)
                        .any(|other| intersects(&segment, other))
                {
                    return Err("virtqueue data overlaps ring or another descriptor");
                }
                if writable {
                    writes.push(segment);
                } else {
                    reads.push(segment);
                }
            }
            if flags & NEXT == 0 {
                break;
            }
            index = u16::from_le_bytes(word(ram, start + 14));
        }
        self.last_avail = self.last_avail.wrapping_add(1);
        Ok(Some((
            Chain {
                head,
                segments: reads,
            },
            Chain {
                head,
                segments: writes,
            },
        )))
    }

    pub(super) fn complete(
        &mut self,
        ram: &mut [u8],
        base: u64,
        chain: Chain,
        length: u32,
    ) -> Result<bool, &'static str> {
        let [_, avail, used] = self.layout(ram, base)?;
        let slot = used.start + 4 + usize::from(self.last_used & (self.size - 1)) * 8;
        ram[slot..slot + 4].copy_from_slice(&u32::from(chain.head).to_le_bytes());
        ram[slot + 4..slot + 8].copy_from_slice(&length.to_le_bytes());
        self.last_used = self.last_used.wrapping_add(1);
        ram[used.start + 2..used.start + 4].copy_from_slice(&self.last_used.to_le_bytes());
        // With EVENT_IDX not negotiated, the driver may suppress vring interrupts this way.
        Ok(u16::from_le_bytes(word(ram, avail.start)) & 1 == 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> ([u8; 256], Queue) {
        let mut ram = [0; 256];
        let mut q = Queue {
            size: 2,
            desc: 16,
            avail: 64,
            used: 80,
            ..Queue::default()
        };
        ram[66] = 1;
        ram[16] = 128;
        ram[24] = 2;
        ram[28] = NEXT as u8;
        ram[30] = 1;
        ram[32] = 160;
        ram[40] = 3;
        ram[128..130].copy_from_slice(b"ab");
        ram[160..163].copy_from_slice(b"cde");
        q.activate(&ram, 0).expect("valid queue");
        (ram, q)
    }

    #[test]
    fn reads_fragmented_tx_and_reclaims_it() {
        let (mut ram, mut q) = fixture();
        let chain = q
            .pop(&ram, 0, false)
            .expect("valid TX")
            .expect("pending TX");
        assert!(chain.read(&ram, 4).is_err());
        assert_eq!(chain.read(&ram, 5).expect("bounded packet"), b"abcde");
        assert!(q.complete(&mut ram, 0, chain, 0).expect("valid completion"));
        assert_eq!(ram[82], 1);
        assert!(q.pop(&ram, 0, false).expect("valid ring").is_none());
    }

    #[test]
    fn fills_writable_fragments_and_respects_interrupt_suppression() {
        let (mut ram, mut q) = fixture();
        ram[28] |= WRITE as u8;
        ram[44] |= WRITE as u8;
        ram[64] = 1;
        let chain = q.pop(&ram, 0, true).expect("valid RX").expect("pending RX");
        assert!(chain.write(&mut ram, b"ABCDEF").is_err());
        chain.write(&mut ram, b"ABCD").expect("bounded packet");
        assert_eq!(&ram[128..130], b"AB");
        assert_eq!(&ram[160..163], b"CDe");
        assert!(!q.complete(&mut ram, 0, chain, 4).expect("valid completion"));
        assert_eq!(ram[88], 4);
    }

    #[test]
    fn refuses_invalid_ring_and_bad_chains() {
        let (ram, _) = fixture();
        let mut q = Queue {
            size: 2,
            desc: 16,
            avail: 18,
            used: 80,
            ..Queue::default()
        };
        assert!(q.activate(&ram, 0).is_err());
        for (offset, value) in [(66, 3), (30, 0), (28, 4), (44, 2), (16, 64), (40, 255)] {
            let (mut ram, mut q) = fixture();
            ram[offset] = value;
            assert!(q.pop(&ram, 0, false).is_err(), "mutated offset {offset}");
        }
    }

    #[test]
    fn ring_geometry_is_rechecked_against_the_ram_it_is_given() {
        let (mut ram, mut q) = fixture();
        // Guest memory that no longer covers the ring is refused, never indexed.
        assert!(q.pop(&ram[..64], 0, false).is_err());
        let chain = q.pop(&ram, 0, false).expect("valid").expect("pending");
        assert_eq!(
            q.complete(&mut ram[..64], 0, chain, 0),
            Err("virtqueue range outside guest RAM")
        );
        assert_eq!(
            Queue::default().activate(&ram, 0),
            Err("invalid virtqueue size or alignment")
        );
        for (size, desc, avail, used, base, error) in [
            (3, 16, 64, 80, 0, "invalid virtqueue size or alignment"),
            (128, 16, 64, 80, 0, "invalid virtqueue size or alignment"),
            (2, 8, 64, 80, 0, "invalid virtqueue size or alignment"),
            (2, 16, 65, 80, 0, "invalid virtqueue size or alignment"),
            (2, 16, 64, 82, 0, "invalid virtqueue size or alignment"),
            (2, 16, 64, 80, 17, "virtqueue address outside guest RAM"),
            (2, 240, 64, 80, 0, "virtqueue range outside guest RAM"),
            (2, 16, 254, 80, 0, "virtqueue range outside guest RAM"),
            (2, 16, 64, 252, 0, "virtqueue range outside guest RAM"),
            (2, 16, 64, 16, 0, "virtqueue rings overlap"),
            (2, 16, 64, 64, 0, "virtqueue rings overlap"),
        ] {
            let mut q = Queue {
                size,
                desc,
                avail,
                used,
                ..Queue::default()
            };
            assert_eq!(q.activate(&ram, base), Err(error));
            assert!(!q.ready);
            assert!(q.pop(&ram, base, false).expect("inactive").is_none());
        }
    }

    #[test]
    fn empty_descriptors_carry_no_bytes() {
        let (mut ram, mut q) = fixture();
        ram[24] = 0; // The first descriptor is empty but still chains to the second.
        let chain = q.pop(&ram, 0, false).expect("valid").expect("pending");
        assert_eq!(chain.read(&ram, 3).expect("second only"), b"cde");
    }
}
