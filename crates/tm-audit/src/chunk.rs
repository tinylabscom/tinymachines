//! The audit log's fixed-size entry for one chunk of a program's streams.

use tm_package::PackageDigest;

use crate::merkle::Hash;

/// First byte of a chunk entry. `tm_keys::split_evidence` refuses it, so a
/// verifier that predates chunks refuses the whole log.
pub(crate) const CHUNK_TAG: u8 = 2;
/// Tag, direction, sender, number, length, digest and predecessor.
pub(crate) const CHUNK_LEN: usize = 1 + 1 + 4 + 8 + 4 + 48 + 48;

/// Which of a program's streams a chunk belongs to.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Direction {
    /// Standard input.
    Input,
    /// Standard output.
    Stdout,
    /// Standard error.
    Stderr,
}

/// What the audit log keeps of one chunk: never its bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Chunk {
    /// The stream it belongs to.
    pub direction: Direction,
    /// Who sent it; 0 for output.
    pub sender: u32,
    /// Its position, as the caller numbers chunks.
    pub number: u64,
    /// How many bytes it held.
    pub length: u32,
    /// Its digest, already salted by the caller, which owns the salt.
    pub digest: PackageDigest,
}

impl Chunk {
    /// Output comes from the program, so it names no sender.
    pub(crate) fn sound(&self) -> bool {
        self.direction == Direction::Input || self.sender == 0
    }
}

/// The entry for `chunk`, chained to `predecessor`; integers are big endian.
pub(crate) fn encode(chunk: &Chunk, predecessor: Hash) -> [u8; CHUNK_LEN] {
    let direction = match chunk.direction {
        Direction::Input => 0,
        Direction::Stdout => 1,
        Direction::Stderr => 2,
    };
    let mut bytes = [0; CHUNK_LEN];
    let mut rest = &mut bytes[..];
    for field in [
        &[CHUNK_TAG, direction][..],
        &chunk.sender.to_be_bytes(),
        &chunk.number.to_be_bytes(),
        &chunk.length.to_be_bytes(),
        chunk.digest.as_bytes(),
        predecessor.as_bytes(),
    ] {
        let (head, tail) = rest.split_at_mut(field.len());
        head.copy_from_slice(field);
        rest = tail;
    }
    bytes
}

/// The chunk and predecessor of an entry [`encode`] made, or `None`.
pub(crate) fn decode(bytes: &[u8]) -> Option<(Chunk, Hash)> {
    let (&[tag, direction], rest) = bytes.split_first_chunk()?;
    let (sender, rest) = rest.split_first_chunk()?;
    let (number, rest) = rest.split_first_chunk()?;
    let (length, rest) = rest.split_first_chunk()?;
    let (digest, rest) = rest.split_first_chunk()?;
    let predecessor = rest.try_into().ok()?;
    let direction = match direction {
        0 => Direction::Input,
        1 => Direction::Stdout,
        2 => Direction::Stderr,
        _ => return None,
    };
    let chunk = Chunk {
        direction,
        sender: u32::from_be_bytes(*sender),
        number: u64::from_be_bytes(*number),
        length: u32::from_be_bytes(*length),
        digest: PackageDigest::from_bytes(*digest),
    };
    (tag == CHUNK_TAG && chunk.sound()).then_some((chunk, Hash::from_bytes(predecessor)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(direction: Direction) -> Chunk {
        Chunk {
            direction,
            sender: if direction == Direction::Input { 7 } else { 0 },
            number: u64::MAX,
            length: u32::MAX,
            digest: PackageDigest::of(b"chunk"),
        }
    }

    #[test]
    fn a_chunk_survives_encoding() {
        let predecessor = PackageDigest::of(b"predecessor");
        for direction in [Direction::Input, Direction::Stdout, Direction::Stderr] {
            let bytes = encode(&chunk(direction), predecessor);
            assert_eq!(bytes[0], CHUNK_TAG);
            // Nothing that expects a signed record takes one.
            assert_eq!(tm_keys::split_evidence(&bytes), None);
            assert_eq!(decode(&bytes), Some((chunk(direction), predecessor)));
        }
    }

    #[test]
    fn anything_else_is_not_a_chunk() {
        let bytes = encode(&chunk(Direction::Input), Hash::default());
        assert_eq!(decode(&bytes[..CHUNK_LEN - 1]), None);
        assert_eq!(decode(&[&bytes[..], &[0]].concat()), None);
        // Another tag, an unknown direction, and output that names a sender.
        for (at, value) in [(0, 1), (1, 3), (1, 1), (1, 2)] {
            let mut other = bytes;
            other[at] = value;
            assert_eq!(decode(&other), None);
        }
    }

    #[test]
    fn the_layout_is_fixed_and_big_endian() {
        let chunk = Chunk {
            direction: Direction::Input,
            sender: 0x0102_0304,
            number: 0x0506_0708_090a_0b0c,
            length: 0x0d0e_0f10,
            digest: PackageDigest::from_bytes([0xaa; 48]),
        };
        let mut expected = vec![2, 0];
        expected.extend(1..=16);
        expected.extend([0xaa; 48]);
        expected.extend([0xbb; 48]);
        assert_eq!(encode(&chunk, Hash::from_bytes([0xbb; 48]))[..], expected);
        let output = |direction| Chunk {
            direction,
            sender: 0,
            ..chunk
        };
        for (direction, byte) in [(Direction::Stdout, 1), (Direction::Stderr, 2)] {
            assert_eq!(encode(&output(direction), Hash::default())[1], byte);
        }
    }
}
