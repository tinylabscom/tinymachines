//! Seeded mutation fuzzing with the standard library only, shared by every crate.
//!
//! Each run is reproducible from its seed. `TM_FUZZ_ITERATIONS` runs longer.

/// A small reproducible generator; not for anything secret.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    /// A value below `bound`, which must not be zero.
    pub fn below(&mut self, bound: usize) -> usize {
        // xorshift64
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }

    /// Damage `bytes` in one of the ways hostile input usually differs.
    pub fn mutate(&mut self, bytes: &mut Vec<u8>) {
        const EDGES: [u64; 8] = [0, 1, 0x7f, 0xff, 0xffff, 0x7fff_ffff, 0xffff_ffff, u64::MAX];
        if bytes.is_empty() {
            bytes.push(self.below(256) as u8);
            return;
        }
        let at = self.below(bytes.len());
        match self.below(6) {
            0 => bytes[at] ^= 1 << self.below(8),
            1 => bytes[at] = self.below(256) as u8,
            2 => {
                // Lengths and offsets are where parsers go wrong.
                let edge = EDGES[self.below(EDGES.len())];
                let width = [2, 4, 8][self.below(3)];
                let value = if self.below(2) == 0 {
                    edge.to_be_bytes()[8 - width..].to_vec()
                } else {
                    edge.to_le_bytes()[..width].to_vec()
                };
                for (target, byte) in bytes[at..].iter_mut().zip(value) {
                    *target = byte;
                }
            }
            3 => bytes.truncate(at),
            4 => {
                let end = at + self.below(bytes.len() - at) + 1;
                let copy = bytes[at..end].to_vec();
                bytes.splice(at..at, copy);
            }
            _ => {
                let end = at + self.below(bytes.len() - at) + 1;
                bytes.drain(at..end);
            }
        }
    }
}

fn iterations() -> u64 {
    std::env::var("TM_FUZZ_ITERATIONS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(20_000)
}

/// Run `check` on damaged copies of `seed`, each with one to four mutations.
pub fn fuzz(seed: &[u8], mut check: impl FnMut(&[u8])) {
    let mut rng = Rng::new(0x7469_6e79);
    // One buffer, reused, so the working set stays in cache.
    let mut input = Vec::with_capacity(seed.len() * 2);
    for _ in 0..iterations() {
        input.clear();
        input.extend_from_slice(seed);
        for _ in 0..=rng.below(4) {
            rng.mutate(&mut input);
        }
        check(&input);
    }
}
