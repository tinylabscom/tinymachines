//! Software-disk blocks, read and hashed on other cores ahead of the guest.
//!
//! The guest only ever receives bytes a worker has already checked against the
//! signed hash of their block. Nothing is read twice or served unchecked.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

use crate::{DISK_BLOCK_BYTES, DISK_HASH_BYTES, DISK_READ_BYTES, SoftwareDisk, SoftwareDiskHash};

/// Blocks scheduled past the one the guest asked for. A tuning value measured
/// against a cold start, not a limit on the disk or on what the guest may read.
const AHEAD: u64 = 8;
/// Threads that hash. The sandbox hides the core count, so this is fixed.
const WORKERS: usize = 4;

enum Slot {
    Pending,
    Ready(Box<[u8]>),
    Refused,
}

struct State {
    queue: VecDeque<u64>,
    slots: BTreeMap<u64, Slot>,
    stop: bool,
}

struct Shared {
    file: File,
    offset: u64,
    len: u64,
    leaves: Box<[u8]>,
    hash: SoftwareDiskHash,
    state: Mutex<State>,
    work: Condvar,
    done: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn verify(&self, index: u64) -> Slot {
        let start = index * DISK_READ_BYTES;
        let length = DISK_READ_BYTES.min(self.len - start) as usize;
        let mut piece = vec![0; length].into_boxed_slice();
        if self
            .file
            .read_exact_at(&mut piece, self.offset + start)
            .is_err()
        {
            return Slot::Refused;
        }
        let first = (start / DISK_BLOCK_BYTES) as usize * DISK_HASH_BYTES;
        let checked = piece
            .chunks(DISK_BLOCK_BYTES as usize)
            .zip(self.leaves[first..].as_chunks::<DISK_HASH_BYTES>().0)
            .all(|(block, leaf)| self.hash.of(block) == *leaf);
        if checked {
            Slot::Ready(piece)
        } else {
            Slot::Refused
        }
    }

    fn work(&self) {
        let mut state = self.lock();
        loop {
            if state.stop {
                return;
            }
            let Some(index) = state.queue.pop_front() else {
                state = self
                    .work
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
                continue;
            };
            // The guest may have moved past it while it waited.
            if !state.slots.contains_key(&index) {
                continue;
            }
            drop(state);
            let outcome = self.verify(index);
            state = self.lock();
            if let Some(slot) = state.slots.get_mut(&index) {
                *slot = outcome;
            }
            self.done.notify_all();
        }
    }
}

/// Worker threads that verify blocks ahead of the guest's reads.
pub(in crate::backends) struct ReadAhead {
    shared: Arc<Shared>,
    workers: Vec<JoinHandle<()>>,
}

impl ReadAhead {
    pub(in crate::backends) fn new(disk: &SoftwareDisk<'_>) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            file: disk.file.try_clone()?,
            offset: disk.offset,
            len: disk.len,
            leaves: disk.leaves.into(),
            hash: disk.hash,
            state: Mutex::new(State {
                queue: VecDeque::new(),
                slots: BTreeMap::new(),
                stop: false,
            }),
            work: Condvar::new(),
            done: Condvar::new(),
        });
        let mut ahead = Self {
            shared,
            workers: Vec::new(),
        };
        for _ in 0..WORKERS {
            let shared = Arc::clone(&ahead.shared);
            ahead
                .workers
                .push(std::thread::Builder::new().spawn(move || shared.work())?);
        }
        Ok(ahead)
    }

    /// The verified bytes of one block, or `None` when it fails its hash or
    /// cannot be read. `index` must be inside the disk.
    pub(in crate::backends) fn block(&self, index: u64) -> Option<Box<[u8]>> {
        let shared = &self.shared;
        let blocks = shared.len.div_ceil(DISK_READ_BYTES);
        let mut state = shared.lock();
        // Keep only the window around the request, so what is held never exceeds
        // `AHEAD + 1` blocks however the guest jumps about the disk.
        state
            .slots
            .retain(|held, _| (index..=index + AHEAD).contains(held));
        for next in index..(index + AHEAD + 1).min(blocks) {
            if let Entry::Vacant(vacant) = state.slots.entry(next) {
                vacant.insert(Slot::Pending);
                if next == index {
                    state.queue.push_front(next);
                } else {
                    state.queue.push_back(next);
                }
            }
        }
        shared.work.notify_all();
        loop {
            match state.slots.get(&index) {
                Some(Slot::Pending) => {
                    state = shared
                        .done
                        .wait(state)
                        .unwrap_or_else(PoisonError::into_inner);
                }
                Some(Slot::Ready(_)) => {
                    return match state.slots.remove(&index) {
                        Some(Slot::Ready(bytes)) => Some(bytes),
                        _ => None,
                    };
                }
                _ => return None,
            }
        }
    }
}

impl Drop for ReadAhead {
    fn drop(&mut self) {
        self.shared.lock().stop = true;
        self.shared.work.notify_all();
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;

    use super::*;

    const BLOCKS: u64 = 40;
    const BLOCK: usize = DISK_READ_BYTES as usize;

    // A stand-in for SHA-384 that still changes with every byte of its block.
    fn fold(bytes: &[u8]) -> [u8; DISK_HASH_BYTES] {
        let mut out = [0_u8; DISK_HASH_BYTES];
        for (index, byte) in bytes.iter().enumerate() {
            out[index % DISK_HASH_BYTES] = out[index % DISK_HASH_BYTES]
                .rotate_left(3)
                .wrapping_add(*byte)
                .wrapping_add(index as u8);
        }
        out
    }

    #[test]
    fn what_is_held_stays_inside_the_window_wherever_the_guest_jumps()
    -> Result<(), Box<dyn std::error::Error>> {
        let path = std::env::temp_dir().join(format!("tm-readahead-{}", std::process::id()));
        let disk: Vec<u8> = (0..BLOCKS as usize * BLOCK)
            .map(|n| (n % 253) as u8)
            .collect();
        let leaves: Vec<u8> = disk
            .chunks(DISK_BLOCK_BYTES as usize)
            .flat_map(fold)
            .collect();
        fs::File::create(&path)?.write_all(&disk)?;
        let file = fs::File::open(&path)?;
        let ahead = ReadAhead::new(&SoftwareDisk {
            name: "software",
            file: &file,
            offset: 0,
            len: disk.len() as u64,
            leaves: &leaves,
            root: &[0; 48],
            hash: SoftwareDiskHash::new(fold),
        })?;
        let held = || ahead.shared.lock().slots.len() as u64;
        // Forward, then backward, then far jumps: never more than a window.
        for index in [0, 1, 2, 30, 29, 3, 39, 0, 20, 38] {
            let block = ahead.block(index).ok_or("block refused")?;
            let start = index as usize * BLOCK;
            assert_eq!(&block[..], &disk[start..start + BLOCK], "{index}");
            assert!(held() <= AHEAD + 1, "{} blocks held after {index}", held());
        }
        // A block that does not match its hash is refused, however it is reached.
        fs::OpenOptions::new()
            .write(true)
            .open(&path)?
            .write_all_at(&[0xee], 5 * BLOCK as u64 + 3 * DISK_BLOCK_BYTES + 1)?;
        assert!(ahead.block(5).is_none());
        // A cached verified block may survive truncation; request outside the
        // current read-ahead window to test a new read from the shortened file.
        fs::OpenOptions::new().write(true).open(&path)?.set_len(0)?;
        assert!(ahead.block(30).is_none());
        drop(ahead);
        fs::remove_file(path)?;
        Ok(())
    }
}
