//! Bounded snapshots of regular input files.

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::path::Path;

#[cfg(unix)]
mod snapshot;
#[cfg(unix)]
pub use snapshot::VerifiedFile;
mod software_pack;
pub use software_pack::{PackPayload, VerifiedPackInput, check_pack, pack_claims, pack_manifest};

/// Capture a regular file into owned bytes without trusting a size sampled at open.
///
/// On Unix the final component may not be a symlink, and a substitute FIFO
/// does not block the caller.
///
/// # Errors
/// Refuses nonregular inputs, files larger than `max`, and unreadable inputs.
pub fn read_bounded(path: &Path, max: usize) -> io::Result<Vec<u8>> {
    let (file, len) = open_regular(path, max as u64)?;
    // Only a hint, and at most `max`: growing to a boot image's size is slow.
    let mut bytes = Vec::with_capacity(len as usize + 1);
    file.take((max as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(io::Error::other("input exceeds its byte limit"));
    }
    Ok(bytes)
}

/// Open a regular file for streaming and report its size at open.
///
/// On Unix the final component may not be a symlink, and a substitute FIFO
/// does not block the caller.
///
/// # Errors
/// Refuses nonregular inputs, files larger than `max`, and unreadable inputs.
pub fn open_regular(path: &Path, max: u64) -> io::Result<(File, u64)> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > max {
        return Err(io::Error::other("input is not a bounded regular file"));
    }
    Ok((file, meta.len()))
}
