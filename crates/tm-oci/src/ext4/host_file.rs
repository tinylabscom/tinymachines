// Copied from mvm (crates/mvm-fs/src/ext4/host_file.rs) at revision 4b76f41246dc and modified.
// Copyright 2025-2026 Ari Lerner. Licensed under Apache-2.0.

use std::io::Read as _;
use std::path::Path;

use crate::Error;

use super::{BLOCK_SIZE_USIZE, Image, Planned};

/// Streams one host file into the extents planned for it. A file that cannot be
/// read, or is no longer `len` bytes long, fails the image.
pub(super) fn emit_host_file_blocks<F>(
    emit: &mut F,
    img: &Image,
    planned: &Planned,
    source: &Path,
    len: usize,
) -> Result<(), Error>
where
    F: FnMut(u64, &[u8]) -> std::io::Result<()>,
{
    let failed = |error| Error::HostFileChanged {
        path: source.to_path_buf(),
        error,
    };
    let changed = |error| failed(Some(error));
    let mut file = std::fs::File::open(source).map_err(changed)?;
    let mut buf = vec![0u8; BLOCK_SIZE_USIZE];
    let mut left = len;
    for extent in &planned.extents {
        let start = img.block_off(extent.phys) as u64;
        for block in 0..extent.len as u64 {
            if left == 0 {
                break;
            }
            let want = left.min(buf.len());
            file.read_exact(&mut buf[..want]).map_err(changed)?;
            emit(start + block * BLOCK_SIZE_USIZE as u64, &buf[..want])?;
            left -= want;
        }
    }
    if file.read(&mut buf[..1]).map_err(changed)? != 0 {
        return Err(failed(None));
    }
    Ok(())
}
