//! Validate an uncompressed Linux arm64 Image against a backend-provided load bound.

const ARM64_MAGIC: &[u8; 4] = b"ARM\x64";

/// Where the loaded Image ends, counting its zero-initialised tail, relative to RAM.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(in crate::backends) fn kernel_end(image: &[u8]) -> Result<usize, &'static str> {
    kernel_offset(image, usize::MAX)?;
    let word = |at: usize| u64::from_le_bytes(image[at..at + 8].try_into().unwrap_or_default());
    usize::try_from(word(8) + word(16)).map_err(|_| "arm64 Image is too large")
}

pub(in crate::backends) fn kernel_offset(
    image: &[u8],
    limit: usize,
) -> Result<usize, &'static str> {
    let header = image.first_chunk::<64>().ok_or("truncated arm64 Image")?;
    if header[56..60] != *ARM64_MAGIC {
        return Err("expected an uncompressed arm64 Image");
    }
    let word = |offset: usize| {
        header
            .get(offset..)
            .and_then(<[u8]>::first_chunk::<8>)
            .copied()
            .map(u64::from_le_bytes)
            .unwrap_or_default()
    };
    let offset = word(8);
    let size = word(16);
    let flags = word(24);
    if flags & !0xe != 0
        || !offset.is_multiple_of(4)
        || size == 0
        || size < image.len() as u64
        || offset
            .checked_add(size)
            .is_none_or(|end| end > limit as u64)
    {
        return Err("arm64 Image is incompatible with the diagnostic RAM layout");
    }
    Ok(offset as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_image_must_fit_the_requested_layout() {
        const LIMIT: usize = 8 * 1024 * 1024;
        let mut image = [0; 64];
        assert!(kernel_offset(&image[..63], LIMIT).is_err());
        assert!(kernel_offset(&image, LIMIT).is_err());
        image[56..60].copy_from_slice(ARM64_MAGIC);
        assert!(kernel_offset(&image, LIMIT).is_err());
        image[16..24].copy_from_slice(&0x8000u64.to_le_bytes());
        assert_eq!(
            kernel_offset(&image, LIMIT).expect("fixture Image header"),
            0
        );
        image[8..16].copy_from_slice(&(LIMIT as u64).to_le_bytes());
        assert!(kernel_offset(&image, LIMIT).is_err());
    }
}
