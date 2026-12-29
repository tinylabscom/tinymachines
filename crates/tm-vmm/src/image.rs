//! Boot bytes a backend may load.

use std::{fmt, ops::Deref};

use crate::{DISK_HASH_BYTES, ProbeError};

/// The digest function for boot images. This crate has no cryptography of its own.
///
/// A trait and not a function pointer, so that `proofs/` can translate
/// [`BootImage::check`] and see which function a caller chose.
pub trait ImageHash {
    /// The digest of `bytes`.
    fn hash(bytes: &[u8]) -> [u8; DISK_HASH_BYTES];
}

/// Owned kernel or initramfs bytes that matched an expected digest.
///
/// [`check`](Self::check) is the only way to make one, and nothing can change it
/// afterwards, so a backend cannot be given bytes that nobody checked:
///
/// ```compile_fail,E0308
/// # use tm_vmm::BootInputs;
/// fn swap<'a>(inputs: BootInputs<'a>, unchecked: &'a [u8]) -> BootInputs<'a> {
///     BootInputs { kernel: unchecked, ..inputs }
/// }
/// ```
///
/// ```compile_fail,E0423
/// let image = tm_vmm::BootImage(vec![0]);
/// ```
///
/// It does not show where the digest came from. The caller must take it from a
/// verified signed manifest.
pub struct BootImage {
    bytes: Vec<u8>,
    digest: [u8; DISK_HASH_BYTES],
}

impl BootImage {
    /// Take `bytes` if `H` gives `expected` for them.
    ///
    /// The lint configuration refuses new callers: each one decides which bytes
    /// may boot, so it must say where its digest was verified.
    ///
    /// # Errors
    /// Refuses bytes with any other digest.
    pub fn check<H: ImageHash>(
        bytes: Vec<u8>,
        expected: &[u8; DISK_HASH_BYTES],
    ) -> Result<Self, ProbeError> {
        let digest = H::hash(&bytes);
        if digest != *expected {
            return Err(ProbeError::new(
                "boot image does not match its expected digest",
            ));
        }
        Ok(Self { bytes, digest })
    }

    /// The digest these bytes matched.
    pub fn digest(&self) -> &[u8; DISK_HASH_BYTES] {
        &self.digest
    }
}

impl Deref for BootImage {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for BootImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootImage")
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}
