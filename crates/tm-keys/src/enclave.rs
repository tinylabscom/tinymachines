//! The Apple Secure Enclave, through CryptoKit (see `enclave.swift`).
//!
//! The handle is the key wrapped by this machine's Enclave. It needs no
//! keychain, entitlement or privilege, and opens nowhere else.

#![expect(unsafe_code, reason = "calls into the Swift shim")]

use std::io;

use super::{PUBLIC_KEY_LEN, SIGNATURE_LEN};

pub(super) const NAME: &str = "secure_enclave";

// A wrapped ML-DSA-87 key is about 2.8 KiB; this is room to grow, checked by the shim.
const HANDLE_CAPACITY: usize = 8192;

unsafe extern "C" {
    fn tm_enclave_create(handle: *mut u8, capacity: usize, public: *mut u8) -> usize;
    fn tm_enclave_sign(
        handle: *const u8,
        handle_len: usize,
        message: *const u8,
        message_len: usize,
        signature: *mut u8,
    ) -> bool;
}

pub(super) fn create() -> io::Result<([u8; PUBLIC_KEY_LEN], Vec<u8>)> {
    let mut handle = vec![0; HANDLE_CAPACITY];
    let mut public = [0; PUBLIC_KEY_LEN];
    // SAFETY: both buffers are writable for the sizes the shim is told.
    let len = unsafe { tm_enclave_create(handle.as_mut_ptr(), handle.len(), public.as_mut_ptr()) };
    if len == 0 {
        return Err(io::Error::other("no Secure Enclave key could be made"));
    }
    handle.truncate(len);
    Ok((public, handle))
}

/// The wrapped key; the Enclave unwraps it for each signature.
pub(super) struct Key(Vec<u8>);

impl Key {
    pub(super) fn open(_: &[u8; PUBLIC_KEY_LEN], handle: &[u8]) -> io::Result<Self> {
        Ok(Self(handle.to_vec()))
    }

    pub(super) fn sign(&self, message: &[u8]) -> io::Result<[u8; SIGNATURE_LEN]> {
        sign(&self.0, message)
    }
}

fn sign(handle: &[u8], message: &[u8]) -> io::Result<[u8; SIGNATURE_LEN]> {
    let mut signature = [0; SIGNATURE_LEN];
    // SAFETY: the inputs are live slices and the output holds a whole signature.
    let signed = unsafe {
        tm_enclave_sign(
            handle.as_ptr(),
            handle.len(),
            message.as_ptr(),
            message.len(),
            signature.as_mut_ptr(),
        )
    };
    if signed {
        Ok(signature)
    } else {
        Err(io::Error::other("the Secure Enclave refused to sign"))
    }
}
