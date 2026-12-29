//! A host with no supported key hardware keeps file keys.

use std::io;

use super::{PUBLIC_KEY_LEN, SIGNATURE_LEN};

pub(super) const NAME: &str = "unsupported_hardware";

pub(super) fn create() -> io::Result<([u8; PUBLIC_KEY_LEN], Vec<u8>)> {
    Err(io::ErrorKind::Unsupported.into())
}

pub(super) struct Key;

impl Key {
    pub(super) fn open(_: &[u8; PUBLIC_KEY_LEN], _: &[u8]) -> io::Result<Self> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(super) fn sign(&self, _: &[u8]) -> io::Result<[u8; SIGNATURE_LEN]> {
        Err(io::ErrorKind::Unsupported.into())
    }
}
