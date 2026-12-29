//! Key hardware for unit tests on hosts that have none, so the delegation and
//! blob rules around a hardware key are tested everywhere. The "handle" is a
//! plain PKCS#8 key; nothing here protects it.

use std::io;

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};

use super::{PUBLIC_KEY_LEN, SIGNATURE_LEN};

pub(super) const NAME: &str = "stand_in_hardware";

fn refused() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn public(pair: &PqdsaKeyPair) -> io::Result<[u8; PUBLIC_KEY_LEN]> {
    pair.public_key().as_ref().try_into().map_err(|_| refused())
}

pub(super) fn create() -> io::Result<([u8; PUBLIC_KEY_LEN], Vec<u8>)> {
    let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).map_err(|_| refused())?;
    let handle = pair.to_pkcs8v1().map_err(|_| refused())?;
    Ok((public(&pair)?, handle.as_ref().to_vec()))
}

pub(super) struct Key(PqdsaKeyPair);

impl Key {
    pub(super) fn open(claimed: &[u8; PUBLIC_KEY_LEN], handle: &[u8]) -> io::Result<Self> {
        let pair = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, handle).map_err(|_| refused())?;
        if public(&pair)? != *claimed {
            return Err(refused());
        }
        Ok(Self(pair))
    }

    pub(super) fn sign(&self, message: &[u8]) -> io::Result<[u8; SIGNATURE_LEN]> {
        let mut signature = [0; SIGNATURE_LEN];
        self.0
            .sign(message, &mut signature)
            .map_err(|_| refused())?;
        Ok(signature)
    }
}
