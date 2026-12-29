//! The one place TinyMachines signs: a key in a file, or one held by the host's
//! security hardware.
//!
//! Hardware is an upgrade, never a requirement. A key is a blob of bytes either
//! way, so callers store and pass it the same way. Every signature is ML-DSA-87
//! (FIPS 204), whichever holds the key, so verification does not differ. Only
//! the Secure Enclave signs with it today; TPM 2.0 and the Windows Platform
//! Crypto Provider have no post-quantum signatures, so those hosts keep files.

#[cfg_attr(target_os = "macos", path = "enclave.rs")]
#[cfg_attr(all(not(target_os = "macos"), not(test)), path = "none.rs")]
#[cfg_attr(
    all(not(target_os = "macos"), test),
    path = "../tests/support/stand_in_hardware.rs"
)]
mod hardware;

use std::{fmt, sync::Mutex};

use aws_lc_rs::signature::{
    KeyPair, ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};

/// Bytes in an ML-DSA-87 signature.
pub const SIGNATURE_LEN: usize = 4627;
/// Bytes in an ML-DSA-87 public key.
pub const PUBLIC_KEY_LEN: usize = 2592;
/// Room for any stored key: a hardware key is a marker, the public key and the
/// hardware's wrapped handle (about 2.8 KiB in the Secure Enclave).
pub const MAX_KEY_BYTES: usize = 16 * 1024;

/// Longest scope a certificate can name, in bytes.
pub const MAX_SCOPE_LEN: usize = 255;
/// Bytes in a delegated evidence signature after its scope: the hardware key's
/// certificate of an attempt key, that key's public half, and its signature.
pub const DELEGATED_LEN: usize = SIGNATURE_LEN + PUBLIC_KEY_LEN + SIGNATURE_LEN;

const DELEGATION_DOMAIN: &[u8] = b"tinymachines/keys/delegation/v1\0";
const DIRECT: u8 = 0;
const DELEGATED: u8 = 1;

// A PKCS#8 document starts with 0x30, so the two forms cannot be confused.
const HARDWARE: &[u8] = b"TMHWKEY\x01";

/// A key could not be made, loaded or used.
#[derive(Clone, Debug)]
pub struct Error(String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "signing key: {}", self.0)
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self(error.to_string())
    }
}

fn error(reason: &str) -> Error {
    Error(reason.to_owned())
}

/// Make a new key, held by the host's security hardware if it can be.
///
/// The result is what to store and later pass to [`Signer::load`]. A hardware
/// key's blob is useless on any other machine.
///
/// # Errors
/// Fails only if no key at all can be made.
pub fn generate() -> Result<Vec<u8>, Error> {
    // Absent, locked or refusing hardware is not a failure: it is optional.
    if let Ok((public, handle)) = hardware::create() {
        return Ok([HARDWARE, &public, &handle].concat());
    }
    PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
        .and_then(|key| key.to_pkcs8v1())
        .map(|document| document.as_ref().to_vec())
        .map_err(|_| error("no entropy"))
}

enum Key {
    Software(Box<PqdsaKeyPair>),
    Hardware(hardware::Key),
}

/// A loaded signing key.
pub struct Signer {
    key: Key,
    public: [u8; PUBLIC_KEY_LEN],
    delegation: Mutex<Option<Delegation>>,
}

/// A software key made for one process and certified once by the hardware key.
struct Delegation {
    scope: Vec<u8>,
    key: PqdsaKeyPair,
    public: [u8; PUBLIC_KEY_LEN],
    certificate: [u8; SIGNATURE_LEN],
}

impl Signer {
    /// Load a key made by [`generate`], or any PKCS#8 ML-DSA-87 key.
    ///
    /// # Errors
    /// Refuses bytes that are neither.
    pub fn load(blob: &[u8]) -> Result<Self, Error> {
        if let Some(rest) = blob.strip_prefix(HARDWARE) {
            let (public, handle) = rest
                .split_first_chunk::<PUBLIC_KEY_LEN>()
                .ok_or_else(|| error("truncated hardware key"))?;
            return Ok(Self {
                key: Key::Hardware(hardware::Key::open(public, handle)?),
                public: *public,
                delegation: Mutex::new(None),
            });
        }
        let pair = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, blob)
            .map_err(|_| error("not an ML-DSA-87 private key"))?;
        let public = pair
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| error("unexpected public key length"))?;
        Ok(Self {
            key: Key::Software(Box::new(pair)),
            public,
            delegation: Mutex::new(None),
        })
    }

    /// The public key a verifier needs.
    pub fn public_key(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.public
    }

    /// Where the private key lives, for the audit log.
    pub fn storage(&self) -> &'static str {
        match self.key {
            Key::Software(_) => "file",
            Key::Hardware(_) => hardware::NAME,
        }
    }

    /// Sign `message`.
    ///
    /// # Errors
    /// Fails if the key's hardware is gone or refuses, for example because the
    /// blob was copied from another machine.
    pub fn sign(&self, message: &[u8]) -> Result<[u8; SIGNATURE_LEN], Error> {
        match &self.key {
            Key::Software(pair) => {
                let mut signature = [0; SIGNATURE_LEN];
                match pair.sign(message, &mut signature) {
                    Ok(SIGNATURE_LEN) => Ok(signature),
                    _ => Err(error("signing failed")),
                }
            }
            Key::Hardware(key) => Ok(key.sign(message)?),
        }
    }
}

impl Signer {
    /// Sign `message` as evidence for `scope`: `[tag][signature]`, for
    /// [`verify_evidence`].
    ///
    /// A file key signs directly. A hardware key signs once per scope, to certify
    /// a key made for it; that key signs every statement after, because hardware
    /// signatures are slow and a launch writes a dozen. The certificate names its
    /// scope and travels with each signature, so the hardware key stays the only
    /// trust anchor and a certified key cannot vouch for another scope.
    ///
    /// # Errors
    /// Fails if signing or, for hardware, the certification fails, or if `scope`
    /// is longer than [`MAX_SCOPE_LEN`].
    pub fn sign_evidence(&self, scope: &[u8], message: &[u8]) -> Result<Vec<u8>, Error> {
        if matches!(self.key, Key::Software(_)) {
            return Ok([&[DIRECT][..], &self.sign(message)?].concat());
        }
        let scope_len = u8::try_from(scope.len()).map_err(|_| error("scope too long"))?;
        let mut held = self
            .delegation
            .lock()
            .map_err(|_| error("delegation lost"))?;
        if held.as_ref().is_none_or(|held| held.scope != scope) {
            *held = Some(self.delegate(scope)?);
        }
        let delegation = held.as_ref().ok_or_else(|| error("delegation lost"))?;
        let mut signature = [0; SIGNATURE_LEN];
        match delegation.key.sign(message, &mut signature) {
            Ok(SIGNATURE_LEN) => Ok([
                &[DELEGATED, scope_len][..],
                scope,
                &delegation.certificate,
                &delegation.public,
                &signature,
            ]
            .concat()),
            _ => Err(error("signing failed")),
        }
    }

    /// Certify a key for `scope` now, for a later [`adopt`](Self::adopt) by a
    /// process that holds the same hardware key, which is slow to sign with.
    /// `None` for a file key, which needs no certificate.
    ///
    /// The result holds that key's private half. It can only sign for `scope`,
    /// but must be kept, and sent, as privately as the evidence it signs.
    ///
    /// # Errors
    /// As [`sign_evidence`](Self::sign_evidence).
    pub fn certify(&self, scope: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        if matches!(self.key, Key::Software(_)) {
            return Ok(None);
        }
        if scope.len() > MAX_SCOPE_LEN {
            return Err(error("scope too long"));
        }
        let made = self.delegate(scope)?;
        let key = made
            .key
            .to_pkcs8v1()
            .map_err(|_| error("certified key not exportable"))?;
        Ok(Some([&made.certificate[..], key.as_ref()].concat()))
    }

    /// Sign evidence for `scope` with a key that [`certify`](Self::certify) made.
    ///
    /// # Errors
    /// Refuses a key that this signer did not certify for exactly `scope`.
    pub fn adopt(&self, scope: &[u8], certified_key: &[u8]) -> Result<(), Error> {
        let refused = || error("not a key certified for this scope");
        let (certificate, key) = certified_key
            .split_first_chunk::<SIGNATURE_LEN>()
            .ok_or_else(refused)?;
        let key = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, key).map_err(|_| refused())?;
        let public: [u8; PUBLIC_KEY_LEN] = key
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| refused())?;
        if scope.len() > MAX_SCOPE_LEN
            || !verify(&self.public, &certified(scope, &public), certificate)
        {
            return Err(refused());
        }
        *self
            .delegation
            .lock()
            .map_err(|_| error("delegation lost"))? = Some(Delegation {
            scope: scope.to_vec(),
            key,
            public,
            certificate: *certificate,
        });
        Ok(())
    }

    fn delegate(&self, scope: &[u8]) -> Result<Delegation, Error> {
        let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).map_err(|_| error("no entropy"))?;
        let public: [u8; PUBLIC_KEY_LEN] = key
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| error("unexpected public key length"))?;
        let certificate = self.sign(&certified(scope, &public))?;
        Ok(Delegation {
            scope: scope.to_vec(),
            key,
            public,
            certificate,
        })
    }
}

// What the hardware key signs: the domain, the scope and the key it vouches for.
fn certified(scope: &[u8], public: &[u8]) -> Vec<u8> {
    [DELEGATION_DOMAIN, &[scope.len() as u8], scope, public].concat()
}

/// Split one evidence signature from the bytes after it.
pub fn split_evidence(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (tag, rest) = bytes.split_first()?;
    let len = match *tag {
        DIRECT => SIGNATURE_LEN,
        DELEGATED => 1 + usize::from(*rest.first()?) + DELEGATED_LEN,
        _ => return None,
    };
    let (signature, after) = rest.split_at_checked(len)?;
    Some((&bytes[..=signature.len()], after))
}

/// The scope `evidence` (from [`Signer::sign_evidence`]) vouches for, if it is
/// `public`'s signature over `message`: empty when `public` signed directly,
/// otherwise the scope its certificate names. The caller must check that scope
/// against what the signed message is about.
pub fn verify_evidence<'a>(public: &[u8], message: &[u8], evidence: &'a [u8]) -> Option<&'a [u8]> {
    match split_evidence(evidence)? {
        (signed, []) if signed[0] == DIRECT => verify(public, message, &signed[1..]).then_some(&[]),
        (signed, []) if signed[0] == DELEGATED => {
            let (scope, parts) = signed[2..].split_at(usize::from(signed[1]));
            let (certificate, rest) = parts.split_at(SIGNATURE_LEN);
            let (attempt, signature) = rest.split_at(PUBLIC_KEY_LEN);
            (verify(public, &certified(scope, attempt), certificate)
                && verify(attempt, message, signature))
            .then_some(scope)
        }
        _ => None,
    }
}

/// Whether `signature` is `public`'s ML-DSA-87 signature over `message`: the one
/// check every signed object in TinyMachines goes through.
pub fn verify(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(&ML_DSA_87, public)
        .verify(message, signature)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verifies(signer: &Signer, message: &[u8]) {
        let signature = signer.sign(message).expect("sign");
        assert!(verify(signer.public_key(), message, &signature));
        assert!(!verify(signer.public_key(), b"other", &signature));
    }

    #[test]
    fn a_generated_key_signs_whatever_holds_it() {
        let blob = generate().expect("a key");
        let signer = Signer::load(&blob).expect("load");
        verifies(&signer, b"statement");
        // Hardware blobs and PKCS#8 files both reload to the same identity.
        assert_eq!(
            Signer::load(&blob).expect("again").public_key(),
            signer.public_key()
        );
        println!("this host holds keys in: {}", signer.storage());
    }

    #[test]
    fn evidence_verifies_directly_or_through_one_scoped_certificate() {
        let blob = generate().expect("a key");
        let signer = Signer::load(&blob).expect("load");
        let file = Signer::load(
            PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
                .and_then(|key| key.to_pkcs8v1())
                .expect("key")
                .as_ref(),
        )
        .expect("file key");
        for signer in [&signer, &file] {
            let public = signer.public_key();
            let evidence = signer
                .sign_evidence(b"attempt", b"statement")
                .expect("sign");
            let again = signer.sign_evidence(b"attempt", b"next").expect("sign");
            let scope = verify_evidence(public, b"statement", &evidence).expect("verifies");
            assert_eq!(
                scope,
                if evidence[0] == DELEGATED {
                    &b"attempt"[..]
                } else {
                    b""
                }
            );
            assert!(verify_evidence(public, b"other", &evidence).is_none());
            assert!(
                verify_evidence(file.public_key(), b"statement", &evidence).is_none()
                    || public == file.public_key()
            );
            if evidence[0] == DELEGATED {
                // One certificate serves every statement of the scope, and a
                // new scope gets its own.
                let end = 2 + b"attempt".len() + SIGNATURE_LEN;
                assert_eq!(evidence[..end], again[..end]);
                let elsewhere = signer
                    .sign_evidence(b"another", b"statement")
                    .expect("sign");
                assert_eq!(
                    verify_evidence(public, b"statement", &elsewhere),
                    Some(&b"another"[..])
                );
                assert_ne!(evidence[..end], elsewhere[..end]);
                // Moving a signature under another scope breaks the certificate.
                let mut moved = evidence.clone();
                moved[2..2 + 7].copy_from_slice(b"another");
                assert!(verify_evidence(public, b"statement", &moved).is_none());
                assert!(signer.sign_evidence(&[0; MAX_SCOPE_LEN + 1], b"x").is_err());
            }
            // Trailing bytes, truncation and a wrong tag all refuse.
            assert!(
                verify_evidence(public, b"statement", &[&evidence[..], b"x"].concat()).is_none()
            );
            assert!(
                verify_evidence(public, b"statement", &evidence[..evidence.len() - 1]).is_none()
            );
            let mut retagged = evidence.clone();
            retagged[0] = 9;
            assert!(verify_evidence(public, b"statement", &retagged).is_none());
            assert!(split_evidence(&[]).is_none());
            assert!(split_evidence(&[DELEGATED]).is_none());
        }
        // A tampered attempt key breaks the certificate.
        let mut forged = signer
            .sign_evidence(b"attempt", b"statement")
            .expect("sign");
        if forged[0] == DELEGATED {
            let key_at = 2 + b"attempt".len() + SIGNATURE_LEN;
            forged[key_at] ^= 1;
            assert!(verify_evidence(signer.public_key(), b"statement", &forged).is_none());
        }
    }

    #[test]
    fn a_certified_key_moves_to_another_signer_for_its_scope_only() {
        let file = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("key");
        let file = file.to_pkcs8v1().expect("pkcs8").as_ref().to_vec();
        for blob in [file, generate().expect("a key")] {
            let maker = Signer::load(&blob).expect("load");
            let user = Signer::load(&blob).expect("load");
            // A file key certifies nothing itself, so make what hardware would have.
            let made = match maker.certify(b"attempt").expect("certify") {
                Some(made) => made,
                None => {
                    assert_eq!(maker.storage(), "file");
                    let made = maker.delegate(b"attempt").expect("delegate");
                    let key = made.key.to_pkcs8v1().expect("export");
                    [&made.certificate[..], key.as_ref()].concat()
                }
            };
            user.adopt(b"attempt", &made).expect("adopted");
            let evidence = user.sign_evidence(b"attempt", b"statement").expect("sign");
            if evidence[0] == DELEGATED {
                let scope = verify_evidence(maker.public_key(), b"statement", &evidence);
                assert_eq!(scope, Some(&b"attempt"[..]));
                let certificate = 2 + b"attempt".len();
                assert!(evidence[certificate..].starts_with(&made[..SIGNATURE_LEN]));
                assert!(maker.certify(&[0; MAX_SCOPE_LEN + 1]).is_err());
            }
            let other = Signer::load(&generate().expect("a key")).expect("load");
            assert!(other.adopt(b"attempt", &made).is_err());
            assert!(user.adopt(b"another", &made).is_err());
            assert!(user.adopt(b"attempt", &made[..SIGNATURE_LEN]).is_err());
            assert!(user.adopt(b"attempt", b"").is_err());
            let mut altered = made;
            altered[0] ^= 1;
            assert!(user.adopt(b"attempt", &altered).is_err());
        }
    }

    #[test]
    fn a_file_key_still_works_and_nonsense_does_not() {
        let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("key");
        let document = key.to_pkcs8v1().expect("pkcs8");
        let signer = Signer::load(document.as_ref()).expect("load");
        assert_eq!(signer.storage(), "file");
        verifies(&signer, b"statement");
        for damaged in [&b"nonsense"[..], HARDWARE] {
            let refused = Signer::load(damaged).err().expect("refused");
            assert!(refused.to_string().starts_with("signing key: "));
        }
        // A hardware blob this machine did not make cannot sign.
        let foreign = [HARDWARE, signer.public_key(), b"not a handle"].concat();
        assert!(
            Signer::load(&foreign)
                .and_then(|signer| signer.sign(b"statement"))
                .is_err()
        );
    }
}
