//! Operator-supplied offline evidence for the development suite, not a revocation feed.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use tm_keys::PUBLIC_KEY_LEN;

use super::{
    Error, MAX_TRUST_BYTES, PackageDigest, PublisherIdentity, SUITE, decode_hex, identifier,
};

/// A bounded, operator-provisioned development trust snapshot.
///
/// Read only from an independently trusted local source, never from an archive or publisher.
/// There is no discovery, enrollment, status refresh, or durable generation owner here.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustEvidence {
    version: u32,
    suite: String,
    generation: u64,
    valid_from: u64,
    valid_until: u64,
    publisher: String,
    public_key: String,
    revoked_keys: Vec<PackageDigest>,
    revoked_manifests: Vec<PackageDigest>,
}

/// What a host remembers of the newest snapshot it accepted from one publisher.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TrustPosition {
    generation: u64,
    revoked: BTreeSet<PackageDigest>,
}

impl TrustPosition {
    /// The snapshot's generation.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Every key and manifest digest the snapshot revoked.
    pub fn revoked(&self) -> impl Iterator<Item = PackageDigest> + '_ {
        self.revoked.iter().copied()
    }

    /// Whether this may replace `accepted`: a newer generation, or the same
    /// one without taking any revocation back.
    pub fn follows(&self, accepted: &Self) -> bool {
        self.generation > accepted.generation
            || (self.generation == accepted.generation
                && self.revoked.is_superset(&accepted.revoked))
    }
}

impl TrustEvidence {
    /// Parse an explicit local trust snapshot, not package-supplied bytes.
    ///
    /// # Errors
    /// Refuses oversized, missing, malformed, or unsupported evidence.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_TRUST_BYTES {
            return Err(Error::TrustEvidence);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| Error::TrustEvidence)?;
        toml::from_str(text).map_err(|_| Error::TrustEvidence)
    }

    /// This snapshot's position, if it speaks for `publisher` in a supported format.
    /// Validity is not required: an expired snapshot's revocations still stand.
    pub fn position(&self, publisher: &str) -> Option<TrustPosition> {
        (self.version == 1
            && self.suite == SUITE
            && self.publisher == publisher
            && identifier(&self.publisher))
        .then(|| TrustPosition {
            generation: self.generation,
            revoked: self
                .revoked_keys
                .iter()
                .chain(&self.revoked_manifests)
                .copied()
                .collect(),
        })
    }

    /// Digest of the publisher key the snapshot names, if it names a valid one.
    pub fn key_id(&self) -> Option<PackageDigest> {
        decode_hex::<PUBLIC_KEY_LEN>(&self.public_key).map(|key| PackageDigest::of(&key))
    }

    /// Whether the snapshot is still in date at `clock` but no longer at `later`.
    pub fn expires_between(&self, clock: u64, later: u64) -> bool {
        clock < self.valid_until && later >= self.valid_until
    }

    /// Authenticate an exact, domain-separated statement without exposing the key.
    ///
    /// The caller constructs the protocol-specific signature preimage; it must
    /// include its domain and must not treat this result as launch authorization.
    ///
    /// # Errors
    /// Refuses invalid signatures and missing, stale, or revoking evidence.
    pub fn verify_statement(
        &self,
        identity: &PublisherIdentity,
        expected_publisher: &str,
        statement: &[u8],
        signature: &[u8],
        now: u64,
        minimum_generation: u64,
    ) -> Result<(), Error> {
        let key = self.key(
            identity,
            expected_publisher,
            PackageDigest::of(statement),
            now,
            minimum_generation,
        )?;
        if tm_keys::verify(&key, statement, signature) {
            Ok(())
        } else {
            Err(Error::Signature)
        }
    }

    pub(super) fn key(
        &self,
        identity: &PublisherIdentity,
        expected_publisher: &str,
        statement_digest: PackageDigest,
        now: u64,
        minimum_generation: u64,
    ) -> Result<[u8; PUBLIC_KEY_LEN], Error> {
        if self.version != 1
            || self.suite != SUITE
            || minimum_generation == 0
            || self.generation < minimum_generation
            || now < self.valid_from
            || now >= self.valid_until
            || !identifier(&self.publisher)
        {
            return Err(Error::TrustEvidence);
        }
        let key = decode_hex::<PUBLIC_KEY_LEN>(&self.public_key).ok_or(Error::TrustEvidence)?;
        let key_id = PackageDigest::of(&key);
        if self.revoked_keys.contains(&key_id) || self.revoked_manifests.contains(&statement_digest)
        {
            return Err(Error::TrustEvidence);
        }
        if self.publisher != expected_publisher
            || identity.name != self.publisher
            || identity.key_id != key_id
        {
            return Err(Error::Publisher);
        }
        Ok(key)
    }
}
