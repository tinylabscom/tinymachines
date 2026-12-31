//! Exact, versioned evidence objects. Signing does not reserialize input bytes.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tm_contract::mailbox::SignedOperation;
use tm_package::PackageDigest;

use crate::merkle::{self, Hash, Tree};
use crate::{Direction, Error, Event, MailboxControlDecision, MailboxEvent, Scope, chunk, mailbox};

pub(crate) const VERSION: u32 = 1;
/// The most records a version 1 receipt, or an attempt from before `journal.audit`, can hold.
pub(crate) const MAX_RECORDS: usize = 32;
pub(crate) const MAX_OBJECT: usize = 16 * 1024;
/// A tag byte, a scope, the longest evidence signature and the object itself.
pub(crate) const MAX_SIGNED_OBJECT: usize =
    2 + tm_keys::MAX_SCOPE_LEN + tm_keys::DELEGATED_LEN + MAX_OBJECT;
pub(crate) const RECORD_DOMAIN: &[u8] = b"tinymachines/audit/record/v1\0";
pub(crate) const ROOT_DOMAIN: &[u8] = b"tinymachines/audit/root/v1\0";
pub(crate) const RECEIPT_DOMAIN: &[u8] = b"tinymachines/audit/receipt/v1\0";
pub(crate) const STREAM_RECEIPT_DOMAIN: &[u8] = b"tinymachines/audit/receipt/v2\0";

/// A signing key and the attempt (or log) its hardware certificate may vouch for.
pub(crate) struct Signer(tm_keys::Signer, String);

/// What a signed object is about; a certificate for another scope is refused.
pub(crate) trait Scoped {
    fn scope(&self) -> &str;
}

impl Signer {
    pub(crate) fn public_key(&self) -> &[u8] {
        self.0.public_key()
    }

    pub(crate) fn fingerprint(&self) -> Hash {
        sha384(self.public_key())
    }

    pub(crate) fn load(key: &[u8], scope: &str) -> Result<Self, Error> {
        tm_keys::Signer::load(key)
            .map(|key| Self(key, scope.to_owned()))
            .map_err(|_| Error::Signing)
    }

    /// Use a key that [`certify_attempt`](crate::certify_attempt) made for this scope.
    pub(crate) fn adopt(&self, certified: &[u8]) -> Result<(), Error> {
        self.0
            .adopt(self.1.as_bytes(), certified)
            .map_err(|_| Error::Signing)
    }

    pub(crate) fn sign(&self, domain: &[u8], value: &impl Serialize) -> Result<Vec<u8>, Error> {
        let body = toml::to_string(value).map_err(|_| Error::Format)?;
        if body.len() > MAX_OBJECT {
            return Err(Error::Format);
        }
        let signature = self
            .0
            .sign_evidence(self.1.as_bytes(), &[domain, body.as_bytes()].concat())
            .map_err(|_| Error::Signing)?;
        Ok([&signature[..], body.as_bytes()].concat())
    }
}

pub(crate) fn authenticate<T: Scoped + for<'a> Deserialize<'a>>(
    domain: &[u8],
    bytes: &[u8],
    trust: &[u8],
) -> Result<T, Error> {
    if bytes.len() > MAX_SIGNED_OBJECT {
        return Err(Error::Format);
    }
    let (signature, body) = split(bytes)?;
    let scope = tm_keys::verify_evidence(trust, &[domain, body].concat(), signature)
        .ok_or(Error::Signature)?;
    let value: T = toml::from_str(std::str::from_utf8(body).map_err(|_| Error::Format)?)
        .map_err(|_| Error::Format)?;
    // A key certified for one attempt does not vouch for another.
    if !scope.is_empty() && scope != value.scope().as_bytes() {
        return Err(Error::Signature);
    }
    Ok(value)
}

/// The tagged signature and the body after it.
fn split(bytes: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    let (_, body) = tm_keys::split_evidence(bytes).ok_or(Error::Format)?;
    Ok(bytes.split_at(bytes.len() - body.len()))
}

pub(crate) fn signed_body(bytes: &[u8]) -> Result<&str, Error> {
    let (_, body) = split(bytes)?;
    std::str::from_utf8(body).map_err(|_| Error::Format)
}

pub(crate) fn sha384(bytes: &[u8]) -> Hash {
    PackageDigest::of(bytes)
}

// Callers frame signed objects and receipt parts, all far below `u32::MAX`.
pub(crate) fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

pub(crate) fn take_field<'a>(bytes: &mut &'a [u8]) -> Result<&'a [u8], Error> {
    let (size, rest) = bytes.split_first_chunk::<4>().ok_or(Error::Format)?;
    let (value, rem) = rest
        .split_at_checked(u32::from_be_bytes(*size) as usize)
        .ok_or(Error::Format)?;
    *bytes = rem;
    Ok(value)
}

impl Scoped for Record {
    fn scope(&self) -> &str {
        &self.attempt
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    pub version: u32,
    pub attempt: String,
    pub position: usize,
    pub predecessor: Option<Hash>,
    pub unix_seconds: Option<u64>,
    /// Microseconds from the journal's opening to this record, by the host's
    /// monotonic clock. Absent from records written before it was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elapsed_us: Option<u64>,
    pub origin: Origin,
    pub scope: Scope,
    pub event: Event,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Origin {
    LocalHost,
}

impl Scoped for Root {
    fn scope(&self) -> &str {
        &self.attempt
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Root {
    pub version: u32,
    pub attempt: String,
    pub count: usize,
    pub commitment: Hash,
}

pub(crate) fn check_transition(history: &[Record], record: &Record) -> Result<(), Error> {
    use Event::*;
    if record.version != VERSION || !crate::valid_attempt_id(&record.attempt) {
        return Err(Error::Format);
    }
    let current = record.scope;
    let prior = history.last();
    if let Some(prior) = prior {
        let original = prior.scope;
        if current.expected_application != original.expected_application
            || original
                .application
                .is_some_and(|digest| current.application != Some(digest))
            || original
                .expected_boot_bundle
                .is_some_and(|pin| current.expected_boot_bundle != Some(pin))
            || original
                .boot_bundle
                .is_some_and(|digest| current.boot_bundle != Some(digest))
            || original
                .policy
                .is_some_and(|digest| current.policy != Some(digest))
        {
            return Err(Error::Integrity);
        }
    }
    let valid = match (prior.map(|entry| &entry.event), &record.event) {
        (None, Mailbox(MailboxEvent::Requested(request))) => mailbox::valid_request(request),
        (Some(Mailbox(last)), Mailbox(event)) => {
            mailbox::check_transition(history, last, event, current)
        }
        (None, Requested) => true,
        (None, MailboxObservation { by, decision, .. }) => by.sound(
            SignedOperation::Attach,
            None,
            *decision == MailboxControlDecision::Authorized,
        ),
        (None, MailboxStop { run, by, decision }) => by.sound(
            SignedOperation::Stop,
            Some(*run),
            *decision == MailboxControlDecision::Authorized,
        ),
        (None, MailboxCancel { by, decision, .. }) => by.sound(
            SignedOperation::Cancel,
            None,
            *decision == MailboxControlDecision::Authorized,
        ),
        (Some(Requested), ApplicationVerified) => current.application.is_some(),
        (Some(ApplicationVerified), ApplicationPinned) => {
            current.application == Some(current.expected_application)
        }
        (Some(ApplicationPinned), BootBundleVerified | BootManifestVerified) => {
            current.boot_bundle.is_some()
        }
        (Some(BootBundleVerified | BootManifestVerified), BootBundlePinned) => {
            current.boot_bundle.is_some() && current.boot_bundle == current.expected_boot_bundle
        }
        (
            Some(
                Requested | ApplicationVerified | ApplicationPinned | BootBundleVerified
                | BootManifestVerified | BootBundlePinned,
            ),
            Refused(_),
        ) => true,
        (Some(BootBundlePinned), Admitted(machine)) => {
            let unread = history
                .iter()
                .any(|entry| entry.event == BootManifestVerified);
            current.policy.is_some()
                && machine.vcpus > 0
                && machine.memory_mib > 0
                // Only a guest that booted earlier excuses unread images.
                && (!unread || machine.snapshot.is_some())
        }
        (Some(Admitted(expected)), Started(observed)) => expected == observed,
        (Some(Admitted(_)), Unknown(_)) => true,
        (Some(Started(_)), Ready | HostDestroyed(_) | Unknown(_)) => true,
        (Some(Ready), GuestPoweredOff | HostStopped | HostDestroyed(_) | Unknown(_)) => true,
        _ => false,
    };
    if valid { Ok(()) } else { Err(Error::Integrity) }
}

pub(crate) fn is_fenced(records: &[Record]) -> bool {
    records
        .iter()
        .any(|record| record.event == Event::Mailbox(MailboxEvent::DispatchFenced))
}

/// Chunks belong to a message that may have been dispatched and has not ended.
pub(crate) fn check_chunk(history: &[Record]) -> Result<(), Error> {
    let open = history
        .last()
        .is_some_and(|last| last.event.outcome().is_none());
    if open && is_fenced(history) {
        Ok(())
    } else {
        Err(Error::Integrity)
    }
}

/// What the next entry must follow: all signed records and chunk entries so far.
/// Read it through its methods: the Lean translation keeps this type opaque.
#[derive(Default)]
pub(crate) struct Chain {
    tree: Tree,
    last: Option<Hash>,
}

impl Chain {
    pub(crate) fn count(&self) -> usize {
        self.tree.count()
    }

    pub(crate) fn root(&self) -> Hash {
        self.tree.root()
    }

    /// The digest of the newest entry.
    pub(crate) fn last(&self) -> Option<Hash> {
        self.last
    }

    pub(crate) fn push(&mut self, entry: &[u8]) {
        self.tree.push(merkle::leaf(entry));
        self.last = Some(sha384(entry));
    }
}

/// Entries verified one at a time, in order. Chunk entries are not kept.
#[derive(Default)]
pub(crate) struct History {
    pub records: Vec<Record>,
    /// The exact bytes of each record.
    pub signed: Vec<Vec<u8>>,
    pub chain: Chain,
    /// The newest signature over the entries, which must reach and match it.
    pub anchor: Option<Root>,
    /// How many chunks each stream and sender had, and their bytes.
    pub streams: BTreeMap<(Direction, u32), (u64, u64)>,
}

impl History {
    /// Verify the next entry of a log that may hold chunks.
    pub(crate) fn entry(&mut self, bytes: &[u8], trust: &[u8]) -> Result<(), Error> {
        if bytes.first() != Some(&chunk::CHUNK_TAG) {
            return self.record(bytes, trust);
        }
        // Nothing signs a chunk by itself: the next record or root covers it.
        let (chunk, predecessor) = chunk::decode(bytes).ok_or(Error::Format)?;
        if self.chain.last() != Some(predecessor) {
            return Err(Error::Integrity);
        }
        check_chunk(&self.records)?;
        let (chunks, bytes_held) = self
            .streams
            .entry((chunk.direction, chunk.sender))
            .or_default();
        *chunks += 1;
        *bytes_held = bytes_held
            .checked_add(chunk.length.into())
            .ok_or(Error::Integrity)?;
        self.extend(bytes)
    }

    /// Verify the next entry, which must be a signed record.
    pub(crate) fn record(&mut self, bytes: &[u8], trust: &[u8]) -> Result<(), Error> {
        let record: Record = authenticate(RECORD_DOMAIN, bytes, trust)?;
        let attempt_matches = self
            .records
            .first()
            .is_none_or(|first| first.attempt == record.attempt);
        if record.position != self.chain.count()
            || record.predecessor != self.chain.last()
            || !attempt_matches
        {
            return Err(Error::Integrity);
        }
        check_transition(&self.records, &record)?;
        self.records.push(record);
        self.signed.push(bytes.to_vec());
        self.extend(bytes)
    }

    fn extend(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.chain.push(bytes);
        match &self.anchor {
            Some(root)
                if root.count == self.chain.count()
                    && (root.commitment != self.chain.root()
                        || root.attempt != self.records[0].attempt) =>
            {
                Err(Error::Integrity)
            }
            _ => Ok(()),
        }
    }

    /// Refuse entries that end before the signature over them does.
    pub(crate) fn check_anchor(&self) -> Result<(), Error> {
        match &self.anchor {
            Some(root) if root.count > self.chain.count() => Err(Error::Integrity),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signature_never_vouches_for_another_attempt_or_an_oversized_object() {
        let key = tm_keys::generate().expect("key");
        let (ours, other) = ("a".repeat(32), "b".repeat(32));
        let root = Root {
            version: VERSION,
            attempt: ours.clone(),
            count: 1,
            commitment: sha384(b"records"),
        };
        for scope in [&ours, &other] {
            let signer = Signer::load(&key, scope).expect("signer");
            let signed = signer.sign(ROOT_DOMAIN, &root).expect("signature");
            let read = authenticate::<Root>(ROOT_DOMAIN, &signed, signer.public_key());
            // Tag 1 is a hardware key's certificate; a file key names no attempt.
            let accepted = scope == &ours || signed[0] != 1;
            assert_eq!(read.is_ok(), accepted);
        }
        let signer = Signer::load(&key, &ours).expect("signer");
        let oversized = Root {
            attempt: "a".repeat(MAX_OBJECT),
            ..root
        };
        assert!(signer.sign(ROOT_DOMAIN, &oversized).is_err());
        assert!(crate::certify_attempt(&key, "not an attempt").is_err());
    }
}
