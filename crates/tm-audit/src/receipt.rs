//! A signed terminal result and its complete bounded evidence attachment.

use serde::{Deserialize, Serialize};
use tm_contract::frame;
use tm_package::PackageDigest;

use crate::merkle::{self, Hash};
use crate::wire::{
    self, MAX_RECORDS, RECEIPT_DOMAIN, ROOT_DOMAIN, Record, Root, Scoped, Signer, VERSION,
};
use crate::{Error, Event, Machine, MailboxEvent, MailboxRequest, Outcome, Scope, Sender};

const MAGIC: &[u8; 8] = b"TMRCPT\x01\0";
/// Maximum complete receipt size before decompression: every record plus the
/// two roots and the summary, each at its largest signed size.
pub const MAX_RECEIPT_BYTES: usize = (MAX_RECORDS + 3) * wire::MAX_SIGNED_OBJECT;

/// Every signed record of a journal, each with its length.
const MAX_JOURNAL_BYTES: usize = MAX_RECORDS * (4 + wire::MAX_SIGNED_OBJECT);

/// Canonical signed terminal result with its complete compressed audit scope.
#[derive(Debug)]
pub struct ExecutionReceipt(Vec<u8>);

impl ExecutionReceipt {
    /// Exact bytes of the offline-verifiable receipt and full attached audit log.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Signed root verified using an independently supplied public key.
#[derive(Debug)]
pub struct VerifiedCheckpoint {
    pub(crate) root: Root,
    signer: Hash,
}

impl VerifiedCheckpoint {
    /// Stable attempt identity shared by the records and terminal receipt.
    pub fn attempt_id(&self) -> &str {
        &self.root.attempt
    }

    /// Number of committed records and stream chunks at this checkpoint.
    pub fn record_count(&self) -> usize {
        self.root.count
    }

    /// RFC 6962 Merkle root over the exact signed records and chunk entries.
    pub fn commitment(&self) -> PackageDigest {
        self.root.commitment
    }
}

/// An authenticated, complete auditable terminal result.
#[derive(Debug)]
pub struct VerifiedReceipt {
    summary: Summary,
    events: Vec<Event>,
    signed: Vec<Vec<u8>>,
}

impl VerifiedReceipt {
    /// Why this attempt fell short, or `None` when it did what was asked.
    pub fn diagnosis(&self) -> Option<crate::Diagnosis> {
        crate::diagnosis::diagnose(self.outcome(), self.events())
    }

    /// Stable attempt identity.
    pub fn attempt_id(&self) -> &str {
        &self.summary.attempt
    }

    /// Terminal observed result. An unknown outcome is never success.
    pub fn outcome(&self) -> Outcome {
        self.summary.outcome
    }

    /// Exact independently verified artifacts and effective policy known at completion.
    pub fn scope(&self) -> Scope {
        self.summary.scope
    }

    /// Machine profile actually started, when the host confirmed one.
    pub fn machine(&self) -> Option<Machine> {
        self.summary.machine
    }

    /// The original verified correlation metadata, for mailbox attempts only.
    pub fn mailbox_request(&self) -> Option<&MailboxRequest> {
        match &self.events[0] {
            Event::Mailbox(MailboxEvent::Requested(request)) => Some(request),
            _ => None,
        }
    }

    /// Who signed this message, if the host verified it. Verifying the receipt
    /// checked that signature against this key.
    pub fn mailbox_sender(&self) -> Option<&Sender> {
        self.events.iter().find_map(|event| match event {
            Event::Mailbox(MailboxEvent::SenderVerified(sender)) => Some(sender),
            Event::MailboxObservation { by, .. }
            | Event::MailboxStop { by, .. }
            | Event::MailboxCancel { by, .. } => by.sender.as_ref(),
            _ => None,
        })
    }

    /// Ordered typed events in the complete verified attached log.
    pub fn events(&self) -> &[Event] {
        &self.events
    }

    /// Exact authenticated TOML record bodies, in committed sequence order.
    ///
    /// These are the attached records, not a reconstruction from the summary.
    pub fn record_bodies(&self) -> impl ExactSizeIterator<Item = Result<&str, Error>> + '_ {
        self.signed.iter().map(|record| wire::signed_body(record))
    }

    /// Render verified records as readable TOML with SHA-384 digests in hexadecimal.
    ///
    /// This is a display view. For the exact authenticated text, use
    /// [`Self::record_bodies`].
    pub fn readable_records(&self) -> impl ExactSizeIterator<Item = Result<String, Error>> + '_ {
        self.structured_records()
            .map(|record| toml::to_string(&record?).map_err(|_| Error::Format))
    }

    /// Structured view of the verified records, with binary digests shown in hexadecimal.
    ///
    /// This view is not the signed representation and must not be used as verification input.
    pub fn structured_records(
        &self,
    ) -> impl ExactSizeIterator<Item = Result<toml::Table, Error>> + '_ {
        self.record_bodies().map(|body| render_record(body?))
    }

    pub(crate) fn signed_records(&self) -> &[Vec<u8>] {
        &self.signed
    }
}

fn render_record(body: &str) -> Result<toml::Table, Error> {
    let mut record: toml::Table = toml::from_str(body).map_err(|_| Error::Format)?;
    render_hash(&mut record, "predecessor")?;
    let scope = record
        .get_mut("scope")
        .and_then(toml::Value::as_table_mut)
        .ok_or(Error::Format)?;
    for field in [
        "expected_application",
        "application",
        "expected_boot_bundle",
        "boot_bundle",
        "policy",
    ] {
        render_hash(scope, field)?;
    }
    if let Some(machine) = record
        .get_mut("event")
        .and_then(toml::Value::as_table_mut)
        .and_then(|event| event.get_mut("detail"))
        .and_then(toml::Value::as_table_mut)
    {
        // Only a machine that carried on from a saved guest has one.
        render_hash(machine, "snapshot")?;
    }
    if let Some(request) = record
        .get_mut("event")
        .and_then(toml::Value::as_table_mut)
        .filter(|event| event.get("kind").and_then(toml::Value::as_str) == Some("mailbox"))
        .and_then(|event| event.get_mut("detail"))
        .and_then(toml::Value::as_table_mut)
        .filter(|detail| detail.get("kind").and_then(toml::Value::as_str) == Some("requested"))
        .and_then(|detail| detail.get_mut("detail"))
        .and_then(toml::Value::as_table_mut)
    {
        render_hash(request, "verified_run")?;
    }
    Ok(record)
}

fn render_hash(table: &mut toml::Table, name: &str) -> Result<(), Error> {
    let Some(value) = table.get_mut(name) else {
        return Ok(()); // An observation may not know every digest yet.
    };
    let digest: PackageDigest = value
        .as_str()
        .and_then(|text| text.parse().ok())
        .ok_or(Error::Format)?;
    *value = toml::Value::String(format!("sha384:{digest}"));
    Ok(())
}

impl Scoped for Summary {
    fn scope(&self) -> &str {
        &self.attempt
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Summary {
    version: u32,
    attempt: String,
    scope: Scope,
    outcome: Outcome,
    machine: Option<Machine>,
    count: usize,
    position: usize,
    record_digest: Hash,
    prior_root_digest: Hash,
    terminal_root_digest: Hash,
    attachment_digest: Hash,
    inclusion: Vec<Hash>,
    consistency: Vec<Hash>,
}

fn started_machine(records: &[Record]) -> Option<Machine> {
    records.iter().find_map(|record| match record.event {
        Event::Started(machine) => Some(machine),
        _ => None,
    })
}

pub(crate) fn issue(
    signer: &Signer,
    records: &[Record],
    signed: &[Vec<u8>],
    initial: &[u8],
    terminal: &[u8],
) -> Result<ExecutionReceipt, Error> {
    // The caller has checkpointed a nonempty journal.
    let position = records.len() - 1;
    let tail = &records[position];
    let outcome = tail.event.outcome().ok_or(Error::Incomplete)?;
    let leaves: Vec<_> = signed.iter().map(|bytes| merkle::leaf(bytes)).collect();
    let mut journal = Vec::new();
    for record in signed {
        wire::field(&mut journal, record);
    }
    let compressed =
        frame::encode_within(&journal, MAX_JOURNAL_BYTES).map_err(|_| Error::Format)?;
    let summary = Summary {
        version: VERSION,
        attempt: tail.attempt.clone(),
        scope: tail.scope,
        outcome,
        machine: started_machine(records),
        count: leaves.len(),
        position,
        record_digest: wire::sha384(&signed[position]),
        prior_root_digest: wire::sha384(initial),
        terminal_root_digest: wire::sha384(terminal),
        attachment_digest: wire::sha384(&compressed),
        inclusion: merkle::inclusion(&leaves, position).ok_or(Error::Integrity)?,
        consistency: merkle::consistency(&leaves, 1).ok_or(Error::Integrity)?,
    };
    let mut wire = MAGIC.to_vec();
    wire::field(&mut wire, &signer.sign(RECEIPT_DOMAIN, &summary)?);
    wire::field(&mut wire, initial);
    wire::field(&mut wire, terminal);
    wire.extend_from_slice(&compressed);
    if wire.len() > MAX_RECEIPT_BYTES {
        return Err(Error::Format);
    }
    Ok(ExecutionReceipt(wire))
}

/// Verify a signed commitment using an independently enrolled SEC1 P-256 key.
///
/// # Errors
/// Refuses invalid signatures, unsupported encoding, and empty commitments.
pub fn verify_checkpoint(bytes: &[u8], trust: &[u8]) -> Result<VerifiedCheckpoint, Error> {
    let root: Root = wire::authenticate(ROOT_DOMAIN, bytes, trust)?;
    if root.version != VERSION || !crate::valid_attempt_id(&root.attempt) || root.count == 0 {
        return Err(Error::Format);
    }
    Ok(VerifiedCheckpoint {
        root,
        signer: wire::sha384(trust),
    })
}

/// Independently verify the complete terminal bundle.
///
/// Trust is the independently enrolled SEC1 P-256 public key, not something
/// read from the bundle. Pass a previously verified checkpoint obtained
/// independently to require the terminal history to extend a known prefix.
/// Without an external observation, the signed commitments do not prove
/// freshness or rule out a withheld history.
///
/// # Errors
/// Refuses invalid signatures, malformed envelopes, incomplete or reordered
/// logs, a wrong-position proof, or incompatible trusted checkpoints.
pub fn verify_receipt(
    bytes: &[u8],
    trust: &[u8],
    known_prefix: Option<&VerifiedCheckpoint>,
) -> Result<VerifiedReceipt, Error> {
    if bytes.len() > MAX_RECEIPT_BYTES {
        return Err(Error::Format);
    }
    let mut rem = bytes.strip_prefix(MAGIC).ok_or(Error::Format)?;
    let summary: Summary = wire::authenticate(RECEIPT_DOMAIN, wire::take_field(&mut rem)?, trust)?;
    let prior = wire::take_field(&mut rem)?;
    let terminal = wire::take_field(&mut rem)?;
    if summary.version != VERSION
        || !crate::valid_attempt_id(&summary.attempt)
        || !(1..=MAX_RECORDS).contains(&summary.count)
    {
        return Err(Error::Format);
    }
    if wire::sha384(prior) != summary.prior_root_digest
        || wire::sha384(terminal) != summary.terminal_root_digest
        || wire::sha384(rem) != summary.attachment_digest
    {
        return Err(Error::Integrity);
    }
    let prior = verify_checkpoint(prior, trust)?;
    let terminal = verify_checkpoint(terminal, trust)?;
    if prior.root.count != 1
        || terminal.root.count != summary.count
        || prior.root.attempt != summary.attempt
        || terminal.root.attempt != summary.attempt
    {
        return Err(Error::Integrity);
    }
    let unpacked = frame::decode_within(rem, MAX_JOURNAL_BYTES).map_err(|_| Error::Format)?;
    let mut rem = unpacked.as_slice();
    // This receipt holds signed records only.
    let mut history = wire::History::default();
    for _ in 0..summary.count {
        history.record(wire::take_field(&mut rem)?, trust)?;
    }
    if !rem.is_empty() {
        return Err(Error::Format);
    }
    let wire::History {
        records, signed, ..
    } = history;
    let tail = &records[records.len() - 1]; // `summary.count` is at least one
    let leaves: Vec<_> = signed.iter().map(|bytes| merkle::leaf(bytes)).collect();
    let valid = summary.position == records.len() - 1
        && tail.attempt == summary.attempt
        && tail.event.outcome() == Some(summary.outcome)
        && tail.scope == summary.scope
        && started_machine(&records) == summary.machine
        && wire::sha384(&signed[summary.position]) == summary.record_digest
        && merkle::root(&leaves) == terminal.root.commitment
        && leaves[0] == prior.root.commitment
        && merkle::verify_inclusion(
            leaves[summary.position],
            summary.position,
            summary.count,
            &summary.inclusion,
            terminal.root.commitment,
        )
        && merkle::verify_consistency(
            prior.root.count,
            terminal.root.count,
            prior.root.commitment,
            terminal.root.commitment,
            &summary.consistency,
        );
    if !valid {
        return Err(Error::Integrity);
    }
    if let Some(anchor) = known_prefix {
        // The whole attached log is available, so a prefix proof for any independently
        // known checkpoint can be reconstructed without another disclosure channel.
        let proof = merkle::consistency(&leaves, anchor.root.count).ok_or(Error::Integrity)?;
        if anchor.signer != terminal.signer
            || anchor.root.attempt != summary.attempt
            || !merkle::verify_consistency(
                anchor.root.count,
                terminal.root.count,
                anchor.root.commitment,
                terminal.root.commitment,
                &proof,
            )
        {
            return Err(Error::Integrity);
        }
    }
    Ok(VerifiedReceipt {
        summary,
        events: records.into_iter().map(|record| record.event).collect(),
        signed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_firecracker_receipt_verifies_without_identifying_a_provider() {
        use aws_lc_rs::signature::{ML_DSA_87_SIGNING, PqdsaKeyPair};

        // Assemble a v1 receipt from its signed parts, not through today's journal writer.
        let attempt = "0123456789abcdef0123456789abcdef";
        let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
        let signer = Signer::load(key.to_pkcs8v1().unwrap().as_ref(), attempt).unwrap();
        let digest = PackageDigest::of(b"fixture");
        let scope = Scope {
            expected_application: digest,
            application: Some(digest),
            expected_boot_bundle: Some(digest),
            boot_bundle: Some(digest),
            policy: Some(digest),
        };
        let machine: Machine =
            toml::from_str("vcpus = 1\nmemory_mib = 128\nbackend = 'linux_firecracker'").unwrap();
        let mut records = Vec::new();
        let mut signed: Vec<Vec<u8>> = Vec::new();
        for event in [
            Event::Requested,
            Event::ApplicationVerified,
            Event::ApplicationPinned,
            Event::BootBundleVerified,
            Event::BootBundlePinned,
            Event::Admitted(machine),
            Event::Started(machine),
            Event::Ready,
            Event::GuestPoweredOff,
        ] {
            let record = Record {
                version: 1,
                attempt: attempt.into(),
                position: records.len(),
                predecessor: signed.last().map(|r| wire::sha384(r)),
                unix_seconds: None,
                elapsed_us: None,
                origin: wire::Origin::LocalHost,
                scope,
                event,
            };
            signed.push(signer.sign(wire::RECORD_DOMAIN, &record).unwrap());
            records.push(record);
        }
        let leaves: Vec<_> = signed.iter().map(|r| merkle::leaf(r)).collect();
        let checkpoint = |count| {
            signer
                .sign(
                    ROOT_DOMAIN,
                    &Root {
                        version: 1,
                        attempt: attempt.into(),
                        count,
                        commitment: merkle::root(&leaves[..count]),
                    },
                )
                .unwrap()
        };
        let receipt = issue(
            &signer,
            &records,
            &signed,
            &checkpoint(1),
            &checkpoint(records.len()),
        )
        .unwrap();
        let verified = verify_receipt(receipt.as_bytes(), signer.public_key(), None).unwrap();
        assert_eq!(
            verified.machine().unwrap().backend,
            crate::Backend::LinuxFirecracker
        );
    }

    #[test]
    fn rendering_refuses_digests_that_are_not_48_bytes() {
        let wide = format!("[scope]\npolicy = '{}'", "00".repeat(49));
        let run = "[scope]\n[event]\nkind = 'mailbox'\n[event.detail]\nkind = 'requested'\n\
                   [event.detail.detail]\nverified_run = ''";
        for body in [
            "not toml =",
            "",
            "scope = 1",
            "predecessor = '01'\n[scope]",
            "[scope]\napplication = 'text'",
            &wide,
            run,
        ] {
            assert_eq!(
                render_record(body).map_err(|error| error.to_string()),
                Err(Error::Format.to_string())
            );
        }
    }
}
