//! Read, never written: receipts from before stream chunks, bounded and read whole.

use serde::{Deserialize, Serialize};
use tm_contract::frame;

use super::{VerifiedCheckpoint, VerifiedReceipt, started_machine, verify_checkpoint};
use crate::merkle::{self, Hash};
use crate::wire::{self, MAX_RECORDS, RECEIPT_DOMAIN, Scoped, VERSION};
use crate::{Error, Machine, Outcome, Scope};

pub(super) const MAGIC: &[u8; 8] = b"TMRCPT\x01\0";
/// Maximum complete receipt size before decompression: every record plus the
/// two roots and the summary, each at its largest signed size.
pub(super) const MAX_RECEIPT_BYTES: usize = (MAX_RECORDS + 3) * wire::MAX_SIGNED_OBJECT;

/// Every signed record of a journal, each with its length.
const MAX_JOURNAL_BYTES: usize = MAX_RECORDS * (4 + wire::MAX_SIGNED_OBJECT);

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

pub(super) fn verify(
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
        root: terminal.root,
        scope: summary.scope,
        outcome: summary.outcome,
        machine: summary.machine,
        events: records.into_iter().map(|record| record.event).collect(),
        signed,
        streams: Vec::new(),
        unsigned: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{RECORD_DOMAIN, ROOT_DOMAIN, Record, Root, Signer};
    use crate::{
        Backend, Event, InvocationKind, MailboxEvent, MailboxOutcome, MailboxRequest, StreamTotal,
        verify_receipt,
    };
    use tm_package::PackageDigest;

    const ATTEMPT: &str = "0123456789abcdef0123456789abcdef";

    fn issue(
        signer: &Signer,
        records: &[Record],
        signed: &[Vec<u8>],
        initial: &[u8],
        terminal: &[u8],
    ) -> Result<Vec<u8>, Error> {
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
        Ok(wire)
    }

    fn signer() -> Signer {
        Signer::load(&tm_keys::generate().unwrap(), ATTEMPT).unwrap()
    }

    /// Records of `events` made from their signed parts, not by today's journal writer.
    fn history(signer: &Signer, events: &[Event]) -> (Vec<Record>, Vec<Vec<u8>>) {
        let digest = PackageDigest::of(b"fixture");
        let scope = Scope {
            expected_application: digest,
            application: Some(digest),
            expected_boot_bundle: Some(digest),
            boot_bundle: Some(digest),
            policy: Some(digest),
        };
        let mut records = Vec::new();
        let mut signed: Vec<Vec<u8>> = Vec::new();
        for event in events {
            let record = Record {
                version: 1,
                attempt: ATTEMPT.into(),
                position: records.len(),
                predecessor: signed.last().map(|r| wire::sha384(r)),
                unix_seconds: None,
                elapsed_us: None,
                origin: wire::Origin::LocalHost,
                scope,
                event: event.clone(),
            };
            signed.push(signer.sign(RECORD_DOMAIN, &record).unwrap());
            records.push(record);
        }
        (records, signed)
    }

    fn checkpoint(signer: &Signer, signed: &[Vec<u8>], version: u32) -> Vec<u8> {
        let leaves: Vec<_> = signed.iter().map(|r| merkle::leaf(r)).collect();
        let root = Root {
            version,
            attempt: ATTEMPT.into(),
            count: signed.len(),
            commitment: merkle::root(&leaves),
        };
        signer.sign(ROOT_DOMAIN, &root).unwrap()
    }

    fn receipt(signer: &Signer, events: &[Event]) -> Vec<u8> {
        let (records, signed) = history(signer, events);
        let initial = checkpoint(signer, &signed[..1], 1);
        let terminal = checkpoint(signer, &signed, 1);
        issue(signer, &records, &signed, &initial, &terminal).unwrap()
    }

    fn replied_call() -> Vec<Event> {
        use MailboxEvent::*;
        let request = MailboxRequest {
            workload_id: [4; 16],
            original_epoch: 1,
            current_epoch: 1,
            message_id: [5; 16],
            sender: None,
            kind: InvocationKind::Call,
            verified_run: None,
            origin_attempt: None,
        };
        [
            Requested(request),
            Committed,
            DispatchFenced,
            Delivered,
            ReplyObserved,
            ChildExited(0),
            Terminal(MailboxOutcome::Replied),
        ]
        .map(Event::Mailbox)
        .into()
    }

    #[test]
    fn legacy_firecracker_receipt_verifies_without_identifying_a_provider() {
        let signer = signer();
        let machine: Machine =
            toml::from_str("vcpus = 1\nmemory_mib = 128\nbackend = 'linux_firecracker'").unwrap();
        let events = [
            Event::Requested,
            Event::ApplicationVerified,
            Event::ApplicationPinned,
            Event::BootBundleVerified,
            Event::BootBundlePinned,
            Event::Admitted(machine),
            Event::Started(machine),
            Event::Ready,
            Event::GuestPoweredOff,
        ];
        let receipt = receipt(&signer, &events);
        let verified = verify_receipt(&receipt, signer.public_key(), None).unwrap();
        assert_eq!(
            verified.machine().unwrap().backend,
            Backend::LinuxFirecracker
        );
        assert_eq!(verified.events(), events);
        assert_eq!(verified.attempt_id(), ATTEMPT);
        assert_eq!(verified.streams(), &[] as &[StreamTotal]);
        assert_eq!(verified.unsigned_tail(), 0);
    }

    #[test]
    fn a_known_checkpoint_must_be_a_prefix() {
        let signer = signer();
        let receipt = receipt(&signer, &replied_call());
        let (_, signed) = history(&signer, &replied_call());
        // These records carry fresh signatures, so they are another history.
        let known = |bytes: &[u8]| verify_checkpoint(bytes, signer.public_key()).unwrap();
        let foreign = known(&checkpoint(&signer, &signed[..3], 1));
        let verify = |anchor| verify_receipt(&receipt, signer.public_key(), Some(anchor));
        assert!(matches!(verify(&foreign), Err(Error::Integrity)));
        let parts = Parts::split(&receipt);
        for ours in [&parts.initial, &parts.terminal] {
            let ours = known(ours);
            assert!(verify_receipt(&receipt, signer.public_key(), Some(&ours)).is_ok());
        }
        let mut stranger = known(&parts.initial);
        stranger.signer = Hash::default();
        assert!(matches!(verify(&stranger), Err(Error::Integrity)));
        // One that counts more records than the receipt has.
        let mut longer = signed.clone();
        longer.push(signed[0].clone());
        let longer = known(&checkpoint(&signer, &longer, 1));
        assert!(matches!(verify(&longer), Err(Error::Integrity)));
    }

    #[derive(Clone)]
    struct Parts {
        summary: toml::Table,
        initial: Vec<u8>,
        terminal: Vec<u8>,
        attachment: Vec<u8>,
    }

    impl Parts {
        fn split(receipt: &[u8]) -> Self {
            let mut rest = receipt.strip_prefix(MAGIC).unwrap();
            let summary = wire::take_field(&mut rest).unwrap();
            Self {
                summary: toml::from_str(wire::signed_body(summary).unwrap()).unwrap(),
                initial: wire::take_field(&mut rest).unwrap().into(),
                terminal: wire::take_field(&mut rest).unwrap().into(),
                attachment: rest.into(),
            }
        }

        // Re-sign the summary so that its digests match whatever the parts now hold.
        fn join(mut self, signer: &Signer) -> Vec<u8> {
            for (field, bytes) in [
                ("prior_root_digest", &self.initial),
                ("terminal_root_digest", &self.terminal),
                ("attachment_digest", &self.attachment),
            ] {
                self.summary
                    .insert(field.into(), wire::sha384(bytes).to_string().into());
            }
            let mut receipt = MAGIC.to_vec();
            let summary = signer.sign(RECEIPT_DOMAIN, &self.summary).unwrap();
            for part in [&summary, &self.initial, &self.terminal] {
                wire::field(&mut receipt, part);
            }
            [receipt, self.attachment].concat()
        }

        fn set(&mut self, name: &str, value: impl Into<toml::Value>) {
            self.summary.insert(name.into(), value.into());
        }

        fn records(&self) -> Vec<Vec<u8>> {
            let journal = frame::decode_within(&self.attachment, MAX_JOURNAL_BYTES).unwrap();
            let mut rest = journal.as_slice();
            let mut records = Vec::new();
            while !rest.is_empty() {
                records.push(wire::take_field(&mut rest).unwrap().into());
            }
            records
        }

        fn attach(&mut self, records: &[Vec<u8>]) {
            let mut journal = Vec::new();
            for record in records {
                wire::field(&mut journal, record);
            }
            self.attachment = frame::encode_within(&journal, MAX_JOURNAL_BYTES).unwrap();
        }
    }

    #[test]
    fn signed_but_inconsistent_parts_are_refused() {
        let signer = signer();
        let receipt = receipt(&signer, &replied_call());
        let parts = Parts::split(&receipt);
        let verify = |bytes: &[u8]| verify_receipt(bytes, signer.public_key(), None);
        // The unchanged parts still verify, so each refusal below is due to its edit.
        verify(&parts.clone().join(&signer)).unwrap();

        type Edit = fn(&mut Parts, &Signer);
        let cases: [(Edit, Error); 14] = [
            (|p, _| p.set("version", 2), Error::Format),
            (|p, _| p.set("count", 0), Error::Format),
            (|p, _| p.set("count", 8), Error::Integrity),
            (|p, _| p.set("count", 33), Error::Format),
            (|p, _| p.set("position", 0), Error::Integrity),
            (
                |p, _| {
                    let records = p.records();
                    p.attach(&records[..6]);
                },
                Error::Format,
            ),
            (
                |p, _| {
                    let mut records = p.records();
                    records.push(records[6].clone());
                    p.attach(&records);
                },
                Error::Format,
            ),
            (|p, _| p.attachment = b"not a frame".to_vec(), Error::Format),
            (|p, _| p.initial = vec![0; 10], Error::Format),
            (|p, _| p.terminal[1] ^= 1, Error::Signature),
            (
                |p, s| p.initial = checkpoint(s, &p.records()[..1], 2),
                Error::Format,
            ),
            (|p, _| p.initial.clone_from(&p.terminal), Error::Integrity),
            // Another signed root, which these records do not have.
            (
                |p, s| {
                    let mut records = p.records();
                    records.swap(5, 6);
                    p.terminal = checkpoint(s, &records, 1);
                },
                Error::Integrity,
            ),
            // A signed reply without a child exit is not a terminal success.
            (
                |p, s| {
                    let mut events = replied_call();
                    events.remove(5);
                    *p = Parts::split(&super::tests::receipt(s, &events));
                },
                Error::Integrity,
            ),
        ];
        for (index, (edit, expected)) in cases.into_iter().enumerate() {
            let mut bad = parts.clone();
            edit(&mut bad, &signer);
            let error = verify(&bad.join(&signer)).unwrap_err();
            assert_eq!(error.to_string(), expected.to_string(), "case {index}");
        }

        // Cut anywhere, padded, or changed after it was signed.
        for end in (0..receipt.len()).step_by(997).chain([receipt.len() - 1]) {
            assert!(verify(&receipt[..end]).is_err(), "{end}");
        }
        assert!(verify(&[&receipt[..], &[0]].concat()).is_err());
        let mut altered = receipt.clone();
        *altered.last_mut().unwrap() ^= 1;
        assert!(matches!(verify(&altered), Err(Error::Integrity)));
        let mut oversized = MAGIC.to_vec();
        oversized.resize(MAX_RECEIPT_BYTES + 1, 0);
        assert!(matches!(verify(&oversized), Err(Error::Format)));
    }
}
