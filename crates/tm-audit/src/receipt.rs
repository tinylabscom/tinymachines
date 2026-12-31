//! A signed terminal result and its complete evidence, read and written as a stream.

use std::fs::File;
use std::io::{self, BufReader, Read, Seek, Write};

use serde::{Deserialize, Serialize};
use tm_package::PackageDigest;

use crate::merkle::Hash;
use crate::wire::{
    self, Chain, History, MAX_SIGNED_OBJECT, ROOT_DOMAIN, Record, Root, STREAM_RECEIPT_DOMAIN,
    Scoped, Signer, VERSION,
};
use crate::zlib::{Deflate, Inflate};
use crate::{
    Direction, Error, Event, Machine, MailboxEvent, MailboxRequest, Outcome, Scope, Sender,
};

mod v1;

/// The signed summary, the signed terminal root, then every entry of the log with its
/// length, as one zlib stream to the end.
const MAGIC: &[u8; 8] = b"TMRCPT\x02\0";
const STREAM_VERSION: u32 = 2;

/// The canonical signed terminal result with its complete compressed audit scope, as
/// the attempt published it. It is on disk, because its size has no limit.
#[derive(Debug)]
pub struct ExecutionReceipt(File);

impl ExecutionReceipt {
    pub(crate) fn published(file: File) -> Self {
        Self(file)
    }

    /// Exact bytes of the offline-verifiable receipt and full attached audit log.
    ///
    /// # Errors
    /// Reports a file that cannot be read into memory.
    pub fn bytes(&self) -> Result<Vec<u8>, Error> {
        let mut file = &self.0;
        let mut bytes = Vec::new();
        file.rewind()?;
        file.read_to_end(&mut bytes)?;
        Ok(bytes)
    }
}

/// What went through one of a program's streams, from the chunks in its log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamTotal {
    /// The stream.
    pub direction: Direction,
    /// Who sent it; 0 for output.
    pub sender: u32,
    /// How many chunks it had.
    pub chunks: u64,
    /// How many bytes they held.
    pub bytes: u64,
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
    /// The signed root of the whole attached log.
    pub(crate) root: Root,
    scope: Scope,
    outcome: Outcome,
    machine: Option<Machine>,
    events: Vec<Event>,
    signed: Vec<Vec<u8>>,
    streams: Vec<StreamTotal>,
    unsigned: u64,
}

impl VerifiedReceipt {
    /// Why this attempt fell short, or `None` when it did what was asked.
    pub fn diagnosis(&self) -> Option<crate::Diagnosis> {
        crate::diagnosis::diagnose(self.outcome(), self.events())
    }

    /// Stable attempt identity.
    pub fn attempt_id(&self) -> &str {
        &self.root.attempt
    }

    /// Terminal observed result. An unknown outcome is never success.
    pub fn outcome(&self) -> Outcome {
        self.outcome
    }

    /// Exact independently verified artifacts and effective policy known at completion.
    pub fn scope(&self) -> Scope {
        self.scope
    }

    /// Machine profile actually started, when the host confirmed one.
    pub fn machine(&self) -> Option<Machine> {
        self.machine
    }

    /// The chunks and bytes of each stream that had any: input by sender, then output.
    ///
    /// It counts what the host recorded, not what the program read, and includes
    /// unsigned chunks: see [`Self::unsigned_tail`].
    pub fn streams(&self) -> &[StreamTotal] {
        &self.streams
    }

    /// How many stream chunks no signature had reached when the host was interrupted:
    /// the last ones before the final record. It is 0 if the attempt's own writer closed
    /// it.
    ///
    /// They are linked, but whoever could write the evidence folder before recovery could
    /// have changed them, added them, or removed the newest chain signature so that more
    /// chunks count as unsigned. Entries cut from the end leave no trace, so 0 for an
    /// interrupted attempt does not show that none were lost.
    pub fn unsigned_tail(&self) -> u64 {
        self.unsigned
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

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Summary {
    version: u32,
    attempt: String,
    scope: Scope,
    outcome: Outcome,
    machine: Option<Machine>,
    /// Records and chunk entries in the log.
    count: usize,
    /// How many of those a verified signature covered before this receipt was sealed.
    /// The rest are the last chunks an interrupted writer left.
    signed: usize,
    terminal_root_digest: Hash,
    /// Of the compressed log, so that not one bit of a receipt can change.
    attachment_digest: Hash,
}

fn started_machine(records: &[Record]) -> Option<Machine> {
    records.iter().find_map(|record| match record.event {
        Event::Started(machine) => Some(machine),
        _ => None,
    })
}

/// Gives every entry of a finished log, oldest first, to a visitor.
pub(crate) type Entries<'a> =
    dyn Fn(&mut dyn FnMut(&[u8]) -> Result<(), Error>) -> Result<(), Error> + 'a;

/// Compress the log into `out` and return the digest of what was written.
///
/// Refuses entries other than those in `chain`, which the writer built as it signed.
pub(crate) fn attach(chain: &Chain, entries: &Entries, out: impl Write) -> Result<Hash, Error> {
    let mut read = Chain::default();
    let mut deflate = Deflate::new(out);
    entries(&mut |entry| {
        read.push(entry);
        let mut field = Vec::with_capacity(4 + entry.len());
        wire::field(&mut field, entry);
        Ok(deflate.add(&field)?)
    })?;
    if read.count() != chain.count() || read.root() != chain.root() {
        return Err(Error::Integrity);
    }
    Ok(deflate.finish()?)
}

/// Everything in a receipt before its compressed log. `unsigned` counts the entries
/// that no signature covered when an interrupted attempt was reopened.
pub(crate) fn head(
    signer: &Signer,
    records: &[Record],
    count: usize,
    unsigned: usize,
    terminal: &[u8],
    attachment_digest: Hash,
) -> Result<Vec<u8>, Error> {
    let tail = records.last().ok_or(Error::Incomplete)?;
    let summary = Summary {
        version: STREAM_VERSION,
        attempt: tail.attempt.clone(),
        scope: tail.scope,
        outcome: tail.event.outcome().ok_or(Error::Incomplete)?,
        machine: started_machine(records),
        count,
        signed: count - unsigned,
        terminal_root_digest: wire::sha384(terminal),
        attachment_digest,
    };
    let mut head = MAGIC.to_vec();
    wire::field(&mut head, &signer.sign(STREAM_RECEIPT_DOMAIN, &summary)?);
    wire::field(&mut head, terminal);
    Ok(head)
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

/// Independently verify the complete terminal bundle, of this or the first version.
///
/// Trust is the independently enrolled SEC1 P-256 public key, not something
/// read from the bundle. Pass a previously verified checkpoint obtained
/// independently to require the terminal history to extend a known prefix.
/// Without an external observation, the signed commitments do not prove
/// freshness or rule out a withheld history.
///
/// # Errors
/// Refuses invalid signatures, malformed envelopes, incomplete or reordered
/// logs, a log other than the one signed, or incompatible trusted checkpoints.
pub fn verify_receipt(
    bytes: &[u8],
    trust: &[u8],
    known_prefix: Option<&VerifiedCheckpoint>,
) -> Result<VerifiedReceipt, Error> {
    verify_receipt_from(bytes, trust, known_prefix)
}

/// [`verify_receipt`] for a file or another stream, which may be of any length. Stream
/// chunks are checked and counted as they are read, and not kept.
///
/// # Errors
/// As [`verify_receipt`], and reports a stream that cannot be read.
pub fn verify_receipt_from(
    reader: impl Read,
    trust: &[u8],
    known_prefix: Option<&VerifiedCheckpoint>,
) -> Result<VerifiedReceipt, Error> {
    let mut source = BufReader::new(reader);
    let mut magic = [0; 8];
    source.read_exact(&mut magic).map_err(damaged)?;
    if magic == *v1::MAGIC {
        let mut bytes = Vec::new();
        magic
            .chain(source)
            .take(v1::MAX_RECEIPT_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        return v1::verify(&bytes, trust, known_prefix);
    }
    if magic != *MAGIC {
        return Err(Error::Format);
    }
    let summary: Summary =
        wire::authenticate(STREAM_RECEIPT_DOMAIN, &read_field(&mut source)?, trust)?;
    if summary.version != STREAM_VERSION
        || !crate::valid_attempt_id(&summary.attempt)
        || !(1..=summary.count).contains(&summary.signed)
    {
        return Err(Error::Format);
    }
    let terminal = read_field(&mut source)?;
    if wire::sha384(&terminal) != summary.terminal_root_digest {
        return Err(Error::Integrity);
    }
    let terminal = verify_checkpoint(&terminal, trust)?;
    if terminal.root.count != summary.count || terminal.root.attempt != summary.attempt {
        return Err(Error::Integrity);
    }
    if known_prefix.is_some_and(|known| known.signer != terminal.signer) {
        return Err(Error::Integrity);
    }
    // The entries must reach the known checkpoint and match it there.
    let mut history = History {
        anchor: known_prefix.map(|known| known.root.clone()),
        ..History::default()
    };
    let mut log = Inflate::new(source);
    for _ in 0..summary.count {
        history.entry(&read_field(&mut log)?, trust)?;
    }
    history.check_anchor()?;
    // Anything after the last entry is refused, in the log or in the file.
    let attachment = log.finish().map_err(damaged)?.ok_or(Error::Format)?;
    let History {
        records,
        signed,
        chain,
        streams,
        ..
    } = history;
    let (tail, before) = records.split_last().ok_or(Error::Integrity)?;
    let unsigned = summary.count - summary.signed;
    // Only chunks can be unsigned, and only those since the record before the last.
    let chunks = tail.position - before.last().map_or(0, |record| record.position + 1);
    let valid = attachment == summary.attachment_digest
        && chain.root() == terminal.root.commitment
        && tail.attempt == summary.attempt
        && tail.event.outcome() == Some(summary.outcome)
        && tail.scope == summary.scope
        && started_machine(&records) == summary.machine
        && unsigned <= chunks;
    if !valid {
        return Err(Error::Integrity);
    }
    Ok(VerifiedReceipt {
        root: terminal.root,
        scope: summary.scope,
        outcome: summary.outcome,
        machine: summary.machine,
        events: records.into_iter().map(|record| record.event).collect(),
        signed,
        streams: streams
            .into_iter()
            .map(|((direction, sender), (chunks, bytes))| StreamTotal {
                direction,
                sender,
                chunks,
                bytes,
            })
            .collect(),
        unsigned: unsigned as u64,
    })
}

/// A receipt that ends early or does not decompress is malformed, not unreadable.
fn damaged(error: io::Error) -> Error {
    match error.kind() {
        io::ErrorKind::UnexpectedEof | io::ErrorKind::InvalidData => Error::Format,
        _ => Error::Io(error),
    }
}

/// The next object after its length. None is longer than a signed one can be.
fn read_field(reader: &mut impl Read) -> Result<Vec<u8>, Error> {
    let mut size = [0; 4];
    reader.read_exact(&mut size).map_err(damaged)?;
    let size = u32::from_be_bytes(size) as usize;
    if size > MAX_SIGNED_OBJECT {
        return Err(Error::Format);
    }
    let mut bytes = vec![0; size];
    reader.read_exact(&mut bytes).map_err(damaged)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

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
