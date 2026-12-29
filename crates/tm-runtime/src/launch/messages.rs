//! Who sent what to one run, read back from its signed evidence.

use std::io;
use std::path::Path;

use serde::Serialize;
use tm_audit::{Event, Outcome, Recovery};
use tm_contract::mailbox::{SignedHeader, SignedOperation, run_epoch};

use super::{inspect_attempt, valid_attempt_id};

/// One signed message presented to a run, accepted or not.
#[derive(Debug, Serialize)]
pub struct RunMessage {
    /// The attempt that holds its evidence.
    pub attempt_id: String,
    /// When the host first recorded it.
    pub unix_seconds: Option<u64>,
    /// The verified sender's name; none if the signature was not accepted.
    pub sender: Option<String>,
    /// What was asked for.
    pub command: &'static str,
    /// None while the message is still being served.
    pub outcome: Option<Outcome>,
}

/// The messages of one run, oldest first.
#[derive(Debug)]
pub struct RunMessages {
    /// Every message the run received.
    pub messages: Vec<RunMessage>,
    /// Attempts in the store that did not verify, and so belong to no known run.
    pub unverified: usize,
}

fn message(attempt_id: &str, header: &SignedHeader) -> RunMessage {
    RunMessage {
        attempt_id: attempt_id.to_owned(),
        unix_seconds: None,
        sender: None,
        command: match header.operation {
            SignedOperation::Call => "call",
            SignedOperation::Cast => "cast",
            SignedOperation::Attach => "watch",
            SignedOperation::StreamCall => "call --stream",
            SignedOperation::Stop => "stop",
            SignedOperation::Cancel => "cancel",
            SignedOperation::Run => "run",
        },
        outcome: None,
    }
}

/// List the messages presented to the run `run_id`.
///
/// # Errors
/// Refuses an invalid run ID or an unreadable evidence store.
pub fn run_messages(
    evidence_root: &Path,
    run_id: &str,
    trusted_key: &[u8],
) -> Result<RunMessages, tm_audit::Error> {
    let run = u128::from_str_radix(run_id, 16)
        .ok()
        .filter(|_| valid_attempt_id(run_id))
        .ok_or(tm_audit::Error::Format)?
        .to_be_bytes();
    let mut found = RunMessages {
        messages: Vec::new(),
        unverified: 0,
    };
    for entry in std::fs::read_dir(evidence_root)? {
        let entry = entry?;
        let Some(id) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !valid_attempt_id(&id) || !entry.file_type()?.is_dir() {
            continue;
        }
        match read(evidence_root, &id, trusted_key, run) {
            Ok(message) => found.messages.extend(message),
            // An attempt still publishing its first files has no audit yet.
            Err(tm_audit::Error::Io(error)) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => found.unverified += 1,
        }
    }
    found
        .messages
        .sort_by(|a, b| (a.unix_seconds, &a.attempt_id).cmp(&(b.unix_seconds, &b.attempt_id)));
    Ok(found)
}

fn read(
    evidence_root: &Path,
    id: &str,
    trusted_key: &[u8],
    run: [u8; 16],
) -> Result<Option<RunMessage>, tm_audit::Error> {
    let Recovery::Closed(receipt) = inspect_attempt(evidence_root, id, trusted_key)? else {
        let open = tm_audit::inspect_open_mailbox(&evidence_root.join(id), trusted_key)?;
        return Ok(open.and_then(|open| {
            let signed = open.request.sender.as_ref()?;
            let header = SignedHeader::decode(&signed.header)?;
            (open.request.current_epoch == run_epoch(run).get()).then(|| {
                let mut message = message(id, &header);
                message.unix_seconds = open.unix_seconds;
                message.sender = open.sender.map(|sender| sender.name);
                message
            })
        }));
    };
    // Which machine it reached, whatever run its sender signed it for. A watch
    // or a cancel records only the signed run.
    let (signed, here) = match receipt.mailbox_request() {
        Some(request) => (
            request.sender.as_ref(),
            Some(request.current_epoch == run_epoch(run).get()),
        ),
        None => receipt
            .events()
            .iter()
            .find_map(|event| match event {
                Event::MailboxStop { run: at, by, .. } => {
                    Some((Some(&by.signed), Some(*at == run)))
                }
                Event::MailboxObservation { by, .. } | Event::MailboxCancel { by, .. } => {
                    Some((Some(&by.signed), None))
                }
                _ => None,
            })
            .unwrap_or_default(),
    };
    let Some(header) = signed.and_then(|signed| SignedHeader::decode(&signed.header)) else {
        return Ok(None);
    };
    if !here.unwrap_or(header.run == run) {
        return Ok(None);
    }
    let mut message = message(id, &header);
    message.unix_seconds = receipt
        .structured_records()
        .next()
        .transpose()?
        .and_then(|record| record.get("unix_seconds")?.as_integer())
        .and_then(|seconds| u64::try_from(seconds).ok());
    message.sender = receipt.mailbox_sender().map(|sender| sender.name.clone());
    message.outcome = Some(receipt.outcome());
    Ok(Some(message))
}
