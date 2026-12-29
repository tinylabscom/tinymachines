//! Durable staging and the dispatch fence for an already-authorized submission.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Seek as _, Write as _};
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

use aws_lc_rs::hmac;
use tm_audit::{
    Error, Event, ExecutionReceipt, InvocationKind, MailboxEvent, MailboxOutcome, MailboxReason,
    MailboxRequest, Scope, Sender,
};
use tm_contract::mailbox::{
    Body, Call, Cast, Correlation, Envelope, Epoch, Message, MessageId, Run, WorkloadId,
};
use tm_contract::mailbox_carrier;

use crate::launch::evidence::{Attempt, Certified};

/// A submission whose input and acceptance decision have committed.
///
/// This value supplies no admission authority. The broker uses it only after
/// checking caller grants, capacity, and the current admitted incarnation.
/// An open attempt cannot by itself authorize replay after a crash.
pub struct CommittedSubmission {
    attempt: Attempt,
    request: MailboxRequest,
    dir: PathBuf,
    body: Body,
}

const INPUT_FILE: &str = "mailbox-input";
/// Zeros a reserved input starts with. It is no limit: a longer input grows the file.
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
const RESERVED_INPUT: usize = 4096;

fn create_input(dir: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(dir.join(INPUT_FILE))
}

/// Open the input that [`reserve_input`] left in `dir`. One that holds anything may be
/// a message that waits to be sent, so it is refused and never written over.
fn open_reserved(dir: &Path) -> Result<File, Error> {
    let mut options = OpenOptions::new();
    let mut file = options.read(true).write(true).open(dir.join(INPUT_FILE))?;
    let mut held = Vec::new();
    file.read_to_end(&mut held)?;
    if held.iter().any(|byte| *byte != 0) {
        return Err(Error::Integrity);
    }
    file.rewind()?;
    Ok(file)
}

/// Make the empty input of the attempt in `dir`, for [`CommittedSubmission::stage_input`]
/// to write over. The caller makes its name durable.
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) fn reserve_input(dir: &Path) -> io::Result<()> {
    let mut file = create_input(dir)?;
    file.write_all(&[0; RESERVED_INPUT])?;
    tm_audit::sync_ordered(&file)
}

/// Remove what was reserved for the attempt in `dir`, which no launch will use. Whatever
/// holds anything stays.
pub(crate) fn remove_reserved(dir: &Path) {
    match open_reserved(dir) {
        Ok(_) => drop(fs::remove_file(dir.join(INPUT_FILE))),
        Err(Error::Integrity) => return,
        Err(_) => {} // A launch's own attempt has no input.
    }
    let _ = tm_audit::remove_reserved_log(dir);
}

impl CommittedSubmission {
    /// The key that signed this work, if a message did.
    pub(crate) fn key_id(&self) -> Option<&tm_package::PackageDigest> {
        self.request.sender.as_ref().map(|signed| &signed.key_id)
    }

    /// Record the host decision and durably stage bounded input outside the audit log.
    ///
    /// `root` must be the owner's private evidence directory. The input file
    /// is private development state, not a receipt attachment.
    ///
    /// # Errors
    /// Refuses unavailable custody or evidence and incomplete admission pins.
    /// A staging orphan is not a committed submission.
    pub fn stage(
        root: &Path,
        signing_key: &[u8],
        scope: Scope,
        request: MailboxRequest,
        body: Body,
    ) -> Result<Self, Error> {
        Self::stage_input(root, signing_key, scope, request, None, body, None, None)
    }

    #[expect(clippy::too_many_arguments, reason = "one record, all of it required")]
    pub(super) fn stage_input(
        root: &Path,
        signing_key: &[u8],
        scope: Scope,
        request: MailboxRequest,
        sender: Option<Sender>,
        body: Body,
        grant: Option<&hmac::Key>,
        certified: Option<Certified>,
    ) -> Result<Self, Error> {
        let mut attempt =
            Attempt::with_staged_input(root, signing_key, scope, certified, |dir, id| {
                let mut file = match create_input(dir) {
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        open_reserved(dir)?
                    }
                    created => created?,
                };
                if let Some(grant) = grant {
                    let binding = [id.as_bytes(), body.as_bytes()].concat();
                    file.write_all(hmac::sign(grant, &binding).as_ref())?;
                }
                file.write_all(body.as_bytes())?;
                // Cut off the zeros left over from a reserved input.
                let end = file.stream_position()?;
                file.set_len(end)?;
                file.sync_all()?;
                Ok(())
            })?;
        let dir = root.join(attempt.id());
        attempt.commit_mailbox(request.clone(), sender)?;
        Ok(Self {
            attempt,
            request,
            dir,
            body,
        })
    }

    #[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
    pub(super) fn resume(
        root: &Path,
        id: &str,
        signing_key: &[u8],
        scope: Scope,
        epoch: u64,
        grant: &hmac::Key,
    ) -> Result<Self, Error> {
        use std::os::unix::fs::OpenOptionsExt;
        use tm_contract::mailbox::MAX_BODY_LEN;

        // Validate the full string before using it as a path component.
        if id.len() != 32 {
            return Err(Error::Format);
        }
        super::local::read_attempt(&mut id.as_bytes())?;
        let dir = root.join(id);
        if !fs::symlink_metadata(&dir)?.is_dir() {
            return Err(Error::Format);
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(dir.join(INPUT_FILE))?;
        if !file.metadata()?.is_file() {
            return Err(Error::Format);
        }
        let mut bytes = Vec::new();
        file.take((32 + MAX_BODY_LEN + 1) as u64)
            .read_to_end(&mut bytes)?;
        let (tag, body) = bytes.split_first_chunk::<32>().ok_or(Error::Format)?;
        if body.len() > MAX_BODY_LEN {
            return Err(Error::Format);
        }
        hmac::verify(grant, &[id.as_bytes(), body].concat(), tag).map_err(|_| Error::Integrity)?;
        let body = Body::from_slice(body).map_err(|_| Error::Format)?;
        let (attempt, request) = Attempt::reauthorize_mailbox(root, id, signing_key, scope, epoch)?;
        Ok(Self {
            attempt,
            request,
            dir,
            body,
        })
    }

    /// Host attempt ID for status and evidence readback.
    pub fn attempt_id(&self) -> &str {
        self.attempt.id()
    }

    /// Commit cancellation instead of making the input available for dispatch.
    ///
    /// # Errors
    /// Returns an evidence error if terminal state or the receipt cannot commit.
    pub fn cancel(self) -> Result<ExecutionReceipt, Error> {
        self.finish_pending(MailboxOutcome::Cancelled)
    }

    /// Close a queued submission that never reached dispatch.
    ///
    /// # Errors
    /// Returns an evidence error if terminal state or the receipt cannot commit.
    pub fn fail(self, reason: MailboxReason) -> Result<ExecutionReceipt, Error> {
        self.finish_pending(MailboxOutcome::Failed(reason))
    }

    fn finish_pending(mut self, outcome: MailboxOutcome) -> Result<ExecutionReceipt, Error> {
        self.attempt
            .record(Event::Mailbox(MailboxEvent::Terminal(outcome)))?;
        clear_input(&self.dir)?;
        self.attempt.finish()
    }

    /// Commit the irreversible dispatch fence before handing input to transport.
    ///
    /// # Errors
    /// Evidence failure releases no input. After a successful fence,
    /// interruption must not be interpreted as proof of nonexecution.
    pub fn fence(mut self) -> Result<FencedSubmission, Error> {
        self.attempt
            .record(Event::Mailbox(MailboxEvent::DispatchFenced))?;
        // After a fence this input is ineligible for replay. The live broker
        // retains the one frame to send; no raw staging file is needed again.
        // The fence already forbids replay even if a crash rolls back this unlink.
        fs::remove_file(self.dir.join(INPUT_FILE))?;
        let correlation = Correlation {
            workload: WorkloadId(self.request.workload_id),
            epoch: Epoch(NonZeroU64::new(self.request.current_epoch).ok_or(Error::Format)?),
            message: MessageId(self.request.message_id),
        };
        let message = match self.request.kind {
            InvocationKind::Call => Message::Call(Call(self.body)),
            InvocationKind::Cast => Message::Cast(Cast(self.body)),
            InvocationKind::Run => Message::Run(Run(self.body)),
        };
        let binary = Envelope {
            correlation,
            message,
        }
        .encode()
        .map_err(|_| Error::Format)?;
        let frame = mailbox_carrier::encode(&binary).map_err(|_| Error::Format)?;
        Ok(FencedSubmission {
            attempt: self.attempt,
            #[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
            correlation,
            #[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
            kind: self.request.kind,
            frame: Some(frame),
        })
    }
}

/// A submission that may already have reached the guest and cannot be cancelled as pending.
pub struct FencedSubmission {
    attempt: Attempt,
    #[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
    pub(super) correlation: Correlation,
    #[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
    pub(super) kind: InvocationKind,
    frame: Option<Vec<u8>>,
}

impl FencedSubmission {
    /// Host attempt ID for status and evidence readback.
    pub fn attempt_id(&self) -> &str {
        self.attempt.id()
    }

    /// Take the correlated carrier frame once, for the VM's partial-write loop.
    pub fn take_frame(&mut self) -> Option<Vec<u8>> {
        self.frame.take()
    }

    /// Close a fenced submission whose result could not be established.
    ///
    /// # Errors
    /// Returns an evidence error if terminal state or the receipt cannot commit.
    pub fn unknown(self, reason: MailboxReason) -> Result<ExecutionReceipt, Error> {
        self.finish(MailboxOutcome::Unknown(reason))
    }

    /// Commit an observation made at the owned guest endpoint, never raw output.
    ///
    /// # Errors
    /// Refuses unavailable evidence or an invalid journal transition.
    pub fn record(&mut self, event: MailboxEvent) -> Result<(), Error> {
        self.attempt.record(Event::Mailbox(event))
    }

    /// Close after the broker observes the terminal result.
    ///
    /// # Errors
    /// Refuses a terminal claim not supported by the committed observations,
    /// or evidence that cannot be durably sealed.
    pub fn finish(self, outcome: MailboxOutcome) -> Result<ExecutionReceipt, Error> {
        self.finish_observed(&[], outcome)
    }

    /// Durably publish buffered guest observations and the terminal receipt together.
    ///
    /// # Errors
    /// Refuses invalid observations or evidence that cannot be durably sealed.
    pub fn finish_observed(
        self,
        observations: &[MailboxEvent],
        outcome: MailboxOutcome,
    ) -> Result<ExecutionReceipt, Error> {
        self.attempt.finish_mailbox(observations, outcome)
    }
}

fn clear_input(dir: &Path) -> Result<(), Error> {
    fs::remove_file(dir.join(INPUT_FILE))?;
    tm_audit::sync_directory(dir)?;
    Ok(())
}
