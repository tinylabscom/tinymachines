//! Append-only local evidence writer. An interrupted prefix is not a terminal result.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::thread::{self, JoinHandle};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tm_package::PackageDigest;

use crate::merkle;
use crate::receipt::{self, verify_checkpoint};
use crate::wire::{
    self, MAX_RECORDS, MAX_SIGNED_OBJECT, Origin, RECORD_DOMAIN, ROOT_DOMAIN, Record, Root, Signer,
    VERSION,
};
use crate::{
    Error, Event, ExecutionReceipt, MailboxEvent, MailboxOutcome, MailboxReason, MailboxRequest,
    Outcome, Scope, Sender, VerifiedCheckpoint, VerifiedReceipt,
};

// Old acceptances are never eligible for restart replay beyond this window.
const MAILBOX_REPLAY_SECONDS: u64 = 24 * 60 * 60;
/// Every committed record, oldest first, as one frame for each commit.
///
/// Earlier versions wrote a numbered file for each commit, and [`TERMINAL_BATCH`].
/// They refuse any other `.audit` name, so they never mistake this for no history.
const LOG: &str = "journal.audit";
/// Read, never written: the final records of an attempt from an earlier version.
const TERMINAL_BATCH: &str = "terminal.audit";
/// The length before a frame's payload and the digest after it.
const FRAME_BYTES: usize = 4 + 48;
/// Zeros a new log starts with. Overwriting them is a cheaper commit than growing
/// the file. It is no limit: records past them grow the log.
const RESERVED: usize = 64 * 1024;

// Host-I/O boundary: the thread's panic payload is dynamically typed and cannot
// be translated by Aeneas. A failed or panicked directory flush is an I/O error.
fn join_links(links: JoinHandle<io::Result<()>>) -> io::Result<()> {
    links
        .join()
        .map_err(|_| io::Error::other("the folder flush panicked"))?
}

// Host-I/O boundary, opaque to the proof: positioned reads and writes.
/// Open the log at `path` at `end`, where its writer left it. Anything but the
/// reserved zeros after that was written by another.
fn open_end(path: &Path, end: u64) -> Result<File, Error> {
    let mut log = OpenOptions::new().read(true).write(true).open(path)?;
    let mut rest = Vec::new();
    log.seek(SeekFrom::Start(end))?;
    log.read_to_end(&mut rest)?;
    if log.metadata()?.len() < end || !is_zero(&rest) {
        return Err(Error::Integrity);
    }
    log.seek(SeekFrom::Start(end))?;
    Ok(log)
}

fn is_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| *byte == 0)
}

fn is_fenced(records: &[Record]) -> bool {
    records
        .iter()
        .any(|record| record.event == Event::Mailbox(MailboxEvent::DispatchFenced))
}

fn is_passive_observation(event: Event) -> bool {
    matches!(
        event,
        Event::Mailbox(
            MailboxEvent::Delivered
                | MailboxEvent::Acknowledged
                | MailboxEvent::ReplyObserved
                | MailboxEvent::ChildExited(_)
                | MailboxEvent::Output(_)
        )
    )
}

/// One durable writer for an attempt. It owns no execution authority.
pub struct AuditJournal {
    dir: PathBuf,
    attempt: String,
    signer: Signer,
    /// What each record's duration is measured from.
    /// `None` in a reopened journal, whose clock would not continue the old one.
    opened: Option<Instant>,
    records: Vec<Record>,
    signed: Vec<Vec<u8>>,
    /// Empty until the first record is committed.
    initial: Vec<u8>,
    /// How many of the newest records are signed but not yet on disk.
    staged: usize,
    /// Where this writer's last frame ends, to refuse a log another has written to.
    length: u64,
    /// Making the reserved log and the folders above it durable, until the first
    /// commit waits for it.
    links: Option<JoinHandle<io::Result<()>>>,
    poisoned: bool,
}

/// Certify a key for the attempt that will be named `attempt`, so opening its
/// journal need not wait for a hardware key. `None` if `evidence_key` is a file.
///
/// Nothing is recorded, and nothing is granted: it only signs that attempt's
/// evidence. See [`AuditJournal::create_certified`].
///
/// # Errors
/// Refuses an invalid ID or an unusable signer.
pub fn certify_attempt(evidence_key: &[u8], attempt: &str) -> Result<Option<Vec<u8>>, Error> {
    if !crate::valid_attempt_id(attempt) {
        return Err(Error::Format);
    }
    tm_keys::Signer::load(evidence_key)
        .and_then(|signer| signer.certify(attempt.as_bytes()))
        .map_err(|_| Error::Signing)
}

/// Make the empty log of the attempt whose existing folder is `attempt_dir`, ahead of
/// anything written after this returns. [`AuditJournal::create_certified`] can then use it.
///
/// Nothing is recorded: like a launch cut off here, it reads as [`Recovery::Incomplete`].
///
/// # Errors
/// Refuses an attempt that has a log, and unavailable storage.
pub fn reserve_log(attempt_dir: &Path) -> Result<(), Error> {
    Ok(join_links(start_log(attempt_dir)?)?)
}

/// Make the empty log, and start to make it and the folders above it durable.
fn start_log(attempt_dir: &Path) -> Result<JoinHandle<io::Result<()>>, Error> {
    let audit_dir = attempt_dir.join("audit");
    crate::private_dir_builder().create(&audit_dir)?;
    let mut reserved = File::create_new(audit_dir.join(LOG))?;
    reserved.write_all(&[0; RESERVED])?;
    let attempt_dir = attempt_dir.to_owned();
    Ok(thread::Builder::new().spawn(move || {
        crate::sync_ordered(&reserved)?;
        if let Some(root) = attempt_dir.parent() {
            crate::order_directory(root)?;
        }
        crate::order_directory(&attempt_dir)?;
        crate::order_directory(&audit_dir)
    })?)
}

/// Remove the log that [`start_log`] made for an attempt that could not open.
fn remove_log(audit_dir: &Path) {
    let _ = fs::remove_file(audit_dir.join(LOG));
    let _ = fs::remove_dir(audit_dir);
}

/// Remove what [`reserve_log`] left for `attempt_dir`, and that folder. The caller knows
/// that no launch was ever given the attempt.
///
/// # Errors
/// Refuses a log that holds anything, and unavailable storage.
pub fn remove_reserved_log(attempt_dir: &Path) -> Result<(), Error> {
    let audit_dir = attempt_dir.join("audit");
    open_end(&audit_dir.join(LOG), 0)?;
    remove_log(&audit_dir);
    Ok(fs::remove_dir(attempt_dir)?)
}

/// What an offline read of the journal can actually demonstrate.
#[derive(Debug)]
pub enum Recovery {
    /// Valid terminal receipt and complete attached history matching local durable records.
    Closed(Box<VerifiedReceipt>),
    /// No terminal evidence is available. This is not proof of success or of nonexecution.
    Incomplete,
}

/// Last decision provable from a validated open mailbox prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MailboxPhase {
    /// The request was recorded but there is no durable acceptance.
    Requested,
    /// The acceptance record exists, but there is no dispatch fence in this prefix.
    CommittedBeforeDispatch,
    /// Dispatch may have occurred. Do not replay on the strength of this prefix.
    DispatchFenced,
    /// The terminal record exists, but the journal has not published a receipt.
    TerminalRecorded(MailboxOutcome),
}

/// Authenticated metadata from an open mailbox attempt; not authority to replay.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenMailbox {
    /// Original committed correlation metadata.
    pub request: MailboxRequest,
    /// When the host first recorded it.
    pub unix_seconds: Option<u64>,
    /// Who signed it, if the host has verified that.
    pub sender: Option<Sender>,
    /// Most recent known artifact and policy pins.
    pub scope: Scope,
    /// Last verified durable decision in the available prefix.
    pub phase: MailboxPhase,
}

impl AuditJournal {
    /// SHA-384 fingerprint of the exact public key; not a source of trust.
    pub fn signer_fingerprint(&self) -> PackageDigest {
        self.signer.fingerprint()
    }

    /// Open a new journal beside an existing, private, host-owned attempt directory.
    ///
    /// The first commit also waits until the links to that directory and to the
    /// journal are durable. Their flush starts here, to overlap the caller's work.
    ///
    /// # Errors
    /// Refuses invalid IDs, unusable signers, existing journals, or unavailable storage.
    pub fn create(attempt_dir: &Path, attempt: &str, evidence_key: &[u8]) -> Result<Self, Error> {
        Self::create_certified(attempt_dir, attempt, evidence_key, None, false)
    }

    /// As [`create`](Self::create), signing with a key that [`certify_attempt`]
    /// already made for this attempt, and in the log that [`reserve_log`] made for it
    /// if `reserved`. The first commit refuses a log that holds anything.
    ///
    /// # Errors
    /// Also refuses a key that `evidence_key` did not certify for this attempt.
    pub fn create_certified(
        attempt_dir: &Path,
        attempt: &str,
        evidence_key: &[u8],
        certified: Option<&[u8]>,
        reserved: bool,
    ) -> Result<Self, Error> {
        if !crate::valid_attempt_id(attempt) {
            return Err(Error::Format);
        }
        let opened = Some(Instant::now());
        let dir = attempt_dir.join("audit");
        let links = if reserved {
            None
        } else {
            Some(start_log(attempt_dir)?)
        };
        // Only this call's own log is removed: a reserved one might hold evidence.
        let signer = match Signer::load(evidence_key, attempt) {
            Ok(signer) => signer,
            Err(error) => {
                if !reserved {
                    remove_log(&dir);
                }
                return Err(error);
            }
        };
        if let Some(certified) = certified {
            match signer.adopt(certified) {
                Ok(()) => {}
                Err(error) => {
                    if !reserved {
                        remove_log(&dir);
                    }
                    return Err(error);
                }
            }
        }
        Ok(Self {
            dir,
            attempt: attempt.to_owned(),
            signer,
            opened,
            records: Vec::new(),
            signed: Vec::new(),
            initial: Vec::new(),
            staged: 0,
            length: 0,
            links,
            poisoned: false,
        })
    }

    /// Commit a typed decision or observation before reporting it as durable.
    ///
    /// # Errors
    /// Refuses an invalid transition, sealed attempt, or uncommittable event.
    /// After a failed write the writer cannot sign successful closure.
    pub fn append(&mut self, event: Event, scope: Scope) -> Result<(), Error> {
        let result = self.stage(event, scope).and_then(|()| self.commit());
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    /// Sign an observation now and make it durable with the next [`append`](Self::append)
    /// or [`finish`](Self::finish), in one write and one sync with everything staged.
    ///
    /// Use it for what only matters once something later depends on it: the
    /// record that grants authority, or the one the guest waits on, is appended.
    /// A staged record is not evidence until then.
    ///
    /// # Errors
    /// Refuses an invalid transition or sealed attempt.
    pub fn observe(&mut self, event: Event, scope: Scope) -> Result<(), Error> {
        self.stage(event, scope)
    }

    /// Commit the request and durable mailbox acceptance with one sync.
    ///
    /// The broker must already have granted the submission and synced its
    /// staged input. This does not authorize dispatch; commit the dispatch
    /// fence separately before releasing bytes to the guest.
    ///
    /// # Errors
    /// Refuses a nonempty journal, invalid scope, or unavailable durable evidence.
    pub fn commit_mailbox(
        &mut self,
        request: MailboxRequest,
        sender: Option<Sender>,
        scope: Scope,
    ) -> Result<(), Error> {
        if !self.records.is_empty() {
            return Err(Error::Integrity);
        }
        let result = (|| {
            self.stage(Event::Mailbox(MailboxEvent::Requested(request)), scope)?;
            if let Some(sender) = sender {
                self.stage(Event::Mailbox(MailboxEvent::SenderVerified(sender)), scope)?;
            }
            self.stage(Event::Mailbox(MailboxEvent::Committed), scope)?;
            self.commit()
        })();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    /// Seal a fenced, unterminated mailbox attempt as unknown after owner loss.
    ///
    /// The caller must hold exclusive ownership of the private evidence store and
    /// have established that the original writer is gone. This never reopens
    /// a submission for execution or reads its staged input.
    ///
    /// # Errors
    /// Refuses mismatched scope or signer, a pending publication, an already
    /// terminal attempt, or a prefix without a verified dispatch fence.
    pub fn close_interrupted_mailbox(
        attempt_dir: &Path,
        attempt: &str,
        evidence_key: &[u8],
        expected_scope: Scope,
    ) -> Result<ExecutionReceipt, Error> {
        Self::reopen_mailbox(attempt_dir, attempt, evidence_key, expected_scope)?.finish_mailbox(
            expected_scope,
            &[],
            MailboxOutcome::Unknown(MailboxReason::Interrupted),
        )
    }

    /// Append a fresh admission decision to a verified pre-fence attempt.
    ///
    /// The broker must hold exclusive store ownership and validate the original
    /// input binding and the current submit grant before calling this method.
    /// The returned request is for the new incarnation; its identity is unchanged.
    ///
    /// # Errors
    /// Refuses terminal or fenced attempts, ambiguous publication, invalid
    /// evidence, mismatched scope, a reused incarnation, or an acceptance
    /// outside the 24-hour replay window.
    pub fn reauthorize_mailbox(
        attempt_dir: &Path,
        attempt: &str,
        evidence_key: &[u8],
        expected_scope: Scope,
        epoch: u64,
    ) -> Result<(Self, MailboxRequest), Error> {
        let mut journal = Self::reopen_mailbox(attempt_dir, attempt, evidence_key, expected_scope)?;
        let Some(Event::Mailbox(MailboxEvent::Requested(mut request))) =
            journal.records.first().map(|record| record.event.clone())
        else {
            return Err(Error::Integrity);
        };
        let committed_at = journal
            .records
            .iter()
            .find(|record| record.event == Event::Mailbox(MailboxEvent::Committed))
            .and_then(|record| record.unix_seconds)
            .ok_or(Error::Incomplete)?;
        let age = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|now| now.as_secs().checked_sub(committed_at))
            .ok_or(Error::Integrity)?;
        // Leave space for fencing, observations, and a terminal outcome even
        // if the broker has been restarted repeatedly before the fence.
        if age >= MAILBOX_REPLAY_SECONDS || journal.records.len() + 8 >= MAX_RECORDS {
            return Err(Error::Integrity);
        }
        journal.append(
            Event::Mailbox(MailboxEvent::Reauthorized { epoch }),
            expected_scope,
        )?;
        request.current_epoch = epoch;
        Ok((journal, request))
    }

    fn reopen_mailbox(
        attempt_dir: &Path,
        attempt: &str,
        evidence_key: &[u8],
        expected_scope: Scope,
    ) -> Result<Self, Error> {
        if !crate::valid_attempt_id(attempt)
            || attempt_dir.file_name().and_then(|name| name.to_str()) != Some(attempt)
            || !fs::symlink_metadata(attempt_dir)?.is_dir()
        {
            return Err(Error::Format);
        }
        let dir = attempt_dir.join("audit");
        if !fs::symlink_metadata(&dir)?.is_dir() || path_present(&dir.join("execution.receipt"))? {
            return Err(Error::Integrity);
        }
        let signer = Signer::load(evidence_key, attempt)?;
        let prefix = read_prefix(&dir, signer.public_key())?.ok_or(Error::Incomplete)?;
        // `read_prefix` never returns an empty history.
        let tail = &prefix.records[prefix.records.len() - 1];
        if tail.attempt != attempt || tail.scope != expected_scope || tail.event.outcome().is_some()
        {
            return Err(Error::Integrity);
        }
        // An attempt from an earlier version has no log yet; it continues in one.
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join(LOG))?;
        crate::sync_directory(&dir)?;
        Ok(Self {
            initial: prefix.initial_bytes,
            attempt: attempt.to_owned(),
            dir,
            signer,
            opened: None,
            records: prefix.records,
            signed: prefix.signed,
            staged: 0,
            length: prefix.length,
            links: None,
            poisoned: false,
        })
    }

    fn stage(&mut self, event: Event, scope: Scope) -> Result<(), Error> {
        let (record, bytes) = self.sign_next(event, scope)?;
        self.records.push(record);
        self.signed.push(bytes);
        self.staged += 1;
        Ok(())
    }

    /// Make every staged record durable: one frame, one write, one sync.
    ///
    /// A frame is its payload's length, the payload and the payload's SHA-384,
    /// so a write that a power cut stopped part way never reads as a record.
    fn commit(&mut self) -> Result<(), Error> {
        // What a failed write left behind must stay the end of the log.
        if self.poisoned {
            return Err(Error::Incomplete);
        }
        if self.staged == 0 {
            return Ok(());
        }
        let start = self.signed.len() - self.staged;
        let mut payload = Vec::new();
        if start == 0 {
            self.initial = self.checkpoint_over(&self.signed[..1])?;
            wire::field(&mut payload, &self.initial);
        }
        for signed in &self.signed[start..] {
            wire::field(&mut payload, signed);
        }
        let mut frame = Vec::with_capacity(payload.len() + FRAME_BYTES);
        wire::field(&mut frame, &payload);
        frame.extend_from_slice(wire::sha384(&payload).as_bytes());
        self.write_frame(&frame)?;
        if start == 0 {
            // A copy to hand out. The log holds the root that recovery reads,
            // so nothing waits for this one to reach the disk.
            File::create_new(self.dir.join("initial.root"))?.write_all(&self.initial)?;
        }
        Ok(())
    }

    fn write_frame(&mut self, frame: &[u8]) -> Result<(), Error> {
        if let Some(links) = self.links.take() {
            join_links(links)?;
        }
        let mut log = open_end(&self.dir.join(LOG), self.length)?;
        log.write_all(frame)?;
        log.sync_data()?;
        self.length += frame.len() as u64;
        self.staged = 0;
        Ok(())
    }

    fn sign_next(&self, event: Event, scope: Scope) -> Result<(Record, Vec<u8>), Error> {
        if self.poisoned || self.records.len() == MAX_RECORDS {
            return Err(Error::Incomplete);
        }
        // Readers still accept the historical spelling; writers must name the provider.
        if let Event::Admitted(machine) | Event::Started(machine) = event
            && machine.backend == crate::Backend::LinuxFirecracker
        {
            return Err(Error::Integrity);
        }
        let position = self.records.len();
        let record = Record {
            version: VERSION,
            attempt: self.attempt.clone(),
            position,
            predecessor: self.signed.last().map(|bytes| wire::sha384(bytes)),
            unix_seconds: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .map(|t| t.as_secs()),
            elapsed_us: self
                .opened
                .and_then(|opened| u64::try_from(opened.elapsed().as_micros()).ok()),
            origin: Origin::LocalHost,
            scope,
            event,
        };
        wire::check_transition(&self.records, &record)?;
        let bytes = self.signer.sign(RECORD_DOMAIN, &record)?;
        Ok((record, bytes))
    }

    /// Sign the current Merkle root without advancing the journal.
    ///
    /// # Errors
    /// An empty or failed journal cannot provide a checkpoint.
    pub fn checkpoint(&self) -> Result<Vec<u8>, Error> {
        if self.poisoned || self.signed.is_empty() {
            return Err(Error::Incomplete);
        }
        self.checkpoint_over(&self.signed)
    }

    fn checkpoint_over(&self, signed: &[Vec<u8>]) -> Result<Vec<u8>, Error> {
        let leaves: Vec<_> = signed.iter().map(|bytes| merkle::leaf(bytes)).collect();
        self.signer.sign(
            ROOT_DOMAIN,
            &Root {
                version: VERSION,
                attempt: self.attempt.clone(),
                count: leaves.len(),
                commitment: merkle::root(&leaves),
            },
        )
    }

    /// Seal and durably publish the terminal receipt with its full audit scope.
    ///
    /// # Errors
    /// An interrupted, unclosed, or unwritable journal cannot produce a receipt.
    pub fn finish(mut self) -> Result<ExecutionReceipt, Error> {
        self.commit()?;
        // Give back the zeros left over. Readers accept them, so nothing waits for this.
        open_end(&self.dir.join(LOG), self.length)?.set_len(self.length)?;
        let terminal = self.checkpoint()?;
        let receipt = receipt::issue(
            &self.signer,
            &self.records,
            &self.signed,
            &self.initial,
            &terminal,
        )?;
        self.publish("execution.receipt", receipt.as_bytes())?;
        crate::sync_directory(&self.dir)?;
        Ok(receipt)
    }

    /// Seal a fenced mailbox attempt and publish its already-observed events.
    ///
    /// The dispatch fence must already have committed. The caller must not
    /// report these observations as durable until this returns. They commit
    /// together, before the receipt. An interrupted commit never authorizes replay.
    ///
    /// # Errors
    /// Refuses a missing fence, invalid observations or terminal outcome, or
    /// any failure to durably publish the complete evidence.
    pub fn finish_mailbox(
        mut self,
        scope: Scope,
        observations: &[MailboxEvent],
        outcome: MailboxOutcome,
    ) -> Result<ExecutionReceipt, Error> {
        if !is_fenced(&self.records)
            || observations
                .iter()
                .any(|event| !is_passive_observation(Event::Mailbox(event.clone())))
        {
            return Err(Error::Integrity);
        }
        for event in observations
            .iter()
            .cloned()
            .chain([MailboxEvent::Terminal(outcome)])
        {
            self.stage(Event::Mailbox(event), scope)?;
        }
        self.finish()
    }

    // Order the inode ahead of its link. The caller makes both durable.
    fn publish(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let pending = self.dir.join(".pending");
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&pending)?;
        file.write_all(bytes)?;
        crate::sync_ordered(&file)?;
        fs::hard_link(&pending, self.dir.join(name))?;
        fs::remove_file(pending)
    }
}

#[derive(Default)]
struct Log {
    /// The signed objects in its frames.
    objects: Vec<Vec<u8>>,
    /// Where the last frame ends.
    end: usize,
}

/// Read the log, or `None` if its last commit never finished. A log that does not
/// exist holds nothing.
///
/// Zeros to the end of the file are space no commit has reached the disk in. A
/// commit that left only zeros was never reported, as if it had not begun.
///
/// Damage that an interrupted write cannot explain is an error: a bad frame
/// with another after it, or any bad frame beside a receipt, which is only
/// published once the whole log is durable.
fn read_log(dir: &Path) -> Result<Option<Log>, Error> {
    let path = dir.join(LOG);
    let mut log = Log::default();
    if !path_present(&path)? {
        return Ok(Some(log));
    }
    // One frame for each record at most, and the root in the first.
    let most = (MAX_RECORDS + 1) * (FRAME_BYTES + 4 + MAX_SIGNED_OBJECT);
    let bytes = read(&path, most as u64)?;
    let mut rest = bytes.as_slice();
    while !is_zero(rest) {
        let frame = wire::take_field(&mut rest)
            .ok()
            .and_then(|payload| Some((payload, rest.split_off(..48)?)));
        let whole = frame.filter(|(payload, digest)| {
            !payload.is_empty() && wire::sha384(payload).as_bytes() == digest
        });
        let Some((mut payload, _)) = whole else {
            // A write that never finished can leave its length as zeros, or
            // short, or right with too little or the wrong bytes after it.
            let followed = frame.is_some_and(|(payload, _)| !payload.is_empty() && !is_zero(rest));
            if followed || path_present(&dir.join("execution.receipt"))? {
                return Err(Error::Integrity);
            }
            return Ok(None);
        };
        while !payload.is_empty() {
            log.objects.push(wire::take_field(&mut payload)?.to_vec());
        }
        log.end = bytes.len() - rest.len();
    }
    Ok(Some(log))
}

/// The records a journal file holds: `NNNN` for one, `NNNN-MMMM` for a group.
fn segment(stem: &str) -> Option<(usize, usize)> {
    let number = |digits: &str| {
        (digits.len() == 4 && digits.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| digits.parse().ok())
            .flatten()
    };
    match stem.split_once('-') {
        None => number(stem).map(|only| (only, only)),
        Some((first, last)) => {
            let (first, last) = (number(first)?, number(last)?);
            (last > first).then_some((first, last))
        }
    }
}

fn read(path: &Path, max: u64) -> Result<Vec<u8>, Error> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(Error::Format);
    }
    let mut bytes = Vec::new();
    File::open(path)?.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(Error::Format);
    }
    Ok(bytes)
}

fn path_present(path: &Path) -> Result<bool, Error> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

struct Prefix {
    initial: VerifiedCheckpoint,
    initial_bytes: Vec<u8>,
    signed: Vec<Vec<u8>>,
    records: Vec<Record>,
    /// Where the log's last frame ends.
    length: u64,
}

/// Inspect local signed records and an optional terminal receipt without reopening the writer.
///
/// # Errors
/// Refuses bad signatures, file gaps, wrong roots and receipts that omit local records.
pub fn inspect_journal(attempt_dir: &Path, trust: &[u8]) -> Result<Recovery, Error> {
    let dir = attempt_dir.join("audit");
    let Some(prefix) = read_prefix(&dir, trust)? else {
        return Ok(Recovery::Incomplete);
    };
    let terminal = dir.join("execution.receipt");
    if !path_present(&terminal)? {
        return Ok(Recovery::Incomplete);
    }
    let receipt = receipt::verify_receipt(
        &read(&terminal, receipt::MAX_RECEIPT_BYTES as u64)?,
        trust,
        Some(&prefix.initial),
    )?;
    if prefix.signed != receipt.signed_records() {
        return Err(Error::Integrity);
    }
    Ok(Recovery::Closed(Box::new(receipt)))
}

/// Classify a signed, initialized mailbox prefix without reopening the journal.
///
/// Inspect only a quiescent, private journal (under the host's exclusive
/// recovery ownership). This cannot prove freshness or that durable records
/// have not been removed. Before any replay, the broker must also establish a
/// complete durable store and reauthorize the submission. Returns `None` for
/// pending publication, missing initialization, legacy attempts, or attempts
/// with a published receipt; use [`inspect_journal`] to verify closure.
///
/// # Errors
/// Refuses bad signatures, record gaps, invalid initialization, and I/O errors.
pub fn inspect_open_mailbox(
    attempt_dir: &Path,
    trust: &[u8],
) -> Result<Option<OpenMailbox>, Error> {
    let dir = attempt_dir.join("audit");
    if path_present(&dir.join("execution.receipt"))? {
        return Ok(None);
    }
    let Some(prefix) = read_prefix(&dir, trust)? else {
        return Ok(None);
    };
    let Some(Event::Mailbox(MailboxEvent::Requested(request))) =
        prefix.records.first().map(|record| record.event.clone())
    else {
        return Ok(None);
    };
    let tail = &prefix.records[prefix.records.len() - 1];
    let phase = if let Some(Outcome::Mailbox(outcome)) = tail.event.outcome() {
        MailboxPhase::TerminalRecorded(outcome)
    } else if is_fenced(&prefix.records) {
        MailboxPhase::DispatchFenced
    } else if matches!(
        tail.event,
        Event::Mailbox(MailboxEvent::Committed | MailboxEvent::Reauthorized { .. })
    ) {
        MailboxPhase::CommittedBeforeDispatch
    } else {
        MailboxPhase::Requested
    };
    Ok(Some(OpenMailbox {
        request,
        unix_seconds: prefix.records[0].unix_seconds,
        sender: prefix
            .records
            .iter()
            .find_map(|record| match &record.event {
                Event::Mailbox(MailboxEvent::SenderVerified(sender)) => Some(sender.clone()),
                _ => None,
            }),
        scope: tail.scope,
        phase,
    }))
}

fn read_prefix(dir: &Path, trust: &[u8]) -> Result<Option<Prefix>, Error> {
    // Any publication marker, including an invalid or dangling one, means
    // recovery cannot assume the last visible record was the last attempted.
    if path_present(&dir.join(".pending"))? {
        return Ok(None);
    }
    let mut segments = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_name() == LOG || entry.file_name() == TERMINAL_BATCH {
            continue;
        }
        let path = entry.path();
        if path
            .extension()
            .is_some_and(|extension| extension == "audit")
        {
            if segments.len() >= MAX_RECORDS {
                return Err(Error::Format);
            }
            let span = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .and_then(segment)
                .ok_or(Error::Integrity)?;
            segments.push((span, path));
        }
    }
    segments.sort_unstable();
    let mut signed: Vec<Vec<u8>> = Vec::with_capacity(segments.len());
    for ((first, last), path) in &segments {
        if *first != signed.len() {
            return Err(Error::Integrity);
        }
        if first == last {
            signed.push(read(path, 16 * 1024)?);
            continue;
        }
        let bytes = read(path, (MAX_RECORDS * (4 + MAX_SIGNED_OBJECT)) as u64)?;
        let mut fields = bytes.as_slice();
        while !fields.is_empty() {
            let field = wire::take_field(&mut fields)?;
            if signed.len() > *last || field.len() > MAX_SIGNED_OBJECT {
                return Err(Error::Integrity);
            }
            signed.push(field.to_vec());
        }
        if signed.len() != last + 1 {
            return Err(Error::Integrity);
        }
    }
    let Some(Log {
        objects: mut logged,
        end,
    }) = read_log(dir)?
    else {
        return Ok(None);
    };
    // The log holds the first root, unless an earlier version began the attempt.
    let mut initial_bytes = None;
    if signed.is_empty() && !logged.is_empty() {
        initial_bytes = Some(logged.remove(0));
    }
    signed.append(&mut logged);
    if signed.is_empty() {
        return Ok(None);
    }
    if signed.len() > MAX_RECORDS {
        return Err(Error::Format);
    }
    let batch = dir.join(TERMINAL_BATCH);
    let batch_start = signed.len();
    if path_present(&batch)? {
        let bytes = read(&batch, (MAX_RECORDS * (4 + MAX_SIGNED_OBJECT)) as u64)?;
        let mut fields = bytes.as_slice();
        while !fields.is_empty() {
            let field = wire::take_field(&mut fields)?;
            if signed.len() == MAX_RECORDS || field.len() > MAX_SIGNED_OBJECT {
                return Err(Error::Format);
            }
            signed.push(field.to_vec());
        }
        if signed.len() == batch_start {
            return Err(Error::Incomplete);
        }
    }
    let records = wire::verify_records(&signed, trust)?;
    if let Some((last, observations)) = records[batch_start..].split_last()
        && (!is_fenced(&records[..batch_start])
            || !observations
                .iter()
                .all(|record| is_passive_observation(record.event.clone()))
            || !matches!(last.event, Event::Mailbox(MailboxEvent::Terminal(_))))
    {
        return Err(Error::Integrity);
    }
    let initial_bytes = match initial_bytes {
        Some(bytes) => bytes,
        None => {
            let initial = dir.join("initial.root");
            if !path_present(&initial)? {
                return Ok(None);
            }
            read(&initial, 16 * 1024)?
        }
    };
    let initial = verify_checkpoint(&initial_bytes, trust)?;
    if initial.record_count() != 1
        || initial.attempt_id() != records[0].attempt
        || initial.commitment() != merkle::leaf(&signed[0])
    {
        return Err(Error::Integrity);
    }
    Ok(Some(Prefix {
        initial,
        initial_bytes,
        signed,
        records,
        length: end as u64,
    }))
}
