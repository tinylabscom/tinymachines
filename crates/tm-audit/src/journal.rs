//! Append-only local evidence writer. An interrupted prefix is not a terminal result.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::thread::{self, JoinHandle};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tm_package::PackageDigest;

use crate::merkle::{self, Hash};
use crate::receipt::{self, verify_checkpoint};
use crate::wire::{
    self, Chain, History, MAX_RECORDS, MAX_SIGNED_OBJECT, Origin, RECORD_DOMAIN, ROOT_DOMAIN,
    Record, Root, Signer, VERSION, is_fenced,
};
use crate::{
    Chunk, Error, Event, ExecutionReceipt, MailboxEvent, MailboxOutcome, MailboxReason,
    MailboxRequest, Outcome, Scope, Sender, VerifiedCheckpoint, VerifiedReceipt, chunk,
};

// Old acceptances are never eligible for restart replay beyond this window.
const MAILBOX_REPLAY_SECONDS: u64 = 24 * 60 * 60;
/// Every committed record and stream chunk, oldest first, as one frame for each commit.
///
/// Earlier versions wrote a numbered file for each commit, and [`TERMINAL_BATCH`].
/// They refuse any other `.audit` name, so they never mistake this for no history.
const LOG: &str = "journal.audit";
/// The newest signature over everything in the log when it was made.
const CHAIN_ROOT: &str = "chain.root";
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
    /// Every record and chunk entry, of which only the records are kept.
    chain: Chain,
    /// How many records are in the files of an earlier version instead of the log.
    outside: usize,
    /// How many entries the newest [`CHAIN_ROOT`] covers, if there is one.
    anchored: Option<usize>,
    /// How many of an interrupted attempt's entries no signature covered on reopening.
    unsigned: usize,
    /// Empty until the first record is committed.
    initial: Vec<u8>,
    /// How many of the newest records and chunk entries are not yet on disk.
    staged: usize,
    /// Those entries, each with its length.
    pending: Vec<u8>,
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
            chain: Chain::default(),
            outside: 0,
            anchored: None,
            unsigned: 0,
            initial: Vec::new(),
            staged: 0,
            pending: Vec::new(),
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

    /// Add a stream chunk to the chain, to become durable with the next
    /// [`sync`](Self::sync) or record that commits. It is not evidence until then.
    ///
    /// # Errors
    /// Refuses a chunk outside a fenced, unterminated mailbox attempt, and output
    /// that names a sender.
    pub fn chunk(&mut self, chunk: Chunk) -> Result<(), Error> {
        if self.poisoned {
            return Err(Error::Incomplete);
        }
        wire::check_chunk(&self.records)?;
        let predecessor = self.chain.last().ok_or(Error::Integrity)?;
        if !chunk.sound() {
            return Err(Error::Integrity);
        }
        let entry = chunk::encode(&chunk, predecessor);
        wire::field(&mut self.pending, &entry);
        self.chain.push(&entry);
        self.staged += 1;
        Ok(())
    }

    /// Make everything staged durable, in one write and one sync.
    ///
    /// # Errors
    /// After a failed write the writer cannot sign successful closure.
    pub fn sync(&mut self) -> Result<(), Error> {
        let result = self.commit();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    /// Make everything staged durable, then sign all of it in place of the last
    /// such signature. Chunks after the newest signature are linked, not signed.
    /// It does nothing if that signature already covers everything.
    ///
    /// # Errors
    /// Refuses an empty journal. After a failure the writer cannot sign
    /// successful closure.
    pub fn sign_chain(&mut self) -> Result<(), Error> {
        let result = self.commit().and_then(|()| {
            let count = self.chain.count();
            if self.anchored == Some(count) {
                return Ok(());
            }
            let root = self.checkpoint()?;
            let pending = self.dir.join(".pending-root");
            // A crash may have left one. Nothing is written through whatever is there.
            match fs::remove_file(&pending) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error.into()),
                _ => {}
            }
            let mut file = File::create_new(&pending)?;
            file.write_all(&root)?;
            // A crash leaves the last signature or this one, never part of one.
            crate::sync_ordered(&file)?;
            fs::rename(pending, self.dir.join(CHAIN_ROOT))?;
            self.anchored = Some(count);
            Ok(())
        });
        if result.is_err() {
            self.poisoned = true;
        }
        result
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
        if age >= MAILBOX_REPLAY_SECONDS {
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
        let tail = &prefix.history.records[prefix.history.records.len() - 1];
        if tail.attempt != attempt || tail.scope != expected_scope || tail.event.outcome().is_some()
        {
            return Err(Error::Integrity);
        }
        // A record's own signature covers everything before it, as a chain's does.
        let anchored = prefix.history.anchor.as_ref().map(|root| root.count);
        let signed = (tail.position + 1).max(anchored.unwrap_or(0));
        let unsigned = prefix.history.chain.count() - signed;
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
            records: prefix.history.records,
            signed: prefix.history.signed,
            chain: prefix.history.chain,
            outside: prefix.outside,
            anchored,
            unsigned,
            staged: 0,
            pending: Vec::new(),
            length: prefix.length,
            links: None,
            poisoned: false,
        })
    }

    fn stage(&mut self, event: Event, scope: Scope) -> Result<(), Error> {
        let (record, bytes) = self.sign_next(event, scope)?;
        wire::field(&mut self.pending, &bytes);
        self.chain.push(&bytes);
        self.records.push(record);
        self.signed.push(bytes);
        self.staged += 1;
        Ok(())
    }

    /// Make every staged entry durable: one frame, one write, one sync.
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
        let first = self.chain.count() == self.staged;
        let mut payload = Vec::new();
        if first {
            self.initial = self.sign_root(1, merkle::leaf(&self.signed[0]))?;
            wire::field(&mut payload, &self.initial);
        }
        payload.extend_from_slice(&self.pending);
        // The frame could not state this length, and would read as damage.
        if payload.len() > u32::MAX as usize {
            return Err(Error::Format);
        }
        let mut frame = Vec::with_capacity(payload.len() + FRAME_BYTES);
        wire::field(&mut frame, &payload);
        frame.extend_from_slice(wire::sha384(&payload).as_bytes());
        self.write_frame(&frame)?;
        self.pending = Vec::new();
        if first {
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
        if self.poisoned {
            return Err(Error::Incomplete);
        }
        // Readers still accept the historical spelling; writers must name the provider.
        if let Event::Admitted(machine) | Event::Started(machine) = event
            && machine.backend == crate::Backend::LinuxFirecracker
        {
            return Err(Error::Integrity);
        }
        let record = Record {
            version: VERSION,
            attempt: self.attempt.clone(),
            position: self.chain.count(),
            predecessor: self.chain.last(),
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
        self.sign_root(self.chain.count(), self.chain.root())
    }

    fn sign_root(&self, count: usize, commitment: Hash) -> Result<Vec<u8>, Error> {
        self.signer.sign(
            ROOT_DOMAIN,
            &Root {
                version: VERSION,
                attempt: self.attempt.clone(),
                count,
                commitment,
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
        let receipt = self.publish(&terminal)?;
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

    /// Write the receipt and link it. Its inode is ordered ahead of its link; the
    /// caller makes both durable.
    ///
    /// The log is compressed straight into the file, because it need not fit in memory.
    /// The summary in front of it signs its digest, so that is written last. Its length
    /// does not depend on the digest.
    fn publish(&self, terminal: &[u8]) -> Result<ExecutionReceipt, Error> {
        let head = |digest| {
            receipt::head(
                &self.signer,
                &self.records,
                self.chain.count(),
                self.unsigned,
                terminal,
                digest,
            )
        };
        let space = head(Hash::default())?;
        let pending = self.dir.join(".pending");
        let mut file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&pending)?;
        file.write_all(&space)?;
        let digest = receipt::attach(&self.chain, &|each| self.entries(each), &file);
        if digest.is_err() {
            // Nothing was published, so a reader should see what is wrong with the log.
            let _ = fs::remove_file(&pending);
        }
        let head = head(digest?)?;
        if head.len() != space.len() {
            return Err(Error::Format);
        }
        file.rewind()?;
        file.write_all(&head)?;
        crate::sync_ordered(&file)?;
        fs::hard_link(&pending, self.dir.join("execution.receipt"))?;
        fs::remove_file(pending)?;
        Ok(ExecutionReceipt::published(file))
    }

    /// Give `each` every committed entry, oldest first, as the disk holds it.
    fn entries(&self, each: &mut dyn FnMut(&[u8]) -> Result<(), Error>) -> Result<(), Error> {
        for record in &self.signed[..self.outside] {
            each(record)?;
        }
        let log = open(&self.dir.join(LOG))?;
        // The log begins with the first root, unless an earlier version began the attempt.
        let mut root = self.outside == 0;
        let mut end = 0;
        while end < self.length {
            let Next::Frame(payload) = next_frame(&log, end)? else {
                return Err(Error::Integrity);
            };
            let mut objects = payload.as_slice();
            while !objects.is_empty() {
                let object = wire::take_field(&mut objects)?;
                if root {
                    root = false;
                } else {
                    each(object)?;
                }
            }
            end += (FRAME_BYTES + payload.len()) as u64;
        }
        Ok(())
    }
}

/// Read up to `size` bytes; fewer means the file ended.
fn read_up_to(log: &mut impl Read, size: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    // A damaged length may ask for more memory than there is.
    bytes.try_reserve_exact(usize::try_from(size).map_err(io::Error::other)?)?;
    log.take(size).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Whether nothing but zeros is left.
fn rest_is_zero(log: &mut impl BufRead) -> io::Result<bool> {
    loop {
        let bytes = log.fill_buf()?;
        if bytes.is_empty() || !is_zero(bytes) {
            return Ok(bytes.is_empty());
        }
        let read = bytes.len();
        log.consume(read);
    }
}

/// What follows a frame of the log.
#[derive(Eq, PartialEq)]
enum Next {
    /// The payload of a whole frame.
    Frame(Vec<u8>),
    /// Zeros to the end of the file, or nothing.
    End,
    /// Bytes that are no whole frame: their length, their digest and whether anything
    /// but zeros follows them.
    Torn(usize, Hash, bool),
}

/// Read what is at `at`. A writer may be committing meanwhile, so a frame is only torn
/// once a second read finds the same.
fn next_frame(log: &File, at: u64) -> Result<Next, Error> {
    let mut next = read_frame(log, at)?;
    while matches!(next, Next::Torn(..)) {
        let again = read_frame(log, at)?;
        if again == next {
            break;
        }
        next = again;
    }
    Ok(next)
}

/// Nothing read ahead for one frame is used for the next: a writer may have replaced
/// those zeros since.
fn read_frame(mut log: &File, at: u64) -> Result<Next, Error> {
    log.seek(SeekFrom::Start(at))?;
    let size = read_up_to(&mut log, 4)?;
    if is_zero(&size) && rest_is_zero(&mut BufReader::new(log))? {
        return Ok(Next::End);
    }
    // A write that never finished can leave its length as zeros, or
    // short, or right with too little or the wrong bytes after it.
    let size = size.try_into().map_or(0, u32::from_be_bytes);
    if size == 0 {
        return Ok(Next::Torn(0, Hash::default(), false));
    }
    let left = log.metadata()?.len().saturating_sub(at + 4);
    let mut bytes = read_up_to(&mut log, left.min(u64::from(size) + 48))?;
    if let Some((payload, digest)) = bytes.split_at_checked(size as usize)
        && wire::sha384(payload).as_bytes()[..] == *digest
    {
        bytes.truncate(size as usize);
        return Ok(Next::Frame(bytes));
    }
    let followed = !rest_is_zero(&mut BufReader::new(log))?;
    Ok(Next::Torn(bytes.len(), wire::sha384(&bytes), followed))
}

/// Verify the log one frame at a time, after what `history` already holds, and
/// return where its last frame ends, or `None` if its last commit never finished.
/// A log that does not exist holds nothing. If the log began the attempt, its
/// first object is the first root, left in `initial`.
///
/// Zeros to the end of the file are space no commit has reached the disk in. A
/// commit that left only zeros was never reported, as if it had not begun.
///
/// Damage that an interrupted write cannot explain is an error: a bad frame
/// with another after it, or any bad frame beside a receipt, which is only
/// published once the whole log is durable.
fn read_log(
    dir: &Path,
    trust: &[u8],
    history: &mut History,
    initial: &mut Option<Vec<u8>>,
) -> Result<Option<u64>, Error> {
    let path = dir.join(LOG);
    let mut end = 0;
    if !path_present(&path)? {
        return Ok(Some(end));
    }
    let log = open(&path)?;
    loop {
        let payload = match next_frame(&log, end)? {
            Next::Frame(payload) => payload,
            Next::End => return Ok(Some(end)),
            Next::Torn(_, _, followed) => {
                if followed || path_present(&dir.join("execution.receipt"))? {
                    return Err(Error::Integrity);
                }
                return Ok(None);
            }
        };
        let mut objects = payload.as_slice();
        while !objects.is_empty() {
            let object = wire::take_field(&mut objects)?;
            if history.records.is_empty() && initial.is_none() {
                *initial = Some(object.to_vec());
            } else {
                history.entry(object, trust)?;
            }
        }
        end += (FRAME_BYTES + payload.len()) as u64;
    }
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

fn open(path: &Path) -> Result<File, Error> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(Error::Format);
    }
    Ok(File::open(path)?)
}

fn read(path: &Path, max: u64) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    open(path)?.take(max + 1).read_to_end(&mut bytes)?;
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
    history: History,
    /// How many records are in files of their own, before the log.
    outside: usize,
    /// Where the log's last frame ends.
    length: u64,
}

/// Inspect local signed records and an optional terminal receipt without reopening the writer.
///
/// # Errors
/// Refuses bad signatures, file gaps, wrong roots and receipts that omit local records.
pub fn inspect_journal(attempt_dir: &Path, trust: &[u8]) -> Result<Recovery, Error> {
    let dir = attempt_dir.join("audit");
    let terminal = dir.join("execution.receipt");
    // Asked before the log is read: one published after that may cover more of it.
    let closed = path_present(&terminal)?;
    let Some(prefix) = read_prefix(&dir, trust)? else {
        return Ok(Recovery::Incomplete);
    };
    if !closed {
        return Ok(Recovery::Incomplete);
    }
    let receipt = receipt::verify_receipt_from(open(&terminal)?, trust, Some(&prefix.initial))?;
    let log = &prefix.history.chain;
    if log.count() != receipt.root.count || log.root() != receipt.root.commitment {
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
    let Some(Event::Mailbox(MailboxEvent::Requested(request))) = prefix
        .history
        .records
        .first()
        .map(|record| record.event.clone())
    else {
        return Ok(None);
    };
    let records = &prefix.history.records;
    let tail = &records[records.len() - 1];
    let phase = if let Some(Outcome::Mailbox(outcome)) = tail.event.outcome() {
        MailboxPhase::TerminalRecorded(outcome)
    } else if is_fenced(records) {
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
        unix_seconds: records[0].unix_seconds,
        sender: records.iter().find_map(|record| match &record.event {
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
    // Read before the log, so that the log is never behind it.
    let chain_root = dir.join(CHAIN_ROOT);
    let anchor = if path_present(&chain_root)? {
        let root = read(&chain_root, MAX_SIGNED_OBJECT as u64)?;
        Some(verify_checkpoint(&root, trust)?.root)
    } else {
        None
    };
    let mut history = History {
        anchor,
        ..History::default()
    };
    for ((first, last), path) in &segments {
        if *first != history.records.len() {
            return Err(Error::Integrity);
        }
        if first == last {
            history.record(&read(path, 16 * 1024)?, trust)?;
            continue;
        }
        let bytes = read(path, (MAX_RECORDS * (4 + MAX_SIGNED_OBJECT)) as u64)?;
        let mut fields = bytes.as_slice();
        while !fields.is_empty() {
            let field = wire::take_field(&mut fields)?;
            if history.records.len() > *last {
                return Err(Error::Integrity);
            }
            history.record(field, trust)?;
        }
        if history.records.len() != last + 1 {
            return Err(Error::Integrity);
        }
    }
    let outside = history.records.len();
    // The log holds the first root, unless an earlier version began the attempt.
    let mut initial_bytes = None;
    let end = read_log(dir, trust, &mut history, &mut initial_bytes)?;
    // What a signature counts was durable before it was made, so losing any of
    // it is damage, not a commit cut short.
    history.check_anchor()?;
    let Some(length) = end else {
        return Ok(None);
    };
    if history.records.is_empty() {
        return Ok(None);
    }
    let batch = dir.join(TERMINAL_BATCH);
    let batch_start = history.records.len();
    if path_present(&batch)? {
        let bytes = read(&batch, (MAX_RECORDS * (4 + MAX_SIGNED_OBJECT)) as u64)?;
        let mut fields = bytes.as_slice();
        while !fields.is_empty() {
            let field = wire::take_field(&mut fields)?;
            if history.records.len() >= MAX_RECORDS {
                return Err(Error::Format);
            }
            history.record(field, trust)?;
        }
        if history.records.len() == batch_start {
            return Err(Error::Incomplete);
        }
    }
    let records = &history.records;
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
        || initial.commitment() != merkle::leaf(&history.signed[0])
    {
        return Err(Error::Integrity);
    }
    Ok(Some(Prefix {
        initial,
        initial_bytes,
        history,
        outside,
        length,
    }))
}

#[cfg(test)]
#[test]
fn a_length_that_memory_cannot_hold_is_an_error() {
    assert!(read_up_to(&mut io::empty(), u64::MAX).is_err());
    assert_eq!(read_up_to(&mut &b"four"[..], 4).unwrap(), b"four");
}
