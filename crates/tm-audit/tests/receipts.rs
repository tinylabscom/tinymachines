//! Offline verification and local durability scenarios, without a runtime or VMM.

use std::fs::{self, DirBuilder};
use std::path::{Path, PathBuf};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use tm_audit::{
    Actor, AuditJournal, Backend, Chunk, Direction, Error, Event, InvocationKind, Machine,
    MailboxControlDecision, MailboxEvent, MailboxOutcome, MailboxOutput, MailboxPhase,
    MailboxReason, MailboxRequest, Outcome, Reason, Recovery, Scope, Sender, SignedBy, Stage,
    StreamTotal, audit, inspect_journal, inspect_open_mailbox, verify_checkpoint, verify_receipt,
    verify_receipt_from,
};
use tm_contract::mailbox::{SignedHeader, SignedOperation};
use tm_keys::SIGNATURE_LEN;

/// A tag byte and a direct signature: what a file key writes before the body.
const SIGNED: usize = 1 + SIGNATURE_LEN;
use tm_package::PackageDigest;

const ID: &str = "ece204ef9021374f8baecb57a4606bb1";
const APP: PackageDigest = PackageDigest::from_bytes([1; 48]);
const BOOT: PackageDigest = PackageDigest::from_bytes([2; 48]);
const MACHINE: Machine = Machine {
    vcpus: 1,
    memory_mib: 128,
    backend: Backend::MacosArm64Hvf,
    snapshot: None,
    guest_checks_disks: false,
};

struct Fixture {
    directory: PathBuf,
    key: Vec<u8>,
    public: Vec<u8>,
}

impl Fixture {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let rng = SystemRandom::new();
        let mut name = [0; 16];
        rng.fill(&mut name)
            .map_err(|_| "fixture entropy unavailable")?;
        let directory =
            std::env::temp_dir().join(format!("tm-evidence-{:032x}", u128::from_ne_bytes(name)));
        let mut builder = DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&directory)?;
        let pair =
            PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("generate disposable audit key");
        let key = pair.to_pkcs8v1().expect("serialize audit key");
        Ok(Self {
            directory,
            key: key.as_ref().into(),
            public: pair.public_key().as_ref().into(),
        })
    }

    fn journal(&self) -> Result<AuditJournal, Error> {
        AuditJournal::create(&self.directory, ID, &self.key)
    }
}

/// The frames in `log`, without the zeros reserved after them.
fn written(log: &Path) -> Vec<u8> {
    let mut log = fs::read(log).unwrap();
    let mut rest = log.as_slice();
    while rest.iter().any(|byte| *byte != 0) {
        take(&mut rest);
        rest = &rest[48..];
    }
    log.truncate(log.len() - rest.len());
    log
}

/// The payload of each commit in the log of `attempt`.
fn commits(attempt: &Path) -> Vec<Vec<u8>> {
    let log = written(&attempt.join("audit/journal.audit"));
    let mut rest = log.as_slice();
    let mut payloads = Vec::new();
    while !rest.is_empty() {
        let payload = take(&mut rest).to_vec();
        assert_eq!(
            rest.split_off(..48).unwrap(),
            PackageDigest::of(&payload).as_bytes()
        );
        payloads.push(payload);
    }
    payloads
}

/// One commit as the log holds it.
fn commit(payload: &[u8]) -> Vec<u8> {
    [&framed(payload), &PackageDigest::of(payload).as_bytes()[..]].concat()
}

/// Rewrite the log of `attempt` as an earlier version stored it: files holding
/// `groups` records each, and any that remain as the terminal batch.
fn as_earlier_version(attempt: &Path, groups: &[usize]) {
    let audit = attempt.join("audit");
    let payload = commits(attempt).concat();
    let mut rest = payload.as_slice();
    // The first root had its own file already, holding the same bytes.
    assert_eq!(
        take(&mut rest),
        fs::read(audit.join("initial.root")).unwrap()
    );
    let mut first = 0;
    for &count in groups {
        let last = first + count - 1;
        if count == 1 {
            fs::write(audit.join(format!("{first:04}.audit")), take(&mut rest)).unwrap();
        } else {
            let group: Vec<u8> = (0..count).flat_map(|_| framed(&take(&mut rest))).collect();
            fs::write(audit.join(format!("{first:04}-{last:04}.audit")), group).unwrap();
        }
        first += count;
    }
    if !rest.is_empty() {
        fs::write(audit.join("terminal.audit"), rest).unwrap();
    }
    fs::remove_file(audit.join("journal.audit")).unwrap();
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn requested() -> Scope {
    Scope {
        expected_application: APP,
        ..Scope::default()
    }
}

#[test]
fn complete_success_is_bound_to_independently_observed_prefix()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let mut writer = fixture.journal()?;
    assert!(matches!(writer.checkpoint(), Err(Error::Incomplete)));
    audit!(writer, Event::Requested, requested())?;
    let mut scope = Scope {
        application: Some(APP),
        expected_boot_bundle: Some(BOOT),
        ..requested()
    };
    audit!(writer, Event::ApplicationVerified, scope)?;
    audit!(writer, Event::ApplicationPinned, scope)?;
    let prior = verify_checkpoint(&writer.checkpoint()?, &fixture.public)?;
    assert_eq!(prior.attempt_id(), ID);
    assert_eq!(prior.record_count(), 3);

    scope.boot_bundle = Some(BOOT);
    audit!(writer, Event::BootBundleVerified, scope)?;
    audit!(writer, Event::BootBundlePinned, scope)?;
    scope.policy = Some(PackageDigest::from_bytes([3; 48]));
    audit!(writer, Event::Admitted(MACHINE), scope)?;
    audit!(writer, Event::Started(MACHINE), scope)?;
    audit!(writer, Event::Ready, scope)?;
    audit!(writer, Event::GuestPoweredOff, scope)?;
    let receipt = writer.finish()?;
    let verified = verify_receipt(&receipt.bytes()?, &fixture.public, Some(&prior))?;
    assert_eq!(verified.attempt_id(), ID);
    assert_eq!(verified.outcome(), Outcome::ConfirmedStop);
    assert_eq!(verified.scope(), scope);
    assert_eq!(verified.machine(), Some(MACHINE));
    assert_eq!(verified.mailbox_request(), None);
    assert_eq!(
        verified.events(),
        [
            Event::Requested,
            Event::ApplicationVerified,
            Event::ApplicationPinned,
            Event::BootBundleVerified,
            Event::BootBundlePinned,
            Event::Admitted(MACHINE),
            Event::Started(MACHINE),
            Event::Ready,
            Event::GuestPoweredOff,
        ]
    );
    assert!(matches!(
        inspect_journal(&fixture.directory, &fixture.public)?,
        Recovery::Closed(_)
    ));

    let mut altered = receipt.bytes()?;
    *altered.last_mut().expect("receipt attachment exists") ^= 1;
    assert!(matches!(
        verify_receipt(&altered, &fixture.public, Some(&prior)),
        Err(Error::Format)
    ));
    assert!(
        verify_receipt(
            &receipt.bytes()?[..receipt.bytes()?.len() - 3],
            &fixture.public,
            Some(&prior)
        )
        .is_err()
    );
    let other = Fixture::new()?;
    assert!(matches!(
        verify_receipt(&receipt.bytes()?, &other.public, None),
        Err(Error::Signature)
    ));

    // An earlier version stored the same evidence in files of its own.
    as_earlier_version(&fixture.directory, &[3, 1, 1, 1, 2, 1]);
    assert!(matches!(
        inspect_journal(&fixture.directory, &fixture.public)?,
        Recovery::Closed(_)
    ));
    fs::remove_file(fixture.directory.join("audit/0004.audit"))?;
    assert!(matches!(
        inspect_journal(&fixture.directory, &fixture.public),
        Err(Error::Integrity)
    ));
    Ok(())
}

#[test]
fn signed_refusal_is_terminal_but_never_success() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let mut writer = fixture.journal()?;
    let refusal = Reason::ApplicationDigestMismatch;
    writer.append(Event::Requested, requested())?;
    let scope = Scope {
        application: Some(PackageDigest::from_bytes([4; 48])),
        ..requested()
    };
    writer.append(Event::ApplicationVerified, scope)?;
    writer.append(Event::Refused(refusal), scope)?;
    let receipt = writer.finish()?;
    let verified = verify_receipt(&receipt.bytes()?, &fixture.public, None)?;
    assert_eq!(verified.outcome(), Outcome::Refused(refusal));
    assert_eq!(verified.machine(), None);
    assert_eq!(verified.events().len(), 3);
    Ok(())
}

#[test]
fn interrupted_append_cannot_be_closed_or_verified_as_success()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let mut writer = fixture.journal()?;
    writer.append(Event::Requested, requested())?;
    assert!(matches!(
        inspect_journal(&fixture.directory, &fixture.public)?,
        Recovery::Incomplete
    ));
    let (log, kept) = (fixture.audit("journal.audit"), fixture.audit("kept"));
    fs::rename(&log, &kept)?;
    assert!(
        writer
            .append(Event::Refused(Reason::ApplicationUnavailable), requested())
            .is_err()
    );
    // The log works again, but nothing may follow what a failed write left there.
    fs::rename(&kept, &log)?;
    let before = fs::read(&log)?;
    assert!(matches!(writer.finish(), Err(Error::Incomplete)));
    assert_eq!(fs::read(&log)?, before);
    assert!(matches!(
        inspect_journal(&fixture.directory, &fixture.public)?,
        Recovery::Incomplete
    ));
    assert!(!fixture.directory.join("audit/execution.receipt").exists());
    Ok(())
}

#[test]
fn separately_trusted_prefix_cannot_be_replaced_by_a_signed_fork()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let fork = Fixture::new()?;
    let mut writer = fixture.journal()?;
    let mut divergent = AuditJournal::create(&fork.directory, ID, &fixture.key)?;
    writer.append(Event::Requested, requested())?;
    divergent.append(
        Event::Requested,
        Scope {
            expected_application: PackageDigest::from_bytes([9; 48]),
            ..Scope::default()
        },
    )?;
    let anchor = verify_checkpoint(&divergent.checkpoint()?, &fixture.public)?;
    writer.append(Event::Refused(Reason::ApplicationUnavailable), requested())?;
    let receipt = writer.finish()?;
    assert_ne!(anchor.commitment(), PackageDigest::from_bytes([0; 48]));
    assert!(matches!(
        verify_receipt(&receipt.bytes()?, &fixture.public, Some(&anchor)),
        Err(Error::Integrity)
    ));
    assert!(matches!(divergent.finish(), Err(Error::Incomplete)));
    Ok(())
}

const MAILBOX_SCOPE: Scope = Scope {
    expected_application: APP,
    application: Some(APP),
    expected_boot_bundle: Some(BOOT),
    boot_bundle: Some(BOOT),
    policy: Some(PackageDigest::from_bytes([3; 48])),
};

fn mailbox_request(kind: InvocationKind) -> MailboxRequest {
    MailboxRequest {
        workload_id: [4; 16],
        original_epoch: u64::MAX - 1,
        current_epoch: u64::MAX,
        message_id: [5; 16],
        sender: None,
        kind,
        verified_run: Some(PackageDigest::from_bytes([7; 48])),
        origin_attempt: None,
    }
}

fn append_mailbox(journal: &mut AuditJournal, events: &[MailboxEvent]) -> Result<(), Error> {
    for event in events {
        journal.append(Event::Mailbox(event.clone()), MAILBOX_SCOPE)?;
    }
    Ok(())
}

#[test]
fn model_turn_is_fenced_then_completed_and_recorded_without_content()
-> Result<(), Box<dyn std::error::Error>> {
    use MailboxEvent::*;
    let fixture = Fixture::new()?;
    let mut writer = fixture.journal()?;
    append_mailbox(
        &mut writer,
        &[
            Requested(mailbox_request(InvocationKind::Call)),
            Committed,
            DispatchFenced,
            Delivered,
            Acknowledged,
            ModelFenced,
            ModelCompleted,
        ],
    )?;
    let anchor = verify_checkpoint(&writer.checkpoint()?, &fixture.public)?;
    let observations = [
        ReplyObserved,
        ChildExited(0),
        Output(MailboxOutput::Incomplete),
    ];
    let receipt = writer.finish_mailbox(MAILBOX_SCOPE, &observations, MailboxOutcome::Replied)?;
    let verified = verify_receipt(&receipt.bytes()?, &fixture.public, Some(&anchor))?;
    assert!(verified.events().contains(&Event::Mailbox(ModelFenced)));
    Ok(())
}

#[test]
fn model_turn_that_is_denied_or_fails_is_recorded_and_cannot_repeat()
-> Result<(), Box<dyn std::error::Error>> {
    use MailboxEvent::*;
    let prefix = [
        Requested(mailbox_request(InvocationKind::Call)),
        Committed,
        DispatchFenced,
        Delivered,
        Acknowledged,
    ];
    for events in [vec![ModelDenied], vec![ModelFenced, ModelFailed]] {
        let fixture = Fixture::new()?;
        let mut writer = fixture.journal()?;
        append_mailbox(&mut writer, &prefix)?;
        append_mailbox(&mut writer, &events)?;
        // One model request per attempt, whatever its outcome.
        assert!(append_mailbox(&mut writer, &[ModelFenced]).is_err());
    }
    // A refused record poisons its journal, so each case gets its own.
    // A completion needs its fence, and an open fence allows only its result.
    for (setup, refused) in [(vec![], ModelCompleted), (vec![ModelFenced], ReplyObserved)] {
        let fixture = Fixture::new()?;
        let mut writer = fixture.journal()?;
        append_mailbox(&mut writer, &prefix)?;
        append_mailbox(&mut writer, &setup)?;
        assert!(append_mailbox(&mut writer, &[refused]).is_err());
    }
    Ok(())
}

#[test]
fn call_receipt_binds_full_correlation_and_body_free_observations()
-> Result<(), Box<dyn std::error::Error>> {
    use MailboxEvent::*;
    let fixture = Fixture::new()?;
    let mut writer = fixture.journal()?;
    let request = mailbox_request(InvocationKind::Call);
    append_mailbox(
        &mut writer,
        &[Requested(request.clone()), Committed, DispatchFenced],
    )?;
    let anchor = verify_checkpoint(&writer.checkpoint()?, &fixture.public)?;
    let observations = [
        Delivered,
        Acknowledged,
        ReplyObserved,
        ChildExited(0),
        Output(MailboxOutput::Incomplete),
    ];
    let receipt = writer.finish_mailbox(MAILBOX_SCOPE, &observations, MailboxOutcome::Replied)?;
    let verified = verify_receipt(&receipt.bytes()?, &fixture.public, Some(&anchor))?;
    assert_eq!(
        verified.outcome(),
        Outcome::Mailbox(MailboxOutcome::Replied)
    );
    assert_eq!(verified.mailbox_request(), Some(&request));
    assert_eq!(verified.machine(), None);
    assert_eq!(verified.scope(), MAILBOX_SCOPE);
    assert!(
        verified.events()[3..].iter().cloned().eq(observations
            .into_iter()
            .chain([Terminal(MailboxOutcome::Replied)])
            .map(Event::Mailbox))
    );
    let request_record = verified
        .readable_records()
        .next()
        .transpose()?
        .ok_or(Error::Incomplete)?;
    assert!(request_record.contains(&format!("sha384:{}", "07".repeat(48))));
    // Records without a mailbox request render their pins the same way.
    let pin = format!("sha384:{}", "01".repeat(48));
    for record in verified.readable_records() {
        assert!(record?.contains(&pin));
    }
    assert!(matches!(
        inspect_journal(&fixture.directory, &fixture.public)?,
        Recovery::Closed(_)
    ));
    as_earlier_version(&fixture.directory, &[1, 1, 1]);
    assert!(matches!(
        inspect_journal(&fixture.directory, &fixture.public)?,
        Recovery::Closed(_)
    ));
    let audit = fixture.directory.join("audit");
    let batch = audit.join("terminal.audit");
    let bytes = fs::read(&batch)?;
    fs::write(&batch, &bytes[..bytes.len() - 1])?;
    assert!(inspect_journal(&fixture.directory, &fixture.public).is_err());
    fs::remove_file(&batch)?;
    assert!(matches!(
        inspect_journal(&fixture.directory, &fixture.public),
        Err(Error::Integrity)
    ));
    fs::write(&batch, &bytes)?;
    fs::remove_file(audit.join("execution.receipt"))?;
    assert!(matches!(
        inspect_journal(&fixture.directory, &fixture.public)?,
        Recovery::Incomplete
    ));
    let open =
        inspect_open_mailbox(&fixture.directory, &fixture.public)?.ok_or(Error::Incomplete)?;
    assert_eq!(
        open.phase,
        MailboxPhase::TerminalRecorded(MailboxOutcome::Replied)
    );
    Ok(())
}

#[test]
fn mailbox_terminal_receipt_cases() -> Result<(), Box<dyn std::error::Error>> {
    use MailboxEvent::*;
    use MailboxReason::*;
    for (kind, observations, outcome) in [
        // A plain program's routes open at delivery, and it exits without a reply.
        (
            InvocationKind::Run,
            vec![
                Committed,
                DispatchFenced,
                Delivered,
                PeerDenied,
                ChildExited(0),
                Terminal(MailboxOutcome::Exited),
            ],
            MailboxOutcome::Exited,
        ),
        (
            InvocationKind::Call,
            vec![Refused(WrongCaller)],
            MailboxOutcome::Refused(WrongCaller),
        ),
        (
            InvocationKind::Cast,
            vec![Committed, Terminal(MailboxOutcome::Cancelled)],
            MailboxOutcome::Cancelled,
        ),
        (
            InvocationKind::Cast,
            vec![
                Committed,
                DispatchFenced,
                Delivered,
                ChildExited(0),
                Terminal(MailboxOutcome::Exited),
            ],
            MailboxOutcome::Exited,
        ),
        (
            InvocationKind::Call,
            vec![
                Committed,
                DispatchFenced,
                Delivered,
                ReplyObserved,
                Terminal(MailboxOutcome::Unknown(DeliveryUnknown)),
            ],
            MailboxOutcome::Unknown(DeliveryUnknown),
        ),
        (
            InvocationKind::Call,
            vec![
                Committed,
                DispatchFenced,
                Delivered,
                ChildExited(-9),
                Terminal(MailboxOutcome::Failed(GuestFailed)),
            ],
            MailboxOutcome::Failed(GuestFailed),
        ),
    ] {
        let fixture = Fixture::new()?;
        let mut writer = fixture.journal()?;
        append_mailbox(&mut writer, &[Requested(mailbox_request(kind))])?;
        append_mailbox(&mut writer, &observations)?;
        let receipt = writer.finish()?;
        let verified = verify_receipt(&receipt.bytes()?, &fixture.public, None)?;
        assert_eq!(verified.outcome(), Outcome::Mailbox(outcome));
        assert_eq!(verified.machine(), None);
    }
    Ok(())
}

#[test]
fn mailbox_transitions_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    use MailboxEvent::*;
    let cast = mailbox_request(InvocationKind::Cast);
    let call = mailbox_request(InvocationKind::Call);
    let run = mailbox_request(InvocationKind::Run);
    for (request, history, invalid) in [
        (
            run.clone(),
            vec![Committed, DispatchFenced, Delivered],
            Acknowledged,
        ),
        (
            run.clone(),
            vec![Committed, DispatchFenced, Delivered],
            ReplyObserved,
        ),
        (run.clone(), vec![Committed, DispatchFenced], PeerDenied),
        (call.clone(), vec![], DispatchFenced),
        (call.clone(), vec![Committed], Delivered),
        (call.clone(), vec![Committed], Requested(cast.clone())),
        (
            call.clone(),
            vec![Committed],
            Refused(MailboxReason::QueueFull),
        ),
        (
            call.clone(),
            vec![Committed, DispatchFenced, Delivered],
            PeerDenied,
        ),
        (
            call.clone(),
            vec![
                Committed,
                DispatchFenced,
                Delivered,
                Acknowledged,
                PeerDenied,
            ],
            PeerDenied,
        ),
        (
            call.clone(),
            vec![
                Committed,
                DispatchFenced,
                Delivered,
                Acknowledged,
                ReplyObserved,
            ],
            PeerDenied,
        ),
        (
            call.clone(),
            vec![Committed, DispatchFenced],
            Terminal(MailboxOutcome::Cancelled),
        ),
        (
            cast.clone(),
            vec![Committed, DispatchFenced, Delivered],
            ReplyObserved,
        ),
        (
            call.clone(),
            vec![Committed, DispatchFenced, Delivered, ReplyObserved],
            Terminal(MailboxOutcome::Replied),
        ),
        (
            call.clone(),
            vec![Committed, DispatchFenced, Delivered, ChildExited(0)],
            Terminal(MailboxOutcome::Exited),
        ),
        (
            call.clone(),
            vec![
                Committed,
                DispatchFenced,
                Delivered,
                ReplyObserved,
                ChildExited(1),
            ],
            Terminal(MailboxOutcome::Replied),
        ),
        (
            call.clone(),
            vec![Committed, DispatchFenced, Delivered, ReplyObserved],
            ReplyObserved,
        ),
        (
            call.clone(),
            vec![Committed, DispatchFenced, Delivered, Acknowledged],
            Acknowledged,
        ),
        (
            call.clone(),
            vec![Committed, DispatchFenced, Delivered, ChildExited(0)],
            ChildExited(0),
        ),
        (
            call.clone(),
            vec![
                Committed,
                DispatchFenced,
                Delivered,
                Output(MailboxOutput::Incomplete),
            ],
            Output(MailboxOutput::Complete),
        ),
        (
            call.clone(),
            vec![Committed, Terminal(MailboxOutcome::Cancelled)],
            DispatchFenced,
        ),
    ] {
        let fixture = Fixture::new()?;
        let mut writer = fixture.journal()?;
        append_mailbox(&mut writer, &[Requested(request)])?;
        append_mailbox(&mut writer, &history)?;
        assert!(
            matches!(
                append_mailbox(&mut writer, std::slice::from_ref(&invalid)),
                Err(Error::Integrity)
            ),
            "{history:?} -> {invalid:?}"
        );
        assert!(matches!(writer.finish(), Err(Error::Incomplete)));
    }
    Ok(())
}

#[test]
fn mailbox_commit_needs_verified_scope_and_cannot_mix_with_launch()
-> Result<(), Box<dyn std::error::Error>> {
    for invalid in [
        Event::Mailbox(MailboxEvent::Committed),
        Event::ApplicationVerified,
    ] {
        let fixture = Fixture::new()?;
        let mut writer = fixture.journal()?;
        writer.append(
            Event::Mailbox(MailboxEvent::Requested(mailbox_request(
                InvocationKind::Call,
            ))),
            requested(),
        )?;
        assert!(matches!(
            writer.append(invalid, requested()),
            Err(Error::Integrity)
        ));
    }
    Ok(())
}

#[test]
fn open_mailbox_classifies_clean_prefixes_but_not_interrupted_or_gapped_ones()
-> Result<(), Box<dyn std::error::Error>> {
    use MailboxEvent::*;
    let fixture = Fixture::new()?;
    let mut writer = fixture.journal()?;
    let request = mailbox_request(InvocationKind::Call);
    for (event, phase) in [
        (Requested(request.clone()), MailboxPhase::Requested),
        (Committed, MailboxPhase::CommittedBeforeDispatch),
        (DispatchFenced, MailboxPhase::DispatchFenced),
        (
            Terminal(MailboxOutcome::Unknown(MailboxReason::Interrupted)),
            MailboxPhase::TerminalRecorded(MailboxOutcome::Unknown(MailboxReason::Interrupted)),
        ),
    ] {
        append_mailbox(&mut writer, &[event])?;
        let open =
            inspect_open_mailbox(&fixture.directory, &fixture.public)?.ok_or(Error::Incomplete)?;
        assert_eq!(open.phase, phase);
        assert_eq!(open.request, request);
        assert_eq!(open.scope, MAILBOX_SCOPE);
    }
    drop(writer);
    assert!(matches!(
        inspect_journal(&fixture.directory, &fixture.public)?,
        Recovery::Incomplete
    ));
    let dir = fixture.directory.join("audit");
    fs::write(dir.join(".pending"), b"interrupted record")?;
    assert_eq!(
        inspect_open_mailbox(&fixture.directory, &fixture.public)?,
        None
    );
    fs::remove_file(dir.join(".pending"))?;
    as_earlier_version(&fixture.directory, &[1, 1, 1, 1]);
    fs::remove_file(dir.join("0002.audit"))?;
    assert!(matches!(
        inspect_open_mailbox(&fixture.directory, &fixture.public),
        Err(Error::Integrity)
    ));
    Ok(())
}

#[test]
fn finishing_batch_requires_the_fence_to_be_durable_already()
-> Result<(), Box<dyn std::error::Error>> {
    use MailboxEvent::*;
    let fixture = Fixture::new()?;
    let mut writer = fixture.journal()?;
    append_mailbox(
        &mut writer,
        &[Requested(mailbox_request(InvocationKind::Call)), Committed],
    )?;
    assert!(matches!(
        writer.finish_mailbox(
            MAILBOX_SCOPE,
            &[DispatchFenced],
            MailboxOutcome::Unknown(MailboxReason::Interrupted)
        ),
        Err(Error::Integrity)
    ));
    let state =
        inspect_open_mailbox(&fixture.directory, &fixture.public)?.ok_or(Error::Incomplete)?;
    assert_eq!(state.phase, MailboxPhase::CommittedBeforeDispatch);
    assert!(!fixture.directory.join("audit/execution.receipt").exists());
    Ok(())
}

#[test]
fn closing_interrupted_mailbox_requires_a_clean_fence_and_matching_scope()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let dir = fixture.directory.join(ID);
    fs::create_dir(&dir)?;
    let close = |scope| AuditJournal::close_interrupted_mailbox(&dir, ID, &fixture.key, scope);
    assert!(matches!(
        AuditJournal::close_interrupted_mailbox(&dir, "../other", &fixture.key, MAILBOX_SCOPE),
        Err(Error::Format)
    ));
    assert!(matches!(
        AuditJournal::close_interrupted_mailbox(
            &dir,
            "00000000000000000000000000000000",
            &fixture.key,
            MAILBOX_SCOPE
        ),
        Err(Error::Format)
    ));
    let mut writer = AuditJournal::create(&dir, ID, &fixture.key)?;
    writer.commit_mailbox(mailbox_request(InvocationKind::Cast), None, MAILBOX_SCOPE)?;
    // This test owns the store exclusively; refusable calls do not modify it.
    assert!(matches!(close(MAILBOX_SCOPE), Err(Error::Integrity)));
    append_mailbox(&mut writer, &[MailboxEvent::DispatchFenced])?;
    drop(writer);
    let other_id = "00000000000000000000000000000000";
    let other_dir = fixture.directory.join(other_id);
    fs::rename(&dir, &other_dir)?;
    assert!(matches!(
        AuditJournal::close_interrupted_mailbox(&other_dir, other_id, &fixture.key, MAILBOX_SCOPE),
        Err(Error::Integrity)
    ));
    fs::rename(&other_dir, &dir)?;
    assert!(matches!(close(requested()), Err(Error::Integrity)));
    let pending = dir.join("audit/.pending");
    fs::write(&pending, b"interrupted publication")?;
    assert!(matches!(close(MAILBOX_SCOPE), Err(Error::Incomplete)));
    fs::remove_file(pending)?;
    close(MAILBOX_SCOPE)?;
    assert!(matches!(close(MAILBOX_SCOPE), Err(Error::Integrity)));
    let Recovery::Closed(receipt) = inspect_journal(&dir, &fixture.public)? else {
        panic!("expected a verified terminal receipt");
    };
    assert_eq!(
        receipt.outcome(),
        Outcome::Mailbox(MailboxOutcome::Unknown(MailboxReason::Interrupted))
    );
    Ok(())
}

#[test]
fn pending_readmission_requires_a_recent_original_commit() -> Result<(), Box<dyn std::error::Error>>
{
    let fixture = Fixture::new()?;
    let dir = fixture.directory.join(ID);
    fs::create_dir(&dir)?;
    let mut writer = AuditJournal::create(&dir, ID, &fixture.key)?;
    writer.commit_mailbox(mailbox_request(InvocationKind::Cast), None, MAILBOX_SCOPE)?;
    drop(writer);
    as_earlier_version(&dir, &[1, 1]);
    let commit = dir.join("audit/0001.audit");
    let signed = fs::read(&commit)?;
    let mut record: toml::Table = toml::from_str(std::str::from_utf8(&signed[SIGNED..])?)?;
    let signer =
        PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, &fixture.key).expect("fixture signer");
    for timestamp in [0, i64::MAX] {
        record.insert("unix_seconds".into(), toml::Value::Integer(timestamp));
        let body = toml::to_string(&record)?;
        let mut raw = [0; SIGNATURE_LEN];
        signer
            .sign(
                &[b"tinymachines/audit/record/v1\0", body.as_bytes()].concat(),
                &mut raw,
            )
            .expect("sign test timestamp");
        fs::write(&commit, [&[0][..], &raw, body.as_bytes()].concat())?;
        assert!(matches!(
            AuditJournal::reauthorize_mailbox(&dir, ID, &fixture.key, MAILBOX_SCOPE, 1),
            Err(Error::Integrity)
        ));
        // Opened to continue in, and left empty.
        assert_eq!(fs::read(dir.join("audit/journal.audit"))?, b"");
    }
    Ok(())
}

#[test]
fn pending_readmission_cannot_reuse_an_epoch_or_cross_a_dispatch_fence()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let dir = fixture.directory.join(ID);
    fs::create_dir(&dir)?;
    let mut writer = AuditJournal::create(&dir, ID, &fixture.key)?;
    let original = mailbox_request(InvocationKind::Call);
    writer.commit_mailbox(original.clone(), None, MAILBOX_SCOPE)?;
    drop(writer);
    let readmit =
        |epoch| AuditJournal::reauthorize_mailbox(&dir, ID, &fixture.key, MAILBOX_SCOPE, epoch);
    for epoch in [0, original.original_epoch, original.current_epoch] {
        assert!(matches!(readmit(epoch), Err(Error::Integrity)));
    }
    let (writer, admitted) = readmit(1)?;
    assert_eq!(
        admitted,
        MailboxRequest {
            current_epoch: 1,
            ..original.clone()
        }
    );
    drop(writer);
    let open = inspect_open_mailbox(&dir, &fixture.public)?.ok_or(Error::Incomplete)?;
    assert_eq!(open.request, original);
    assert_eq!(open.phase, MailboxPhase::CommittedBeforeDispatch);
    assert!(matches!(readmit(1), Err(Error::Integrity)));
    let (mut writer, _) = readmit(2)?;
    append_mailbox(&mut writer, &[MailboxEvent::DispatchFenced])?;
    drop(writer);
    assert!(matches!(readmit(3), Err(Error::Integrity)));
    Ok(())
}

#[test]
fn pending_peer_admission_does_not_authorize_restart_replay()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let dir = fixture.directory.join(ID);
    fs::create_dir(&dir)?;
    let mut writer = AuditJournal::create(&dir, ID, &fixture.key)?;
    let request = MailboxRequest {
        origin_attempt: Some([9; 16]),
        ..mailbox_request(InvocationKind::Cast)
    };
    writer.commit_mailbox(request.clone(), None, MAILBOX_SCOPE)?;
    drop(writer);
    assert!(matches!(
        AuditJournal::reauthorize_mailbox(&dir, ID, &fixture.key, MAILBOX_SCOPE, 1),
        Err(Error::Integrity)
    ));
    assert_eq!(
        inspect_open_mailbox(&dir, &fixture.public)?
            .ok_or(Error::Incomplete)?
            .request,
        request
    );
    Ok(())
}

#[test]
fn interrupted_recovery_rejects_incomplete_or_replaced_evidence()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let dir = fixture.directory.join(ID);
    fs::write(&dir, b"not an attempt directory")?;
    let close = || AuditJournal::close_interrupted_mailbox(&dir, ID, &fixture.key, MAILBOX_SCOPE);
    assert!(matches!(close(), Err(Error::Format)));
    fs::remove_file(&dir)?;
    fs::create_dir(&dir)?;
    let audit = dir.join("audit");
    fs::write(&audit, b"not an audit directory")?;
    assert!(matches!(close(), Err(Error::Integrity)));
    fs::remove_file(&audit)?;
    let mut writer = AuditJournal::create(&dir, ID, &fixture.key)?;
    assert!(matches!(close(), Err(Error::Incomplete)));
    writer.commit_mailbox(mailbox_request(InvocationKind::Call), None, MAILBOX_SCOPE)?;
    append_mailbox(&mut writer, &[MailboxEvent::DispatchFenced])?;
    let wrong_root = writer.checkpoint()?;
    drop(writer);
    as_earlier_version(&dir, &[1, 1, 1]);

    let root = audit.join("initial.root");
    let original_root = fs::read(&root)?;
    fs::remove_file(&root)?;
    assert!(matches!(close(), Err(Error::Incomplete)));
    fs::write(&root, wrong_root)?;
    assert!(matches!(close(), Err(Error::Integrity)));
    fs::write(&root, original_root)?;

    let fence = audit.join("0002.audit");
    let original_fence = fs::read(&fence)?;
    fs::write(&fence, [0; 16 * 1024 + 1])?;
    assert!(matches!(close(), Err(Error::Format)));
    fs::write(&fence, original_fence)?;
    for position in 3..33 {
        fs::write(audit.join(format!("{position:04}.audit")), [])?;
    }
    assert!(matches!(close(), Err(Error::Format)));
    assert!(!audit.join("execution.receipt").exists());
    Ok(())
}

#[test]
fn interrupted_terminal_batch_does_not_publish_success_or_remove_the_fence()
-> Result<(), Box<dyn std::error::Error>> {
    use MailboxEvent::*;
    let fixture = Fixture::new()?;
    let mut writer = fixture.journal()?;
    append_mailbox(
        &mut writer,
        &[
            Requested(mailbox_request(InvocationKind::Call)),
            Committed,
            DispatchFenced,
        ],
    )?;
    // The disk refuses the last commit, or stops part way through it.
    let (log, kept) = (fixture.audit("journal.audit"), fixture.audit("kept"));
    fs::rename(&log, &kept)?;
    assert!(matches!(
        writer.finish_mailbox(
            MAILBOX_SCOPE,
            &[Delivered, Acknowledged, ReplyObserved, ChildExited(0)],
            MailboxOutcome::Replied
        ),
        Err(Error::Io(_))
    ));
    assert!(!fixture.audit("execution.receipt").exists());
    let fenced = written(&kept);
    fs::write(&log, [&fenced[..], b"\0\0\x01"].concat())?;
    assert!(matches!(
        inspect_journal(&fixture.directory, &fixture.public)?,
        Recovery::Incomplete
    ));
    assert_eq!(
        inspect_open_mailbox(&fixture.directory, &fixture.public)?,
        None
    );
    // Even once the simulated torn publication is removed, a verified prefix
    // still says dispatch was possible, not that this call may be retried.
    fs::write(&log, fenced)?;
    let state =
        inspect_open_mailbox(&fixture.directory, &fixture.public)?.ok_or(Error::Incomplete)?;
    assert_eq!(state.phase, MailboxPhase::DispatchFenced);
    Ok(())
}

#[test]
fn fenced_batch_refuses_control_transitions_as_observations()
-> Result<(), Box<dyn std::error::Error>> {
    use MailboxEvent::*;
    let fixture = Fixture::new()?;
    let mut writer = fixture.journal()?;
    append_mailbox(
        &mut writer,
        &[
            Requested(mailbox_request(InvocationKind::Cast)),
            Committed,
            DispatchFenced,
        ],
    )?;
    assert!(matches!(
        writer.finish_mailbox(MAILBOX_SCOPE, &[Committed], MailboxOutcome::Exited),
        Err(Error::Integrity)
    ));
    assert_eq!(commits(&fixture.directory).len(), 3);
    Ok(())
}

#[test]
fn mailbox_acceptance_batch_is_durable_before_the_separate_dispatch_fence()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let mut writer = fixture.journal()?;
    let request = mailbox_request(InvocationKind::Cast);
    writer.commit_mailbox(request.clone(), None, MAILBOX_SCOPE)?;
    let open =
        inspect_open_mailbox(&fixture.directory, &fixture.public)?.ok_or(Error::Incomplete)?;
    assert_eq!(open.phase, MailboxPhase::CommittedBeforeDispatch);
    assert_eq!(open.request, request);
    assert!(matches!(
        writer.commit_mailbox(request.clone(), None, MAILBOX_SCOPE),
        Err(Error::Integrity)
    ));
    writer.append(Event::Mailbox(MailboxEvent::DispatchFenced), MAILBOX_SCOPE)?;
    let terminal = writer.finish_mailbox(
        MAILBOX_SCOPE,
        &[],
        MailboxOutcome::Unknown(MailboxReason::Interrupted),
    )?;
    let verified = verify_receipt(&terminal.bytes()?, &fixture.public, None)?;
    assert_eq!(
        verified.events(),
        [
            Event::Mailbox(MailboxEvent::Requested(request)),
            Event::Mailbox(MailboxEvent::Committed),
            Event::Mailbox(MailboxEvent::DispatchFenced),
            Event::Mailbox(MailboxEvent::Terminal(MailboxOutcome::Unknown(
                MailboxReason::Interrupted
            ))),
        ]
    );
    Ok(())
}

#[test]
fn interrupted_acceptance_batch_never_releases_a_dispatchable_attempt()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let mut writer = fixture.journal()?;
    let request = mailbox_request(InvocationKind::Cast);
    let log = fixture.audit("journal.audit");
    fs::remove_file(&log)?;
    fs::create_dir(&log)?;
    assert!(matches!(
        writer.commit_mailbox(request, None, MAILBOX_SCOPE),
        Err(Error::Io(_))
    ));
    assert!(matches!(
        writer.append(Event::Mailbox(MailboxEvent::DispatchFenced), MAILBOX_SCOPE),
        Err(Error::Incomplete)
    ));
    fs::remove_dir(&log)?;
    assert_eq!(
        inspect_open_mailbox(&fixture.directory, &fixture.public)?,
        None
    );
    assert!(matches!(writer.finish(), Err(Error::Incomplete)));
    Ok(())
}

#[test]
fn observation_grant_receipt_is_not_an_invocation_outcome() -> Result<(), Box<dyn std::error::Error>>
{
    use tm_audit::ObservationDecision;
    for decision in [
        ObservationDecision::Authorized,
        ObservationDecision::Refused(MailboxReason::WrongCaller),
    ] {
        let fixture = Fixture::new()?;
        let mut writer = fixture.journal()?;
        let event = Event::MailboxObservation {
            invocation: [1; 16],
            by: match decision {
                ObservationDecision::Authorized => named_by(SignedOperation::Attach)?,
                ObservationDecision::Refused(_) => claimed_by(SignedOperation::Attach)?,
            },
            decision,
        };
        writer.append(event.clone(), MAILBOX_SCOPE)?;
        let receipt = writer.finish()?;
        let verified = verify_receipt(&receipt.bytes()?, &fixture.public, None)?;
        assert_eq!(verified.outcome(), Outcome::MailboxObservation(decision));
        assert_eq!(verified.events(), &[event]);
        assert!(verified.mailbox_request().is_none());
        // Only a refused observation has something to diagnose.
        let refused = decision != ObservationDecision::Authorized;
        assert_eq!(verified.diagnosis().is_some(), refused);
        assert!(matches!(
            inspect_journal(&fixture.directory, &fixture.public)?,
            Recovery::Closed(_)
        ));
    }
    Ok(())
}

const RECORD_DOMAIN: &[u8] = b"tinymachines/audit/record/v1\0";
const ROOT_DOMAIN: &[u8] = b"tinymachines/audit/root/v1\0";
const RECEIPT_DOMAIN: &[u8] = b"tinymachines/audit/receipt/v2\0";
const MAGIC: &[u8] = b"TMRCPT\x02\0";

impl Fixture {
    // A holder of the enrolled key can sign anything; verification must still refuse nonsense.
    fn sign(&self, domain: &[u8], body: &[u8]) -> Vec<u8> {
        let pair = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, &self.key).unwrap();
        let mut raw = [0; SIGNATURE_LEN];
        pair.sign(&[domain, body].concat(), &mut raw).unwrap();
        [&[0][..], &raw, body].concat()
    }

    fn resign(&self, domain: &[u8], signed: &[u8], from: &str, to: &str) -> Vec<u8> {
        let body = std::str::from_utf8(&signed[SIGNED..]).unwrap();
        assert!(body.contains(from), "{from} not in {body}");
        self.sign(domain, body.replacen(from, to, 1).as_bytes())
    }

    fn audit(&self, name: &str) -> PathBuf {
        self.directory.join("audit").join(name)
    }
}

fn take(bytes: &mut &[u8]) -> Vec<u8> {
    let (size, rest) = bytes.split_first_chunk::<4>().unwrap();
    let (value, rest) = rest.split_at(u32::from_be_bytes(*size) as usize);
    *bytes = rest;
    value.to_vec()
}

fn framed(bytes: &[u8]) -> Vec<u8> {
    let size = u32::try_from(bytes.len()).unwrap().to_be_bytes();
    [&size[..], bytes].concat()
}

fn hash(bytes: &[u8]) -> toml::Value {
    toml::Value::String(PackageDigest::of(bytes).to_string())
}

#[derive(Clone)]
struct Parts {
    summary: toml::Table,
    terminal: Vec<u8>,
    attachment: Vec<u8>,
}

impl Parts {
    fn split(receipt: &[u8]) -> Self {
        let mut rest = &receipt[MAGIC.len()..];
        let summary = take(&mut rest);
        Self {
            summary: toml::from_str(std::str::from_utf8(&summary[SIGNED..]).unwrap()).unwrap(),
            terminal: take(&mut rest),
            attachment: rest.to_vec(),
        }
    }

    // Re-sign the summary so that its digests match whatever the parts now hold.
    fn join(mut self, fixture: &Fixture) -> Vec<u8> {
        for (field, bytes) in [
            ("terminal_root_digest", &self.terminal),
            ("attachment_digest", &self.attachment),
        ] {
            self.summary.insert(field.into(), hash(bytes));
        }
        let body = toml::to_string(&self.summary).unwrap();
        [
            MAGIC,
            &framed(&fixture.sign(RECEIPT_DOMAIN, body.as_bytes())),
            &framed(&self.terminal),
            &self.attachment,
        ]
        .concat()
    }

    fn set(&mut self, name: &str, value: impl Into<toml::Value>) {
        self.summary.insert(name.into(), value.into());
    }

    fn records(&self) -> Vec<Vec<u8>> {
        let journal = miniz_oxide::inflate::decompress_to_vec_zlib(&self.attachment).unwrap();
        let mut rest = journal.as_slice();
        let mut records = Vec::new();
        while !rest.is_empty() {
            records.push(take(&mut rest));
        }
        records
    }

    fn attach(&mut self, records: &[Vec<u8>]) {
        let journal: Vec<u8> = records.iter().flat_map(|record| framed(record)).collect();
        self.attachment = miniz_oxide::deflate::compress_to_vec_zlib(&journal, 1);
    }
}

fn replied_call(fixture: &Fixture) -> Vec<u8> {
    use MailboxEvent::*;
    let mut writer = fixture.journal().unwrap();
    let history = [
        Requested(mailbox_request(InvocationKind::Call)),
        Committed,
        DispatchFenced,
        Delivered,
        ReplyObserved,
        ChildExited(0),
        Terminal(MailboxOutcome::Replied),
    ];
    append_mailbox(&mut writer, &history).unwrap();
    writer.finish().unwrap().bytes().unwrap()
}

#[test]
fn receipt_refuses_signed_but_inconsistent_parts() {
    let fixture = Fixture::new().unwrap();
    let receipt = replied_call(&fixture);
    let parts = Parts::split(&receipt);
    let verify = |bytes: &[u8]| verify_receipt(bytes, &fixture.public, None).unwrap_err();
    // The unchanged parts still verify, so each refusal below is due to its edit.
    let rejoined = parts.clone().join(&fixture);
    verify_receipt(&rejoined, &fixture.public, None).unwrap();

    type Edit = fn(&mut Parts, &Fixture);
    let cases: [(Edit, Error); 21] = [
        (|p, _| p.set("version", 1), Error::Format),
        (|p, _| p.set("count", 0), Error::Format),
        (|p, _| p.set("count", 8), Error::Integrity),
        (|p, _| p.set("signed", 0), Error::Format),
        (|p, _| p.set("signed", 8), Error::Format),
        // No chunk is there to be unsigned.
        (|p, _| p.set("signed", 6), Error::Integrity),
        (|p, _| p.set("attempt", "not an attempt"), Error::Format),
        (|p, _| p.set("attempt", "0".repeat(32)), Error::Integrity),
        (
            |p, _| {
                let outcome = p.summary["outcome"].as_table_mut().unwrap();
                let reason = outcome["reason"].as_table_mut().unwrap();
                assert!(reason.insert("kind".into(), "exited".into()).is_some());
            },
            Error::Integrity,
        ),
        (
            |p, _| {
                let scope = p.summary["scope"].as_table_mut().unwrap();
                scope.insert("policy".into(), hash(b"another"));
            },
            Error::Integrity,
        ),
        (
            |p, _| p.set("machine", toml::Value::try_from(MACHINE).unwrap()),
            Error::Integrity,
        ),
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
        (|p, _| p.attachment = b"not zlib".to_vec(), Error::Format),
        (|p, _| p.terminal = vec![0; 10], Error::Format),
        (|p, _| p.terminal = vec![0; SIGNED], Error::Signature),
        (
            |p, f| p.terminal = f.resign(ROOT_DOMAIN, &p.terminal, "version = 1", "version = 2"),
            Error::Format,
        ),
        (
            |p, f| {
                let body = std::str::from_utf8(&p.terminal[SIGNED..]).unwrap();
                let mut root: toml::Table = toml::from_str(body).unwrap();
                root.insert("commitment".into(), hash(b"another history"));
                p.terminal = f.sign(ROOT_DOMAIN, toml::to_string(&root).unwrap().as_bytes());
            },
            Error::Integrity,
        ),
        (
            |p, f| {
                let mut records = p.records();
                records[1] = f.resign(RECORD_DOMAIN, &records[1], "position = 1", "position = 2");
                p.attach(&records);
            },
            Error::Integrity,
        ),
        // A signed reply without a child exit is not a terminal success.
        (
            |p, f| {
                let mut records = p.records();
                records.remove(5);
                let body = std::str::from_utf8(&records[5][SIGNED..]).unwrap();
                let mut record: toml::Table = toml::from_str(body).unwrap();
                record.insert("position".into(), 5.into());
                record.insert("predecessor".into(), hash(&records[4]));
                records[5] = f.sign(RECORD_DOMAIN, toml::to_string(&record).unwrap().as_bytes());
                p.attach(&records);
                p.terminal = f.resign(ROOT_DOMAIN, &p.terminal, "count = 7", "count = 6");
                p.set("count", 6);
                p.set("signed", 6);
            },
            Error::Integrity,
        ),
        (
            |p, f| {
                let mut records = p.records();
                records[0] = f.sign(RECORD_DOMAIN, b"\xff");
                p.attach(&records);
            },
            Error::Format,
        ),
    ];
    for (index, (edit, expected)) in cases.into_iter().enumerate() {
        let mut bad = parts.clone();
        edit(&mut bad, &fixture);
        let error = verify(&bad.join(&fixture));
        assert_eq!(error.to_string(), expected.to_string(), "case {index}");
    }

    // The same log compressed another way is not what was signed.
    let mut recompressed = receipt[..receipt.len() - parts.attachment.len()].to_vec();
    let journal: Vec<u8> = parts.records().iter().flat_map(|r| framed(r)).collect();
    recompressed.extend(miniz_oxide::deflate::compress_to_vec_zlib(&journal, 0));
    assert!(matches!(verify(&recompressed), Error::Integrity));
    // Nor is a signed root other than the one the summary names.
    let summary = framed(&take(&mut &receipt[MAGIC.len()..]));
    let other = fixture.resign(ROOT_DOMAIN, &parts.terminal, ID, &"0".repeat(32));
    let swapped = [MAGIC, &summary, &framed(&other), &parts.attachment].concat();
    assert!(matches!(verify(&swapped), Error::Integrity));

    // Framing refusals before any signature can be checked.
    for end in [0, MAGIC.len(), MAGIC.len() + summary.len()] {
        assert!(matches!(verify(&receipt[..end]), Error::Format), "{end}");
    }
    assert!(matches!(verify(b"TMRCPT\x03\0"), Error::Format));
    // A length that no signed object has is refused before any of it is read.
    let oversized = [MAGIC, &u32::MAX.to_be_bytes()].concat();
    assert!(matches!(verify(&oversized), Error::Format));
}

#[test]
fn a_longer_or_foreign_checkpoint_is_not_a_prefix() {
    let fixture = Fixture::new().unwrap();
    let mut writer = fixture.journal().unwrap();
    writer.append(Event::Requested, requested()).unwrap();
    writer
        .append(Event::Refused(Reason::SlotUnavailable), requested())
        .unwrap();
    let short = writer.finish().unwrap();
    let long = replied_call(&Fixture {
        directory: Fixture::new().unwrap().directory.clone(),
        key: fixture.key.clone(),
        public: fixture.public.clone(),
    });
    let anchor = verify_checkpoint(&Parts::split(&long).terminal, &fixture.public).unwrap();
    assert!(matches!(
        verify_receipt(&short.bytes().unwrap(), &fixture.public, Some(&anchor)),
        Err(Error::Integrity)
    ));
}

#[test]
fn signed_records_with_unsupported_fields_are_refused() {
    let fixture = Fixture::new().unwrap();
    let mut writer = fixture.journal().unwrap();
    append_mailbox(
        &mut writer,
        &[MailboxEvent::Requested(mailbox_request(
            InvocationKind::Call,
        ))],
    )
    .unwrap();
    as_earlier_version(&fixture.directory, &[1]);
    let path = fixture.audit("0000.audit");
    let record = fs::read(&path).unwrap();
    let canonical = format!("current_epoch = \"{}\"", u64::MAX);
    for (from, to) in [
        ("version = 1", "version = 2"),
        (ID, "not-an-attempt-id"),
        (canonical.as_str(), "current_epoch = 5"),
        (canonical.as_str(), "current_epoch = \"five\""),
        (canonical.as_str(), "current_epoch = \"05\""),
    ] {
        fs::write(&path, fixture.resign(RECORD_DOMAIN, &record, from, to)).unwrap();
        assert!(
            matches!(
                inspect_open_mailbox(&fixture.directory, &fixture.public),
                Err(Error::Format)
            ),
            "{to}"
        );
    }
}

#[test]
fn errors_name_the_failure_and_keep_only_filesystem_causes() {
    use std::error::Error as _;
    let fixture = Fixture::new().unwrap();
    let create = |id, key: &[u8]| AuditJournal::create(&fixture.directory, id, key).map(drop);
    let format = create("../escape", &fixture.key).unwrap_err();
    assert_eq!(format.to_string(), "invalid or unsupported audit encoding");
    let signing = create(ID, b"not a key").unwrap_err();
    assert_eq!(signing.to_string(), "audit signer unavailable");
    assert!(format.source().is_none() && signing.source().is_none());
    create(ID, &fixture.key).unwrap();
    let io = create(ID, &fixture.key).unwrap_err();
    assert_eq!(io.to_string(), "could not durably access audit evidence");
    assert!(io.source().is_some());
    for (error, text) in [
        (Error::Signature, "invalid audit signature"),
        (Error::Integrity, "audit history or commitment mismatch"),
        (Error::Incomplete, "audit scope incomplete"),
    ] {
        assert_eq!(error.to_string(), text);
    }
}

#[test]
fn control_and_failed_launch_receipts_report_their_own_outcome() {
    let reason = MailboxReason::WrongCaller;
    let started = [
        Event::Requested,
        Event::ApplicationVerified,
        Event::ApplicationPinned,
        Event::BootBundleVerified,
        Event::BootBundlePinned,
        Event::Admitted(MACHINE),
        Event::Started(MACHINE),
    ];
    let unconfirmed = Reason::StartUnconfirmed;
    for (events, outcome, stage) in [
        (
            vec![Event::MailboxStop {
                run: [1; 16],
                by: claimed_by(SignedOperation::Stop).expect("signed"),
                decision: MailboxControlDecision::Refused(reason),
            }],
            Outcome::MailboxStop(MailboxControlDecision::Refused(reason)),
            Stage::Control,
        ),
        (
            vec![Event::MailboxCancel {
                by: claimed_by(SignedOperation::Cancel).expect("signed"),
                invocation: [1; 16],
                decision: MailboxControlDecision::Refused(reason),
            }],
            Outcome::MailboxCancel(MailboxControlDecision::Refused(reason)),
            Stage::Control,
        ),
        (
            [&started[..], &[Event::HostDestroyed(Reason::StopFailed)]].concat(),
            Outcome::Failed(Reason::StopFailed),
            Stage::Boot,
        ),
        (
            [&started[..6], &[Event::Unknown(unconfirmed)]].concat(),
            Outcome::Unknown(unconfirmed),
            Stage::Boot,
        ),
    ] {
        let fixture = Fixture::new().unwrap();
        let mut writer = fixture.journal().unwrap();
        for event in events {
            writer.append(event, MAILBOX_SCOPE).unwrap();
        }
        assert_eq!(
            writer.signer_fingerprint(),
            PackageDigest::of(&fixture.public)
        );
        let receipt = writer.finish().unwrap();
        let verified = verify_receipt(&receipt.bytes().unwrap(), &fixture.public, None).unwrap();
        assert_eq!(verified.outcome(), outcome);
        assert_eq!(verified.diagnosis().map(|why| why.stage), Some(stage));
    }
}

#[test]
fn guest_routes_need_one_acknowledged_decision_and_a_bounded_export_budget() {
    use MailboxEvent::*;
    let acknowledged = [
        Requested(mailbox_request(InvocationKind::Call)),
        Committed,
        DispatchFenced,
        Delivered,
        Acknowledged,
    ];
    let attempt = |history: &[MailboxEvent], next: MailboxEvent| {
        let fixture = Fixture::new().unwrap();
        let mut writer = fixture.journal().unwrap();
        append_mailbox(&mut writer, &acknowledged).unwrap();
        append_mailbox(&mut writer, history).unwrap();
        append_mailbox(&mut writer, &[next])
    };
    let unknown = Terminal(MailboxOutcome::Unknown(MailboxReason::Interrupted));
    for peer in [
        PeerStaleEpoch,
        PeerQueueFull,
        PeerAdmitted { attempt: [1; 16] },
    ] {
        attempt(&[], peer.clone()).unwrap();
        assert!(matches!(
            attempt(&[peer], PeerDenied),
            Err(Error::Integrity)
        ));
    }
    let mut full = vec![DomainExportDenied];
    for result in [DomainExportQueued, DomainExportUnavailable]
        .into_iter()
        .cycle()
        .take(7)
    {
        full.extend([DomainExportFenced, result]);
    }
    attempt(&full[..full.len() - 2], DomainExportDenied).unwrap();
    assert!(matches!(
        attempt(&full, DomainExportDenied),
        Err(Error::Integrity)
    ));
    // A fenced send must be resolved before anything else is observed.
    attempt(&[DomainExportFenced], unknown).unwrap();
    for (history, next) in [
        (&[DomainExportFenced][..], ReplyObserved),
        (&[], DomainExportQueued),
        (&[], DomainExportUnavailable),
    ] {
        assert!(matches!(attempt(history, next), Err(Error::Integrity)));
    }
}

#[test]
fn recovery_refuses_a_mismatched_attempt_before_reauthorizing() {
    use MailboxEvent::*;
    let fixture = Fixture::new().unwrap();
    let dir = fixture.directory.join(ID);
    let reopen =
        |key: &[u8]| AuditJournal::reauthorize_mailbox(&dir, ID, key, MAILBOX_SCOPE, 9).map(drop);
    // No attempt directory, then no journal inside it.
    assert!(matches!(reopen(&fixture.key), Err(Error::Io(_))));
    fs::create_dir(&dir).unwrap();
    assert!(matches!(reopen(&fixture.key), Err(Error::Io(_))));
    // An audit directory that cannot be searched is not an absent receipt.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let audit = dir.join("audit");
        fs::create_dir(&audit).unwrap();
        fs::set_permissions(&audit, fs::Permissions::from_mode(0o000)).unwrap();
        let reopened = reopen(&fixture.key);
        fs::set_permissions(&audit, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(reopened, Err(Error::Io(_))));
        fs::remove_dir(&audit).unwrap();
    }

    let mut writer = AuditJournal::create(&dir, ID, &fixture.key).unwrap();
    append_mailbox(
        &mut writer,
        &[Requested(mailbox_request(InvocationKind::Call))],
    )
    .unwrap();
    drop(writer);
    assert!(matches!(reopen(b"not a key"), Err(Error::Signing)));
    assert!(matches!(reopen(&fixture.key), Err(Error::Incomplete)));

    fs::remove_dir_all(dir.join("audit")).unwrap();
    let mut writer = AuditJournal::create(&dir, ID, &fixture.key).unwrap();
    writer.append(Event::Requested, MAILBOX_SCOPE).unwrap();
    drop(writer);
    assert!(matches!(reopen(&fixture.key), Err(Error::Integrity)));
    // A launch journal is not an open mailbox.
    assert_eq!(inspect_open_mailbox(&dir, &fixture.public).unwrap(), None);
}

#[test]
fn recovery_refuses_substituted_or_unreadable_journal_entries() {
    use MailboxEvent::*;
    let fixture = Fixture::new().unwrap();
    let mut writer = fixture.journal().unwrap();
    append_mailbox(
        &mut writer,
        &[
            Requested(mailbox_request(InvocationKind::Call)),
            Committed,
            DispatchFenced,
        ],
    )
    .unwrap();
    drop(writer);
    as_earlier_version(&fixture.directory, &[1, 1, 1]);
    let open = || inspect_open_mailbox(&fixture.directory, &fixture.public);
    let batch = fixture.audit("terminal.audit");
    let initial = fixture.audit("initial.root");
    let root = fs::read(&initial).unwrap();

    // A terminal batch must hold a bounded, nonempty suffix.
    for (bytes, expected) in [
        (vec![], "audit scope incomplete"),
        (
            framed(&vec![
                0;
                2 + tm_keys::MAX_SCOPE_LEN
                    + tm_keys::DELEGATED_LEN
                    + 17 * 1024
            ]),
            "invalid or unsupported audit encoding",
        ),
        (
            framed(b"x").repeat(30),
            "invalid or unsupported audit encoding",
        ),
    ] {
        fs::write(&batch, bytes).unwrap();
        assert_eq!(open().unwrap_err().to_string(), expected);
    }
    fs::remove_file(&batch).unwrap();

    // The fence cannot be moved out of the durable prefix into the batch.
    let fence = fixture.audit("0002.audit");
    fs::write(&batch, framed(&fs::read(&fence).unwrap())).unwrap();
    fs::rename(&fence, fixture.directory.join("kept")).unwrap();
    assert!(matches!(open(), Err(Error::Integrity)));
    fs::remove_file(&batch).unwrap();
    fs::rename(fixture.directory.join("kept"), &fence).unwrap();

    for substitute in [&b"short"[..], &[0; 100], &vec![0; 16 * 1024 + 1]] {
        fs::write(&initial, substitute).unwrap();
        assert!(open().is_err());
    }
    fs::remove_file(&initial).unwrap();
    assert_eq!(open().unwrap(), None);
    fs::create_dir(&initial).unwrap();
    assert!(matches!(open(), Err(Error::Format)));
    fs::remove_dir(&initial).unwrap();
    fs::write(&initial, root).unwrap();

    // Garbage after a sound prefix is an error, not an open attempt.
    fs::write(fixture.audit("execution.receipt"), b"garbage").unwrap();
    assert!(matches!(
        inspect_journal(&fixture.directory, &fixture.public),
        Err(Error::Format)
    ));
    fs::remove_file(fixture.audit("execution.receipt")).unwrap();

    fs::create_dir(&batch).unwrap();
    assert!(matches!(open(), Err(Error::Format)));
    fs::remove_dir(&batch).unwrap();

    // The identity and scope of an attempt cannot change between records.
    let first = fs::read(fixture.audit("0001.audit")).unwrap();
    let swapped = fixture.resign(
        RECORD_DOMAIN,
        &first,
        "expected_application = \"01",
        "expected_application = \"09",
    );
    fs::write(fixture.audit("0001.audit"), swapped).unwrap();
    assert!(matches!(open(), Err(Error::Integrity)));
    fs::write(fixture.audit("0001.audit"), first).unwrap();

    fs::create_dir(fixture.audit("execution.receipt")).unwrap();
    assert_eq!(open().unwrap(), None);
    assert!(matches!(
        inspect_journal(&fixture.directory, &fixture.public),
        Err(Error::Format)
    ));
}

#[test]
fn recovery_reports_an_absent_or_replaced_journal_directory() {
    let fixture = Fixture::new().unwrap();
    let inspect = || inspect_journal(&fixture.directory, &fixture.public);
    assert!(matches!(inspect(), Err(Error::Io(_))));
    fs::write(fixture.directory.join("audit"), b"not a directory").unwrap();
    assert!(matches!(inspect(), Err(Error::Io(_))));
    assert!(matches!(
        inspect_open_mailbox(&fixture.directory, &fixture.public),
        Err(Error::Io(_))
    ));
}

#[cfg(unix)]
#[test]
fn a_publication_that_cannot_be_made_durable_never_reports_success() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |path: &PathBuf, mode| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };
    let refused = Event::Refused(Reason::SlotUnavailable);

    // The first checkpoint and the terminal receipt never replace an existing entry.
    let fixture = Fixture::new().unwrap();
    let mut writer = fixture.journal().unwrap();
    fs::write(fixture.audit("initial.root"), b"occupied").unwrap();
    assert!(matches!(
        writer.append(Event::Requested, requested()),
        Err(Error::Io(_))
    ));
    assert!(matches!(writer.checkpoint(), Err(Error::Incomplete)));

    let fixture = Fixture::new().unwrap();
    let mut writer = fixture.journal().unwrap();
    writer.append(Event::Requested, requested()).unwrap();
    writer.append(refused.clone(), requested()).unwrap();
    fs::write(fixture.audit("execution.receipt"), b"occupied").unwrap();
    assert!(matches!(writer.finish(), Err(Error::Io(_))));

    // Writable but unreadable directories accept entries yet cannot be synced.
    let fixture = Fixture::new().unwrap();
    let audit = fixture.directory.join("audit");
    mode(&fixture.directory, 0o300);
    let mut writer = fixture.journal().unwrap();
    let first = writer.append(Event::Requested, requested());
    mode(&fixture.directory, 0o700);
    assert!(matches!(first, Err(Error::Io(_))));
    // The folder works again, but this journal can no longer vouch for anything.
    assert!(matches!(writer.finish(), Err(Error::Incomplete)));
    fs::remove_dir_all(&audit).unwrap();

    let mut writer = fixture.journal().unwrap();
    writer.append(Event::Requested, requested()).unwrap();
    writer.append(refused, requested()).unwrap();
    mode(&audit, 0o300);
    let finished = writer.finish().map(drop);
    mode(&audit, 0o700);
    assert!(matches!(finished, Err(Error::Io(_))));

    // An unreadable record is a failure, not an absent one.
    let record = fixture.audit("journal.audit");
    fs::remove_file(fixture.audit("execution.receipt")).unwrap();
    mode(&record, 0o000);
    let inspected = inspect_journal(&fixture.directory, &fixture.public).map(drop);
    mode(&record, 0o600);
    assert!(matches!(inspected, Err(Error::Io(_))));
}

#[test]
fn a_terminal_batch_refuses_an_out_of_order_observation() {
    use MailboxEvent::*;
    let fixture = Fixture::new().unwrap();
    let mut writer = fixture.journal().unwrap();
    append_mailbox(
        &mut writer,
        &[
            Requested(mailbox_request(InvocationKind::Call)),
            Committed,
            DispatchFenced,
        ],
    )
    .unwrap();
    assert!(matches!(
        writer.finish_mailbox(
            MAILBOX_SCOPE,
            &[ReplyObserved],
            MailboxOutcome::Unknown(MailboxReason::Interrupted)
        ),
        Err(Error::Integrity)
    ));
    assert_eq!(commits(&fixture.directory).len(), 3);
}

#[test]
fn acceptance_commits_nothing_dispatchable_for_an_invalid_request() {
    let fixture = Fixture::new().unwrap();
    let mut writer = fixture.journal().unwrap();
    let request = MailboxRequest {
        original_epoch: 0,
        ..mailbox_request(InvocationKind::Call)
    };
    assert!(matches!(
        writer.commit_mailbox(request, None, MAILBOX_SCOPE),
        Err(Error::Integrity)
    ));
    assert!(matches!(writer.finish(), Err(Error::Incomplete)));
    assert_eq!(written(&fixture.audit("journal.audit")), b"");
}

#[test]
fn a_terminal_batch_must_end_in_a_terminal_record() {
    use MailboxEvent::*;
    let fixture = Fixture::new().unwrap();
    let mut writer = fixture.journal().unwrap();
    append_mailbox(
        &mut writer,
        &[
            Requested(mailbox_request(InvocationKind::Call)),
            Committed,
            DispatchFenced,
            Delivered,
        ],
    )
    .unwrap();
    drop(writer);
    as_earlier_version(&fixture.directory, &[1, 1, 1, 1]);
    let delivered = fixture.audit("0003.audit");
    let batch = framed(&fs::read(&delivered).unwrap());
    fs::write(fixture.audit("terminal.audit"), batch).unwrap();
    fs::remove_file(delivered).unwrap();
    assert!(matches!(
        inspect_open_mailbox(&fixture.directory, &fixture.public),
        Err(Error::Integrity)
    ));
}

fn staged_run(fixture: &Fixture) -> Result<(AuditJournal, Scope), Error> {
    let mut writer = fixture.journal()?;
    let scope = Scope {
        application: Some(APP),
        expected_boot_bundle: Some(BOOT),
        boot_bundle: Some(BOOT),
        policy: Some(PackageDigest::from_bytes([3; 48])),
        ..requested()
    };
    for event in [
        Event::Requested,
        Event::ApplicationVerified,
        Event::ApplicationPinned,
        Event::BootBundleVerified,
        Event::BootBundlePinned,
    ] {
        writer.observe(event, scope)?;
    }
    Ok((writer, scope))
}

#[test]
fn failed_signer_creation_removes_the_new_log_and_audit_directory()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    for (name, key, certificate) in [
        ("invalid-key", b"not a signing key".as_slice(), None),
        (
            "invalid-certificate",
            fixture.key.as_slice(),
            Some(b"not a certificate".as_slice()),
        ),
    ] {
        let attempt = fixture.directory.join(name);
        fs::create_dir(&attempt)?;
        assert!(
            AuditJournal::create_certified(&attempt, ID, key, certificate, false).is_err(),
            "{name} must refuse creation"
        );
        assert!(
            !attempt.join("audit").exists(),
            "{name} must remove both the log and its parent directory"
        );
    }
    Ok(())
}

#[test]
fn staged_observations_keep_the_journal_signer() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let mut writer = fixture.journal()?;
    let signer = writer.signer_fingerprint();
    writer.observe(Event::Requested, requested())?;
    assert_eq!(writer.signer_fingerprint(), signer);
    let scope = Scope {
        application: Some(APP),
        expected_boot_bundle: Some(BOOT),
        ..requested()
    };
    writer.observe(Event::ApplicationVerified, scope)?;
    assert_eq!(writer.signer_fingerprint(), signer);
    assert!(writer.observe(Event::Ready, scope).is_err());
    assert_eq!(writer.signer_fingerprint(), signer);
    assert!(matches!(
        inspect_journal(&fixture.directory, &fixture.public)?,
        Recovery::Incomplete
    ));
    Ok(())
}

#[test]
fn unread_boot_images_are_recorded_and_need_a_guest_that_had_booted_them()
-> Result<(), Box<dyn std::error::Error>> {
    let saved = Machine {
        snapshot: Some(BOOT),
        ..MACHINE
    };
    for (verified, machine, accepted) in [
        (Event::BootManifestVerified, saved, true),
        (Event::BootManifestVerified, MACHINE, false),
        // As receipts of warm launches were before images could go unread.
        (Event::BootBundleVerified, saved, true),
    ] {
        let fixture = Fixture::new()?;
        let mut writer = fixture.journal()?;
        let scope = Scope {
            application: Some(APP),
            expected_boot_bundle: Some(BOOT),
            boot_bundle: Some(BOOT),
            policy: Some(PackageDigest::from_bytes([3; 48])),
            ..requested()
        };
        for event in [
            Event::Requested,
            Event::ApplicationVerified,
            Event::ApplicationPinned,
            verified.clone(),
            Event::BootBundlePinned,
        ] {
            writer.observe(event, scope)?;
        }
        let admitted = audit!(writer, Event::Admitted(machine), scope);
        assert_eq!(admitted.is_ok(), accepted, "{verified:?} {machine:?}");
    }
    Ok(())
}

#[test]
fn new_firecracker_receipts_require_and_bind_the_provider() -> Result<(), Box<dyn std::error::Error>>
{
    for (backend, name) in [
        (
            Backend::LinuxFirecrackerBubblewrap,
            "linux_firecracker_bubblewrap",
        ),
        (
            Backend::LinuxFirecrackerBuiltin,
            "linux_firecracker_builtin",
        ),
    ] {
        let machine = Machine { backend, ..MACHINE };
        let fixture = Fixture::new()?;
        let (mut writer, scope) = staged_run(&fixture)?;
        writer.append(Event::Admitted(machine), scope)?;
        writer.observe(Event::Started(machine), scope)?;
        writer.append(Event::Ready, scope)?;
        writer.append(Event::GuestPoweredOff, scope)?;
        let receipt = writer.finish()?;
        let verified = verify_receipt(&receipt.bytes()?, &fixture.public, None)?;
        assert_eq!(verified.machine(), Some(machine));
        assert!(verified.events().contains(&Event::Admitted(machine)));
        assert!(verified.events().contains(&Event::Started(machine)));
        for record in verified.structured_records().skip(5).take(2) {
            assert_eq!(record?["event"]["detail"]["backend"].as_str(), Some(name));
        }
    }

    let fixture = Fixture::new()?;
    let (mut writer, scope) = staged_run(&fixture)?;
    let legacy = Machine {
        backend: Backend::LinuxFirecracker,
        ..MACHINE
    };
    assert!(matches!(
        writer.append(Event::Admitted(legacy), scope),
        Err(Error::Integrity)
    ));

    let fixture = Fixture::new()?;
    let (mut writer, scope) = staged_run(&fixture)?;
    let admitted = Machine {
        backend: Backend::LinuxFirecrackerBubblewrap,
        ..MACHINE
    };
    let started = Machine {
        backend: Backend::LinuxFirecrackerBuiltin,
        ..MACHINE
    };
    writer.append(Event::Admitted(admitted), scope)?;
    assert!(matches!(
        writer.observe(Event::Started(started), scope),
        Err(Error::Integrity)
    ));
    Ok(())
}

#[test]
fn observations_become_durable_together_with_the_record_that_follows()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let (mut writer, scope) = staged_run(&fixture)?;
    // Signed and chained, but nothing is evidence until the next append.
    assert_eq!(written(&fixture.audit("journal.audit")), b"");
    assert!(!fixture.audit("initial.root").exists());
    assert!(matches!(
        inspect_journal(&fixture.directory, &fixture.public)?,
        Recovery::Incomplete
    ));
    audit!(writer, Event::Admitted(MACHINE), scope)?;
    // One commit for the whole group, and the anchor over the first record alone.
    assert_eq!(commits(&fixture.directory).len(), 1);
    writer.observe(Event::Started(MACHINE), scope)?;
    audit!(writer, Event::Ready, scope)?;
    audit!(writer, Event::GuestPoweredOff, scope)?;
    let receipt = writer.finish()?;
    let anchor = verify_checkpoint(&fs::read(fixture.audit("initial.root"))?, &fixture.public)?;
    assert_eq!(anchor.record_count(), 1);
    let verified = verify_receipt(&receipt.bytes()?, &fixture.public, Some(&anchor))?;
    assert_eq!(verified.outcome(), Outcome::ConfirmedStop);
    assert_eq!(verified.events().len(), 9);
    assert_eq!(commits(&fixture.directory).len(), 3);
    assert!(matches!(
        inspect_journal(&fixture.directory, &fixture.public)?,
        Recovery::Closed(_)
    ));
    Ok(())
}

#[test]
fn finishing_makes_staged_observations_durable_and_the_refusal_still_closes()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let mut writer = fixture.journal()?;
    writer.observe(Event::Requested, requested())?;
    audit!(
        writer,
        Event::Refused(Reason::ClockUnavailable),
        requested()
    )?;
    let receipt = writer.finish()?;
    assert_eq!(commits(&fixture.directory).len(), 1);
    let verified = verify_receipt(&receipt.bytes()?, &fixture.public, None)?;
    assert_eq!(
        verified.outcome(),
        Outcome::Refused(Reason::ClockUnavailable)
    );
    // Staged records alone are committed by finishing, not lost.
    let other = Fixture::new()?;
    let (writer, _) = staged_run(&other)?;
    assert!(matches!(
        writer.finish(),
        Err(Error::Incomplete | Error::Integrity)
    ));
    assert_eq!(commits(&other.directory).len(), 1);
    Ok(())
}

#[test]
fn a_damaged_group_of_records_is_never_read_as_evidence() -> Result<(), Box<dyn std::error::Error>>
{
    let fixture = Fixture::new()?;
    let (mut writer, scope) = staged_run(&fixture)?;
    audit!(writer, Event::Admitted(MACHINE), scope)?;
    as_earlier_version(&fixture.directory, &[6]);
    let group = fixture.audit("0000-0005.audit");
    let bytes = fs::read(&group)?;
    let inspect = || inspect_journal(&fixture.directory, &fixture.public);
    assert!(matches!(inspect()?, Recovery::Incomplete));
    // Fewer records than the name claims, or more.
    fs::write(&group, &bytes[..bytes.len() / 2])?;
    assert!(inspect().is_err());
    fs::write(&group, [&bytes[..], &bytes[..]].concat())?;
    assert!(inspect().is_err());
    fs::write(&group, &bytes)?;
    // A name that skips a record, overlaps another file, or is not a record name.
    for name in [
        "0001.audit",
        "0003-0004.audit",
        "0000-0000.audit",
        "00x1.audit",
        "01.audit",
    ] {
        fs::write(fixture.audit(name), b"x")?;
        assert!(inspect().is_err(), "{name}");
        fs::remove_file(fixture.audit(name))?;
    }
    assert!(matches!(inspect()?, Recovery::Incomplete));
    Ok(())
}

/// A fenced call, and its log as it was after each of the three commits.
fn fenced_call(fixture: &Fixture, attempt: &Path) -> Vec<Vec<u8>> {
    use MailboxEvent::*;
    fs::create_dir(attempt).unwrap();
    let mut writer = AuditJournal::create(attempt, ID, &fixture.key).unwrap();
    [
        Requested(mailbox_request(InvocationKind::Call)),
        Committed,
        DispatchFenced,
    ]
    .map(|event| {
        append_mailbox(&mut writer, &[event]).unwrap();
        written(&attempt.join("audit/journal.audit"))
    })
    .into()
}

#[test]
fn a_commit_cut_short_anywhere_is_never_a_record_and_never_replayed() {
    let fixture = Fixture::new().unwrap();
    let dir = fixture.directory.join(ID);
    let logs = fenced_call(&fixture, &dir);
    let log = dir.join("audit/journal.audit");
    let (before, whole) = (&logs[1], &logs[2]);
    let assert_torn = |bytes: &[u8]| {
        fs::write(&log, bytes).unwrap();
        assert_eq!(inspect_open_mailbox(&dir, &fixture.public).unwrap(), None);
        assert!(matches!(
            inspect_journal(&dir, &fixture.public).unwrap(),
            Recovery::Incomplete
        ));
        assert!(matches!(
            AuditJournal::reauthorize_mailbox(&dir, ID, &fixture.key, MAILBOX_SCOPE, 1),
            Err(Error::Incomplete)
        ));
        assert!(matches!(
            AuditJournal::close_interrupted_mailbox(&dir, ID, &fixture.key, MAILBOX_SCOPE),
            Err(Error::Incomplete)
        ));
        assert_eq!(fs::read(&log).unwrap(), bytes, "recovery wrote to the log");
    };
    // Simulated on-disk prefixes, not a power-cut experiment. Include every
    // partial write of the last frame that left a mark, even inside its
    // header/digest: over the reserved zeros, and at the end of a full log.
    let reserved = whole.len() + 4096;
    let marked = before.len() + whole[before.len()..].iter().position(|b| *b != 0).unwrap();
    for end in marked + 1..whole.len() {
        assert_torn(&whole[..end]);
        // Zeros the digest itself ends in are not missing.
        if whole[end..].iter().any(|byte| *byte != 0) {
            let mut partial = whole[..end].to_vec();
            partial.resize(reserved, 0);
            assert_torn(&partial);
        }
    }
    // Blocks can reach the disk in any order, so the start can be what is missing.
    for missing in [4, 512, whole.len() - before.len() - 48] {
        let mut partial = whole.clone();
        partial[before.len()..][..missing].fill(0);
        partial.resize(reserved, 0);
        assert_torn(&partial);
    }
    // A commit that left no mark was never reported: it reads as not begun.
    for length in [before.len(), before.len() + 2, whole.len(), reserved] {
        let mut unmarked = before.clone();
        unmarked.resize(length, 0);
        fs::write(&log, unmarked).unwrap();
        assert_eq!(
            inspect_open_mailbox(&dir, &fixture.public)
                .unwrap()
                .expect("the commits before it are inspectable")
                .phase,
            MailboxPhase::CommittedBeforeDispatch
        );
    }
    fs::write(&log, whole).unwrap();
    assert_eq!(
        inspect_open_mailbox(&dir, &fixture.public)
            .unwrap()
            .expect("the complete final frame is inspectable")
            .phase,
        MailboxPhase::DispatchFenced
    );
}

#[test]
fn damage_that_an_interrupted_write_cannot_explain_is_refused() {
    let fixture = Fixture::new().unwrap();
    let dir = fixture.directory.join(ID);
    let logs = fenced_call(&fixture, &dir);
    let log = dir.join("audit/journal.audit");
    let whole = &logs[2];
    let inspect = |bytes: &[u8]| {
        fs::write(&log, bytes).unwrap();
        inspect_open_mailbox(&dir, &fixture.public)
    };
    // Each commit but the last, damaged, and a first commit that is missing.
    for end in [logs[0].len(), logs[1].len()] {
        let mut damaged = whole.clone();
        damaged[end - 1] ^= 1;
        assert!(matches!(inspect(&damaged), Err(Error::Integrity)));
    }
    assert!(inspect(&whole[logs[0].len()..]).is_err());
    // Digests anyone can compute never stand in for the signatures.
    fs::write(&log, whole).unwrap();
    let mut payloads = commits(&dir);
    *payloads[2].last_mut().unwrap() ^= 1;
    let forged: Vec<u8> = payloads
        .iter()
        .flat_map(|payload| commit(payload))
        .collect();
    assert!(matches!(inspect(&forged), Err(Error::Signature)));
    // A commit whose contents are not a list of records.
    let malformed = [&logs[1][..], &commit(b"x")].concat();
    assert!(matches!(inspect(&malformed), Err(Error::Format)));

    // Beside a receipt, which is written last, a short log is not an interruption.
    inspect(whole).unwrap();
    AuditJournal::close_interrupted_mailbox(&dir, ID, &fixture.key, MAILBOX_SCOPE).unwrap();
    let closed = fs::read(&log).unwrap();
    fs::write(&log, &closed[..closed.len() - 1]).unwrap();
    assert!(matches!(
        inspect_journal(&dir, &fixture.public),
        Err(Error::Integrity)
    ));
    fs::write(&log, closed).unwrap();
    assert!(matches!(
        inspect_journal(&dir, &fixture.public).unwrap(),
        Recovery::Closed(_)
    ));
}

#[test]
fn an_attempt_from_an_earlier_version_continues_in_the_log() {
    let fixture = Fixture::new().unwrap();
    let dir = fixture.directory.join(ID);
    fenced_call(&fixture, &dir);
    as_earlier_version(&dir, &[1, 1, 1]);
    AuditJournal::close_interrupted_mailbox(&dir, ID, &fixture.key, MAILBOX_SCOPE).unwrap();
    // Only what this version added is in the log, and both parts are needed.
    assert_eq!(commits(&dir).len(), 1);
    let inspect = || inspect_journal(&dir, &fixture.public);
    let Recovery::Closed(receipt) = inspect().unwrap() else {
        panic!("expected a verified terminal receipt");
    };
    assert_eq!(receipt.events().len(), 4);
    fs::remove_file(dir.join("audit/journal.audit")).unwrap();
    assert!(matches!(inspect(), Err(Error::Integrity)));
}

#[test]
fn a_writer_refuses_a_log_that_another_has_written_to() {
    let fixture = Fixture::new().unwrap();
    let mut writer = fixture.journal().unwrap();
    writer.append(Event::Requested, requested()).unwrap();
    let log = fixture.audit("journal.audit");
    let other = fs::read(&log).unwrap().repeat(2);
    fs::write(&log, &other).unwrap();
    assert!(matches!(
        writer.append(Event::Refused(Reason::SlotUnavailable), requested()),
        Err(Error::Integrity)
    ));
    assert_eq!(fs::read(&log).unwrap(), other);
}

#[test]
fn a_log_outgrows_its_reserved_space_and_gives_back_what_is_left() {
    let size = |fixture: &Fixture| fs::metadata(fixture.audit("journal.audit")).unwrap().len();
    let fixture = Fixture::new().unwrap();
    let mut writer = fixture.journal().unwrap();
    let reserved = size(&fixture);
    writer.append(Event::Requested, requested()).unwrap();
    // Overwriting is the point: a commit must not change the file's length.
    assert_eq!(size(&fixture), reserved);
    writer
        .append(Event::Refused(Reason::SlotUnavailable), requested())
        .unwrap();
    writer.finish().unwrap();
    let log = fixture.audit("journal.audit");
    assert_eq!(fs::read(&log).unwrap(), written(&log));

    // A crash can bring the spare zeros back beside the receipt.
    let file = fs::OpenOptions::new().write(true).open(&log).unwrap();
    file.set_len(reserved).unwrap();
    assert!(matches!(
        inspect_journal(&fixture.directory, &fixture.public).unwrap(),
        Recovery::Closed(_)
    ));

    // Repeated readmission fills the space, and the log goes on past it.
    let fixture = Fixture::new().unwrap();
    let dir = fixture.directory.join(ID);
    fs::create_dir(&dir).unwrap();
    let mut writer = AuditJournal::create(&dir, ID, &fixture.key).unwrap();
    let request = mailbox_request(InvocationKind::Cast);
    writer.commit_mailbox(request, None, MAILBOX_SCOPE).unwrap();
    let log = dir.join("audit/journal.audit");
    let mut epoch = 0;
    while fs::metadata(&log).unwrap().len() == reserved {
        epoch += 1;
        AuditJournal::reauthorize_mailbox(&dir, ID, &fixture.key, MAILBOX_SCOPE, epoch).unwrap();
    }
    assert_eq!(fs::read(&log).unwrap(), written(&log));
    assert_eq!(
        inspect_open_mailbox(&dir, &fixture.public)
            .unwrap()
            .expect("every commit is still there")
            .phase,
        MailboxPhase::CommittedBeforeDispatch
    );
}

/// A request signed by a fresh software key, and the record that names its sender.
fn signed(request: MailboxRequest) -> Result<(MailboxRequest, Sender), Box<dyn std::error::Error>> {
    let operation = match request.kind {
        InvocationKind::Call => SignedOperation::Call,
        InvocationKind::Cast => SignedOperation::Cast,
        InvocationKind::Run => SignedOperation::Run,
    };
    signed_as(operation, request)
}

/// The same, over a header that asks for `operation`.
fn signed_as(
    operation: SignedOperation,
    request: MailboxRequest,
) -> Result<(MailboxRequest, Sender), Box<dyn std::error::Error>> {
    let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)?;
    let signer = tm_keys::Signer::load(pair.to_pkcs8v1()?.as_ref())?;
    let header = SignedHeader {
        operation,
        host: [8; 48],
        run: [9; 16],
        workload: request.workload_id,
        epoch: request.original_epoch,
        message: request.message_id,
        expiry: 0,
        commitment: [10; 48],
    }
    .encode();
    let sender = Sender {
        name: "ci".into(),
        public_key: signer.public_key().to_vec(),
    };
    let request = MailboxRequest {
        sender: Some(SignedBy {
            header: header.to_vec(),
            key_id: PackageDigest::of(signer.public_key()),
            signature: signer.sign(&header)?.to_vec(),
        }),
        ..request
    };
    Ok((request, sender))
}

#[test]
fn a_receipt_names_a_verified_sender_and_holds_no_body() -> Result<(), Box<dyn std::error::Error>> {
    use MailboxEvent::*;
    let fixture = Fixture::new()?;
    let mut writer = fixture.journal()?;
    let (request, sender) = signed(mailbox_request(InvocationKind::Call))?;
    append_mailbox(
        &mut writer,
        &[
            Requested(request.clone()),
            SenderVerified(sender.clone()),
            Committed,
            Terminal(MailboxOutcome::Failed(MailboxReason::Unavailable)),
        ],
    )?;
    let receipt = writer.finish()?;
    let verified = verify_receipt(&receipt.bytes()?, &fixture.public, None)?;
    assert_eq!(verified.mailbox_request(), Some(&request));
    assert_eq!(verified.mailbox_sender(), Some(&sender));
    Ok(())
}

#[test]
fn a_signature_that_does_not_cover_the_request_is_never_recorded_as_verified()
-> Result<(), Box<dyn std::error::Error>> {
    use MailboxEvent::*;
    let (request, sender) = signed(mailbox_request(InvocationKind::Call))?;
    let (other, stranger) = signed(mailbox_request(InvocationKind::Call))?;
    let mut tampered = request.clone();
    tampered.sender.as_mut().ok_or("signed")?.signature[0] ^= 1;
    let forged = [
        // Another key's public half.
        (request.clone(), stranger),
        // A changed signature.
        (tampered, sender.clone()),
        // A signature over another message.
        (
            MailboxRequest {
                message_id: [11; 16],
                ..request.clone()
            },
            sender.clone(),
        ),
        // No signature at all.
        (
            MailboxRequest {
                sender: None,
                ..other
            },
            sender.clone(),
        ),
    ];
    for (request, sender) in forged {
        let fixture = Fixture::new()?;
        let mut writer = fixture.journal()?;
        append_mailbox(&mut writer, &[Requested(request)])?;
        assert!(append_mailbox(&mut writer, &[SenderVerified(sender)]).is_err());
    }
    // Signed work is not accepted until its sender is verified.
    let fixture = Fixture::new()?;
    let mut writer = fixture.journal()?;
    append_mailbox(&mut writer, &[Requested(request)])?;
    assert!(append_mailbox(&mut writer, &[Committed]).is_err());
    Ok(())
}

#[test]
fn a_control_record_names_its_sender_or_says_the_key_is_unverified()
-> Result<(), Box<dyn std::error::Error>> {
    let (request, sender) =
        signed_as(SignedOperation::Stop, mailbox_request(InvocationKind::Call))?;
    let signed = request.sender.ok_or("signed")?;
    let stop = |by, decision| Event::MailboxStop {
        run: [9; 16],
        by,
        decision,
    };
    let refused = MailboxControlDecision::Refused(MailboxReason::WrongCaller);
    let claimed = Actor {
        signed: signed.clone(),
        sender: None,
    };
    let named = Actor {
        signed: signed.clone(),
        sender: Some(sender.clone()),
    };

    for (by, decision, shown) in [
        (claimed.clone(), refused, None),
        (
            named.clone(),
            MailboxControlDecision::Authorized,
            Some(&sender),
        ),
    ] {
        let fixture = Fixture::new()?;
        let mut writer = fixture.journal()?;
        writer.append(stop(by, decision), MAILBOX_SCOPE)?;
        let receipt = writer.finish()?;
        let verified = verify_receipt(&receipt.bytes()?, &fixture.public, None)?;
        assert_eq!(verified.mailbox_sender(), shown);
    }

    let mut forged = named;
    forged.signed.signature[0] ^= 1;
    for (by, decision) in [
        // Nothing is allowed to a key that was not checked.
        (claimed, MailboxControlDecision::Authorized),
        (forged, refused),
    ] {
        let fixture = Fixture::new()?;
        let mut writer = fixture.journal()?;
        assert!(writer.append(stop(by, decision), MAILBOX_SCOPE).is_err());
    }
    Ok(())
}

#[test]
fn a_signature_is_not_evidence_of_any_other_action() -> Result<(), Box<dyn std::error::Error>> {
    use MailboxEvent::*;
    let request = mailbox_request(InvocationKind::Call);
    // A cast's signature under a call.
    let (other, sender) = signed_as(SignedOperation::Cast, request.clone())?;
    let fixture = Fixture::new()?;
    let mut writer = fixture.journal()?;
    append_mailbox(&mut writer, &[Requested(other)])?;
    assert!(append_mailbox(&mut writer, &[SenderVerified(sender)]).is_err());
    let authorized = MailboxControlDecision::Authorized;
    for (operation, run) in [
        // A call's signature does not stop a machine,
        (SignedOperation::Call, [9; 16]),
        // nor does a stop signed for another run.
        (SignedOperation::Stop, [4; 16]),
    ] {
        let (other, sender) = signed_as(operation, request.clone())?;
        let by = Actor {
            signed: other.sender.ok_or("signed")?,
            sender: Some(sender),
        };
        let fixture = Fixture::new()?;
        let mut writer = fixture.journal()?;
        let stop = Event::MailboxStop {
            run,
            by,
            decision: authorized,
        };
        assert!(writer.append(stop, MAILBOX_SCOPE).is_err(), "{operation:?}");
    }
    Ok(())
}

/// An unverified requester, for control records that refused one.
fn claimed_by(operation: SignedOperation) -> Result<Actor, Box<dyn std::error::Error>> {
    Ok(Actor {
        sender: None,
        ..named_by(operation)?
    })
}

fn named_by(operation: SignedOperation) -> Result<Actor, Box<dyn std::error::Error>> {
    let (request, sender) = signed_as(operation, mailbox_request(InvocationKind::Call))?;
    Ok(Actor {
        signed: request.sender.ok_or("signed")?,
        sender: Some(sender),
    })
}

/// The most `senders.toml` allows a name, on the records that carry the most.
#[test]
fn a_record_has_room_for_the_longest_sender_name() -> Result<(), Box<dyn std::error::Error>> {
    let long = |operation| -> Result<Actor, Box<dyn std::error::Error>> {
        let mut by = named_by(operation)?;
        by.sender.as_mut().ok_or("sender")?.name = "a".repeat(64);
        Ok(by)
    };
    let authorized = MailboxControlDecision::Authorized;
    for event in [
        Event::MailboxStop {
            run: [9; 16],
            by: long(SignedOperation::Stop)?,
            decision: authorized,
        },
        Event::MailboxCancel {
            invocation: [1; 16],
            by: long(SignedOperation::Cancel)?,
            decision: authorized,
        },
        Event::MailboxObservation {
            invocation: [1; 16],
            by: long(SignedOperation::Attach)?,
            decision: tm_audit::ObservationDecision::Authorized,
        },
    ] {
        let fixture = Fixture::new()?;
        fixture.journal()?.append(event, MAILBOX_SCOPE)?;
    }
    Ok(())
}

#[test]
fn staged_observations_wait_for_the_framed_decision_commit() {
    let fixture = Fixture::new().unwrap();
    let mut writer = fixture.journal().unwrap();
    writer.observe(Event::Requested, requested()).unwrap();
    let log = fixture.audit("journal.audit");
    assert!(written(&log).is_empty());
    assert!(matches!(
        inspect_journal(&fixture.directory, &fixture.public).unwrap(),
        Recovery::Incomplete
    ));

    writer
        .append(Event::Refused(Reason::SlotUnavailable), requested())
        .unwrap();
    let bytes = written(&log);
    assert_eq!(commits(&fixture.directory).len(), 1);
    assert!(bytes.len() > 52, "one framed signed batch");
    writer.finish().unwrap();
    assert!(matches!(
        inspect_journal(&fixture.directory, &fixture.public).unwrap(),
        Recovery::Closed(_)
    ));
    let mut damaged = bytes;
    *damaged.last_mut().unwrap() ^= 1;
    fs::write(&log, damaged).unwrap();
    assert!(matches!(
        inspect_journal(&fixture.directory, &fixture.public),
        Err(Error::Integrity)
    ));
}

#[test]
fn failed_decision_write_poisons_writer_and_cannot_seal_a_receipt() {
    let fixture = Fixture::new().unwrap();
    let mut writer = fixture.journal().unwrap();
    writer.observe(Event::Requested, requested()).unwrap();
    let log = fixture.audit("journal.audit");
    fs::rename(&log, fixture.audit("kept")).unwrap();
    assert!(
        writer
            .append(Event::Refused(Reason::SlotUnavailable), requested())
            .is_err()
    );
    fs::rename(fixture.audit("kept"), &log).unwrap();
    assert!(matches!(
        writer.append(Event::Refused(Reason::SlotUnavailable), requested()),
        Err(Error::Incomplete)
    ));
    assert!(matches!(writer.finish(), Err(Error::Incomplete)));
    assert!(!fixture.audit("execution.receipt").exists());
    assert!(written(&log).is_empty());
}

/// A chunk entry's tag, direction, sender, number, length, digest and predecessor.
const CHUNK_LEN: usize = 1 + 1 + 4 + 8 + 4 + 48 + 48;

/// An open plain run whose dispatch fence is durable, and its folder.
fn fenced(fixture: &Fixture) -> (PathBuf, AuditJournal) {
    let dir = fixture.directory.join(ID);
    fs::create_dir(&dir).unwrap();
    let mut writer = AuditJournal::create(&dir, ID, &fixture.key).unwrap();
    writer
        .commit_mailbox(mailbox_request(InvocationKind::Run), None, MAILBOX_SCOPE)
        .unwrap();
    append_mailbox(&mut writer, &[MailboxEvent::DispatchFenced]).unwrap();
    (dir, writer)
}

fn chunk(number: u64) -> Chunk {
    Chunk {
        direction: Direction::Input,
        sender: 1,
        number,
        length: 5,
        digest: PackageDigest::of(&number.to_be_bytes()),
    }
}

fn phase(dir: &Path, fixture: &Fixture) -> Result<Option<MailboxPhase>, Error> {
    Ok(inspect_open_mailbox(dir, &fixture.public)?.map(|open| open.phase))
}

#[test]
fn chunks_far_past_thirty_two_records_recover() {
    let fixture = Fixture::new().unwrap();
    let (dir, mut writer) = fenced(&fixture);
    for number in 0..10_000 {
        writer.chunk(chunk(number)).unwrap();
        if number % 100 == 99 {
            writer.sync().unwrap();
        }
    }
    writer.sign_chain().unwrap();
    assert_eq!(
        phase(&dir, &fixture).unwrap(),
        Some(MailboxPhase::DispatchFenced)
    );
    // Positions count records and chunks together.
    let root = fs::read(dir.join("audit/chain.root")).unwrap();
    let root = verify_checkpoint(&root, &fixture.public).unwrap();
    assert_eq!(root.record_count(), 3 + 10_000);
    append_mailbox(&mut writer, &[MailboxEvent::Delivered]).unwrap();
    writer.chunk(chunk(10_000)).unwrap();
    writer.sign_chain().unwrap();
    assert_eq!(
        phase(&dir, &fixture).unwrap(),
        Some(MailboxPhase::DispatchFenced)
    );
}

#[test]
fn a_chunk_needs_a_fenced_open_message() {
    let fixture = Fixture::new().unwrap();
    let mut writer = fixture.journal().unwrap();
    assert!(matches!(writer.chunk(chunk(0)), Err(Error::Integrity)));
    writer
        .commit_mailbox(mailbox_request(InvocationKind::Run), None, MAILBOX_SCOPE)
        .unwrap();
    assert!(matches!(writer.chunk(chunk(0)), Err(Error::Integrity)));
    append_mailbox(&mut writer, &[MailboxEvent::DispatchFenced]).unwrap();
    writer.chunk(chunk(0)).unwrap();
    // Output has no sender.
    for direction in [Direction::Stdout, Direction::Stderr] {
        let output = Chunk {
            direction,
            ..chunk(1)
        };
        assert!(matches!(writer.chunk(output), Err(Error::Integrity)));
        writer
            .chunk(Chunk {
                sender: 0,
                ..output
            })
            .unwrap();
    }
    let failed = MailboxEvent::Terminal(MailboxOutcome::Failed(MailboxReason::GuestFailed));
    append_mailbox(&mut writer, &[failed]).unwrap();
    assert!(matches!(writer.chunk(chunk(2)), Err(Error::Integrity)));
}

#[test]
fn a_misplaced_chunk_is_refused_when_read() {
    let fixture = Fixture::new().unwrap();
    let (dir, mut writer) = fenced(&fixture);
    writer.chunk(chunk(0)).unwrap();
    writer.sync().unwrap();
    drop(writer);
    let log = dir.join("audit/journal.audit");
    let payloads = commits(&dir);
    let read = |payloads: &[&[u8]]| {
        let frames: Vec<u8> = payloads
            .iter()
            .flat_map(|payload| commit(payload))
            .collect();
        fs::write(&log, frames).unwrap();
        phase(&dir, &fixture)
    };
    let [accepted, fence, chunks] = &payloads[..] else {
        panic!("three commits");
    };
    assert!(read(&[accepted, fence, chunks]).unwrap().is_some());
    // The fence's digest is what the chunk names, so relink it to the acceptance.
    let mut accepted_records = accepted.as_slice();
    take(&mut accepted_records);
    take(&mut accepted_records);
    let last = take(&mut accepted_records);
    let mut unfenced = chunks.clone();
    let predecessor = unfenced.len() - 48;
    unfenced[predecessor..].copy_from_slice(PackageDigest::of(&last).as_bytes());
    assert!(matches!(
        read(&[accepted, &unfenced]),
        Err(Error::Integrity)
    ));
    // Neither a cut entry nor one of another shape is a chunk.
    for bad in [&chunks[4..chunks.len() - 1], &[2, 3]] {
        assert!(matches!(
            read(&[accepted, fence, &framed(bad)]),
            Err(Error::Format)
        ));
    }
}

#[test]
fn a_cut_frame_of_chunks_reads_as_unfinished() {
    let fixture = Fixture::new().unwrap();
    let (dir, mut writer) = fenced(&fixture);
    let log = dir.join("audit/journal.audit");
    writer.chunk(chunk(0)).unwrap();
    // A signature over what came before the cut does not make it damage.
    writer.sign_chain().unwrap();
    let before = written(&log).len();
    for number in 1..100 {
        writer.chunk(chunk(number)).unwrap();
    }
    writer.sync().unwrap();
    let whole = written(&log);
    for end in [before + 1, (before + whole.len()) / 2, whole.len() - 1] {
        fs::write(&log, &whole[..end]).unwrap();
        assert!(matches!(
            inspect_journal(&dir, &fixture.public).unwrap(),
            Recovery::Incomplete
        ));
        // One zero byte is no mark of a commit that never finished.
        let expected = (end == before + 1).then_some(MailboxPhase::DispatchFenced);
        assert_eq!(phase(&dir, &fixture).unwrap(), expected);
    }
}

#[test]
fn a_changed_dropped_or_swapped_chunk_is_refused() {
    let fixture = Fixture::new().unwrap();
    let (dir, mut writer) = fenced(&fixture);
    for number in 0..4 {
        writer.chunk(chunk(number)).unwrap();
    }
    writer.sign_chain().unwrap();
    drop(writer);
    let log = dir.join("audit/journal.audit");
    let whole = written(&log);
    let mut payloads = commits(&dir);
    let entries: Vec<Vec<u8>> = {
        let last = payloads.pop().unwrap();
        last.chunks(4 + CHUNK_LEN).map(<[u8]>::to_vec).collect()
    };
    let kept: Vec<u8> = payloads
        .iter()
        .flat_map(|payload| commit(payload))
        .collect();
    assert_eq!([&kept[..], &commit(&entries.concat())].concat(), whole);
    let refused = |log_bytes: &[u8]| {
        fs::write(&log, log_bytes).unwrap();
        assert!(matches!(phase(&dir, &fixture), Err(Error::Integrity)));
        assert!(matches!(
            inspect_journal(&dir, &fixture.public),
            Err(Error::Integrity)
        ));
        assert!(matches!(
            AuditJournal::close_interrupted_mailbox(&dir, ID, &fixture.key, MAILBOX_SCOPE),
            Err(Error::Integrity)
        ));
    };
    for at in 0..entries.len() {
        // After the length, tag, direction, sender, number and length.
        let mut changed = entries.clone();
        changed[at][4 + 18] ^= 1;
        refused(&[&kept[..], &commit(&changed.concat())].concat());
        let mut dropped = entries.clone();
        dropped.remove(at);
        refused(&[&kept[..], &commit(&dropped.concat())].concat());
        for other in 0..at {
            let mut swapped = entries.clone();
            swapped.swap(at, other);
            refused(&[&kept[..], &commit(&swapped.concat())].concat());
        }
    }
    // What the signature counts was durable, so its loss is no interrupted write.
    refused(&kept);
    refused(&whole[..whole.len() - 1]);
    refused(&[]);
    fs::write(&log, whole).unwrap();
    assert!(phase(&dir, &fixture).unwrap().is_some());
}

#[test]
fn a_chain_signature_must_be_this_attempts_own() {
    let fixture = Fixture::new().unwrap();
    let (dir, mut writer) = fenced(&fixture);
    writer.sign_chain().unwrap();
    drop(writer);
    let root = dir.join("audit/chain.root");
    let ours = fs::read(&root).unwrap();
    let foreign = fixture.resign(ROOT_DOMAIN, &ours, ID, &"0".repeat(32));
    fs::write(&root, foreign).unwrap();
    assert!(matches!(phase(&dir, &fixture), Err(Error::Integrity)));
    fs::write(&root, &ours[1..]).unwrap();
    assert!(phase(&dir, &fixture).is_err());
    fs::remove_file(&root).unwrap();
    fs::create_dir(&root).unwrap();
    assert!(matches!(phase(&dir, &fixture), Err(Error::Format)));
    fs::remove_dir(&root).unwrap();
    // One that was never put in place is not read.
    fs::write(&root, ours).unwrap();
    fs::write(dir.join("audit/.pending-root"), b"torn").unwrap();
    assert!(phase(&dir, &fixture).unwrap().is_some());
}

#[test]
fn only_the_newest_chain_signature_is_kept() {
    let fixture = Fixture::new().unwrap();
    let (dir, mut writer) = fenced(&fixture);
    let log = dir.join("audit/journal.audit");
    // A signature that a crash left unfinished does not stop the next.
    fs::write(dir.join("audit/.pending-root"), b"torn").unwrap();
    let before = written(&log).len();
    for round in 0..3 {
        for number in 0..10 {
            writer.chunk(chunk(round * 10 + number)).unwrap();
        }
        writer.sign_chain().unwrap();
    }
    let mut names: Vec<_> = fs::read_dir(dir.join("audit"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["chain.root", "initial.root", "journal.audit"]);
    let frames = 3 * (4 + 48);
    assert_eq!(written(&log).len() - before, 30 * (CHUNK_LEN + 4) + frames);
}

#[test]
fn a_failed_append_publishes_nothing() {
    let fixture = Fixture::new().unwrap();
    let (dir, mut writer) = fenced(&fixture);
    let log = dir.join("audit/journal.audit");
    fs::rename(&log, dir.join("kept")).unwrap();
    writer.chunk(chunk(0)).unwrap();
    assert!(matches!(writer.sync(), Err(Error::Io(_))));
    fs::rename(dir.join("kept"), &log).unwrap();
    assert!(matches!(writer.chunk(chunk(1)), Err(Error::Incomplete)));
    assert!(matches!(writer.sync(), Err(Error::Incomplete)));
    assert!(matches!(writer.sign_chain(), Err(Error::Incomplete)));
    assert!(
        writer
            .finish_mailbox(
                MAILBOX_SCOPE,
                &[],
                MailboxOutcome::Unknown(MailboxReason::Interrupted)
            )
            .is_err()
    );
    assert!(!dir.join("audit/chain.root").exists());
    assert!(!dir.join("audit/execution.receipt").exists());
}

#[test]
fn a_chain_signature_that_cannot_be_kept_ends_the_writer() {
    let fixture = Fixture::new().unwrap();
    let (dir, mut writer) = fenced(&fixture);
    fs::create_dir(dir.join("audit/chain.root")).unwrap();
    writer.chunk(chunk(0)).unwrap();
    assert!(matches!(writer.sign_chain(), Err(Error::Io(_))));
    assert!(matches!(writer.chunk(chunk(1)), Err(Error::Incomplete)));
}

/// Give the fenced run of `fixture` the chunks of three streams, and count them.
fn streamed(writer: &mut AuditJournal, chunks: u64) -> Vec<StreamTotal> {
    let mut totals = [
        (Direction::Input, 0),
        (Direction::Input, 1),
        (Direction::Stdout, 0),
    ]
    .map(|(direction, sender)| StreamTotal {
        direction,
        sender,
        chunks: 0,
        bytes: 0,
    });
    for number in 0..chunks {
        // An uneven share, so that no two totals are alike.
        let total = &mut totals[[0, 1, 1, 2, 2, 2][number as usize % 6]];
        let length = number as u32 % 1000;
        writer
            .chunk(Chunk {
                direction: total.direction,
                sender: total.sender,
                length,
                ..chunk(number)
            })
            .unwrap();
        total.chunks += 1;
        total.bytes += u64::from(length);
        if number % 1000 == 999 {
            writer.sync().unwrap();
        }
    }
    totals.into()
}

const UNKNOWN: MailboxOutcome = MailboxOutcome::Unknown(MailboxReason::Interrupted);

#[test]
fn a_receipt_totals_each_stream() {
    let fixture = Fixture::new().unwrap();
    let (dir, mut writer) = fenced(&fixture);
    let totals = streamed(&mut writer, 20);
    let finished = writer.finish_mailbox(MAILBOX_SCOPE, &[], UNKNOWN).unwrap();
    let bytes = finished.bytes().unwrap();
    assert_eq!(
        fs::read(dir.join("audit/execution.receipt")).unwrap(),
        bytes
    );
    let verified = verify_receipt(&bytes, &fixture.public, None).unwrap();
    assert_eq!(verified.streams(), totals);
    // The final record is signed, and it covers every chunk before it.
    assert_eq!(verified.unsigned_tail(), 0);
    // A chunk is no record.
    assert_eq!(verified.events().len(), 4);
    assert_eq!(verified.record_bodies().len(), 4);
    let Recovery::Closed(closed) = inspect_journal(&dir, &fixture.public).unwrap() else {
        panic!("a finished attempt is closed");
    };
    assert_eq!(closed.streams(), totals);
}

#[test]
fn a_receipt_of_a_hundred_thousand_chunks_verifies() {
    let fixture = Fixture::new().unwrap();
    let (dir, mut writer) = fenced(&fixture);
    let totals = streamed(&mut writer, 100_000);
    writer.finish_mailbox(MAILBOX_SCOPE, &[], UNKNOWN).unwrap();
    let receipt = fs::File::open(dir.join("audit/execution.receipt")).unwrap();
    let verified = verify_receipt_from(receipt, &fixture.public, None).unwrap();
    assert_eq!(verified.streams(), totals);
    assert_eq!(verified.outcome(), Outcome::Mailbox(UNKNOWN));
}

#[test]
fn a_truncated_or_altered_stream_receipt_is_refused() {
    let fixture = Fixture::new().unwrap();
    let (_, mut writer) = fenced(&fixture);
    streamed(&mut writer, 50);
    let receipt = writer
        .finish_mailbox(MAILBOX_SCOPE, &[], UNKNOWN)
        .unwrap()
        .bytes()
        .unwrap();
    let verify = |bytes: &[u8]| verify_receipt(bytes, &fixture.public, None);
    verify(&receipt).unwrap();
    for end in (0..receipt.len()).step_by(331).chain([receipt.len() - 1]) {
        assert!(
            matches!(verify(&receipt[..end]), Err(Error::Format)),
            "{end}"
        );
    }
    // Every byte of the last block, whose padding bits no decompressor reads, and some
    // of the rest.
    for at in (0..receipt.len())
        .step_by(331)
        .chain(receipt.len() - 64..receipt.len())
    {
        for bit in 0..8 {
            let mut altered = receipt.clone();
            altered[at] ^= 1 << bit;
            assert!(verify(&altered).is_err(), "bit {bit} of byte {at}");
        }
    }
    assert!(matches!(
        verify(&[&receipt[..], &[0]].concat()),
        Err(Error::Format)
    ));
}

#[test]
fn a_known_checkpoint_must_be_a_prefix() {
    let fixture = Fixture::new().unwrap();
    let (dir, mut writer) = fenced(&fixture);
    let mut known = vec![fs::read(dir.join("audit/initial.root")).unwrap()];
    for number in 0..10 {
        writer.chunk(chunk(number)).unwrap();
        writer.sign_chain().unwrap();
        known.push(fs::read(dir.join("audit/chain.root")).unwrap());
    }
    let receipt = writer.finish_mailbox(MAILBOX_SCOPE, &[], UNKNOWN).unwrap();
    let receipt = receipt.bytes().unwrap();
    let verify = |root: &[u8], trust: &[u8]| {
        let known = verify_checkpoint(root, trust).unwrap();
        verify_receipt(&receipt, &fixture.public, Some(&known))
    };
    for root in &known {
        verify(root, &fixture.public).unwrap();
    }
    let foreign = |fixture: &Fixture, root: &[u8]| {
        let body = std::str::from_utf8(&root[SIGNED..]).unwrap();
        let mut root: toml::Table = toml::from_str(body).unwrap();
        root.insert("commitment".into(), hash(b"another history"));
        fixture.sign(ROOT_DOMAIN, toml::to_string(&root).unwrap().as_bytes())
    };
    // Another history with this attempt's name, and this one signed by another key.
    let stranger = Fixture::new().unwrap();
    let body = &known[4][SIGNED..];
    for (root, trust) in [
        (foreign(&fixture, &known[4]), &fixture.public),
        (
            fixture.resign(ROOT_DOMAIN, &known[4], ID, &"0".repeat(32)),
            &fixture.public,
        ),
        (
            fixture.resign(ROOT_DOMAIN, &known[4], "count = 7", "count = 100"),
            &fixture.public,
        ),
        (stranger.sign(ROOT_DOMAIN, body), &stranger.public),
    ] {
        assert!(matches!(verify(&root, trust), Err(Error::Integrity)));
    }
}

/// A receipt that cannot be read is not called malformed.
#[test]
fn an_unreadable_receipt_is_a_filesystem_error() {
    let fixture = Fixture::new().unwrap();
    let writer_only = fs::File::create(fixture.directory.join("receipt")).unwrap();
    assert!(matches!(
        verify_receipt_from(writer_only, &fixture.public, None),
        Err(Error::Io(_))
    ));
}

#[test]
fn a_receipt_says_how_far_a_signature_reached_before_a_crash() {
    // Without its newest signature, everything since the last record is unsigned.
    for (keep_root, unsigned) in [(true, 3), (false, 8)] {
        let fixture = Fixture::new().unwrap();
        let (dir, mut writer) = fenced(&fixture);
        streamed(&mut writer, 5);
        writer.sign_chain().unwrap();
        for number in 5..8 {
            writer.chunk(chunk(number)).unwrap();
        }
        writer.sync().unwrap();
        drop(writer);
        if !keep_root {
            fs::remove_file(dir.join("audit/chain.root")).unwrap();
        }
        let receipt =
            AuditJournal::close_interrupted_mailbox(&dir, ID, &fixture.key, MAILBOX_SCOPE).unwrap();
        let verified = verify_receipt(&receipt.bytes().unwrap(), &fixture.public, None).unwrap();
        assert_eq!(verified.unsigned_tail(), unsigned);
        let chunks: u64 = verified.streams().iter().map(|total| total.chunks).sum();
        assert_eq!(chunks, 8);
        assert!(matches!(
            inspect_journal(&dir, &fixture.public).unwrap(),
            Recovery::Closed(_)
        ));
    }
    // A record is signed too, and covers the chunks before it.
    let fixture = Fixture::new().unwrap();
    let (dir, mut writer) = fenced(&fixture);
    streamed(&mut writer, 5);
    append_mailbox(&mut writer, &[MailboxEvent::Delivered]).unwrap();
    drop(writer);
    let receipt =
        AuditJournal::close_interrupted_mailbox(&dir, ID, &fixture.key, MAILBOX_SCOPE).unwrap();
    let verified = verify_receipt(&receipt.bytes().unwrap(), &fixture.public, None).unwrap();
    assert_eq!(verified.unsigned_tail(), 0);
}

#[test]
fn more_than_thirty_two_signed_records_are_sealed() {
    let fixture = Fixture::new().unwrap();
    let dir = fixture.directory.join(ID);
    fs::create_dir(&dir).unwrap();
    let mut writer = AuditJournal::create(&dir, ID, &fixture.key).unwrap();
    let request = mailbox_request(InvocationKind::Run);
    writer.commit_mailbox(request, None, MAILBOX_SCOPE).unwrap();
    for epoch in 1..=32 {
        (writer, _) =
            AuditJournal::reauthorize_mailbox(&dir, ID, &fixture.key, MAILBOX_SCOPE, epoch)
                .unwrap();
    }
    // Cancelled before it was ever dispatched.
    let cancelled = MailboxEvent::Terminal(MailboxOutcome::Cancelled);
    append_mailbox(&mut writer, &[cancelled]).unwrap();
    let receipt = writer.finish().unwrap().bytes().unwrap();
    let verified = verify_receipt(&receipt, &fixture.public, None).unwrap();
    assert_eq!(
        verified.outcome(),
        Outcome::Mailbox(MailboxOutcome::Cancelled)
    );
    assert_eq!(verified.events().len(), 2 + 32 + 1);
    assert_eq!(verified.unsigned_tail(), 0);
    assert!(matches!(
        inspect_journal(&dir, &fixture.public).unwrap(),
        Recovery::Closed(_)
    ));
}

/// The writer signed what it wrote, so it never seals anything else.
#[test]
fn a_log_changed_before_it_is_sealed_gets_no_receipt() {
    let fixture = Fixture::new().unwrap();
    let (dir, mut writer) = fenced(&fixture);
    streamed(&mut writer, 5);
    writer.sync().unwrap();
    let log = dir.join("audit/journal.audit");
    let mut payloads = commits(&dir);
    let chunks = payloads.last_mut().unwrap();
    // The last chunk's digest: nothing after it names it, and its frame is whole.
    let at = chunks.len() - 48 - 1;
    chunks[at] ^= 1;
    let frames: Vec<u8> = payloads.iter().flat_map(|p| commit(p)).collect();
    assert_eq!(frames.len(), written(&log).len());
    fs::write(&log, frames).unwrap();
    assert!(matches!(
        writer.finish_mailbox(MAILBOX_SCOPE, &[], UNKNOWN),
        Err(Error::Integrity)
    ));
    assert!(!dir.join("audit/execution.receipt").exists());
    // The final record is linked to what the writer wrote, so a reader sees the damage.
    assert!(matches!(
        inspect_journal(&dir, &fixture.public),
        Err(Error::Integrity)
    ));
}

#[test]
fn a_receipt_for_another_log_does_not_close_this_one() {
    let fixture = Fixture::new().unwrap();
    let (dir, mut writer) = fenced(&fixture);
    streamed(&mut writer, 5);
    writer.sync().unwrap();
    let log = dir.join("audit/journal.audit");
    let shorter = fs::read(&log).unwrap();
    writer.finish_mailbox(MAILBOX_SCOPE, &[], UNKNOWN).unwrap();
    // Both are genuine, but the receipt covers a record that this log lacks.
    fs::write(&log, shorter).unwrap();
    assert!(matches!(
        inspect_journal(&dir, &fixture.public),
        Err(Error::Integrity)
    ));
}

#[test]
fn only_the_chain_signature_catches_a_relinked_change() {
    let fixture = Fixture::new().unwrap();
    let (dir, mut writer) = fenced(&fixture);
    for number in 0..4 {
        writer.chunk(chunk(number)).unwrap();
    }
    writer.sign_chain().unwrap();
    drop(writer);
    let mut payloads = commits(&dir);
    let chunks = payloads.last_mut().unwrap();
    // Change the second chunk's digest, then link everything after it to the change.
    chunks[4 + CHUNK_LEN + 4 + 18] ^= 1;
    for at in 2..4 {
        let (before, entry) = chunks.split_at_mut(at * (4 + CHUNK_LEN));
        let previous = PackageDigest::of(&before[before.len() - CHUNK_LEN..]);
        entry[4 + CHUNK_LEN - 48..4 + CHUNK_LEN].copy_from_slice(previous.as_bytes());
    }
    let frames: Vec<u8> = payloads.iter().flat_map(|p| commit(p)).collect();
    fs::write(dir.join("audit/journal.audit"), frames).unwrap();
    assert!(matches!(phase(&dir, &fixture), Err(Error::Integrity)));
    // Without it nothing shows the change, so the receipt calls the chunks unsigned.
    fs::remove_file(dir.join("audit/chain.root")).unwrap();
    assert!(phase(&dir, &fixture).unwrap().is_some());
    let receipt =
        AuditJournal::close_interrupted_mailbox(&dir, ID, &fixture.key, MAILBOX_SCOPE).unwrap();
    let verified = verify_receipt(&receipt.bytes().unwrap(), &fixture.public, None).unwrap();
    assert_eq!(verified.unsigned_tail(), 4);
}

#[test]
fn a_chain_is_not_signed_again_until_something_is_added() {
    let fixture = Fixture::new().unwrap();
    let (dir, mut writer) = fenced(&fixture);
    let root = dir.join("audit/chain.root");
    writer.chunk(chunk(0)).unwrap();
    writer.sign_chain().unwrap();
    let first = fs::read(&root).unwrap();
    // Every signature differs, even over the same root.
    writer.sign_chain().unwrap();
    assert_eq!(fs::read(&root).unwrap(), first);
    writer.chunk(chunk(1)).unwrap();
    writer.sign_chain().unwrap();
    let second = fs::read(&root).unwrap();
    assert_ne!(second, first);
    append_mailbox(&mut writer, &[MailboxEvent::Delivered]).unwrap();
    writer.sign_chain().unwrap();
    assert_ne!(fs::read(&root).unwrap(), second);
    // An empty log still has nothing to sign.
    let fixture = Fixture::new().unwrap();
    assert!(matches!(
        fixture.journal().unwrap().sign_chain(),
        Err(Error::Incomplete)
    ));
}

#[cfg(unix)]
#[test]
fn a_chain_signature_is_never_written_through_a_link() {
    let fixture = Fixture::new().unwrap();
    let (dir, mut writer) = fenced(&fixture);
    let victim = fixture.directory.join("victim");
    let pending = dir.join("audit/.pending-root");
    fs::write(&victim, b"untouched").unwrap();
    std::os::unix::fs::symlink(&victim, &pending).unwrap();
    writer.sign_chain().unwrap();
    assert_eq!(fs::read(&victim).unwrap(), b"untouched");
    let root = dir.join("audit/chain.root");
    assert!(fs::symlink_metadata(&root).unwrap().is_file());
    // What cannot be removed ends the writer.
    fs::create_dir(&pending).unwrap();
    writer.chunk(chunk(0)).unwrap();
    assert!(matches!(writer.sign_chain(), Err(Error::Io(_))));
    assert!(matches!(writer.sync(), Err(Error::Incomplete)));
}

#[test]
fn a_reader_of_a_live_log_never_sees_damage() {
    let fixture = Fixture::new().unwrap();
    let (dir, mut writer) = fenced(&fixture);
    std::thread::scope(|scope| {
        let writing = scope.spawn(move || {
            for number in 0..400 {
                writer.chunk(chunk(number)).unwrap();
                writer.sync().unwrap();
            }
        });
        while !writing.is_finished() {
            // `None` when it reads in the middle of an append: a commit not finished yet.
            let seen = phase(&dir, &fixture).unwrap();
            assert!(matches!(seen, None | Some(MailboxPhase::DispatchFenced)));
        }
    });
    assert_eq!(
        phase(&dir, &fixture).unwrap(),
        Some(MailboxPhase::DispatchFenced)
    );
}
