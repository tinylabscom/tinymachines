//! Durable broker transitions for one submission; these do not execute a VM.

use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use tm_audit::{
    AuditJournal, Event, InvocationKind, MailboxEvent, MailboxOutcome, MailboxPhase, MailboxReason,
    MailboxRequest, Outcome, Scope, inspect_open_mailbox, verify_receipt,
};
use tm_contract::mailbox::{Body, Envelope, Message, WorkloadId};
use tm_contract::mailbox_carrier::read_frame;
use tm_runtime::mailbox::CommittedSubmission;

const INPUT: &[u8] = b"test-workload-body-that-must-not-appear-in-a-receipt";
const REQUEST: MailboxRequest = MailboxRequest {
    workload_id: [1; 16],
    original_epoch: 2,
    current_epoch: 2,
    message_id: [3; 16],
    sender: None,
    kind: InvocationKind::Call,
    verified_run: None,
    origin_attempt: None,
};
const SCOPE: Scope = Scope {
    expected_application: tm_package::PackageDigest::from_bytes([5; 48]),
    application: Some(tm_package::PackageDigest::from_bytes([5; 48])),
    expected_boot_bundle: Some(tm_package::PackageDigest::from_bytes([6; 48])),
    boot_bundle: Some(tm_package::PackageDigest::from_bytes([6; 48])),
    policy: Some(tm_package::PackageDigest::from_bytes([7; 48])),
};

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn cancellation_and_dispatch_take_exclusive_paths_in_signed_evidence()
-> Result<(), Box<dyn std::error::Error>> {
    let clock = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let root = std::env::temp_dir().join(format!(
        "tm-dispatch-{}-{}",
        std::process::id(),
        clock.as_nanos()
    ));
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&root)?;
    let scratch = Scratch(root);
    let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
        .and_then(|pair| pair.to_pkcs8v1())
        .expect("evidence key");
    let signer =
        PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, key.as_ref()).expect("evidence signer");
    let trust = signer.public_key().as_ref();
    let stage = || {
        CommittedSubmission::stage(
            &scratch.0,
            key.as_ref(),
            SCOPE,
            REQUEST,
            Body::from_slice(INPUT).expect("bounded fixture"),
        )
    };
    let pending = stage()?;
    let dir = scratch.0.join(pending.attempt_id());
    assert_eq!(fs::read(dir.join("mailbox-input"))?, INPUT);
    assert_eq!(
        inspect_open_mailbox(&dir, trust)?
            .expect("open attempt")
            .phase,
        MailboxPhase::CommittedBeforeDispatch
    );
    let cancelled = pending.cancel()?;
    assert!(!dir.join("mailbox-input").exists());
    assert_eq!(
        verify_receipt(cancelled.as_bytes(), trust, None)?.outcome(),
        Outcome::Mailbox(MailboxOutcome::Cancelled)
    );

    let pending = stage()?;
    let dir = scratch.0.join(pending.attempt_id());
    let mut fenced = pending.fence()?;
    assert_eq!(
        inspect_open_mailbox(&dir, trust)?
            .expect("open attempt")
            .phase,
        MailboxPhase::DispatchFenced
    );
    assert!(!dir.join("mailbox-input").exists());
    let bytes = fenced.take_frame().expect("first dispatch frame");
    let wire = read_frame(&mut Cursor::new(bytes))?.expect("complete frame");
    let envelope = Envelope::decode(&wire)?;
    assert_eq!(
        envelope.correlation.workload,
        WorkloadId(REQUEST.workload_id)
    );
    assert_eq!(envelope.correlation.epoch.0.get(), REQUEST.current_epoch);
    assert_eq!(envelope.correlation.message.0, REQUEST.message_id);
    let Message::Call(call) = envelope.message else {
        panic!("expected Call")
    };
    assert_eq!(call.0.as_bytes(), INPUT);
    assert!(fenced.take_frame().is_none(), "no second dispatch frame");

    let unknown = fenced.unknown(MailboxReason::Interrupted)?;
    let verified = verify_receipt(unknown.as_bytes(), trust, None)?;
    assert_eq!(
        verified.outcome(),
        Outcome::Mailbox(MailboxOutcome::Unknown(MailboxReason::Interrupted))
    );
    for receipt in [&cancelled, &unknown] {
        let verified = verify_receipt(receipt.as_bytes(), trust, None)?;
        assert_eq!(verified.mailbox_request(), Some(&REQUEST));
        for body in verified.record_bodies() {
            assert!(!body?.contains(std::str::from_utf8(INPUT)?));
        }
    }

    // Recovery can seal an interrupted export without turning its durable fence
    // into a claim that the collector received application data.
    let mut fenced = stage()?.fence()?;
    let attempt = fenced.attempt_id().to_owned();
    fenced.record(MailboxEvent::Delivered)?;
    fenced.record(MailboxEvent::Acknowledged)?;
    fenced.record(MailboxEvent::DomainExportFenced)?;
    drop(fenced);
    let receipt = AuditJournal::close_interrupted_mailbox(
        &scratch.0.join(&attempt),
        &attempt,
        key.as_ref(),
        SCOPE,
    )?;
    let verified = verify_receipt(receipt.as_bytes(), trust, None)?;
    assert_eq!(verified.attempt_id(), attempt);
    assert!(verified.events().ends_with(&[
        Event::Mailbox(MailboxEvent::DomainExportFenced),
        Event::Mailbox(MailboxEvent::Terminal(MailboxOutcome::Unknown(
            MailboxReason::Interrupted,
        ))),
    ]));
    Ok(())
}
