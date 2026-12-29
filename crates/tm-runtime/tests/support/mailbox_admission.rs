use super::*;
use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use std::fs;
use std::io::Read;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use tm_audit::{Outcome, verify_receipt};
use tm_contract::mailbox::Body;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn active_and_waiting_jobs_share_one_capacity_limit() {
    let queue = Queue::default();
    let mut slots = (0..MAX_OUTSTANDING)
        .map(|_| queue.reserve().unwrap())
        .collect::<Vec<_>>();
    assert!(queue.reserve().is_none());
    slots.pop();
    slots.push(queue.reserve().unwrap());
    assert!(queue.reserve().is_none());
    drop(slots);
    assert_eq!(queue.outstanding.load(Ordering::Relaxed), 0);
}

#[test]
fn queued_failure_and_cancellation_close_evidence_without_claiming_dispatch()
-> Result<(), Box<dyn std::error::Error>> {
    let rng = SystemRandom::new();
    let mut nonce = [0; 8];
    rng.fill(&mut nonce).expect("fixture nonce");
    let id = u64::from_be_bytes(nonce);
    let root = std::env::temp_dir().join(format!("tm-queue-failure-{id:016x}"));
    fs::DirBuilder::new().mode(0o700).create(&root)?;
    let scratch = Scratch(root);
    let signer = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
        .and_then(|pair| pair.to_pkcs8v1())
        .expect("evidence key");
    let key =
        PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, signer.as_ref()).expect("evidence signer");
    let scope = Scope {
        expected_application: tm_package::PackageDigest::from_bytes([1; 48]),
        application: Some(tm_package::PackageDigest::from_bytes([1; 48])),
        expected_boot_bundle: Some(tm_package::PackageDigest::from_bytes([2; 48])),
        boot_bundle: Some(tm_package::PackageDigest::from_bytes([2; 48])),
        policy: Some(tm_package::PackageDigest::from_bytes([3; 48])),
    };
    let request = MailboxRequest {
        workload_id: [1; 16],
        original_epoch: 1,
        current_epoch: 1,
        message_id: [2; 16],
        sender: None,
        kind: InvocationKind::Call,
        verified_run: None,
        origin_attempt: None,
    };
    let submission = CommittedSubmission::stage(
        &scratch.0,
        signer.as_ref(),
        scope,
        request.clone(),
        Body::from_slice(b"queued fixture")?,
    )?;
    let id = submission.attempt_id().to_owned();
    let (reply, _readable) = UnixStream::pair()?;
    fail_queued(submission, Some(reply)).expect("fail accepted but untouched job");
    let dir = scratch.0.join(id);
    let receipt = fs::read(dir.join("audit/execution.receipt"))?;
    let verified = verify_receipt(&receipt, key.public_key().as_ref(), None)?;
    assert_eq!(
        verified.outcome(),
        Outcome::Mailbox(MailboxOutcome::Failed(MailboxReason::Unavailable))
    );
    assert!(
        !verified
            .events()
            .contains(&Event::Mailbox(MailboxEvent::DispatchFenced))
    );
    assert!(!dir.join("mailbox-input").exists());

    let queued_cast = CommittedSubmission::stage(
        &scratch.0,
        signer.as_ref(),
        scope,
        MailboxRequest {
            kind: InvocationKind::Cast,
            ..request.clone()
        },
        Body::from_slice(b"queued cast fixture")?,
    )?;
    fail_queued(queued_cast, None).expect("a Cast has no reply peer");
    let blocked = CommittedSubmission::stage(
        &scratch.0,
        signer.as_ref(),
        scope,
        request.clone(),
        Body::from_slice(b"journal failure fixture")?,
    )?;
    let blocked_dir = scratch.0.join(blocked.attempt_id());
    fs::remove_file(blocked_dir.join("audit/journal.audit"))?;
    assert_eq!(
        fail_queued(blocked, None),
        Err(ColdFailure::EvidenceUnavailable)
    );
    assert!(!blocked_dir.join("audit/execution.receipt").exists());

    let mut staged_dir = None;
    let interrupted =
        Attempt::with_staged_input(&scratch.0, signer.as_ref(), scope, None, |dir, _| {
            let mut file = fs::File::create(dir.join("mailbox-input"))?;
            file.write_all(b"incomplete staged input")?;
            file.sync_all()?;
            staged_dir = Some(dir.to_owned());
            Err(Error::Incomplete)
        });
    assert!(matches!(interrupted, Err(Error::Incomplete)));
    assert!(
        !staged_dir
            .ok_or("staging did not start")?
            .join("audit")
            .exists()
    );

    // Any key whose signature holds: this test is about the queue.
    let requester = tm_keys::Signer::load(
        PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)?
            .to_pkcs8v1()?
            .as_ref(),
    )?;
    let asked = tm_contract::mailbox::SignedHeader {
        operation: tm_contract::mailbox::SignedOperation::Cancel,
        host: [4; 48],
        run: [0; 16],
        workload: [0; 16],
        epoch: 1,
        message: [7; 16],
        expiry: 0,
        commitment: [8; 48],
    }
    .encode();
    let by = Actor {
        signed: SignedBy {
            header: asked.to_vec(),
            key_id: tm_package::PackageDigest::of(requester.public_key()),
            signature: requester.sign(&asked)?.to_vec(),
        },
        sender: Some(Sender {
            name: "owner".into(),
            public_key: requester.public_key().to_vec(),
        }),
    };
    // The requester may stop the machine, so it may cancel anyone's work.
    let owner = |_: &tm_package::PackageDigest| {
        Some(crate::mailbox::Enrolled {
            name: "owner".into(),
            public_key: requester.public_key().to_vec(),
            rights: crate::mailbox::Rights {
                submit: true,
                observe: true,
                stop: true,
            },
        })
    };
    let admission = Admission {
        model: false,
        contract: None,
        run: [0; 16],
        scope,
        root: &scratch.0,
        key: signer.as_ref(),
        host: tm_package::PackageDigest::from_bytes([4; 48]),
        senders: Some(&owner),
        seen: Default::default(),
        abandon: None,
        limit: SubmissionLimit::ONE,
        next_key: NextKey::default(),
    };
    let queue = Queue::default();
    let submission = CommittedSubmission::stage(
        &scratch.0,
        signer.as_ref(),
        scope,
        request.clone(),
        Body::from_slice(b"cancelled call fixture")?,
    )?;
    let id = submission.attempt_id().to_owned();
    let invocation = local::read_attempt(&mut id.as_bytes())?;
    let (reply, caller) = UnixStream::pair()?;
    let (control, requester) = UnixStream::pair()?;
    queue.pending().expect("pending jobs").insert(
        id.clone(),
        Job {
            prompt: None,
            submission,
            reply: Some(reply),
            streamed: false,
        },
    );
    // Both clients can disappear without revoking a cancellation that the
    // broker authenticated. Neither socket is the owner of the journal.
    drop(caller);
    drop(requester);
    admission
        .cancel(control, &queue, invocation, by.clone(), None)
        .expect("cancel queued Call");
    assert!(!queue.pending().expect("pending jobs").contains_key(&id));
    let dir = scratch.0.join(id);
    let receipt = fs::read(dir.join("audit/execution.receipt"))?;
    let verified = verify_receipt(&receipt, key.public_key().as_ref(), None)?;
    assert_eq!(
        verified.outcome(),
        Outcome::Mailbox(MailboxOutcome::Cancelled)
    );
    assert_eq!(
        verified.events().last(),
        Some(&Event::Mailbox(MailboxEvent::Terminal(
            MailboxOutcome::Cancelled
        )))
    );
    assert!(!dir.join("mailbox-input").exists());
    let (control, requester) = UnixStream::pair()?;
    drop(requester);
    admission
        .cancel(control, &queue, invocation, by.clone(), None)
        .expect("closed refusal peer");

    let submission = CommittedSubmission::stage(
        &scratch.0,
        signer.as_ref(),
        scope,
        request.clone(),
        Body::from_slice(b"interrupted cancellation fixture")?,
    )?;
    let id = submission.attempt_id().to_owned();
    let dir = scratch.0.join(&id);
    let invocation = local::read_attempt(&mut id.as_bytes())?;
    fs::remove_file(dir.join("audit/journal.audit"))?;
    queue.pending().expect("pending jobs").insert(
        id.clone(),
        Job {
            prompt: None,
            submission,
            reply: None,
            streamed: false,
        },
    );
    let (control, mut requester) = UnixStream::pair()?;
    assert_eq!(
        admission.cancel(control, &queue, invocation, by.clone(), None),
        Err(ColdFailure::EvidenceUnavailable)
    );
    assert_eq!(requester.read(&mut [0])?, 0);
    assert!(!queue.pending().expect("pending jobs").contains_key(&id));
    assert!(!dir.join("audit/execution.receipt").exists());
    Ok(())
}

#[test]
fn shutdown_and_elapsed_deadlines_do_not_wait_for_a_local_peer()
-> Result<(), Box<dyn std::error::Error>> {
    use std::io::Read;
    let rng = SystemRandom::new();
    let mut nonce = [0; 6];
    rng.fill(&mut nonce).expect("fixture nonce");
    let short: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
    let root = std::env::temp_dir().join(format!("tm-{short}"));
    fs::DirBuilder::new().mode(0o700).create(&root)?;
    let scratch = Scratch(root);
    let listener = UnixListener::bind(scratch.0.join("s"))?;
    listener.set_nonblocking(true)?;
    let queue = Queue::default();
    queue.halt();
    assert!(queue.halted());
    assert!(
        accept(&listener, &queue, None)
            .expect("halted owner")
            .is_none()
    );

    let (stream, _silent) = UnixStream::pair()?;
    let mut read = DeadlineRead {
        stream: &stream,
        deadline: Instant::now(),
    };
    assert_eq!(
        read.read(&mut [0; 1]).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    Ok(())
}

#[test]
fn a_run_until_stopped_has_no_submission_count() {
    let counted = Queue::default();
    assert!(!counted.claim_admission());
    assert!(counted.draining());
    let open = Queue {
        until_stopped: true,
        ..Queue::default()
    };
    assert!(open.claim_admission());
    assert!(!open.draining());
}
