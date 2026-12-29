//! Foreground mailbox authority: bounded admission and one native dispatcher.

mod live;

#[cfg(test)]
#[path = "../../tests/support/mailbox_admission.rs"]
mod tests;

#[cfg(test)]
#[path = "../../tests/support/mailbox_scripted.rs"]
pub(crate) mod scripted;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::num::NonZeroU64;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use tm_audit::{
    Actor, Error, Event, InvocationKind, MailboxControlDecision, MailboxEvent, MailboxOutcome,
    MailboxReason, MailboxRequest, ObservationDecision, Scope, Sender, SignedBy,
};
use tm_contract::mailbox::{
    Body, Call, Cast, Epoch, PeerAddress, PeerInvocation, PeerRequest, PeerResult, Reply,
    SignedOperation, WorkloadId, run_epoch,
};
use tm_package::PackageDigest;
use tm_vmm::backends::MailboxProgress;

use super::native::MailboxTransport;
use super::{
    CommittedSubmission, LocalBrokerOptions, Observation, OutputInspector, Senders,
    SubmissionLimit, local, native,
};
use crate::launch::{
    ColdFailure,
    evidence::{Attempt, NextKey},
};
use live::Live;

const REFUSAL_BUDGET: u16 = 16;
/// Includes the running invocation, not just entries waiting in the channel.
const MAX_OUTSTANDING: usize = 4;
const IO_LIMIT: Duration = Duration::from_secs(2);

pub(crate) fn activate(vm: &mut dyn MailboxTransport) -> Result<(), ColdFailure> {
    vm.begin().map_err(|_| ColdFailure::ReadinessFailed)?;
    confirm_running(vm)
}

/// Let the guest take its readiness credit. None that has gone gets a submission.
fn confirm_running(vm: &mut dyn MailboxTransport) -> Result<(), ColdFailure> {
    if vm.pump().map_err(|_| ColdFailure::MailboxUnavailable)? != MailboxProgress::Running {
        return Err(ColdFailure::MailboxUnavailable);
    }
    Ok(())
}

pub(crate) struct Resident<'a> {
    pub(crate) primary: &'a mut dyn MailboxTransport,
    pub(crate) peer: Option<PeerSession<'a>>,
    pub(crate) contract: Option<tm_package::pack::MailboxContract>,
    /// For the first submission.
    pub(crate) next_key: NextKey,
}

pub(crate) struct PeerSession<'a> {
    vm: &'a mut dyn MailboxTransport,
    scope: Scope,
    address: PeerAddress,
}

impl<'a> PeerSession<'a> {
    pub(crate) fn granted(
        vm: &'a mut dyn MailboxTransport,
        id: &str,
        scope: Scope,
    ) -> Result<Self, ColdFailure> {
        let run =
            local::read_attempt(&mut id.as_bytes()).map_err(|_| ColdFailure::MailboxUnavailable)?;
        Ok(Self {
            vm,
            scope,
            address: PeerAddress {
                workload: WorkloadId(workload(scope)?),
                epoch: Epoch(epoch(run)?),
            },
        })
    }
}

pub(crate) struct Served {
    pub(crate) requester: Option<UnixStream>,
    /// False if either resident may still be executing an interrupted submission.
    pub(crate) idle: bool,
}

pub(crate) fn serve(
    resident: Resident<'_>,
    run_id: &str,
    scope: Scope,
    evidence_root: &Path,
    evidence_key: &[u8],
    socket: &Path,
    options: LocalBrokerOptions<'_>,
) -> Result<Served, ColdFailure> {
    let unavailable = |_| ColdFailure::MailboxUnavailable;
    let socket = local::SocketPath::open(socket).map_err(unavailable)?;
    // Messages name the host they are for by its evidence key.
    let evidence =
        tm_keys::Signer::load(evidence_key).map_err(|_| ColdFailure::EvidenceUnavailable)?;
    let host = PackageDigest::of(evidence.public_key());
    // Pending work runs only for a sender who may still submit it.
    if let Some(id) = options.resume_pending {
        let pending =
            tm_audit::inspect_open_mailbox(&evidence_root.join(id), evidence.public_key());
        pending
            .ok()
            .flatten()
            .and_then(|pending| pending.request.sender)
            .and_then(|signed| options.senders?(&signed.key_id))
            .filter(|sender| sender.rights.submit)
            .ok_or(ColdFailure::EvidenceUnavailable)?;
    }
    let policy = OutputInspector::new(&[]).map_err(|_| ColdFailure::MailboxUnavailable)?;
    let collector = options
        .domain_event_socket
        .map(native::Collector::connect)
        .transpose()
        .map_err(unavailable)?;
    let run = local::read_attempt(&mut run_id.as_bytes()).map_err(unavailable)?;
    if let Some(id) = options.reconcile_fenced {
        // The launch owner holds the exclusive evidence-root slot while serving.
        tm_audit::AuditJournal::close_interrupted_mailbox(
            &evidence_root.join(id),
            id,
            evidence_key,
            scope,
        )
        .map_err(|_| ColdFailure::EvidenceUnavailable)?;
    }
    resident
        .primary
        .begin()
        .map_err(|_| ColdFailure::ReadinessFailed)?;
    if tracing::enabled!(target: "tm_runtime::mailbox_clock", tracing::Level::DEBUG) {
        match resident.primary.vtimer_offset() {
            Ok(Some(offset)) => {
                tracing::debug!(target: "tm_runtime::mailbox_clock", vtimer_offset_ticks = offset, "native mailbox timer")
            }
            _ => {
                tracing::debug!(target: "tm_runtime::mailbox_clock", "native mailbox timer unavailable")
            }
        }
    }
    let (listener, _socket) = socket.bind().map_err(unavailable)?;
    listener.set_nonblocking(true).map_err(unavailable)?;
    if let Some(notify) = options.on_listening {
        notify(run_id, host).map_err(unavailable)?;
    }
    let queue = Queue {
        until_stopped: options.until_stopped,
        budget: AtomicU16::new(options.limit.get() - u16::from(options.resume_pending.is_some())),
        ..Queue::default()
    };
    let live = Live::default();
    let (sender, receiver) = sync_channel(MAX_OUTSTANDING);
    let admission = Admission {
        run,
        scope,
        root: evidence_root,
        key: evidence_key,
        host,
        senders: options.senders,
        seen: RefCell::default(),
        abandon: options.abandon,
        limit: options.limit,
        contract: resident.contract,
        model: options.model.is_some(),
        next_key: resident.next_key,
    };
    let mut routing = PeerRouting {
        peer: resident.peer,
        root: evidence_root,
        key: evidence_key,
    };
    let resumed = if let Some(id) = options.resume_pending {
        let slot = queue.reserve().ok_or(ColdFailure::MailboxUnavailable)?;
        let submission = CommittedSubmission::resume(
            evidence_root,
            id,
            evidence_key,
            scope,
            epoch(run)?.get(),
            &recovery_grant(evidence_key),
        )
        .map_err(|_| ColdFailure::EvidenceUnavailable)?;
        queue.enqueue(
            &sender,
            slot,
            Job {
                submission,
                reply: None,
                streamed: false,
                prompt: None,
            },
        )?;
        1
    } else {
        0
    };
    let span = tracing::Span::current();
    std::thread::scope(|threads| {
        let intake = std::thread::Builder::new()
            .name("tm-mailbox-admission".into())
            .spawn_scoped(threads, || {
                let result =
                    span.in_scope(|| admission.run(&listener, &queue, &sender, &live, resumed));
                if result.is_err() {
                    queue.halt();
                    // No Stop can arrive now, so work with a guest ends here.
                    queue.stop_requested.store(true, Ordering::Release);
                }
                drop(sender);
                result
            })
            .map_err(|_| ColdFailure::MailboxUnavailable)?;
        // The vCPU and its owned VM never move to the socket thread.
        let dispatched = dispatch(
            resident.primary,
            &queue,
            receiver,
            DispatchOutput {
                inspector: &policy,
                reply_type: resident.contract.map(|contract| contract.reply),
                tap: options.on_output,
                model: options.model,
            },
            &live,
            &mut routing,
            collector.as_ref(),
        );
        let offered = intake.join().map_err(|_| ColdFailure::MailboxUnavailable)?;
        dispatched.and(offered).map(|requester| Served {
            requester,
            idle: !queue.uncertain.load(Ordering::Relaxed),
        })
    })
}

#[derive(Default)]
struct Queue {
    outstanding: AtomicUsize,
    budget: AtomicU16,
    halted: AtomicBool,
    uncertain: AtomicBool,
    stop_requested: AtomicBool,
    until_stopped: bool,
    pending: Mutex<BTreeMap<String, Job>>,
}

impl Queue {
    /// A receipt for an interrupted exchange is not proof of an idle relay.
    /// Be conservative about both guests in a pair when either is uncertain.
    fn completed(&self, completion: &native::Completion) {
        if !completion.idle {
            self.uncertain.store(true, Ordering::Relaxed);
        }
    }

    fn draining(&self) -> bool {
        !self.until_stopped && self.budget.load(Ordering::Acquire) == 0
    }

    // Claim after validation and immediately before the durable commit.
    // Failure to commit halts the broker; it does not authorize more work.
    fn claim_admission(&self) -> bool {
        self.until_stopped
            || self
                .budget
                .fetch_update(Ordering::Release, Ordering::Relaxed, |left| {
                    left.checked_sub(1)
                })
                .is_ok()
    }

    fn enqueue<'q>(
        &self,
        sender: &SyncSender<(String, Slot<'q>)>,
        slot: Slot<'q>,
        job: Job,
    ) -> Result<(), ColdFailure> {
        let id = job.submission.attempt_id().to_owned();
        self.pending()?.insert(id.clone(), job);
        sender
            .try_send((id, slot))
            .map_err(|_| ColdFailure::MailboxUnavailable)
    }

    fn pending(&self) -> Result<MutexGuard<'_, BTreeMap<String, Job>>, ColdFailure> {
        self.pending
            .lock()
            .map_err(|_| ColdFailure::MailboxUnavailable)
    }

    fn reserve(&self) -> Option<Slot<'_>> {
        self.outstanding
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                (used < MAX_OUTSTANDING).then_some(used + 1)
            })
            .ok()
            .map(|_| Slot(self))
    }

    fn halt(&self) {
        self.halted.store(true, Ordering::Release);
    }

    fn halted(&self) -> bool {
        self.halted.load(Ordering::Acquire)
    }

    fn stopping(&self) -> bool {
        self.stop_requested.load(Ordering::Acquire)
    }
}

struct Slot<'a>(&'a Queue);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.outstanding.fetch_sub(1, Ordering::Relaxed);
    }
}

struct Job {
    submission: CommittedSubmission,
    // A Cast has already been answered at acceptance and has no reply peer.
    reply: Option<UnixStream>,
    streamed: bool,
    // Held in memory only, and only when a model grant makes it the prompt.
    prompt: Option<String>,
}

struct Admission<'a> {
    run: [u8; 16],
    scope: Scope,
    root: &'a Path,
    key: &'a [u8],
    host: PackageDigest,
    senders: Option<Senders<'a>>,
    /// Message IDs this run has acted on. A later run has another run ID, so a
    /// captured message cannot be used there.
    seen: RefCell<BTreeSet<[u8; 16]>>,
    abandon: Option<&'a AtomicBool>,
    limit: SubmissionLimit,
    contract: Option<tm_package::pack::MailboxContract>,
    model: bool,
    next_key: NextKey,
}

fn epoch(run: [u8; 16]) -> Result<NonZeroU64, ColdFailure> {
    Ok(run_epoch(run))
}

fn workload(scope: Scope) -> Result<[u8; 16], ColdFailure> {
    scope
        .expected_application
        .as_bytes()
        .first_chunk()
        .copied()
        .ok_or(ColdFailure::MailboxUnavailable)
}

/// Signs a pending input, so that only this host's owner can resume it.
fn recovery_grant(key: &[u8]) -> hmac::Key {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::Key::new(
        hmac::HMAC_SHA256,
        hmac::sign(&key, b"tinymachine/pending-mailbox/v2\0").as_ref(),
    )
}

impl Admission<'_> {
    fn run<'q>(
        mut self,
        listener: &UnixListener,
        queue: &'q Queue,
        sender: &SyncSender<(String, Slot<'q>)>,
        live: &Live,
        mut accepted: u16,
    ) -> Result<Option<UnixStream>, ColdFailure> {
        let epoch = epoch(self.run)?.get();
        let recovery_grant = recovery_grant(self.key);
        let workload = workload(self.scope)?;
        let connections = if queue.until_stopped {
            u64::MAX
        } else {
            u64::from(self.limit.get() + REFUSAL_BUDGET)
        };
        for _ in 0..connections {
            let Some(mut stream) = accept(listener, queue, self.abandon)? else {
                return if accepted == 0 && !queue.halted() {
                    Err(ColdFailure::MailboxUnavailable)
                } else {
                    Ok(None)
                };
            };
            #[cfg(target_os = "linux")]
            if tm_vmm::local_peer::require_same_user(&stream).is_err() {
                continue;
            }
            // Darwin can inherit the listener's nonblocking mode on accept, and
            // refuses a timeout once the client has left. That is this client's
            // failure, not the owner's.
            if stream.set_nonblocking(false).is_err()
                || stream.set_write_timeout(Some(IO_LIMIT)).is_err()
            {
                continue;
            }
            let mut input = DeadlineRead {
                stream: &stream,
                deadline: Instant::now() + IO_LIMIT,
            };
            let Ok(presented) = local::read_presented(&mut input) else {
                continue;
            };
            let header = presented.header;
            let (by, reason) = self.authenticate(presented, epoch, workload);
            let (kind, streamed) = match header.operation {
                SignedOperation::Call => (InvocationKind::Call, false),
                SignedOperation::Cast => (InvocationKind::Cast, false),
                SignedOperation::Run => (InvocationKind::Run, false),
                SignedOperation::StreamCall => (InvocationKind::Call, true),
                control => {
                    let Ok(Some((commitment, body))) = local::read_body(&mut input) else {
                        // Its sender signed for it, so it goes on record with
                        // no invocation named.
                        let reason = Some(reason.unwrap_or(MailboxReason::InvalidProtocol));
                        match control {
                            SignedOperation::Stop => {
                                self.request_stop(stream, by, reason)?;
                            }
                            SignedOperation::Cancel => {
                                self.cancel(stream, queue, [0; 16], by, reason)?;
                            }
                            _ => self.attach(stream, live, [0; 16], by, reason)?,
                        }
                        continue;
                    };
                    let reason = reason.or_else(|| {
                        (commitment != header.commitment).then_some(MailboxReason::InvalidProtocol)
                    });
                    let invocation = local::read_attempt(&mut body.as_slice());
                    if reason.is_none() {
                        self.seen.borrow_mut().insert(header.message);
                    }
                    match (control, invocation) {
                        (SignedOperation::Stop, _) => {
                            if let Some(peer) = self.request_stop(stream, by, reason)? {
                                queue.stop_requested.store(true, Ordering::Release);
                                return Ok(Some(peer));
                            }
                        }
                        (SignedOperation::Cancel, Ok(id)) => {
                            self.cancel(stream, queue, id, by, reason)?;
                        }
                        (SignedOperation::Attach, Ok(id)) => {
                            self.attach(stream, live, id, by, reason)?;
                        }
                        // An ID that is not one asks for nothing.
                        _ => {}
                    }
                    continue;
                }
            };
            let request = MailboxRequest {
                // What the sender addressed, whether or not that is this run.
                workload_id: header.workload,
                original_epoch: header.epoch,
                current_epoch: epoch,
                message_id: header.message,
                sender: Some(by.signed),
                kind,
                verified_run: None,
                origin_attempt: None,
            };
            let from = by.sender;
            if let Some(reason) = reason {
                self.refuse(&mut stream, request, from, reason)?;
                continue;
            }
            if self.contract.is_some() && kind != InvocationKind::Call {
                self.refuse(&mut stream, request, from, MailboxReason::InvalidProtocol)?;
                continue;
            }
            if queue.halted() || queue.draining() {
                self.refuse(&mut stream, request, from, MailboxReason::Unavailable)?;
                continue;
            }
            // Reserve before reading or allocating the input. The slot moves
            // with the durable attempt and is released only after completion.
            let Some(slot) = queue.reserve() else {
                self.refuse(&mut stream, request, from, MailboxReason::QueueFull)?;
                continue;
            };
            if (&stream).write_all(&[local::SEND_BODY]).is_err() {
                continue;
            }
            let body = match local::read_body(&mut input) {
                Ok(Some((commitment, body))) if commitment == header.commitment => {
                    // The length was bounded when read, so this cannot refuse.
                    let Ok(body) = Body::try_from(body) else {
                        continue;
                    };
                    body
                }
                other => {
                    let reason = if matches!(other, Ok(None)) {
                        MailboxReason::Oversized
                    } else {
                        MailboxReason::InvalidProtocol
                    };
                    self.refuse(&mut stream, request, from, reason)?;
                    continue;
                }
            };
            if self
                .contract
                .is_some_and(|contract| !contract.input.accepts(body.as_bytes()))
            {
                self.refuse(&mut stream, request, from, MailboxReason::InvalidProtocol)?;
                continue;
            }
            if !queue.claim_admission() {
                self.refuse(&mut stream, request, from, MailboxReason::Unavailable)?;
                continue;
            }
            let prompt = self
                .model
                .then(|| String::from_utf8(body.as_bytes().to_vec()).ok())
                .flatten();
            self.seen.borrow_mut().insert(header.message);
            let submission =
                tm_telemetry::timed!("mailbox.commit", || CommittedSubmission::stage_input(
                    self.root,
                    self.key,
                    self.scope,
                    request,
                    from,
                    body,
                    Some(&recovery_grant),
                    self.next_key.take(),
                ))
                .map_err(|_| ColdFailure::EvidenceUnavailable)?;
            let reply = if kind == InvocationKind::Cast {
                let _ = local::send_accepted(&mut stream, submission.attempt_id());
                None
            } else {
                Some(stream)
            };
            queue.enqueue(
                sender,
                slot,
                Job {
                    submission,
                    reply,
                    streamed,
                    prompt,
                },
            )?;
            accepted = accepted.saturating_add(1);
        }
        Err(ColdFailure::MailboxUnavailable)
    }

    /// Who signed `presented`, and why it is refused, if it is.
    fn authenticate(
        &self,
        presented: local::Presented,
        epoch: u64,
        workload: [u8; 16],
    ) -> (Actor, Option<MailboxReason>) {
        let local::Presented {
            key_id,
            header,
            wire,
            signature,
        } = presented;
        let enrolled = self
            .senders
            .and_then(|find| find(&key_id))
            .filter(|enrolled| {
                PackageDigest::of(&enrolled.public_key) == key_id
                    && tm_keys::verify(&enrolled.public_key, &wire, &signature)
            });
        let signed = SignedBy {
            header: wire.to_vec(),
            key_id,
            signature,
        };
        let Some(enrolled) = enrolled else {
            return (
                Actor {
                    signed,
                    sender: None,
                },
                Some(MailboxReason::WrongCaller),
            );
        };
        let rights = enrolled.rights;
        let allowed = match header.operation {
            SignedOperation::Call
            | SignedOperation::Cast
            | SignedOperation::Run
            | SignedOperation::Cancel => rights.submit,
            SignedOperation::StreamCall => rights.submit && rights.observe,
            SignedOperation::Attach => rights.observe,
            SignedOperation::Stop => rights.stop,
        };
        let expired = header.expiry != 0
            && SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .is_ok_and(|now| now.as_secs() >= header.expiry);
        let reason = if header.host != *self.host.as_bytes()
            || header.run != self.run
            || header.workload != workload
            || header.epoch != epoch
        {
            Some(MailboxReason::StaleEpoch)
        } else if !allowed {
            Some(MailboxReason::WrongCaller)
        } else if expired {
            Some(MailboxReason::Expired)
        } else if self.seen.borrow().contains(&header.message) {
            Some(MailboxReason::Conflict)
        } else {
            None
        };
        let sender = Some(Sender {
            name: enrolled.name,
            public_key: enrolled.public_key,
        });
        (Actor { signed, sender }, reason)
    }

    /// Commit the evidence of one control request; returns its attempt ID.
    fn record_control(&self, event: Event) -> Result<String, ColdFailure> {
        let mut attempt = Attempt::with_scope(self.root, self.key, self.scope)
            .map_err(|_| ColdFailure::EvidenceUnavailable)?;
        let id = attempt.id().to_owned();
        attempt
            .record(event)
            .and_then(|()| attempt.finish().map(|_| ()))
            .map_err(|_| ColdFailure::EvidenceUnavailable)?;
        Ok(id)
    }

    fn cancel(
        &self,
        mut stream: UnixStream,
        queue: &Queue,
        invocation: [u8; 16],
        by: Actor,
        refusal: Option<MailboxReason>,
    ) -> Result<(), ColdFailure> {
        let id = format!("{:032x}", u128::from_be_bytes(invocation));
        let reason = if let Some(reason) = refusal {
            reason
        } else {
            // A key that may not stop the machine cancels only its own work.
            let any = self
                .senders
                .and_then(|find| find(&by.signed.key_id))
                .is_some_and(|enrolled| enrolled.rights.stop);
            let (others, pending) = {
                let mut queued = queue.pending()?;
                let others = !any
                    && queued
                        .get(&id)
                        .is_some_and(|job| job.submission.key_id() != Some(&by.signed.key_id));
                (others, (!others).then(|| queued.remove(&id)).flatten())
            };
            if let Some(Job {
                submission, reply, ..
            }) = pending
            {
                // Who cancelled is on record before the work is closed.
                self.record_control(Event::MailboxCancel {
                    invocation,
                    by,
                    decision: MailboxControlDecision::Authorized,
                })?;
                submission
                    .cancel()
                    .map_err(|_| ColdFailure::EvidenceUnavailable)?;
                let outcome = MailboxOutcome::Cancelled;
                if let Some(mut peer) = reply
                    && let Err(error) =
                        local::send_result(&mut peer, id.clone(), outcome, None, None)
                {
                    tracing::debug!(kind = ?error.kind(), "caller did not receive cancellation");
                }
                if let Err(error) = local::send_control_result(&mut stream, id, outcome) {
                    tracing::debug!(kind = ?error.kind(), "requester did not receive cancellation");
                }
                return Ok(());
            }
            // Do not say whether an absent invocation was fenced or ever existed.
            if others {
                MailboxReason::WrongCaller
            } else {
                MailboxReason::Conflict
            }
        };
        let id = self.record_control(Event::MailboxCancel {
            invocation,
            by,
            decision: MailboxControlDecision::Refused(reason),
        })?;
        if let Err(error) = local::send_control_refusal(&mut stream, id, reason) {
            tracing::debug!(kind = ?error.kind(), "requester did not receive cancellation refusal");
        }
        Ok(())
    }

    fn request_stop(
        &self,
        mut stream: UnixStream,
        by: Actor,
        refusal: Option<MailboxReason>,
    ) -> Result<Option<UnixStream>, ColdFailure> {
        let decision = refusal.map_or(
            MailboxControlDecision::Authorized,
            MailboxControlDecision::Refused,
        );
        let id = self.record_control(Event::MailboxStop {
            run: self.run,
            by,
            decision,
        })?;
        match decision {
            MailboxControlDecision::Authorized => Ok(Some(stream)),
            MailboxControlDecision::Refused(reason) => {
                if let Err(error) = local::send_control_refusal(&mut stream, id, reason) {
                    tracing::debug!(kind = ?error.kind(), "stop requester did not receive the refusal");
                }
                Ok(None)
            }
        }
    }

    fn attach(
        &self,
        mut stream: UnixStream,
        live: &Live,
        id: [u8; 16],
        by: Actor,
        refusal: Option<MailboxReason>,
    ) -> Result<(), ColdFailure> {
        let decision = match refusal {
            None => live.offer(id),
            Some(reason) => ObservationDecision::Refused(reason),
        };
        let receipt_id = self.record_control(Event::MailboxObservation {
            invocation: id,
            by,
            decision,
        })?;
        match decision {
            ObservationDecision::Authorized => live.attach(id, stream),
            ObservationDecision::Refused(reason) => {
                if let Err(error) = local::send_control_refusal(&mut stream, receipt_id, reason) {
                    tracing::debug!(kind = ?error.kind(), "viewer did not receive the refusal");
                }
            }
        }
        Ok(())
    }

    fn refuse(
        &self,
        stream: &mut UnixStream,
        request: MailboxRequest,
        sender: Option<Sender>,
        reason: MailboxReason,
    ) -> Result<(), ColdFailure> {
        let id = record_refusal(self.root, self.key, self.scope, request, sender, reason)
            .map_err(|_| ColdFailure::EvidenceUnavailable)?;
        let _ = local::send_result(stream, id, MailboxOutcome::Refused(reason), None, None);
        Ok(())
    }
}

fn accept(
    listener: &UnixListener,
    queue: &Queue,
    abandon: Option<&AtomicBool>,
) -> Result<Option<UnixStream>, ColdFailure> {
    // Work still outstanding can only be stopped through this socket.
    while !((queue.halted() || queue.stopping() || queue.draining())
        && queue.outstanding.load(Ordering::Relaxed) == 0)
    {
        if abandon.is_some_and(|abandon| abandon.load(Ordering::Acquire)) {
            return Err(ColdFailure::MailboxUnavailable);
        }
        match listener.accept() {
            Ok((stream, _)) => return Ok(Some(stream)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(1))
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
                ) => {}
            Err(_) => return Err(ColdFailure::MailboxUnavailable),
        }
    }
    Ok(None)
}

struct PeerRouting<'vm, 'evidence> {
    peer: Option<PeerSession<'vm>>,
    root: &'evidence Path,
    key: &'evidence [u8],
}

struct PendingCast<'a> {
    submission: CommittedSubmission,
    _slot: Slot<'a>,
}

impl PeerRouting<'_, '_> {
    fn propose<'q>(
        &mut self,
        queue: &'q Queue,
        policy: &OutputInspector,
        origin: &str,
        request: PeerRequest,
        pending: &mut Option<PendingCast<'q>>,
    ) -> Result<native::PeerDecision, Error> {
        let Some(peer) = self
            .peer
            .as_mut()
            .filter(|peer| peer.address.workload == request.destination.workload)
        else {
            return Ok(native::PeerDecision::denied());
        };
        if queue.halted() || queue.stopping() {
            return Ok(native::PeerDecision::denied());
        }
        if peer.address.epoch != request.destination.epoch {
            return Ok(native::PeerDecision {
                result: PeerResult::StaleEpoch,
                event: MailboxEvent::PeerStaleEpoch,
            });
        }
        let Some(slot) = queue.reserve() else {
            return Ok(native::PeerDecision {
                result: PeerResult::QueueFull,
                event: MailboxEvent::PeerQueueFull,
            });
        };
        if !queue.claim_admission() {
            return Ok(native::PeerDecision {
                result: PeerResult::QueueFull,
                event: MailboxEvent::PeerQueueFull,
            });
        }
        let (kind, body) = match request.invocation {
            PeerInvocation::Call(Call(body)) => (InvocationKind::Call, body),
            PeerInvocation::Cast(Cast(body)) => (InvocationKind::Cast, body),
        };
        let mut message_id = [0; 16];
        SystemRandom::new()
            .fill(&mut message_id)
            .map_err(|_| Error::Signing)?;
        let origin_attempt = local::read_attempt(&mut origin.as_bytes())?;
        let epoch = peer.address.epoch.0.get();
        let submission = CommittedSubmission::stage(
            self.root,
            self.key,
            peer.scope,
            MailboxRequest {
                workload_id: peer.address.workload.0,
                original_epoch: epoch,
                current_epoch: epoch,
                message_id,
                // Routed by the broker from a guest, so nobody signed it.
                sender: None,
                kind,
                verified_run: None,
                origin_attempt: Some(origin_attempt),
            },
            body,
        )?;
        let attempt = local::read_attempt(&mut submission.attempt_id().as_bytes())?;
        let result = if kind == InvocationKind::Cast {
            // Hold the shared capacity slot without running the peer first.
            *pending = Some(PendingCast {
                submission,
                _slot: slot,
            });
            PeerResult::Accepted
        } else {
            let done = native::exchange(
                peer.vm,
                submission.fence()?,
                policy,
                || queue.stopping(),
                |_| {},
            )?;
            queue.completed(&done);
            if matches!(done.outcome, MailboxOutcome::Unknown(_)) {
                queue.halt();
                PeerResult::Unknown
            } else if let Some(reply) = done.reply {
                Body::from_slice(reply.as_str().as_bytes())
                    .map_or(PeerResult::Failed, |body| PeerResult::Replied(Reply(body)))
            } else {
                PeerResult::Failed
            }
        };
        Ok(native::PeerDecision {
            result,
            event: MailboxEvent::PeerAdmitted { attempt },
        })
    }

    fn deliver_cast(
        &mut self,
        cast: PendingCast<'_>,
        queue: &Queue,
        policy: &OutputInspector,
    ) -> Result<(), ColdFailure> {
        let Some(peer) = self
            .peer
            .as_mut()
            .filter(|_| !queue.halted() && !queue.stopping())
        else {
            return fail_queued(cast.submission, None);
        };
        let fenced = cast
            .submission
            .fence()
            .map_err(|_| ColdFailure::EvidenceUnavailable)?;
        let done = native::exchange(peer.vm, fenced, policy, || queue.stopping(), |_| {})
            .map_err(|_| ColdFailure::EvidenceUnavailable)?;
        queue.completed(&done);
        if matches!(done.outcome, MailboxOutcome::Unknown(_)) && !queue.stopping() {
            return Err(ColdFailure::MailboxUnavailable);
        }
        Ok(())
    }
}

struct DispatchOutput<'a> {
    inspector: &'a OutputInspector,
    reply_type: Option<tm_package::pack::MailboxBodyType>,
    tap: Option<local::OutputTap<'a>>,
    model: Option<&'a super::ModelGrant>,
}

fn dispatch(
    vm: &mut dyn MailboxTransport,
    queue: &Queue,
    receiver: Receiver<(String, Slot<'_>)>,
    output: DispatchOutput<'_>,
    live: &Live,
    routing: &mut PeerRouting<'_, '_>,
    collector: Option<&native::Collector>,
) -> Result<(), ColdFailure> {
    // The first submission is recorded meanwhile, and is not dispatched on failure.
    let mut result = confirm_running(vm);
    if result.is_err() {
        queue.halt();
    }
    for (id, _slot) in receiver {
        // Hold the same lock as cancellation through the durable fence.
        // Only the side that takes the pending job can act on its journal.
        let mut pending = queue.pending()?;
        let Some(Job {
            mut reply,
            submission,
            streamed,
            prompt,
        }) = pending.remove(&id)
        else {
            continue;
        };
        if queue.halted() || queue.stopping() {
            drop(pending);
            // The active result may be unknown; these submissions definitely
            // did not dispatch. Close their separate scopes without fencing.
            if let Err(error) = fail_queued(submission, reply) {
                result = Err(error);
            }
            continue;
        }
        let viewer = if streamed { reply.take() } else { None };
        if live.begin(submission.attempt_id(), viewer).is_err() {
            drop(pending);
            queue.halt();
            result = fail_queued(submission, reply).and(Err(ColdFailure::MailboxUnavailable));
            continue;
        }
        let fenced = tm_telemetry::timed!("mailbox.fence", || submission.fence());
        drop(pending);
        let effect = output
            .model
            .zip(prompt)
            .map(|(grant, prompt)| native::ModelEffect {
                prompt,
                credential: grant.credential.clone(),
                upstream: grant.upstream.clone(),
            });
        let mut peer_cast = None;
        let mut peer_lost = false;
        let completed = fenced.and_then(|attempt| {
            tm_telemetry::timed!("mailbox.exchange", || native::exchange_with_effects(
                vm,
                attempt,
                output.inspector,
                || queue.stopping(),
                |observation| {
                    if let (Some(tap), Observation::Output { source, text }) =
                        (output.tap, &observation)
                        && !text.as_str().is_empty()
                        && !tap(*source, text.as_str())
                    {
                        // Nobody will read what follows, so end the run.
                        queue.stop_requested.store(true, Ordering::Release);
                    }
                    live.observe(observation);
                },
                native::Effects {
                    model: effect.as_ref(),
                    collector,
                    reply_type: output.reply_type,
                    peer: |origin: &str, request| {
                        let decision = routing.propose(
                            queue,
                            output.inspector,
                            origin,
                            request,
                            &mut peer_cast,
                        )?;
                        peer_lost |= decision.result == PeerResult::Unknown;
                        Ok(decision)
                    },
                },
            ))
        });
        match completed {
            Ok(done) => {
                queue.completed(&done);
                live.finish(Some((
                    &done.attempt_id,
                    done.outcome,
                    done.output_complete,
                    done.reply.as_ref().map(|text| text.as_str()),
                )));
                drop(done.receipt);
                if let Some(peer) = &mut reply {
                    let _ = local::send_result(
                        peer,
                        done.attempt_id,
                        done.outcome,
                        done.reply.as_ref().map(|text| text.as_str()),
                        done.exit.map(|status| (status, done.output_complete)),
                    );
                }
                if matches!(done.outcome, MailboxOutcome::Unknown(_)) && !queue.stopping() {
                    queue.halt();
                    result = Err(ColdFailure::MailboxUnavailable);
                }
            }
            Err(_) => {
                live.finish(None);
                queue.halt();
                result = Err(ColdFailure::EvidenceUnavailable);
            }
        }
        // A lost peer Call fails the run, as a lost primary or peer Cast does.
        if peer_lost && !queue.stopping() {
            result = Err(ColdFailure::MailboxUnavailable);
        }
        if let Some(cast) = peer_cast
            && let Err(error) = routing.deliver_cast(cast, queue, output.inspector)
        {
            queue.halt();
            result = Err(error);
        }
    }
    result
}

fn fail_queued(
    submission: CommittedSubmission,
    reply: Option<UnixStream>,
) -> Result<(), ColdFailure> {
    let id = submission.attempt_id().to_owned();
    let reason = MailboxReason::Unavailable;
    submission
        .fail(reason)
        .map_err(|_| ColdFailure::EvidenceUnavailable)?;
    if let Some(mut peer) = reply {
        let _ = local::send_result(&mut peer, id, MailboxOutcome::Failed(reason), None, None);
    }
    Ok(())
}

fn record_refusal(
    root: &Path,
    key: &[u8],
    scope: Scope,
    request: MailboxRequest,
    sender: Option<Sender>,
    reason: MailboxReason,
) -> Result<String, Error> {
    let mut attempt = Attempt::with_scope(root, key, scope)?;
    attempt.record(Event::Mailbox(MailboxEvent::Requested(request)))?;
    if let Some(sender) = sender {
        attempt.record(Event::Mailbox(MailboxEvent::SenderVerified(sender)))?;
    }
    attempt.record(Event::Mailbox(MailboxEvent::Refused(reason)))?;
    let id = attempt.id().to_owned();
    attempt.finish()?;
    Ok(id)
}

struct DeadlineRead<'a> {
    stream: &'a std::os::unix::net::UnixStream,
    deadline: Instant,
}
impl io::Read for DeadlineRead<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(bytes)
    }
}
