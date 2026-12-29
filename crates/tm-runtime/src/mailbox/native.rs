//! Drive one fenced submission on the owner's guest mailbox.

mod collector;

pub(crate) use collector::Collector;

use std::io;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread::{self, JoinHandle};

use tm_audit::{
    Error, ExecutionReceipt, InvocationKind, MailboxEvent, MailboxOutcome, MailboxOutput,
    MailboxReason,
};
use tm_contract::mailbox::{
    Body, Envelope, MAX_OUTPUT_LEN, Message, ModelEnd, PeerRequest, PeerResult, TASK_REF_LEN,
};
use tm_contract::mailbox_carrier;
use tm_vmm::{MailboxProgress, RunningVm};

use super::{
    FencedSubmission, GuestOutput, InspectedText, Observation, OutputInspector, SubmissionKind,
};
use crate::claude::CheckedRequest;
use crate::claude::upstream::{Cancellation, Credential, Upstream};

pub(crate) trait MailboxTransport {
    fn begin(&mut self) -> io::Result<()>;
    fn queue_tx(&mut self, bytes: &[u8]) -> io::Result<usize>;
    fn pump(&mut self) -> io::Result<MailboxProgress>;
    fn read_rx(&mut self, bytes: &mut [u8]) -> io::Result<usize>;
    fn vtimer_offset(&mut self) -> io::Result<Option<u64>>;
}

impl<T: RunningVm + ?Sized> MailboxTransport for T {
    fn begin(&mut self) -> io::Result<()> {
        self.begin_mailbox().map_err(io::Error::other)
    }

    fn queue_tx(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.queue_mailbox_tx(bytes).map_err(io::Error::other)
    }

    fn pump(&mut self) -> io::Result<MailboxProgress> {
        self.run_mailbox_slice().map_err(io::Error::other)
    }

    fn read_rx(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.read_mailbox_rx(bytes).map_err(io::Error::other)
    }

    fn vtimer_offset(&mut self) -> io::Result<Option<u64>> {
        RunningVm::vtimer_offset(self).map_err(io::Error::other)
    }
}

pub(crate) struct Completion {
    pub(crate) attempt_id: String,
    pub(crate) outcome: MailboxOutcome,
    /// The relay reached a validated terminal boundary, regardless of application success.
    pub(crate) idle: bool,
    pub(crate) receipt: ExecutionReceipt,
    pub(crate) reply: Option<InspectedText>,
    pub(crate) output_complete: bool,
    /// The program's exit status, once observed; negative means signalled.
    pub(crate) exit: Option<i32>,
}

pub(crate) struct PeerDecision {
    pub(crate) result: PeerResult,
    pub(crate) event: MailboxEvent,
}

impl PeerDecision {
    pub(crate) fn denied() -> Self {
        Self {
            result: PeerResult::Denied,
            event: MailboxEvent::PeerDenied,
        }
    }
}

/// What the host holds to run the one model turn an invocation may start.
pub(crate) struct ModelEffect {
    pub(crate) prompt: String,
    pub(crate) credential: Arc<Credential>,
    pub(crate) upstream: Arc<Upstream>,
}

/// One upstream turn in flight; dropping it cancels the turn and waits for it.
struct ModelTurn {
    pieces: Receiver<Vec<u8>>,
    cancel: Arc<Cancellation>,
    worker: Option<JoinHandle<bool>>,
}

impl ModelTurn {
    fn start(effect: &ModelEffect, max_tokens: u16) -> Self {
        // A small queue keeps the stream moving at the guest's pace.
        let (sender, pieces) = mpsc::sync_channel::<Vec<u8>>(8);
        let cancel = Arc::new(Cancellation::default());
        let (upstream, credential, prompt) = (
            effect.upstream.clone(),
            effect.credential.clone(),
            effect.prompt.clone(),
        );
        let stop = cancel.clone();
        let worker = thread::spawn(move || {
            upstream
                .turn(&credential, &prompt, max_tokens, &stop, |line| {
                    let mut bytes = line.to_vec();
                    bytes.push(b'\n');
                    bytes.chunks(MAX_OUTPUT_LEN).try_for_each(|piece| {
                        sender
                            .send(piece.to_vec())
                            .map_err(|_| std::io::Error::other("guest stopped reading"))
                    })
                })
                .is_ok()
        });
        Self {
            pieces,
            cancel,
            worker: Some(worker),
        }
    }

    /// The next piece, or, once the stream is over, whether it completed.
    fn next(&mut self) -> Option<Result<Vec<u8>, bool>> {
        match self.pieces.try_recv() {
            Ok(piece) => Some(Ok(piece)),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(Err(self
                .worker
                .take()
                .is_some_and(|worker| worker.join().unwrap_or(false)))),
        }
    }
}

impl Drop for ModelTurn {
    fn drop(&mut self) {
        self.cancel.cancel();
        // A worker blocked on a full queue must see the reader gone, or the join hangs.
        drop(std::mem::replace(&mut self.pieces, mpsc::sync_channel(0).1));
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

pub(crate) struct Effects<'a, Peer> {
    pub(crate) model: Option<&'a ModelEffect>,
    pub(crate) peer: Peer,
    pub(crate) collector: Option<&'a Collector>,
    pub(crate) reply_type: Option<tm_package::pack::MailboxBodyType>,
}

pub(crate) fn exchange(
    vm: &mut dyn MailboxTransport,
    attempt: FencedSubmission,
    policy: &OutputInspector,
    stop_requested: impl Fn() -> bool,
    on_output: impl FnMut(Observation),
) -> Result<Completion, Error> {
    exchange_with_effects(
        vm,
        attempt,
        policy,
        stop_requested,
        on_output,
        Effects {
            peer: |_: &str, _| Ok(PeerDecision::denied()),
            model: None,
            collector: None,
            reply_type: None,
        },
    )
}

pub(crate) fn exchange_with_effects(
    vm: &mut dyn MailboxTransport,
    mut attempt: FencedSubmission,
    policy: &OutputInspector,
    stop_requested: impl Fn() -> bool,
    mut on_output: impl FnMut(Observation),
    mut effects: Effects<'_, impl FnMut(&str, PeerRequest) -> Result<PeerDecision, Error>>,
) -> Result<Completion, Error> {
    let attempt_id = attempt.attempt_id().to_owned();
    let task: [u8; TASK_REF_LEN] = attempt_id
        .as_bytes()
        .try_into()
        .map_err(|_| Error::Format)?;
    let Some(mut bytes) = attempt.take_frame() else {
        return Err(Error::Format);
    };
    let kind = match attempt.kind {
        InvocationKind::Call => SubmissionKind::Call,
        InvocationKind::Cast => SubmissionKind::Cast,
        InvocationKind::Run => SubmissionKind::Run,
    };
    let mut output = GuestOutput::new(attempt.correlation, kind, policy);
    let mut buffer = [0; 4096];
    let mut sent = 0;
    let mut reply = None;
    let mut withheld = false;
    let mut idle = false;
    let mut output_complete = false;
    let mut exit = None;
    let mut observations = Vec::with_capacity(5);
    let mut turn: Option<ModelTurn> = None;
    let outcome =
        tm_telemetry::timed!("mailbox.guest_exchange", || Ok::<_, Error>('drive: loop {
            if stop_requested() {
                break MailboxOutcome::Unknown(MailboxReason::Interrupted);
            }
            let mut next = None;
            if sent == bytes.len()
                && let Some(running) = turn.as_mut()
            {
                next = running.next();
            }
            if let Some(next) = next {
                let message = match next {
                    Ok(piece) => {
                        Message::ModelData(Body::from_slice(&piece).map_err(|_| Error::Format)?)
                    }
                    Err(completed) => {
                        attempt.record(if completed {
                            MailboxEvent::ModelCompleted
                        } else {
                            MailboxEvent::ModelFailed
                        })?;
                        turn = None;
                        Message::ModelEnd(if completed {
                            ModelEnd::Complete
                        } else {
                            ModelEnd::Failed
                        })
                    }
                };
                bytes = frame(attempt.correlation, message)?;
                sent = 0;
            }
            if sent < bytes.len() {
                match vm.queue_tx(&bytes[sent..]) {
                    Ok(count) => sent += count,
                    Err(_) => break MailboxOutcome::Unknown(MailboxReason::DeliveryUnknown),
                }
            }
            let progress = match vm.pump() {
                Ok(progress) => progress,
                Err(_) => break MailboxOutcome::Unknown(MailboxReason::DeliveryUnknown),
            };
            loop {
                let size = match vm.read_rx(&mut buffer) {
                    Ok(size) => size,
                    Err(_) => break 'drive MailboxOutcome::Unknown(MailboxReason::DeliveryUnknown),
                };
                if size == 0 {
                    break;
                }
                let mut input = &buffer[..size];
                while !input.is_empty() {
                    match output.receive(&mut input) {
                        Ok(Some(Observation::Delivered)) => {
                            observations.push(MailboxEvent::Delivered)
                        }
                        Ok(Some(Observation::Acknowledged)) => {
                            observations.push(MailboxEvent::Acknowledged)
                        }
                        Ok(Some(
                            observation @ (Observation::PeerRequest(_)
                            | Observation::TaskRefRequest
                            | Observation::ModelRequest(_)
                            | Observation::DomainEvent(_)),
                        )) => {
                            // The guest waits on its one turn; any other proposal now is hostile.
                            if sent != bytes.len() || turn.is_some() {
                                break 'drive MailboxOutcome::Unknown(
                                    MailboxReason::InvalidProtocol,
                                );
                            }
                            if stop_requested() {
                                break 'drive MailboxOutcome::Unknown(MailboxReason::Interrupted);
                            }
                            for event in observations.drain(..) {
                                attempt.record(event)?;
                            }
                            let message = match observation {
                                Observation::PeerRequest(request) => {
                                    let decision = (effects.peer)(&attempt_id, request)?;
                                    attempt.record(decision.event)?;
                                    Message::PeerResult(decision.result)
                                }
                                Observation::TaskRefRequest => Message::TaskRef(task),
                                Observation::ModelRequest(request) => {
                                    let checked = effects.model.and_then(|effect| {
                                        CheckedRequest::from_http(
                                            request.as_bytes(),
                                            &effect.prompt,
                                        )
                                        .ok()
                                    });
                                    match (effects.model, checked) {
                                        (Some(effect), Some(checked)) => {
                                            attempt.record(MailboxEvent::ModelFenced)?;
                                            turn = Some(ModelTurn::start(
                                                effect,
                                                checked.max_tokens(),
                                            ));
                                            // The stream's pieces follow as the upstream sends them.
                                            continue;
                                        }
                                        _ => {
                                            attempt.record(MailboxEvent::ModelDenied)?;
                                            Message::ModelEnd(ModelEnd::Refused)
                                        }
                                    }
                                }
                                Observation::DomainEvent(event) => {
                                    Message::DomainResult(Collector::export(
                                        effects.collector,
                                        &mut attempt,
                                        &task,
                                        event,
                                    )?)
                                }
                                _ => return Err(Error::Format),
                            };
                            bytes = frame(attempt.correlation, message)?;
                            sent = 0;
                        }
                        Ok(Some(Observation::Reply(text))) => {
                            observations.push(MailboxEvent::ReplyObserved);
                            if effects
                                .reply_type
                                .is_some_and(|kind| !kind.accepts(text.as_str().as_bytes()))
                            {
                                withheld = true;
                            } else {
                                reply = Some(text);
                            }
                        }
                        Ok(Some(Observation::ReplyWithheld)) => {
                            observations.push(MailboxEvent::ReplyObserved);
                            withheld = true;
                        }
                        Ok(Some(Observation::Exited {
                            status,
                            output_complete: complete,
                        })) => {
                            if !input.is_empty() || output.finish().is_err() {
                                break 'drive MailboxOutcome::Unknown(
                                    MailboxReason::InvalidProtocol,
                                );
                            }
                            // Exit can land exactly on a read boundary; reject any
                            // remaining bytes from this slice just as in-buffer bytes.
                            match vm.read_rx(&mut buffer) {
                                Ok(0) => (),
                                Ok(_) => {
                                    break 'drive MailboxOutcome::Unknown(
                                        MailboxReason::InvalidProtocol,
                                    );
                                }
                                Err(_) => {
                                    break 'drive MailboxOutcome::Unknown(
                                        MailboxReason::DeliveryUnknown,
                                    );
                                }
                            }
                            observations.push(MailboxEvent::ChildExited(status));
                            exit = Some(status);
                            output_complete = complete;
                            observations.push(MailboxEvent::Output(if output_complete {
                                MailboxOutput::Complete
                            } else {
                                MailboxOutput::Incomplete
                            }));
                            let outcome = if status != 0 {
                                MailboxOutcome::Failed(MailboxReason::GuestFailed)
                            } else if withheld {
                                MailboxOutcome::Failed(MailboxReason::ResultWithheld)
                            } else {
                                match (kind, reply.is_some()) {
                                    (SubmissionKind::Call, true) => MailboxOutcome::Replied,
                                    (SubmissionKind::Cast | SubmissionKind::Run, false) => {
                                        MailboxOutcome::Exited
                                    }
                                    _ => {
                                        break 'drive MailboxOutcome::Failed(
                                            MailboxReason::InvalidProtocol,
                                        );
                                    }
                                }
                            };
                            idle = progress == MailboxProgress::Running
                                && sent == bytes.len()
                                && turn.is_none();
                            break 'drive outcome;
                        }
                        Ok(Some(observation)) => on_output(observation),
                        Ok(None) => (),
                        Err(_) => {
                            break 'drive MailboxOutcome::Unknown(MailboxReason::InvalidProtocol);
                        }
                    }
                }
            }
            if progress != MailboxProgress::Running {
                break MailboxOutcome::Unknown(MailboxReason::DeliveryUnknown);
            }
        }))?;
    if let Some(running) = turn.take() {
        // The invocation ended with the model turn unfinished: stop it and say so.
        drop(running);
        attempt.record(MailboxEvent::ModelFailed)?;
    }
    let receipt = tm_telemetry::timed!("mailbox.seal_receipt", || attempt
        .finish_observed(&observations, outcome))?;
    Ok(Completion {
        attempt_id,
        outcome,
        idle,
        receipt,
        reply: reply.filter(|_| outcome == MailboxOutcome::Replied),
        output_complete,
        exit,
    })
}

fn frame(
    correlation: tm_contract::mailbox::Correlation,
    message: Message,
) -> Result<Vec<u8>, Error> {
    let wire = Envelope {
        correlation,
        message,
    }
    .encode()
    .map_err(|_| Error::Format)?;
    mailbox_carrier::encode(&wire).map_err(|_| Error::Format)
}
