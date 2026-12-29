//! Host-owned mailbox output policy and validation.
//!
//! These are runtime components, not product operations. The broker must
//! authorize a submission and bind this receiver to the owned guest endpoint.

pub(crate) mod dispatch;
mod error;
mod inspection;
pub(crate) mod local;

pub use self::local::{
    AttachResult, CallResult, CancelResult, CastResult, Enrolled, LiveEvent, LocalBrokerOptions,
    LocalEndpoint, MailboxPeer, ModelGrant, Rights, Senders, StopResult, StreamCallResult,
    SubmissionLimit, attach_local, call_local, cancel_local, cast_local, check_local_transport,
    run_local, stop_local, stream_call_local,
};
pub use tm_contract::mailbox::Source as OutputSource;
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) mod native;
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) mod owner;
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) mod worker;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[doc(hidden)]
pub use worker::run_builder;
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
#[doc(hidden)]
pub use worker::{ARG as NATIVE_WORKER_ARG, run as run_native_worker};

pub use self::dispatch::{CommittedSubmission, FencedSubmission};

pub use self::error::ProtocolError;
pub use self::inspection::{InspectedText, InspectionError, OutputInspector};
pub use tm_contract::mailbox::MAX_BODY_LEN;

use self::inspection::StreamInspector;
use tm_contract::mailbox::{
    Body, Correlation, DomainEvent, Envelope, MAX_DOMAIN_EVENTS, Message, PeerRequest, Source,
};
use tm_contract::mailbox_carrier::Decoder;

/// Declared submission kind, taken from the broker's accepted request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmissionKind {
    /// A call expecting one application reply.
    Call,
    /// A cast that must not send an application reply.
    Cast,
    /// A plain program, which neither acknowledges nor replies.
    Run,
}

/// A correlated observation from the owned guest endpoint.
#[derive(Debug)]
pub enum Observation {
    /// The guest relay received the submission.
    Delivered,
    /// The application acknowledged its input.
    Acknowledged,
    /// The application returned a reply that passed inspection.
    Reply(InspectedText),
    /// The application returned a reply that cannot be exposed.
    ReplyWithheld,
    /// A peer proposal bound to this live originating invocation, not a grant.
    PeerRequest(PeerRequest),
    /// Request for the opaque reference of this invocation.
    TaskRefRequest,
    /// A bounded proposal for domain event export, not a runtime observation.
    DomainEvent(DomainEvent),
    /// The guest's one model request, as untrusted HTTP bytes, not a grant.
    ModelRequest(Body),
    /// Incremental stream bytes released by host inspection.
    Output {
        /// Guest pipe that produced the bytes.
        source: Source,
        /// Filtered text; this can be empty while a prefix is held for inspection.
        text: InspectedText,
    },
    /// A stream cannot be fully inspected, and no raw bytes may be released.
    OutputWithheld(Source),
    /// A stream ended and had no remaining bytes.
    OutputEnd(Source),
    /// The guest relay reports child exit. This is not confirmation of VM stop.
    Exited {
        /// Observed process status; negative means signalled.
        status: i32,
        /// Whether both guest pipes ended with no inspection loss.
        ///
        /// An attachment can still be incomplete due to local loss.
        output_complete: bool,
    },
}

struct Pipe<'policy> {
    next: u64,
    inspection: Option<StreamInspector<'policy>>,
    refused: bool,
}

impl<'policy> Pipe<'policy> {
    fn new(policy: &'policy OutputInspector) -> Self {
        Self {
            next: 0,
            inspection: Some(policy.stream()),
            refused: false,
        }
    }

    fn ready(&self) -> bool {
        self.inspection.is_none() && !self.refused
    }
}

/// Single in-flight submission's guest protocol and inspection state.
///
/// Only owned, already-authorized guest bytes may be passed in. An invalid
/// correlation or transition is fatal to this receiver. Policy refusal need not
/// kill the invocation: a withheld pipe stays withheld and the other pipe and
/// terminal result can still be observed.
pub struct GuestOutput<'policy> {
    correlation: Correlation,
    kind: SubmissionKind,
    policy: &'policy OutputInspector,
    carrier: Decoder,
    stdout: Pipe<'policy>,
    stderr: Pipe<'policy>,
    stage: Stage,
    replied: bool,
    proposed_peer: bool,
    requested_task_ref: bool,
    requested_model: bool,
    domain_events: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Dispatched,
    Delivered,
    Acknowledged,
    Exited,
    Failed,
}

impl<'policy> GuestOutput<'policy> {
    /// Start validation for the one submission the broker dispatched.
    pub fn new(
        correlation: Correlation,
        kind: SubmissionKind,
        policy: &'policy OutputInspector,
    ) -> Self {
        Self {
            correlation,
            kind,
            policy,
            carrier: Decoder::new(),
            stdout: Pipe::new(policy),
            stderr: Pipe::new(policy),
            stage: Stage::Dispatched,
            replied: false,
            proposed_peer: false,
            requested_task_ref: false,
            requested_model: false,
            domain_events: 0,
        }
    }

    /// Consume bytes from the owned vsock and return at most one inspected observation.
    ///
    /// A partial frame returns `None`. Remaining bytes in `input` belong to
    /// subsequent frames, and must be checked before accepting more guest work.
    ///
    /// # Errors
    /// Invalid framing, correlation, or sequencing fails the receiver.
    pub fn receive(&mut self, input: &mut &[u8]) -> Result<Option<Observation>, ProtocolError> {
        let result = self.receive_frame(input);
        if result.is_err() {
            self.stage = Stage::Failed;
        }
        result
    }

    /// Confirm the exchange ended at a complete frame and observed guest exit.
    ///
    /// # Errors
    /// A lost or truncated stream is not a completed invocation. This check
    /// does not assert application success or native teardown.
    pub fn finish(self) -> Result<(), ProtocolError> {
        self.carrier.finish().map_err(|_| ProtocolError::Carrier)?;
        if self.stage != Stage::Exited {
            return Err(ProtocolError::Transition);
        }
        Ok(())
    }

    fn receive_frame(&mut self, input: &mut &[u8]) -> Result<Option<Observation>, ProtocolError> {
        match self.stage {
            Stage::Failed => return Err(ProtocolError::Transition),
            Stage::Exited if input.is_empty() => return Ok(None),
            Stage::Exited => return Err(ProtocolError::Transition),
            _ => (),
        }
        let Some(wire) = self
            .carrier
            .push(input)
            .map_err(|_| ProtocolError::Carrier)?
        else {
            return Ok(None);
        };
        self.receive_envelope(&wire).map(Some)
    }

    fn receive_envelope(&mut self, wire: &[u8]) -> Result<Observation, ProtocolError> {
        let envelope = Envelope::decode(wire).map_err(|_| ProtocolError::Envelope)?;
        if envelope.correlation != self.correlation {
            return Err(ProtocolError::Correlation);
        }
        let delivered = matches!(self.stage, Stage::Delivered | Stage::Acknowledged);
        match envelope.message {
            Message::Delivered if self.stage == Stage::Dispatched => {
                // A plain program never acknowledges, so delivery opens its
                // routes, and an acknowledgement from it is out of order.
                self.stage = if self.kind == SubmissionKind::Run {
                    Stage::Acknowledged
                } else {
                    Stage::Delivered
                };
                Ok(Observation::Delivered)
            }
            Message::Acknowledged if self.stage == Stage::Delivered => {
                self.stage = Stage::Acknowledged;
                Ok(Observation::Acknowledged)
            }
            Message::Reply(reply) if self.stage == Stage::Acknowledged && !self.replied => {
                if self.kind != SubmissionKind::Call {
                    return Err(ProtocolError::Transition);
                }
                self.replied = true;
                Ok(match self.policy.inspect_text(reply.0.as_bytes()) {
                    Ok(text) => Observation::Reply(text),
                    Err(_) => Observation::ReplyWithheld,
                })
            }
            Message::PeerRequest(request)
                if self.stage == Stage::Acknowledged && !self.replied && !self.proposed_peer =>
            {
                self.proposed_peer = true;
                Ok(Observation::PeerRequest(request))
            }
            Message::TaskRefRequest
                if self.stage == Stage::Acknowledged
                    && !self.replied
                    && !self.requested_task_ref =>
            {
                self.requested_task_ref = true;
                Ok(Observation::TaskRefRequest)
            }
            Message::ModelRequest(request)
                if self.stage == Stage::Acknowledged && !self.replied && !self.requested_model =>
            {
                self.requested_model = true;
                Ok(Observation::ModelRequest(request))
            }
            Message::DomainEvent(event)
                if self.stage == Stage::Acknowledged
                    && !self.replied
                    && self.domain_events < MAX_DOMAIN_EVENTS =>
            {
                self.domain_events += 1;
                Ok(Observation::DomainEvent(event))
            }
            Message::Output {
                source,
                sequence,
                body,
            } if delivered => self.output(source, sequence, body.as_bytes()),
            Message::OutputEnd(source) if delivered => self.end_output(source),
            Message::Exited { status } if delivered => {
                self.stage = Stage::Exited;
                Ok(Observation::Exited {
                    status,
                    output_complete: self.stdout.ready() && self.stderr.ready(),
                })
            }
            _ => Err(ProtocolError::Transition),
        }
    }

    fn pipe(&mut self, source: Source) -> &mut Pipe<'policy> {
        match source {
            Source::Stdout => &mut self.stdout,
            Source::Stderr => &mut self.stderr,
        }
    }

    fn output(
        &mut self,
        source: Source,
        sequence: u64,
        bytes: &[u8],
    ) -> Result<Observation, ProtocolError> {
        let pipe = self.pipe(source);
        let inspector = pipe.inspection.as_mut().ok_or(ProtocolError::Transition)?;
        if sequence != pipe.next {
            return Err(ProtocolError::Sequence);
        }
        pipe.next = sequence.checked_add(1).ok_or(ProtocolError::Sequence)?;
        Ok(match inspector.push(bytes) {
            Ok(text) => Observation::Output { source, text },
            Err(_) => {
                pipe.refused = true;
                Observation::OutputWithheld(source)
            }
        })
    }

    fn end_output(&mut self, source: Source) -> Result<Observation, ProtocolError> {
        let pipe = self.pipe(source);
        let inspector = pipe.inspection.take().ok_or(ProtocolError::Transition)?;
        Ok(match inspector.finish() {
            Ok(text) if text.as_str().is_empty() => Observation::OutputEnd(source),
            Ok(text) => Observation::Output { source, text },
            Err(_) => {
                pipe.refused = true;
                Observation::OutputWithheld(source)
            }
        })
    }
}
