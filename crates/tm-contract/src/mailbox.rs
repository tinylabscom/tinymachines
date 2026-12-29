//! The binary values exchanged by a broker and its admitted mailbox endpoint.
//!
//! This codec carries identity; it does not authenticate an endpoint or authorize
//! a submission. The broker binds the correlation to the authenticated caller,
//! signed entrypoint, and live guest session.

use std::{fmt, num::NonZeroU64};

pub use crate::error::MailboxError as Error;
use crate::frame::MAX_MESSAGE_LEN;

// Kind (1), workload (16), epoch (8), message (16). Integers are big-endian.
const HEADER_LEN: usize = 41;
const PEER_ADDRESS_LEN: usize = 24;

/// Maximum application input or reply, excluding the correlation header.
pub const MAX_BODY_LEN: usize = MAX_MESSAGE_LEN - HEADER_LEN;

/// Maximum peer submission input after destination and correlation overhead.
pub const MAX_PEER_BODY_LEN: usize = MAX_BODY_LEN - PEER_ADDRESS_LEN;

/// Maximum raw output per chunk, excluding correlation and stream metadata.
pub const MAX_OUTPUT_LEN: usize = 4096;

/// Maximum number of domain event proposals per dispatched invocation.
pub const MAX_DOMAIN_EVENTS: u8 = 8;
const MAX_DOMAIN_SCHEMA_LEN: usize = 255;
// The 38-byte collector header plus data must fit the default 2 KiB Darwin datagram.
const MAX_DOMAIN_DATA_LEN: usize = 2000;
/// Width of the opaque task reference on both export transports.
pub const TASK_REF_LEN: usize = 32;

const SIGNED_DOMAIN: &[u8; 31] = b"tinymachine/mailbox-message/v1\0";
/// ML-DSA-87 signatures over SHA-384 commitments and key IDs.
const SUITE: u8 = 1;
/// Bytes a sender signs for one message.
pub const SIGNED_HEADER_LEN: usize = SIGNED_DOMAIN.len() + 2 + 48 + 16 + 16 + 8 + 16 + 8 + 48;

/// What a signed message asks the host to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignedOperation {
    /// Submit a Call.
    Call = 1,
    /// Submit a Cast.
    Cast = 2,
    /// Watch a running invocation.
    Attach = 3,
    /// Submit a Call and watch it.
    StreamCall = 4,
    /// Stop the machine.
    Stop = 5,
    /// Cancel pending work.
    Cancel = 6,
    /// Submit a plain program's input.
    Run = 7,
}

impl SignedOperation {
    const ALL: [Self; 7] = [
        Self::Call,
        Self::Cast,
        Self::Attach,
        Self::StreamCall,
        Self::Stop,
        Self::Cancel,
        Self::Run,
    ];
}

/// The bytes a sender signs, binding one operation to one run of one machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedHeader {
    /// What is asked.
    pub operation: SignedOperation,
    /// Key ID of the host's evidence key.
    pub host: [u8; 48],
    /// The run's ID.
    pub run: [u8; 16],
    /// The workload's ID.
    pub workload: [u8; 16],
    /// The run's incarnation.
    pub epoch: u64,
    /// Chosen by the sender; accepted once.
    pub message: [u8; 16],
    /// Unix seconds after which the host refuses it; 0 is none.
    pub expiry: u64,
    /// SHA-384 of a salt and then the body.
    pub commitment: [u8; 48],
}

impl SignedHeader {
    /// The one encoding of this header. Integers are big-endian.
    pub fn encode(&self) -> [u8; SIGNED_HEADER_LEN] {
        let mut wire = [0; SIGNED_HEADER_LEN];
        let mut rest = &mut wire[..];
        for field in [
            SIGNED_DOMAIN.as_slice(),
            &[SUITE, self.operation as u8],
            &self.host,
            &self.run,
            &self.workload,
            &self.epoch.to_be_bytes(),
            &self.message,
            &self.expiry.to_be_bytes(),
            &self.commitment,
        ] {
            let (head, tail) = std::mem::take(&mut rest).split_at_mut(field.len());
            head.copy_from_slice(field);
            rest = tail;
        }
        wire
    }

    /// Read [`Self::encode`]'s bytes; `None` for anything else.
    pub fn decode(wire: &[u8]) -> Option<Self> {
        let rest = &mut wire.strip_prefix(SIGNED_DOMAIN)?;
        let [suite, operation] = take(rest)?;
        let header = Self {
            operation: SignedOperation::ALL
                .into_iter()
                .find(|known| *known as u8 == operation)?,
            host: take(rest)?,
            run: take(rest)?,
            workload: take(rest)?,
            epoch: u64::from_be_bytes(take(rest)?),
            message: take(rest)?,
            expiry: u64::from_be_bytes(take(rest)?),
            commitment: take(rest)?,
        };
        (suite == SUITE && header.epoch != 0 && rest.is_empty()).then_some(header)
    }
}

/// The incarnation of the run with this ID, which a message for it must name.
pub fn run_epoch(run: [u8; 16]) -> NonZeroU64 {
    let [a, b, c, d, e, f, g, h, ..] = run;
    NonZeroU64::new(u64::from_be_bytes([a, b, c, d, e, f, g, h])).unwrap_or(NonZeroU64::MIN)
}

fn take<const N: usize>(rest: &mut &[u8]) -> Option<[u8; N]> {
    let (field, tail) = rest.split_first_chunk::<N>()?;
    *rest = tail;
    Some(*field)
}

/// A proposal for an operator-granted collector route, not an instruction to dial a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainEvent {
    route: u8,
    schema: Body,
    body: Body,
}

impl DomainEvent {
    /// Build a bounded proposal without interpreting schema or body.
    ///
    /// # Errors
    /// Refuses empty or oversized schema labels and oversized combined data.
    pub fn new(route: u8, schema: &[u8], body: &[u8]) -> Result<Self, Error> {
        if schema.is_empty() {
            return Err(Error::Invalid);
        }
        if schema.len() > MAX_DOMAIN_SCHEMA_LEN || body.len() > MAX_DOMAIN_DATA_LEN - schema.len() {
            return Err(Error::TooLarge);
        }
        Ok(Self {
            route,
            schema: Body(schema.to_vec()),
            body: Body(body.to_vec()),
        })
    }

    /// Logical collector slot, validated by the broker's grant.
    pub fn route(&self) -> u8 {
        self.route
    }

    /// Encode the collector datagram, using the broker's task reference instead of a guest claim.
    pub fn collector_frame(&self, task: &[u8; TASK_REF_LEN]) -> Vec<u8> {
        let mut wire = Vec::with_capacity(4 + task.len() + self.data_len());
        wire.extend_from_slice(b"TME1");
        wire.extend_from_slice(task);
        self.append_data(&mut wire);
        wire
    }

    fn data_len(&self) -> usize {
        2 + self.schema.0.len() + self.body.0.len()
    }

    fn append_data(&self, wire: &mut Vec<u8>) {
        wire.extend_from_slice(&(self.schema.0.len() as u16).to_be_bytes());
        wire.extend_from_slice(self.schema.as_bytes());
        wire.extend_from_slice(self.body.as_bytes());
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (route, rest) = bytes.split_first().ok_or(Error::Invalid)?;
        let (length, data) = rest.split_first_chunk::<2>().ok_or(Error::Invalid)?;
        let (schema, body) = data
            .split_at_checked(u16::from_be_bytes(*length).into())
            .ok_or(Error::Invalid)?;
        Self::new(*route, schema, body)
    }
}

/// Broker-observed disposition; never a verdict on application claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainResult {
    /// A datagram was queued to the selected local socket, not acknowledged by its reader.
    Queued,
    /// The invocation has no grant for the requested slot.
    Denied,
    /// The socket could not accept this datagram, including backpressure.
    Unavailable,
}

/// Stable identity of a workload recipe as assigned by its owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WorkloadId(pub [u8; 16]);

/// A nonzero incarnation number for a workload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Epoch(pub NonZeroU64);

/// Submission identity scoped to a caller, workload, and original epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MessageId(pub [u8; 16]);

/// Identity of one submission at a specific destination incarnation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Correlation {
    /// The logical workload.
    pub workload: WorkloadId,
    /// The destination incarnation.
    pub epoch: Epoch,
    /// The submission identity.
    pub message: MessageId,
}

/// Bounded application bytes whose schema is chosen by the signed workload.
#[derive(Clone, PartialEq, Eq)]
pub struct Body(Vec<u8>);

impl Body {
    /// Copy a body within the application byte budget.
    ///
    /// # Errors
    /// Refuses oversize input before copying it.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_BODY_LEN {
            return Err(Error::TooLarge);
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Expose bytes for encoding or delivery to the next authorized boundary.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<Vec<u8>> for Body {
    type Error = Error;

    fn try_from(bytes: Vec<u8>) -> Result<Self, Error> {
        if bytes.len() > MAX_BODY_LEN {
            return Err(Error::TooLarge);
        }
        Ok(Self(bytes))
    }
}

impl fmt::Debug for Body {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Body").finish_non_exhaustive()
    }
}

/// A submission expecting one application reply, even when the caller does not wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call(pub Body);

/// A submission expecting no application reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cast(pub Body);

/// The whole standard input of a program that knows nothing about the mailbox:
/// no acknowledgement and no reply. Its output and exit status are the result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run(pub Body);

/// A correlated application result, not an acknowledgement or exit observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply(pub Body);

/// Requested peer destination, subject to the host broker's grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerAddress {
    /// Requested workload, never a claim about the caller.
    pub workload: WorkloadId,
    /// Exact destination incarnation; the host does not silently retarget.
    pub epoch: Epoch,
}

/// Guest-originated operation for a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerInvocation {
    /// Wait for a correlated application reply.
    Call(Call),
    /// Wait only for the broker's durable acceptance decision.
    Cast(Cast),
}

/// A proposal from an active invocation, not a grant to contact the peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerRequest {
    /// Requested destination.
    pub destination: PeerAddress,
    /// Requested operation and bounded input.
    pub invocation: PeerInvocation,
}

/// A bounded decision returned to the active originating invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerResult {
    /// The peer returned an inspected application reply to a Call.
    Replied(Reply),
    /// A Cast committed durably; delivery and execution are not implied.
    Accepted,
    /// The route was not granted by the host.
    Denied,
    /// The destination epoch no longer matches.
    StaleEpoch,
    /// The broker's outstanding-slot or residency admission budget was exhausted.
    QueueFull,
    /// A terminal failure was recorded; no application reply follows.
    Failed,
    /// Dispatch may have occurred. This is not permission to retry.
    Unknown,
}

/// How the host ended the one model turn an invocation may start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelEnd {
    /// The upstream stream finished and every chunk was delivered.
    Complete,
    /// The host refused the request; nothing was sent upstream.
    Refused,
    /// The upstream failed or was cancelled after the request was fenced.
    Failed,
}

/// Source of a live output chunk, as observed by the guest relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The child process's standard output.
    Stdout,
    /// The child process's standard error.
    Stderr,
}

/// Direction-specific values. The receiver must enforce direction and state.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Message {
    /// Host-to-guest invocation expecting one application reply.
    Call(Call),
    /// Host-to-guest invocation expecting no application reply.
    Cast(Cast),
    /// Guest relay received a complete submission.
    Delivered,
    /// The application acknowledged the input.
    Acknowledged,
    /// The application returned a result for a call.
    Reply(Reply),
    /// The guest relay reports the exact child exited.
    Exited {
        /// Child exit status (negative for signal termination).
        status: i32,
    },
    /// Live output, not an application reply.
    Output {
        /// The attributed pipe.
        source: Source,
        /// Zero-based position in this source for this invocation.
        sequence: u64,
        /// The raw chunk, to be inspected before exposure to any client.
        body: Body,
    },
    /// End of one output pipe, following all the frames sent for it.
    OutputEnd(Source),
    /// Guest-to-broker proposal. Its envelope correlates the active source
    /// invocation; only the destination appears in the request payload.
    PeerRequest(PeerRequest),
    /// Broker-to-guest decision correlated to the originating invocation.
    PeerResult(PeerResult),
    /// Guest asks for its own scoped task reference.
    TaskRefRequest,
    /// Host-generated mailbox attempt identity, not an authorization token.
    TaskRef([u8; TASK_REF_LEN]),
    /// Guest proposes one domain event on the admitted invocation.
    DomainEvent(DomainEvent),
    /// Host disposition for the proposal.
    DomainResult(DomainResult),
    /// Guest proposes its one model request as the exact HTTP bytes its
    /// loopback client sent. The host validates them and sends nothing from them.
    ModelRequest(Body),
    /// One piece of the upstream response stream, in order.
    ModelData(Body),
    /// The end of the model turn, after all [`Message::ModelData`] pieces.
    ModelEnd(ModelEnd),
    /// Host-to-guest invocation of a plain program.
    Run(Run),
}

/// One complete mailbox value before outer stream framing and compression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    /// Identity used to correlate the value with the current session.
    pub correlation: Correlation,
    /// The typed value carried by the envelope.
    pub message: Message,
}

impl Envelope {
    /// Encode the value as explicit big-endian binary fields.
    ///
    /// # Errors
    /// Refuses output chunks or peer inputs outside their separate byte budgets.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let (tag, length) = match &self.message {
            Message::Call(Call(body)) => (1, body.0.len()),
            Message::Cast(Cast(body)) => (2, body.0.len()),
            Message::Delivered => (3, 0),
            Message::Acknowledged => (4, 0),
            Message::Reply(Reply(body)) => (5, body.0.len()),
            Message::Exited { .. } => (6, 4),
            Message::Output { source, body, .. } => {
                check_output(body.as_bytes())?;
                (source_tag(*source, 7), 8 + body.0.len())
            }
            Message::OutputEnd(source) => (source_tag(*source, 9), 0),
            Message::PeerRequest(request) => {
                let (tag, body) = peer_input(&request.invocation);
                if body.as_bytes().len() > MAX_PEER_BODY_LEN {
                    return Err(Error::TooLarge);
                }
                (tag, PEER_ADDRESS_LEN + body.as_bytes().len())
            }
            Message::PeerResult(PeerResult::Replied(Reply(body))) => (13, body.as_bytes().len()),
            Message::PeerResult(_) => (14, 1),
            Message::TaskRefRequest => (15, 0),
            Message::TaskRef(_) => (16, TASK_REF_LEN),
            Message::DomainEvent(event) => (17, 1 + event.data_len()),
            Message::DomainResult(_) => (18, 1),
            Message::ModelRequest(body) => (19, body.0.len()),
            Message::ModelData(body) => {
                check_output(body.as_bytes())?;
                (20, body.0.len())
            }
            Message::ModelEnd(_) => (21, 1),
            // 22 to 24 are held for the proposed `ask`.
            Message::Run(Run(body)) => (25, body.0.len()),
        };
        let mut wire = Vec::with_capacity(HEADER_LEN + length);
        wire.push(tag);
        wire.extend_from_slice(&self.correlation.workload.0);
        wire.extend_from_slice(&self.correlation.epoch.0.get().to_be_bytes());
        wire.extend_from_slice(&self.correlation.message.0);
        match &self.message {
            Message::Call(Call(body))
            | Message::Cast(Cast(body))
            | Message::Run(Run(body))
            | Message::Reply(Reply(body))
            | Message::ModelRequest(body)
            | Message::ModelData(body) => wire.extend_from_slice(body.as_bytes()),
            Message::ModelEnd(end) => wire.push(match end {
                ModelEnd::Complete => 0,
                ModelEnd::Refused => 1,
                ModelEnd::Failed => 2,
            }),
            Message::Exited { status } => wire.extend_from_slice(&status.to_be_bytes()),
            Message::Output { sequence, body, .. } => {
                wire.extend_from_slice(&sequence.to_be_bytes());
                wire.extend_from_slice(body.as_bytes());
            }
            Message::PeerRequest(request) => {
                wire.extend_from_slice(&request.destination.workload.0);
                wire.extend_from_slice(&request.destination.epoch.0.get().to_be_bytes());
                wire.extend_from_slice(peer_input(&request.invocation).1.as_bytes());
            }
            Message::PeerResult(result) => match result {
                PeerResult::Accepted => wire.push(0),
                PeerResult::Denied => wire.push(1),
                PeerResult::StaleEpoch => wire.push(2),
                PeerResult::QueueFull => wire.push(3),
                PeerResult::Failed => wire.push(4),
                PeerResult::Unknown => wire.push(5),
                PeerResult::Replied(Reply(body)) => wire.extend_from_slice(body.as_bytes()),
            },
            Message::TaskRef(task) => wire.extend_from_slice(task),
            Message::DomainEvent(event) => {
                wire.push(event.route);
                event.append_data(&mut wire);
            }
            Message::DomainResult(result) => wire.push(match result {
                DomainResult::Queued => 0,
                DomainResult::Denied => 1,
                DomainResult::Unavailable => 2,
            }),
            Message::Delivered
            | Message::Acknowledged
            | Message::OutputEnd(_)
            | Message::TaskRefRequest => (),
        }
        Ok(wire)
    }

    /// Decode one complete, already carrier-bounded envelope.
    ///
    /// # Errors
    /// Refuses invalid types, lengths, or epoch zero without exposing raw bytes.
    pub fn decode(wire: &[u8]) -> Result<Self, Error> {
        if wire.len() > MAX_MESSAGE_LEN {
            return Err(Error::TooLarge);
        }
        let (tag, rest) = wire.split_first().ok_or(Error::Invalid)?;
        let (workload, rest) = rest.split_first_chunk::<16>().ok_or(Error::Invalid)?;
        let (epoch, rest) = rest.split_first_chunk::<8>().ok_or(Error::Invalid)?;
        let (message, body) = rest.split_first_chunk::<16>().ok_or(Error::Invalid)?;
        let correlation = Correlation {
            workload: WorkloadId(*workload),
            epoch: Epoch(NonZeroU64::new(u64::from_be_bytes(*epoch)).ok_or(Error::Invalid)?),
            message: MessageId(*message),
        };
        // The envelope bound above keeps every body within `MAX_BODY_LEN`.
        let owned = || Body(body.to_vec());
        let message = match *tag {
            1 => Message::Call(Call(owned())),
            2 => Message::Cast(Cast(owned())),
            3 if body.is_empty() => Message::Delivered,
            4 if body.is_empty() => Message::Acknowledged,
            5 => Message::Reply(Reply(owned())),
            6 => Message::Exited {
                status: i32::from_be_bytes(body.try_into().map_err(|_| Error::Invalid)?),
            },
            tag @ (7 | 8) => {
                let (sequence, body) = body.split_first_chunk::<8>().ok_or(Error::Invalid)?;
                check_output(body)?;
                Message::Output {
                    source: if tag == 7 {
                        Source::Stdout
                    } else {
                        Source::Stderr
                    },
                    sequence: u64::from_be_bytes(*sequence),
                    body: Body(body.to_vec()),
                }
            }
            9 if body.is_empty() => Message::OutputEnd(Source::Stdout),
            10 if body.is_empty() => Message::OutputEnd(Source::Stderr),
            tag @ (11 | 12) => {
                let (workload, rest) = body.split_first_chunk::<16>().ok_or(Error::Invalid)?;
                let (epoch, input) = rest.split_first_chunk::<8>().ok_or(Error::Invalid)?;
                let destination = PeerAddress {
                    workload: WorkloadId(*workload),
                    epoch: Epoch(
                        NonZeroU64::new(u64::from_be_bytes(*epoch)).ok_or(Error::Invalid)?,
                    ),
                };
                let input = Body(input.to_vec());
                let invocation = if tag == 11 {
                    PeerInvocation::Call(Call(input))
                } else {
                    PeerInvocation::Cast(Cast(input))
                };
                Message::PeerRequest(PeerRequest {
                    destination,
                    invocation,
                })
            }
            13 => Message::PeerResult(PeerResult::Replied(Reply(owned()))),
            14 => Message::PeerResult(match body {
                [0] => PeerResult::Accepted,
                [1] => PeerResult::Denied,
                [2] => PeerResult::StaleEpoch,
                [3] => PeerResult::QueueFull,
                [4] => PeerResult::Failed,
                [5] => PeerResult::Unknown,
                _ => return Err(Error::Invalid),
            }),
            15 if body.is_empty() => Message::TaskRefRequest,
            16 => Message::TaskRef(body.try_into().map_err(|_| Error::Invalid)?),
            17 => Message::DomainEvent(DomainEvent::decode(body)?),
            18 => Message::DomainResult(match body {
                [0] => DomainResult::Queued,
                [1] => DomainResult::Denied,
                [2] => DomainResult::Unavailable,
                _ => return Err(Error::Invalid),
            }),
            19 => Message::ModelRequest(owned()),
            20 => {
                check_output(body)?;
                Message::ModelData(owned())
            }
            21 => Message::ModelEnd(match body {
                [0] => ModelEnd::Complete,
                [1] => ModelEnd::Refused,
                [2] => ModelEnd::Failed,
                _ => return Err(Error::Invalid),
            }),
            25 => Message::Run(Run(owned())),
            _ => return Err(Error::Invalid),
        };
        Ok(Self {
            correlation,
            message,
        })
    }
}

fn peer_input(invocation: &PeerInvocation) -> (u8, &Body) {
    match invocation {
        PeerInvocation::Call(Call(body)) => (11, body),
        PeerInvocation::Cast(Cast(body)) => (12, body),
    }
}

fn source_tag(source: Source, stdout: u8) -> u8 {
    match source {
        Source::Stdout => stdout,
        Source::Stderr => stdout + 1,
    }
}

fn check_output(bytes: &[u8]) -> Result<(), Error> {
    match bytes.len() {
        0 => Err(Error::Invalid),
        len if len > MAX_OUTPUT_LEN => Err(Error::TooLarge),
        _ => Ok(()),
    }
}
