//! Body-free evidence for one mailbox submission.

use serde::{Deserialize, Serialize};
use tm_contract::mailbox::{MAX_DOMAIN_EVENTS, SignedHeader, SignedOperation};
use tm_package::PackageDigest;

use crate::{Event, Scope, wire::Record};

/// Correlation committed before deciding a submission. Artifact and policy pins
/// remain in the enclosing [`crate::Scope`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxRequest {
    /// Stable logical workload identity.
    pub workload_id: [u8; 16],
    /// Incarnation addressed by the original submission.
    #[serde(with = "epoch")]
    pub original_epoch: u64,
    /// Current incarnation as observed by the broker.
    #[serde(with = "epoch")]
    pub current_epoch: u64,
    /// Submission identity within the workload, original epoch and caller.
    pub message_id: [u8; 16],
    /// What the sender signed, as presented: verified only if a
    /// [`MailboxEvent::SenderVerified`] record follows. None for a message the
    /// broker itself routed between its own guests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender: Option<SignedBy>,
    /// Whether an application reply is expected.
    pub kind: InvocationKind,
    /// SHA-384 of the exact linked execution receipt, if already verified.
    /// Verifying this submission checks the binding, not that separate receipt.
    pub verified_run: Option<PackageDigest>,
    /// The already-fenced source invocation that originated a peer request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_attempt: Option<[u8; 16]>,
}

/// A presented signature over one message.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedBy {
    /// The signed [`SignedHeader`] bytes, which commit to the body without
    /// holding it.
    #[serde(with = "hex")]
    pub header: Vec<u8>,
    /// SHA-384 of the public key that was named.
    pub key_id: PackageDigest,
    /// The presented signature over `header`.
    #[serde(with = "hex")]
    pub signature: Vec<u8>,
}

/// The enrolled key that verified a message, and what the host calls it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sender {
    /// `owner`, or a configured sender's name.
    pub name: String,
    /// Its ML-DSA-87 public key.
    #[serde(with = "hex")]
    pub public_key: Vec<u8>,
}

/// Who asked for a control of a machine or of pending work: the signature
/// presented, and the enrolled sender if the host verified it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Actor {
    /// What was presented.
    pub signed: SignedBy,
    /// The enrolled key that verified it; none means unverified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender: Option<Sender>,
}

impl SignedBy {
    fn verified_by(&self, sender: &Sender) -> bool {
        self.key_id == PackageDigest::of(&sender.public_key)
            && tm_keys::verify(&sender.public_key, &self.header, &self.signature)
    }
}

impl Actor {
    /// What was signed must ask for this `operation`, and of `run` when it is
    /// allowed. A named sender must have signed, and only a named one may be
    /// allowed.
    pub(crate) fn sound(
        &self,
        operation: SignedOperation,
        run: Option<[u8; 16]>,
        allowed: bool,
    ) -> bool {
        SignedHeader::decode(&self.signed.header).is_some_and(|header| {
            header.operation == operation && (!allowed || run.is_none_or(|run| header.run == run))
        }) && match &self.sender {
            Some(sender) => self.signed.verified_by(sender),
            None => !allowed,
        }
    }
}

/// Whether `sender` signed `request` as it is recorded.
fn signed_request(request: &MailboxRequest, sender: &Sender) -> bool {
    request.sender.as_ref().is_some_and(|signed| {
        SignedHeader::decode(&signed.header).is_some_and(|header| {
            matches!(
                (header.operation, request.kind),
                (
                    SignedOperation::Call | SignedOperation::StreamCall,
                    InvocationKind::Call
                ) | (SignedOperation::Cast, InvocationKind::Cast)
                    | (SignedOperation::Run, InvocationKind::Run)
            ) && header.workload == request.workload_id
                && header.epoch == request.original_epoch
                && header.message == request.message_id
        }) && signed.verified_by(sender)
    })
}

/// Invocation semantics independent of whether the caller waits.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvocationKind {
    /// Exactly one application reply is expected on success.
    Call,
    /// No application reply is permitted.
    Cast,
    /// A plain program: no acknowledgement and no reply, only output and exit.
    Run,
}

/// Stable decision reasons that cannot carry caller-controlled text.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailboxReason {
    /// Caller is not authorized for the submission.
    WrongCaller,
    /// Submission addressed an inactive incarnation.
    StaleEpoch,
    /// Submission exceeds the applicable body limit.
    Oversized,
    /// Bounded mailbox cannot accept more work.
    QueueFull,
    /// An existing submission conflicts with this use of the same identity.
    Conflict,
    /// The signed message was presented after its expiry.
    Expired,
    /// No admitted session can serve the submission.
    Unavailable,
    /// The mailbox exchange failed protocol or correlation checks.
    InvalidProtocol,
    /// Reply or output could not be safely inspected.
    ResultWithheld,
    /// The workload did not complete successfully.
    GuestFailed,
    /// Transport did not establish whether the invocation took effect.
    DeliveryUnknown,
    /// Required durable evidence or state was unavailable.
    EvidenceUnavailable,
    /// Local recovery found a potentially dispatched invocation.
    Interrupted,
}

/// Completeness of the bounded host-observed streams, not of client rendering.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailboxOutput {
    /// Both streams were observed through their end without loss.
    Complete,
    /// At least one stream was missing, dropped, or withheld.
    Incomplete,
}

/// Terminal result for the submission, never a claim about VM teardown.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "reason",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum MailboxOutcome {
    /// Admission was refused before durable acceptance.
    Refused(MailboxReason),
    /// A call replied and the child exited successfully.
    Replied,
    /// A cast's child exited successfully.
    Exited,
    /// The attempt failed, without asserting absence of application effects.
    Failed(MailboxReason),
    /// The attempt's effect or outcome was not established.
    Unknown(MailboxReason),
    /// The accepted attempt was cancelled before its dispatch fence.
    Cancelled,
}

/// Host observations in one mailbox attempt. No application bytes are stored.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "detail",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum MailboxEvent {
    /// Request received with correlation metadata, before admission.
    Requested(MailboxRequest),
    /// The host checked the request's signature with this enrolled key.
    SenderVerified(Sender),
    /// Terminal refusal before durable acceptance.
    Refused(MailboxReason),
    /// Acceptance and durable commit. Emit only after any independent durable
    /// queue prerequisites are satisfied.
    Committed,
    /// Durable fence before any possible dispatch, including an attempted send.
    DispatchFenced,
    /// The broker reauthorized the pending invocation in a fresh incarnation.
    Reauthorized {
        /// Incarnation in which the next dispatch may be attempted.
        #[serde(with = "epoch")]
        epoch: u64,
    },
    /// Authenticated relay received the complete input.
    Delivered,
    /// Application acknowledged input, independently of delivery and reply.
    Acknowledged,
    /// The host refused an acknowledged invocation's guest-originated route.
    PeerDenied,
    /// The granted destination did not match the requested epoch.
    PeerStaleEpoch,
    /// No slot was available in the broker's bounded mailbox.
    PeerQueueFull,
    /// The broker durably admitted an invocation at the peer.
    PeerAdmitted {
        /// ID of the peer's independently verifiable mailbox attempt.
        attempt: [u8; 16],
    },
    /// A domain event route was not granted; nothing was sent.
    DomainExportDenied,
    /// The broker authorized and durably fenced one possible send to a local collector.
    DomainExportFenced,
    /// The local socket accepted a datagram, not proof that the collector read it.
    DomainExportQueued,
    /// The local socket did not accept the datagram; no retry was attempted.
    DomainExportUnavailable,
    /// The host refused the guest's model request: no grant or an invalid
    /// request. Nothing, and no credential, was sent upstream.
    ModelDenied,
    /// Durable fence before the host sends the one model request, with the
    /// credential, to the approved upstream.
    ModelFenced,
    /// The upstream stream finished and was relayed to the guest.
    ModelCompleted,
    /// The upstream failed, was cancelled or could not be relayed; no retry.
    ModelFailed,
    /// Authenticated correlated reply observed; not a terminal event.
    ReplyObserved,
    /// Authenticated child exit status, not an observation of VM power state.
    ChildExited(i32),
    /// Single aggregate stream observation; no per-chunk evidence.
    Output(MailboxOutput),
    /// Terminal disposition after durable acceptance.
    Terminal(MailboxOutcome),
}

impl MailboxEvent {
    pub(crate) fn outcome(&self) -> Option<MailboxOutcome> {
        match *self {
            Self::Refused(reason) => Some(MailboxOutcome::Refused(reason)),
            Self::Terminal(outcome) => Some(outcome),
            _ => None,
        }
    }
}

pub(crate) fn valid_request(request: &MailboxRequest) -> bool {
    request.original_epoch != 0 && request.current_epoch != 0
}

pub(crate) fn check_transition(
    history: &[Record],
    last: &MailboxEvent,
    next: &MailboxEvent,
    scope: Scope,
) -> bool {
    use MailboxEvent::*;
    let Some(Event::Mailbox(Requested(request))) = history.first().map(|record| &record.event)
    else {
        return false;
    };
    if last.outcome().is_some() {
        return false;
    }
    if *last == ModelFenced {
        return matches!(
            next,
            ModelCompleted | ModelFailed | Terminal(MailboxOutcome::Unknown(_))
        );
    }
    if *last == DomainExportFenced {
        return matches!(
            next,
            DomainExportQueued | DomainExportUnavailable | Terminal(MailboxOutcome::Unknown(_))
        );
    }
    // A plain program never acknowledges, so delivery is what opens its routes.
    let plain = request.kind == InvocationKind::Run;
    let mut committed = false;
    let mut fenced = false;
    let mut delivered = false;
    let mut acknowledged = false;
    let mut peer_decided = false;
    let mut domain_exports = 0;
    let mut model = false;
    let mut reply = false;
    let mut exit = None;
    let mut output = false;
    for record in history {
        if let Event::Mailbox(event) = &record.event {
            match *event {
                Committed => committed = true,
                DispatchFenced => fenced = true,
                Delivered => delivered = true,
                Acknowledged => acknowledged = true,
                PeerDenied | PeerStaleEpoch | PeerQueueFull | PeerAdmitted { .. } => {
                    peer_decided = true
                }
                DomainExportDenied | DomainExportFenced => domain_exports += 1,
                DomainExportQueued | DomainExportUnavailable => (),
                ModelDenied | ModelFenced => model = true,
                ModelCompleted | ModelFailed => (),
                ReplyObserved => reply = true,
                ChildExited(status) => exit = Some(status),
                Output(_) => output = true,
                Requested(_)
                | SenderVerified(_)
                | Refused(_)
                | Reauthorized { .. }
                | Terminal(_) => {}
            }
        }
    }
    let routed = acknowledged || (plain && delivered);
    let requested = matches!(last, Requested(_));
    let verified = matches!(last, SenderVerified(_));
    match *next {
        Requested(_) | Terminal(MailboxOutcome::Refused(_)) => false,
        SenderVerified(ref sender) => requested && signed_request(request, sender),
        Refused(_) => requested || verified,
        Committed => {
            // Signed work is accepted only once its signature is checked.
            (if request.sender.is_some() {
                verified
            } else {
                requested
            }) && request.current_epoch >= request.original_epoch
                && scope.application == Some(scope.expected_application)
                && scope.boot_bundle.is_some()
                && scope.boot_bundle == scope.expected_boot_bundle
                && scope.policy.is_some()
        }
        Reauthorized { epoch } => {
            matches!(last, Committed | Reauthorized { .. })
                && request.origin_attempt.is_none()
                && epoch != 0
                && epoch != request.original_epoch
                && epoch != request.current_epoch
                && !history
                    .iter()
                    .any(|record| matches!(&record.event, Event::Mailbox(seen) if seen == next))
        }
        DispatchFenced => matches!(last, Committed | Reauthorized { .. }),
        Delivered => *last == DispatchFenced,
        Acknowledged => !plain && delivered && !acknowledged && !reply && exit.is_none(),
        PeerDenied | PeerStaleEpoch | PeerQueueFull | PeerAdmitted { .. } => {
            routed && !peer_decided && !reply && exit.is_none()
        }
        DomainExportDenied | DomainExportFenced => {
            routed && !reply && exit.is_none() && domain_exports < MAX_DOMAIN_EVENTS
        }
        DomainExportQueued | DomainExportUnavailable => false,
        ModelDenied | ModelFenced => routed && !model && !reply && exit.is_none(),
        ModelCompleted | ModelFailed => false,
        ReplyObserved => delivered && request.kind == InvocationKind::Call && !reply,
        ChildExited(_) => delivered && exit.is_none(),
        Output(_) => delivered && !output,
        Terminal(MailboxOutcome::Replied) => reply && exit == Some(0),
        Terminal(MailboxOutcome::Exited) => request.kind != InvocationKind::Call && exit == Some(0),
        Terminal(MailboxOutcome::Failed(_)) => committed,
        Terminal(MailboxOutcome::Unknown(_)) => fenced,
        Terminal(MailboxOutcome::Cancelled) => committed && !fenced,
    }
}

// TOML integers are signed 64-bit, so use canonical decimal strings to
// preserve the full width of a mailbox epoch.
mod epoch {
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub(super) fn serialize<S: Serializer>(epoch: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(epoch)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<u64, D::Error> {
        let text = String::deserialize(de)?;
        let epoch = text.parse::<u64>().map_err(de::Error::custom)?;
        if epoch.to_string() != text {
            return Err(de::Error::custom("noncanonical epoch"));
        }
        Ok(epoch)
    }
}

mod hex {
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub(super) fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        use std::fmt::Write as _;
        let mut text = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            // Writing to a string cannot fail.
            let _ = write!(text, "{byte:02x}");
        }
        serializer.serialize_str(&text)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(de)?;
        let digit = |byte| match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            _ => Err(de::Error::custom("not lower-case hexadecimal")),
        };
        let (pairs, []) = text.as_bytes().as_chunks::<2>() else {
            return Err(de::Error::custom("odd hexadecimal"));
        };
        pairs
            .iter()
            .map(|[high, low]| Ok(digit(*high)? << 4 | digit(*low)?))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A signature that is not canonical hexadecimal is not read back.
    #[test]
    fn a_malformed_signature_is_refused() {
        let key = PackageDigest::of(b"key");
        let read = |signature: &str| {
            toml::from_str::<SignedBy>(&format!(
                "header = \"00\"\nkey_id = \"{key}\"\nsignature = \"{signature}\""
            ))
        };
        assert_eq!(read("0aff").unwrap().signature, [0x0a, 0xff]);
        for bad in ["0a0", "0A", "zz"] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }

    /// Evidence that does not start from a request admits nothing after it.
    #[test]
    fn a_history_without_a_request_takes_no_event() {
        assert!(!check_transition(
            &[],
            &MailboxEvent::Delivered,
            &MailboxEvent::Acknowledged,
            Scope::default(),
        ));
    }
}
