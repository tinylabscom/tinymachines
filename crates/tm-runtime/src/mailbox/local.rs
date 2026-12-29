//! Platform-independent client operations for the foreground mailbox owner.

#[cfg(all(test, unix))]
#[path = "../../tests/support/mailbox_local_wire.rs"]
mod tests;
#[cfg(unix)]
mod unix;

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
mod socket;
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) use socket::SocketPath;
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) use unix::{
    Presented, SEND_BODY, read_attempt, read_body, read_presented, send_accepted, send_attach_end,
    send_attach_start, send_chunk, send_control_refusal, send_control_result, send_result,
    send_stop_confirmed, send_stream_reply,
};
#[cfg(all(
    test,
    any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64"))
))]
pub(crate) use unix::{Sealed, read_cast_result, seal};

use std::fmt;
use std::io;
use std::num::NonZeroU16;
use std::path::Path;

use serde::{Deserialize, Serialize};
use tm_audit::{MailboxOutcome, MailboxReason};
use tm_contract::mailbox::Source;
use tm_package::PackageDigest;

pub(crate) const UNSUPPORTED: &str = "local mailbox transport is unsupported on this platform";

/// What an enrolled key may ask of a machine.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Rights {
    /// Send work and cancel it before it is dispatched.
    pub submit: bool,
    /// Watch a running invocation.
    pub observe: bool,
    /// Stop the machine.
    pub stop: bool,
}

/// A key the owner accepts messages from.
#[derive(Clone, Debug)]
pub struct Enrolled {
    /// What audit records call this sender.
    pub name: String,
    /// Its ML-DSA-87 public key.
    pub public_key: Vec<u8>,
    /// What it may ask.
    pub rights: Rights,
}

/// Look a sender up by key ID, the SHA-384 of its public key. Asked for every
/// message, so withdrawing a key takes effect at once.
pub type Senders<'a> = &'a (dyn Fn(&PackageDigest) -> Option<Enrolled> + Sync);

/// Where a client sends messages, and the key that signs them.
pub struct LocalEndpoint<'a> {
    /// Socket path in an owner-only directory.
    pub socket: &'a Path,
    /// The sender's key. It signs each message and never leaves this process.
    pub signer: &'a tm_keys::Signer,
    /// SHA-384 of the host's evidence public key.
    pub host: PackageDigest,
    /// The run the message is for.
    pub run_id: &'a str,
    /// The application that run admitted.
    pub application: PackageDigest,
}

/// A file key with every right, and the lookup that enrols it.
#[cfg(test)]
pub(crate) fn test_owner() -> (
    std::sync::Arc<tm_keys::Signer>,
    impl Fn(&PackageDigest) -> Option<Enrolled> + Sync,
) {
    use aws_lc_rs::signature::{ML_DSA_87_SIGNING, PqdsaKeyPair};
    let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("key");
    let signer = std::sync::Arc::new(
        tm_keys::Signer::load(pair.to_pkcs8v1().expect("encoded").as_ref()).expect("signer"),
    );
    let enrolled = std::sync::Arc::clone(&signer);
    let lookup = move |id: &PackageDigest| {
        (*id == PackageDigest::of(enrolled.public_key())).then(|| Enrolled {
            name: "owner".into(),
            public_key: enrolled.public_key().to_vec(),
            rights: Rights {
                submit: true,
                observe: true,
                stop: true,
            },
        })
    };
    (signer, lookup)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    attempt_id: String,
    outcome: MailboxOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exit: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    output_complete: Option<bool>,
}

/// Number of submissions one admitted foreground VM may accept before stopping.
#[derive(Clone, Copy, Debug)]
pub struct SubmissionLimit(NonZeroU16);

impl SubmissionLimit {
    /// Preserve the one-shot owner behavior when no residency limit is specified.
    pub const ONE: Self = Self(NonZeroU16::MIN);

    /// Choose a bounded submission count, from 1 through 1024.
    ///
    /// # Errors
    /// Returns invalid input for zero or a count above the foreground bound.
    pub fn new(count: u16) -> io::Result<Self> {
        NonZeroU16::new(count)
            .filter(|count| count.get() <= 1024)
            .map(Self)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "mailbox submission limit must be 1–1024",
                )
            })
    }

    /// The maximum number of accepted submissions in this residency.
    pub fn get(self) -> u16 {
        self.0.get()
    }
}

/// Receives one inspected output chunk; `false` ends the run.
pub type OutputTap<'a> = &'a (dyn Fn(Source, &str) -> bool + Sync);

/// Called with the launch attempt ID once the socket is listening; an error ends the run.
pub type OnListening<'a> = &'a (dyn Fn(&str, PackageDigest) -> io::Result<()> + Sync);

macro_rules! options {
    ($($(#[$doc:meta])* $name:ident: $kind:ty,)*) => {
        /// Owner configuration for a local mailbox residency, built from [`Self::new`].
        #[cfg_attr(
            not(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64"))),
            expect(dead_code, reason = "no native owner on this platform")
        )]
        pub struct LocalBrokerOptions<'a> {
            pub(crate) limit: SubmissionLimit,
            $(pub(crate) $name: $kind,)*
        }

        impl<'a> LocalBrokerOptions<'a> {
            /// Accept at most `limit` submissions, with every option off.
            pub fn new(limit: SubmissionLimit) -> Self {
                Self { limit, $($name: Default::default(),)* }
            }

            $(
                $(#[$doc])*
                #[must_use]
                pub fn $name(mut self, value: $kind) -> Self {
                    self.$name = value;
                    self
                }
            )*
        }
    };
}

options! {
    /// Who may send, watch and stop. `None` refuses every client.
    senders: Option<Senders<'a>>,
    /// On startup, close this fenced attempt as unknown without replaying it.
    reconcile_fenced: Option<&'a str>,
    /// On startup, reauthorize and enqueue one authenticated pre-fence attempt.
    resume_pending: Option<&'a str>,
    /// Optional second signed residency, not a guest routing grant.
    peer: Option<MailboxPeer<'a>>,
    /// Grant the primary's live invocations route 1 to this absolute Unix datagram socket.
    domain_event_socket: Option<&'a Path>,
    /// Tell a local caller that the run is serving: its ID, and the host its
    /// messages must name.
    on_listening: Option<OnListening<'a>>,
    /// Serve until an authorized stop: no submission count (the limit is
    /// ignored).
    until_stopped: bool,
    /// Set from this process to end the owner when its socket cannot be used
    /// to stop it.
    abandon: Option<&'a std::sync::atomic::AtomicBool>,
    /// Receive the primary workload's inspected output. Called on the dispatch
    /// thread, so it must not block.
    on_output: Option<OutputTap<'a>>,
    /// Let each invocation start one model turn with this host-held authority.
    model: Option<&'a ModelGrant>,
}

/// The host-held credential and approved origin for the one model turn an
/// invocation may start. The guest never receives either.
pub struct ModelGrant {
    /// The end-user key, sent only to the upstream.
    pub credential: std::sync::Arc<crate::claude::upstream::Credential>,
    /// The approved origin and the roots that vouch for it.
    pub upstream: std::sync::Arc<crate::claude::upstream::Upstream>,
}

impl ModelGrant {
    /// Grant the Anthropic API with the end-user key in `key_file`.
    ///
    /// # Errors
    /// Refuses a key file that is not private, regular and one printable token.
    pub fn anthropic(key_file: &Path) -> Result<Self, crate::claude::upstream::Error> {
        Ok(Self {
            credential: std::sync::Arc::new(crate::claude::upstream::Credential::load(key_file)?),
            upstream: std::sync::Arc::new(crate::claude::upstream::Upstream::anthropic()),
        })
    }
}

/// Operator-selected second mailbox workload under the same broker.
pub struct MailboxPeer<'a> {
    /// The exact peer application and boot bundle.
    pub request: crate::launch::LaunchRequest<'a>,
    /// Independent authority and expected digest for the peer.
    pub trust: crate::launch::LaunchTrust<'a>,
    /// The peer's own launch policy.
    pub policy: crate::launch::LocalPolicy,
    /// Allow the primary's live invocations to submit to this peer, one way only.
    pub allow_from_primary: bool,
}

/// The bounded host decision on a Cast, not a guest application reply.
#[derive(Debug)]
pub enum CastResult {
    /// The broker durably committed the request. Delivery is not implied.
    Accepted {
        /// Attempt ID for separate receipt readback.
        attempt_id: String,
    },
    /// The broker recorded a refusal before accepting the work.
    Refused {
        /// Attempt ID for the refusal receipt.
        attempt_id: String,
        /// Payload-free reason recorded by the broker.
        reason: MailboxReason,
    },
}

/// A live-only mailbox subscription event, after host output inspection.
pub enum LiveEvent {
    /// Current positions on both sources; prior chunks are not replayed.
    Started {
        /// Attempt ID of the invocation whose output follows.
        attempt_id: String,
        /// Next stdout chunk sequence number.
        stdout: u64,
        /// Next stderr chunk sequence number.
        stderr: u64,
    },
    /// One attributed, filtered output chunk.
    Chunk {
        /// Which invocation pipe produced the chunk.
        source: Source,
        /// Sequence on this source, including output emitted before attachment.
        sequence: u64,
        /// Filtered UTF-8 bytes interpreted as text.
        text: String,
    },
}

impl fmt::Debug for LiveEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Started {
                attempt_id,
                stdout,
                stderr,
            } => f
                .debug_struct("Started")
                .field("attempt_id", attempt_id)
                .field("stdout", stdout)
                .field("stderr", stderr)
                .finish(),
            Self::Chunk {
                source, sequence, ..
            } => f
                .debug_struct("Chunk")
                .field("source", source)
                .field("sequence", sequence)
                .finish_non_exhaustive(),
        }
    }
}

/// Terminal result of watching an invocation live, independent of teardown.
#[derive(Debug)]
pub enum AttachResult {
    /// The broker returned a terminal invocation outcome.
    Ended {
        /// Whether output was complete from the reported start positions.
        complete: bool,
        /// Observed invocation outcome, without application reply bytes.
        outcome: MailboxOutcome,
    },
    /// The host refused attachment before returning any output.
    Refused {
        /// Attempt ID for the observation decision receipt.
        attempt_id: String,
        /// Payload-free reason recorded at the broker.
        reason: MailboxReason,
    },
    /// The stream ended without a verifiable terminal indication.
    Incomplete,
}

/// Result of requesting stop, separate from every application outcome.
#[derive(Debug)]
pub enum StopResult {
    /// Native teardown was confirmed and its launch receipt committed.
    Confirmed {
        /// Launch attempt ID for separate verified stop receipt readback.
        attempt_id: String,
    },
    /// The broker refused the stop request before signalling the VM owner.
    Refused {
        /// Attempt ID of the authorization refusal, not the launch attempt.
        attempt_id: String,
        /// Payload-free refusal reason.
        reason: MailboxReason,
    },
    /// The connection ended without confirmation. Do not infer teardown.
    Unconfirmed,
}

/// Broker decision on cancellation, not a rollback or stop.
#[derive(Debug)]
pub enum CancelResult {
    /// The invocation's cancellation receipt committed before any dispatch.
    Cancelled,
    /// The broker refused to cancel the invocation.
    Refused {
        /// ID of the separate cancellation refusal receipt.
        attempt_id: String,
        /// Why the broker refused the request.
        reason: MailboxReason,
    },
}

/// A foreground Call result and the completeness of its live output.
#[derive(Debug)]
pub enum StreamCallResult {
    /// The broker returned a typed terminal Call decision.
    Ended {
        /// Whether the stream reached its terminal indication without output loss.
        complete: bool,
        /// The initiating caller's terminal result and any inspected reply.
        result: CallResult,
    },
    /// The stream closed without the terminal Call result.
    Incomplete,
}

/// One terminal local call decision. Read evidence separately by attempt ID.
pub struct CallResult {
    meta: Metadata,
    reply: Option<String>,
}

impl CallResult {
    /// Attempt ID for separate receipt readback.
    pub fn attempt_id(&self) -> &str {
        &self.meta.attempt_id
    }

    /// Terminal, witnessed application outcome, not the VM's stop status.
    pub fn outcome(&self) -> MailboxOutcome {
        self.meta.outcome
    }

    /// The program's exit status, when this is the answer to a submission
    /// that reached its exit; negative means signalled.
    pub fn exit_status(&self) -> Option<i32> {
        self.meta.exit
    }

    /// Whether the host saw both output streams through to their end with
    /// nothing withheld; known only when [`Self::exit_status`] is.
    pub fn output_complete(&self) -> Option<bool> {
        self.meta.output_complete
    }

    /// Host-inspected UTF-8 reply, if the application replied successfully.
    pub fn reply(&self) -> Option<&str> {
        self.reply.as_deref()
    }
}

impl fmt::Debug for CallResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallResult")
            .field("attempt_id", &self.meta.attempt_id)
            .field("outcome", &self.meta.outcome)
            .finish_non_exhaustive()
    }
}

/// Call the workload admitted by the foreground owner at this endpoint.
///
/// # Errors
/// Refuses oversize input, invalid framing, and unavailable local transport.
/// A broker refusal, failure, or unknown application outcome is a typed result.
pub fn call_local(endpoint: &LocalEndpoint<'_>, input: &[u8]) -> io::Result<CallResult> {
    #[cfg(unix)]
    return unix::call(endpoint, input);
    #[cfg(not(unix))]
    {
        let _ = (endpoint, input);
        Err(unsupported())
    }
}

/// Give the workload this as its whole standard input. It neither acknowledges
/// nor replies, so the result carries only the outcome and exit status.
///
/// # Errors
/// As [`call_local`].
pub fn run_local(endpoint: &LocalEndpoint<'_>, input: &[u8]) -> io::Result<CallResult> {
    #[cfg(unix)]
    return unix::run(endpoint, input);
    #[cfg(not(unix))]
    {
        let _ = (endpoint, input);
        Err(unsupported())
    }
}

/// Submit a Cast to a foreground owner without waiting for application completion.
///
/// # Errors
/// Refuses malformed or unavailable local transport and oversized input.
pub fn cast_local(endpoint: &LocalEndpoint<'_>, input: &[u8]) -> io::Result<CastResult> {
    #[cfg(unix)]
    return unix::cast(endpoint, input);
    #[cfg(not(unix))]
    {
        let _ = (endpoint, input);
        Err(unsupported())
    }
}

/// Attach to a running invocation with a key that may observe.
///
/// The callback receives only host-inspected text. Returning an error detaches
/// the viewer; it does not cancel the invocation.
///
/// # Errors
/// Refuses malformed IDs, unavailable transport, invalid protocol, and callback failures.
pub fn attach_local(
    endpoint: &LocalEndpoint<'_>,
    attempt: &str,
    on_event: impl FnMut(LiveEvent) -> io::Result<()>,
) -> io::Result<AttachResult> {
    #[cfg(unix)]
    return unix::attach(endpoint, attempt, on_event);
    #[cfg(not(unix))]
    {
        let _ = (endpoint, attempt, on_event);
        Err(unsupported())
    }
}

/// Submit a local Call and receive its live output and inspected reply.
///
/// The key needs both the submit and the observe right. Returning
/// an error from the callback detaches the viewer without cancelling work.
///
/// # Errors
/// Refuses oversized input, invalid framing, unavailable transport, and callback errors.
pub fn stream_call_local(
    endpoint: &LocalEndpoint<'_>,
    input: &[u8],
    on_event: impl FnMut(LiveEvent) -> io::Result<()>,
) -> io::Result<StreamCallResult> {
    #[cfg(unix)]
    return unix::stream_call(endpoint, input, on_event);
    #[cfg(not(unix))]
    {
        let _ = (endpoint, input, on_event);
        Err(unsupported())
    }
}

/// Request confirmed VM stop with a key that may stop.
///
/// # Errors
/// Refuses invalid framing or unavailable transport.
/// An observed refusal or unconfirmed stop is a typed result.
pub fn stop_local(endpoint: &LocalEndpoint<'_>) -> io::Result<StopResult> {
    #[cfg(unix)]
    return unix::stop(endpoint);
    #[cfg(not(unix))]
    {
        let _ = endpoint;
        Err(unsupported())
    }
}

/// Cancel pending work at this broker with a key that may submit.
///
/// # Errors
/// Refuses invalid framing or unavailable transport. Losing the connection
/// does not establish whether cancellation committed.
pub fn cancel_local(endpoint: &LocalEndpoint<'_>, attempt: &str) -> io::Result<CancelResult> {
    #[cfg(unix)]
    return unix::cancel(endpoint, attempt);
    #[cfg(not(unix))]
    {
        let _ = (endpoint, attempt);
        Err(unsupported())
    }
}

/// Check local mailbox client transport support without opening an endpoint.
///
/// This does not indicate that the platform has a qualified VM backend.
///
/// # Errors
/// Returns [`io::ErrorKind::Unsupported`] when no local transport is available.
pub fn check_local_transport() -> io::Result<()> {
    #[cfg(unix)]
    return Ok(());
    #[cfg(not(unix))]
    Err(unsupported())
}

#[cfg(not(unix))]
fn unsupported() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, UNSUPPORTED)
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}
