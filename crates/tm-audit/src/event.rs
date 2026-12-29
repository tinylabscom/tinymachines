//! Typed host observations for bounded attempt scopes.

use serde::{Deserialize, Serialize};
use tm_package::PackageDigest;

use crate::{Actor, MailboxEvent, MailboxOutcome, MailboxReason};

/// Attempt-scoped information known at the host authority boundary.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    /// Exact independently expected application package digest.
    pub expected_application: PackageDigest,
    /// Exact application archive digest, once independently verified.
    pub application: Option<PackageDigest>,
    /// Expected boot bundle digest from the authenticated application statement.
    pub expected_boot_bundle: Option<PackageDigest>,
    /// Exact boot bundle digest, once independently verified.
    pub boot_bundle: Option<PackageDigest>,
    /// Effective local launch policy identity, when selected.
    pub policy: Option<PackageDigest>,
}

/// Stable refusal or failure reason. No caller-controlled values are carried here.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// The host cannot establish acceptable local time.
    ClockUnavailable,
    /// The application could not be captured.
    ApplicationUnavailable,
    /// The application trust input was unavailable or malformed.
    ApplicationTrustUnavailable,
    /// The application did not authenticate under current trust.
    ApplicationUnverified,
    /// The authenticated app was not the one selected by the operator.
    ApplicationDigestMismatch,
    /// The boot bundle could not be captured.
    BootBundleUnavailable,
    /// The boot trust input was unavailable or malformed.
    BootTrustUnavailable,
    /// Boot bundle did not match the guest target.
    BootBundleIncompatible,
    /// Boot bundle did not authenticate under current trust.
    BootBundleUnverified,
    /// Exact boot bundle digest did not match the app's signed pin.
    BootBundleDigestMismatch,
    /// Independent signer roles used the same key.
    SignerRolesOverlap,
    /// A trust snapshot was older than one this host already accepted.
    TrustRolledBack,
    /// A trust snapshot changed the publisher key without a newer generation.
    TrustKeyChanged,
    /// Trust looks expired only because a later time was once seen than the clock shows.
    ClockBehind,
    /// This host cannot provide the selected native backend.
    UnsupportedHost,
    /// The backend cannot enforce the requested requirements.
    UnsupportedRequirements,
    /// Host policy does not allow the needed resources.
    ResourceCeiling,
    /// A competing attempt owns the available local slot.
    SlotUnavailable,
    /// The selected backend refused the retained boot inputs before spawn.
    BackendPreflight,
    /// The native start result was not confirmed.
    StartUnconfirmed,
    /// The guest did not reach admitted readiness.
    ReadinessFailed,
    /// The guest did not power off cleanly.
    StopFailed,
    /// Native teardown could not be confirmed.
    StopUnconfirmed,
    /// A block of the software disk failed its signed hash, so the guest never read it.
    DiskBlockRefused,
    /// The foreground mailbox interface could not serve an authorized call.
    MailboxUnavailable,
    /// The operator required a warm launch, and no matching VM was waiting.
    NoWarmVm,
}

/// Achieved cold-launch profile as observed at a backend boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Machine {
    /// Proven vCPU count, not host affinity.
    pub vcpus: u16,
    /// Enforced guest memory size in MiB.
    pub memory_mib: u32,
    /// Actual backend, not an automatically substituted choice.
    pub backend: Backend,
    /// The saved guest it carried on from (a warm launch), or `None` if it booted.
    pub snapshot: Option<PackageDigest>,
    /// The guest kernel, not the host, checks the software disks' blocks
    /// against their signed roots, so this rests on the guest kernel too.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub guest_checks_disks: bool,
}

/// Backend identity carried by an execution event.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    /// Native Apple Hypervisor.framework on arm64.
    MacosArm64Hvf,
    /// Legacy Firecracker record. Its confinement provider was not recorded.
    LinuxFirecracker,
    /// Firecracker under bubblewrap, which is no longer used. Kept so that
    /// receipts written with it still verify.
    LinuxFirecrackerBubblewrap,
    /// Firecracker on Linux/KVM in our own namespace sandbox.
    LinuxFirecrackerNamespaces,
    /// Firecracker on Linux/KVM under built-in confinement.
    LinuxFirecrackerBuiltin,
}

/// Unsampled authority or lifecycle observation, emitted by its owner.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
pub enum Event {
    /// Local execution request received, before admission.
    Requested,
    /// Exact app bytes authenticated under fresh application trust.
    ApplicationVerified,
    /// Authenticated app digest matched the independent expected pin.
    ApplicationPinned,
    /// Exact boot bytes authenticated under fresh boot trust.
    BootBundleVerified,
    /// Only the signed boot manifest was authenticated under fresh boot trust. The
    /// images it names were not read, because a waiting VM had booted this base.
    BootManifestVerified,
    /// Authenticated boot digest matched the application's signed pin.
    BootBundlePinned,
    /// Terminal refusal before backend start.
    Refused(Reason),
    /// Policy, capabilities, and reservation committed before native start.
    Admitted(Machine),
    /// The native instance was created.
    Started(Machine),
    /// Guest readiness was observed before acknowledgment.
    Ready,
    /// Guest power-off and native destruction were confirmed.
    GuestPoweredOff,
    /// The host explicitly stopped a ready VM and confirmed native destruction.
    HostStopped,
    /// Host destruction was confirmed without normal guest power-off.
    HostDestroyed(Reason),
    /// A terminal observation could not confirm the native outcome.
    Unknown(Reason),
    /// An observation in a mailbox submission's separate attempt.
    Mailbox(MailboxEvent),
    /// Owner decision on live observation of a specific invocation; no stream payload.
    MailboxObservation {
        /// The tracked invocation attempt ID in binary form.
        invocation: [u8; 16],
        /// Who asked to watch.
        by: Actor,
        /// The authorization decision, not proof of delivery to the viewer.
        decision: ObservationDecision,
    },
    /// Owner decision on stopping an admitted VM, not teardown evidence.
    MailboxStop {
        /// The launch attempt whose VM would be stopped.
        run: [u8; 16],
        /// Who asked to stop it.
        by: Actor,
        /// Whether the request passed the independent stop grant.
        decision: MailboxControlDecision,
    },
    /// Owner decision on cancelling a mailbox invocation before dispatch.
    MailboxCancel {
        /// The invocation named by the caller.
        invocation: [u8; 16],
        /// Who asked to cancel it.
        by: Actor,
        /// Whether the broker cancelled it.
        decision: MailboxControlDecision,
    },
}

/// Host control authorization, independent of submission or application outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "reason", rename_all = "snake_case")]
pub enum MailboxControlDecision {
    /// The requested control passed the host grant.
    Authorized,
    /// The requested control was refused.
    Refused(MailboxReason),
}

/// Authorization decision for a live mailbox observation.
pub type ObservationDecision = MailboxControlDecision;

/// Terminal observed result, never inferred from a running process or a trace.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "reason", rename_all = "snake_case")]
pub enum Outcome {
    /// Recorded refusal before backend start.
    Refused(Reason),
    /// The backend confirmed teardown. This is not an application reply.
    ConfirmedStop,
    /// Backend destruction was confirmed, but the workload did not complete normally.
    Failed(Reason),
    /// Native outcome remained unconfirmed.
    Unknown(Reason),
    /// Submission outcome; does not attest to the VM's lifecycle.
    Mailbox(MailboxOutcome),
    /// Result of checking an observation grant, not an application outcome.
    MailboxObservation(ObservationDecision),
    /// Authorization of a stop request; confirmed destruction lives in the launch receipt.
    MailboxStop(MailboxControlDecision),
    /// The cancel request's decision; it says nothing about the invocation outcome.
    MailboxCancel(MailboxControlDecision),
}

impl Event {
    pub(crate) fn outcome(&self) -> Option<Outcome> {
        match *self {
            Self::Refused(reason) => Some(Outcome::Refused(reason)),
            Self::GuestPoweredOff | Self::HostStopped => Some(Outcome::ConfirmedStop),
            Self::HostDestroyed(reason) => Some(Outcome::Failed(reason)),
            Self::Unknown(reason) => Some(Outcome::Unknown(reason)),
            Self::Mailbox(ref event) => event.outcome().map(Outcome::Mailbox),
            Self::MailboxObservation { decision, .. } => {
                Some(Outcome::MailboxObservation(decision))
            }
            Self::MailboxStop { decision, .. } => Some(Outcome::MailboxStop(decision)),
            Self::MailboxCancel { decision, .. } => Some(Outcome::MailboxCancel(decision)),
            _ => None,
        }
    }
}
