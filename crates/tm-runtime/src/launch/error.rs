//! Stable refusal reasons and failures for local launch.

use std::fmt;

use tm_audit::{ExecutionReceipt, Reason};

/// Local verification did not produce launch inputs.
#[derive(Debug)]
pub enum VerifyLaunchError {
    /// A stable recorded refusal. No backend was contacted.
    Refused {
        /// ID of the attempt directory under the operator's evidence root.
        attempt_id: String,
        /// Bounded, machine-readable refusal reason.
        reason: Refusal,
        /// Complete signed refusal receipt with the attached audit scope.
        receipt: ExecutionReceipt,
    },
    /// Evidence was unavailable or could not be durably recorded. Never admits.
    EvidenceUnavailable {
        /// Stable attempt ID, if the journal was allocated.
        attempt_id: Option<String>,
    },
}

impl fmt::Display for VerifyLaunchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused {
                attempt_id, reason, ..
            } => {
                write!(f, "attempt {attempt_id}: {}", reason.label())
            }
            Self::EvidenceUnavailable {
                attempt_id: Some(id),
            } => write!(f, "attempt {id}: launch evidence unavailable"),
            Self::EvidenceUnavailable { attempt_id: None } => {
                f.write_str("launch evidence unavailable")
            }
        }
    }
}

impl std::error::Error for VerifyLaunchError {}

/// Stable, payload-free refusal reasons for verifying launch inputs.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    /// Trusted local time was unavailable.
    ClockUnavailable,
    /// The requested application file could not be captured as bounded bytes.
    ApplicationUnavailable,
    /// Application trust was missing or malformed.
    ApplicationTrustUnavailable,
    /// Authentication, integrity, target, or freshness checks did not pass.
    ApplicationUnverified,
    /// The authentic application was not the exact application the operator selected.
    ApplicationDigestMismatch,
    /// The requested boot bundle could not be captured.
    BootBundleUnavailable,
    /// Boot-bundle trust was missing or malformed.
    BootTrustUnavailable,
    /// The boot bundle's signed architecture or ABI did not match the target.
    BootBundleIncompatible,
    /// The boot bundle could not be authenticated under its own trust.
    BootBundleUnverified,
    /// The independently verified boot bundle did not match the application's signed pin.
    BootBundleDigestMismatch,
    /// The application, boot bundle and local evidence signing roles must use distinct keys.
    SignerRolesOverlap,
    /// A trust snapshot was older than one this host already accepted.
    TrustRolledBack,
    /// A trust snapshot changed the publisher key without a newer generation.
    TrustKeyChanged,
    /// Trust is expired only by a later time this host once saw, not by its clock.
    ClockBehind,
    /// The application was sealed for the removed cold guest ABI.
    ColdApplication,
    /// The boot bundle was sealed for the removed cold guest ABI.
    ColdBootBundle,
    /// A pack in the application was sealed by an older `tinymachine`.
    OlderPack,
}

impl Refusal {
    pub(super) fn audit_reason(self) -> Reason {
        match self {
            Self::ClockUnavailable => Reason::ClockUnavailable,
            Self::ApplicationUnavailable => Reason::ApplicationUnavailable,
            Self::ApplicationTrustUnavailable => Reason::ApplicationTrustUnavailable,
            Self::ApplicationUnverified | Self::ColdApplication | Self::OlderPack => {
                Reason::ApplicationUnverified
            }
            Self::ApplicationDigestMismatch => Reason::ApplicationDigestMismatch,
            Self::BootBundleUnavailable => Reason::BootBundleUnavailable,
            Self::BootTrustUnavailable => Reason::BootTrustUnavailable,
            Self::BootBundleIncompatible | Self::ColdBootBundle => Reason::BootBundleIncompatible,
            Self::BootBundleUnverified => Reason::BootBundleUnverified,
            Self::BootBundleDigestMismatch => Reason::BootBundleDigestMismatch,
            Self::SignerRolesOverlap => Reason::SignerRolesOverlap,
            Self::TrustRolledBack => Reason::TrustRolledBack,
            Self::TrustKeyChanged => Reason::TrustKeyChanged,
            Self::ClockBehind => Reason::ClockBehind,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::ClockUnavailable => "trusted clock unavailable",
            Self::ApplicationUnavailable => "application unavailable",
            Self::ApplicationTrustUnavailable => "application trust unavailable",
            Self::ApplicationUnverified => "application did not verify",
            Self::ColdApplication | Self::ColdBootBundle => {
                "rebuild this machine: cold mode was removed"
            }
            Self::OlderPack => {
                "a pack was sealed by an older tinymachine; seal it again and rebuild"
            }
            Self::ApplicationDigestMismatch => "application digest does not match owner pin",
            Self::BootBundleUnavailable => "boot bundle unavailable",
            Self::BootTrustUnavailable => "boot bundle trust unavailable",
            Self::BootBundleIncompatible => "boot bundle is for another guest target or version",
            Self::BootBundleUnverified => "boot bundle did not verify",
            Self::BootBundleDigestMismatch => "boot bundle digest does not match signed pin",
            Self::SignerRolesOverlap => "launch signer roles must use distinct keys",
            Self::TrustRolledBack => "trust snapshot is older than this host already accepted",
            Self::TrustKeyChanged => "trust snapshot changes the key without a newer generation",
            Self::ClockBehind => "host clock is behind a time this host already saw",
        }
    }
}

/// Known, payload-free cold launch refusals and failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ColdFailure {
    /// This host does not provide the selected native backend.
    UnsupportedHost,
    /// The fixture backend cannot enforce the signed application requirements.
    UnsupportedRequirements,
    /// The local resource ceiling cannot satisfy the fixed guest profile.
    ResourceCeiling,
    /// The operator's single local slot could not be acquired.
    SlotUnavailable,
    /// Boot or backend preflight refused before native start.
    BackendPreflight,
    /// The backend did not confirm start.
    StartUnconfirmed,
    /// Readiness was absent or invalid.
    ReadinessFailed,
    /// The workload did not stop cleanly or teardown could not be confirmed.
    StopFailed,
    /// A block of the software disk did not match its signed hash.
    DiskBlockRefused,
    /// The foreground mailbox interface could not serve an authorized call.
    MailboxUnavailable,
    /// A warm launch was required, and no matching VM was waiting.
    NoWarmVm,
    /// Required admission or lifecycle evidence could not be committed.
    EvidenceUnavailable,
}

impl ColdFailure {
    pub(super) fn audit_reason(self) -> Reason {
        match self {
            Self::UnsupportedHost => Reason::UnsupportedHost,
            Self::UnsupportedRequirements => Reason::UnsupportedRequirements,
            Self::ResourceCeiling => Reason::ResourceCeiling,
            Self::SlotUnavailable => Reason::SlotUnavailable,
            Self::BackendPreflight => Reason::BackendPreflight,
            Self::StartUnconfirmed => Reason::StartUnconfirmed,
            Self::ReadinessFailed => Reason::ReadinessFailed,
            Self::StopFailed => Reason::StopFailed,
            Self::DiskBlockRefused => Reason::DiskBlockRefused,
            Self::MailboxUnavailable => Reason::MailboxUnavailable,
            Self::NoWarmVm => Reason::NoWarmVm,
            Self::EvidenceUnavailable => Reason::StopUnconfirmed,
        }
    }
}

/// An unsuccessful cold launch. No substitution or alternative backend is attempted.
#[derive(Debug)]
pub enum ColdRunError {
    /// No foreground mailbox transport is implemented for this platform.
    UnsupportedLocalTransport,
    /// The artifact verification stage failed.
    Verification(VerifyLaunchError),
    /// The identified attempt failed before or during native execution.
    Attempt {
        /// Stable attempt identity.
        attempt_id: String,
        /// Reason code.
        reason: ColdFailure,
        /// Complete terminal evidence when the attempt could be sealed.
        receipt: Option<ExecutionReceipt>,
    },
}

impl fmt::Display for ColdRunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedLocalTransport => f.write_str(crate::mailbox::local::UNSUPPORTED),
            Self::Verification(error) => error.fmt(f),
            Self::Attempt {
                attempt_id, reason, ..
            } => write!(f, "attempt {attempt_id}: {reason:?}"),
        }
    }
}

impl std::error::Error for ColdRunError {}

#[cfg(test)]
#[path = "../../tests/support/launch_reasons.rs"]
mod tests;
