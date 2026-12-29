//! Stable diagnostics for native VM operations.

use std::borrow::Cow;
use std::fmt;

/// Failure to perform or confirm the native probe.
#[derive(Debug)]
pub struct ProbeError {
    pub(crate) operation: Cow<'static, str>,
    pub(crate) status: Option<i32>,
}

impl ProbeError {
    /// Report a failed backend operation without exposing backend-private status.
    pub const fn new(operation: &'static str) -> Self {
        Self {
            operation: Cow::Borrowed(operation),
            status: None,
        }
    }

    /// Carry a failure a worker process reported, in its own words.
    pub fn reported(operation: String) -> Self {
        Self {
            operation: Cow::Owned(operation),
            status: None,
        }
    }
}

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(status) = self.status {
            write!(f, "{}: HVF status {status:#010x}", self.operation)
        } else {
            f.write_str(&self.operation)
        }
    }
}

impl std::error::Error for ProbeError {}

/// Why the selected native backend did not pass host readiness.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReadinessRefusal {
    /// The requested backend is not implemented.
    UnsupportedBackend,
    /// The requested backend is not native to this host.
    UnsupportedHost,
    /// The current executable lacks the hypervisor entitlement.
    MissingEntitlement,
    /// The current executable's entitlement could not be read.
    EntitlementUnchecked,
    /// Hypervisor.framework did not report available vCPUs.
    HvfUnavailable,
    /// The Linux backend's native probe failed, with its own diagnosis.
    FirecrackerUnavailable(String),
}

impl ReadinessRefusal {
    /// Stable machine-readable refusal reason.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedBackend => "unsupported_backend",
            Self::UnsupportedHost => "unsupported_host",
            Self::MissingEntitlement => "missing_entitlement",
            Self::EntitlementUnchecked => "entitlement_unchecked",
            Self::HvfUnavailable => "hvf_unavailable",
            Self::FirecrackerUnavailable(_) => "firecracker_unavailable",
        }
    }

    /// Operator-facing diagnosis and next step.
    pub fn advice(&self) -> &str {
        match self {
            Self::UnsupportedBackend | Self::UnsupportedHost => {
                "Select hvf on Apple Silicon macOS or firecracker on Linux."
            }
            Self::FirecrackerUnavailable(message) => message,
            Self::MissingEntitlement => {
                "Use a TinyMachines executable signed with com.apple.security.hypervisor."
            }
            Self::EntitlementUnchecked => {
                "Could not read the running executable's entitlement; check its code signature."
            }
            Self::HvfUnavailable => {
                "HVF did not report available vCPUs; check whether this host exposes Hypervisor.framework."
            }
        }
    }
}

impl std::fmt::Display for ReadinessRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code(), self.advice())
    }
}

impl std::error::Error for ReadinessRefusal {}

#[cfg(test)]
#[test]
fn diagnostics_append_the_native_status_only_when_there_is_one() {
    let mut error = ProbeError::new("create HVF VM");
    assert_eq!(error.to_string(), "create HVF VM");
    error.status = Some(0x1234);
    assert_eq!(error.to_string(), "create HVF VM: HVF status 0x00001234");
}
