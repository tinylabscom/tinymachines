//! Native backend implementations available on this build's target.
//!
//! The host runtime selects an eligible backend before admission. The shared
//! [`VmBackend`](crate::VmBackend) contract does not select a backend.

// Platform-dependent implementation and export selection is confined here.
cfg_select! {
    all(target_os = "macos", target_arch = "aarch64") => {
        mod shared;
        pub(crate) mod hvf;
        pub use shared::devices::builder_block::BuilderScratch;
        pub use hvf::{CheckedSnapshot, BuilderBoot, Hvf, HvfVm, Disk, NativeChild, PreparedHvf, builder_boot_probe, builder_job_exchange, builder_scratch_probe, builder_seed_run, confine_process, host_ticks, ticks_to_nanos};
    }
    _ => {
        #[cfg(test)]
        mod shared;
        #[path = "unsupported_hvf.rs"]
        pub(crate) mod hvf;
    }
}

#[cfg(target_os = "linux")]
mod firecracker;
#[cfg(target_os = "linux")]
pub use firecracker::{
    Firecracker, FirecrackerSandbox, FirecrackerVm, PreparedFirecracker, SANDBOX_SETUP_ARG,
    WaitingFirecracker, run_sandbox_setup,
};

pub use crate::MailboxProgress;
pub use crate::error::ReadinessRefusal;

/// Check the same native HVF host readiness used by boot preflight, without a VM.
///
/// # Errors
/// Refuses unsupported hosts, missing or unreadable entitlements, or unavailable HVF.
pub fn hvf_readiness() -> Result<crate::BackendProfile, ReadinessRefusal> {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        use crate::VmBackend;
        hvf::readiness()?;
        Ok(Hvf.profile())
    }
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    Err(ReadinessRefusal::UnsupportedHost)
}

#[cfg(test)]
#[test]
fn readiness_refusals_keep_stable_codes_and_operator_advice() {
    for (reason, code) in [
        (ReadinessRefusal::UnsupportedBackend, "unsupported_backend"),
        (ReadinessRefusal::UnsupportedHost, "unsupported_host"),
        (ReadinessRefusal::MissingEntitlement, "missing_entitlement"),
        (
            ReadinessRefusal::EntitlementUnchecked,
            "entitlement_unchecked",
        ),
        (ReadinessRefusal::HvfUnavailable, "hvf_unavailable"),
    ] {
        assert_eq!(reason.code(), code);
        assert!(!reason.advice().is_empty());
        assert_eq!(reason.to_string(), format!("{code}: {}", reason.advice()));
    }
}
