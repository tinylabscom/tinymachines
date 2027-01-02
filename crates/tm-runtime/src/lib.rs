//! Host-side workload loading and policy resolution for TinyMachines.

// Elsewhere the module is a shared library that would have to sit beside the binary.
#[cfg(all(feature = "fips", not(target_os = "linux")))]
compile_error!("the `fips` feature builds only on Linux");

pub mod boot;
pub mod claude;
pub mod config;
pub mod disk;
pub mod fetch;
pub mod input;
pub mod launch;
pub mod machine;
pub mod mailbox;
pub mod policy;

#[cfg(target_os = "linux")]
pub use tm_vmm::backends::{SANDBOX_SETUP_ARG, run_sandbox_setup};
#[cfg(target_os = "linux")]
pub use tm_vmm::use_fast_cores;
#[cfg(unix)]
pub use tm_vmm::{discard_typed_ahead, protect_own_memory};
