//! The provisioning suite against real builder guests on Apple Silicon.
//!
//! Other hosts run the same suite inside the crate, with a stand-in builder.

#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

#[path = "support/provisioning.rs"]
mod provisioning;
