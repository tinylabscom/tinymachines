//! Exercise the opt-in module without enabling it in the production launcher.
#[cfg(target_os = "linux")]
#[allow(dead_code, reason = "the synthetic policy does not open /dev/kvm")]
#[path = "../src/backends/firecracker/confine/landlock.rs"]
mod landlock;

#[cfg(not(target_os = "linux"))]
#[allow(dead_code, reason = "only ABI selection can be tested off Linux")]
#[path = "../src/backends/firecracker/confine/landlock/abi.rs"]
mod abi;
