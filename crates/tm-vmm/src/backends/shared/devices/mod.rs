//! Userspace virtio devices shared by backends that implement their own device model.

pub(in crate::backends) mod boot_vsock;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(in crate::backends) mod builder_block;
mod split_queue;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(in crate::backends) mod verified_disk;
