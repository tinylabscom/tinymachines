//! Portable TinyMachines workload intent and message framing, without host authority.

pub mod builder_job;
pub mod mailbox;

mod error;
pub mod frame;
pub mod mailbox_carrier;
pub mod workload;
