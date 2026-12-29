//! Apple Hypervisor.framework backend.

mod confine;
mod entitlement;
mod linux_probe;
mod native_child;
mod probe;
mod snapshot;

pub use confine::confine_process;
pub(crate) use linux_probe::linux_probe;
pub(crate) use linux_probe::readiness;
pub use linux_probe::{
    BuilderBoot, Hvf, HvfVm, PreparedHvf, builder_boot_probe, builder_job_exchange,
    builder_scratch_probe, builder_seed_run,
};
pub use native_child::{Disk, NativeChild};
pub use probe::{host_ticks, ticks_to_nanos};
pub use snapshot::CheckedSnapshot;

pub(crate) fn probe() -> Result<(), crate::ProbeError> {
    probe::probe()
}

// Guest-physical placement for the device in this machine profile, not a
// property of the shared virtio device.
const MMIO_BASE: u64 = 0x0a00_0000;
const MMIO_LEN: u64 = 0x200;
const INTID: u32 = 49;
