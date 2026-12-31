import LaunchSoftwareDisk

open Aeneas Aeneas.Std Result
open tm_runtime
set_option maxHeartbeats 1000000

/-- Production boot-input construction keeps the two verified images and
    passes through the selected application, digest, disk descriptors and memory
    size.
    Selection, disk-slot assembly and backend preflight precede/follow this
    constructor and are not established by this theorem. -/
theorem assembled_boot_images
    (bundle : boot.VerifiedBootBundle) (application : Slice Std.U8)
    (digest : Array Std.U8 48#usize)
    (disks : Array (Option tm_vmm.SoftwareDisk) 4#usize)
    (memory : Std.U32)
    (inputs : tm_vmm.BootInputs)
    (h : launch.cold.local.assemble_boot_inputs bundle application digest disks memory =
      ok inputs) :
    inputs.kernel = bundle.kernel ∧ inputs.initramfs = bundle.initramfs ∧
    inputs.application = application ∧ inputs.application_digest = digest ∧
    inputs.software_disks = disks ∧ inputs.memory_mib = memory ∧
    inputs.protocol = tm_vmm.BootProtocol.Mailbox := by
  simp [launch.cold.local.assemble_boot_inputs,
    boot.VerifiedBootBundle.impl.kernel,
    boot.VerifiedBootBundle.impl.initramfs] at h ⊢
  subst inputs
  simp

#print axioms assembled_boot_images
