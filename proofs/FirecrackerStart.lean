import FirecrackerValidation
import FirecrackerStage

open Aeneas Aeneas.Std Result
open tm_vmm
set_option maxHeartbeats 1000000

private theorem start_bind_inv {α β} {x : Result α} {f : α → Result β} {y : β}
    (h : (do let a ← x; f a) = ok y) : ∃ a, x = ok a ∧ f a = ok y := by
  cases x <;> simp at h
  exact ⟨_, rfl, h⟩

/-- A successful production start uses the prepared images, without replacing
    either byte slice before passing them to stage_boot. Process launch and
    filesystem behavior are outside this custody statement. -/
theorem firecracker_start_stages_prepared
    {T0 : Type _}
    (launcher : core.ops.function.FnOnce T0 backends.firecracker.StateDir
      (core.result.Result backends.firecracker.Process core.io.error.Error))
    (self : backends.firecracker.Firecracker)
    (prepared : backends.firecracker.PreparedFirecracker) (launch : T0)
    (gate : backends.firecracker.ApplicationGate)
    (vm : backends.firecracker.FirecrackerVm)
    (h : backends.firecracker.Firecracker.start_with launcher self prepared launch gate =
      ok (.Ok vm)) :
    ∃ root staged,
      std.path.PathBuf.Insts.CoreOpsDerefDerefPath.deref self.state_root = ok root ∧
      backends.firecracker.StateDir.stage_boot root
        (alloc.vec.Vec.deref self.program)
        (alloc.vec.Vec.deref prepared.kernel.bytes)
        (alloc.vec.Vec.deref prepared.initramfs.bytes) = ok (.Ok staged) := by
  unfold backends.firecracker.Firecracker.start_with at h
  obtain ⟨r, happ, h⟩ := start_bind_inv h
  cases r with
  | Err error =>
    simp [core.result.Result.Insts.CoreOpsTry.branch,
      core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual] at h
  | Ok app =>
    simp [core.result.Result.Insts.CoreOpsTry.branch] at h
    obtain ⟨r, hdisk, h⟩ := start_bind_inv h
    cases r with
    | Err error =>
      simp [core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual] at h
    | Ok drive =>
      simp at h
      obtain ⟨root, hroot, h⟩ := start_bind_inv h
      obtain ⟨kernel, hkernel, h⟩ := start_bind_inv h
      obtain ⟨initramfs, hinitramfs, h⟩ := start_bind_inv h
      obtain ⟨r, hstage, h⟩ := start_bind_inv h
      cases r with
      | Err error =>
        simp [core.result.Result.map_err,
          backends.firecracker.Firecracker.start_with.closure.Insts.CoreOpsFunctionFnOnceTupleErrorProbeError.call_once,
          backends.firecracker.Firecracker.start_with.closure.Insts.CoreOpsFunctionFnMutTupleErrorProbeError.call_mut,
          backends.firecracker.Firecracker.start_with.closure.Insts.CoreOpsFunctionFnTupleErrorProbeError.call,
          tm_vmm.error.ProbeError.new,
          core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual] at h
      | Ok staged =>
        simp [image.BootImage.Insts.CoreOpsDerefDerefSliceU8.deref] at hkernel hinitramfs
        subst kernel
        subst initramfs
        exact ⟨root, staged, hroot, by
          simpa [image.BootImage.Insts.CoreOpsDerefDerefSliceU8.deref] using hstage⟩

/-- Validation keeps the exact input descriptors, and a successful start
    supplies their byte slices to the three production staging writes. -/
theorem firecracker_validated_start_boot_writes
    {T0 : Type _}
    (launcher : core.ops.function.FnOnce T0 backends.firecracker.StateDir
      (core.result.Result backends.firecracker.Process core.io.error.Error))
    (self : backends.firecracker.Firecracker) (inputs : BootInputs)
    (prepared : backends.firecracker.PreparedFirecracker) (launch : T0)
    (gate : backends.firecracker.ApplicationGate)
    (vm : backends.firecracker.FirecrackerVm)
    (validated : backends.firecracker.validate inputs = ok (.Ok prepared))
    (started : backends.firecracker.Firecracker.start_with launcher self prepared launch gate =
      ok (.Ok vm)) :
    ∃ root initial after_program after_kernel staged,
      std.path.PathBuf.Insts.CoreOpsDerefDerefPath.deref self.state_root = ok root ∧
      backends.firecracker.StateDir.for_boot root = ok (.Ok initial) ∧
      backends.firecracker.StateDir.write initial (toStr "firecracker") 320#u32
        (alloc.vec.Vec.deref self.program) = ok (.Ok (), after_program) ∧
      backends.firecracker.StateDir.write after_program (toStr "kernel") 256#u32
        (alloc.vec.Vec.deref inputs.kernel.bytes) = ok (.Ok (), after_kernel) ∧
      backends.firecracker.StateDir.write after_kernel (toStr "initramfs") 256#u32
        (alloc.vec.Vec.deref inputs.initramfs.bytes) = ok (.Ok (), staged) := by
  have hsame := firecracker_validation_keeps_inputs inputs prepared validated
  subst prepared
  obtain ⟨root, staged, hroot, hstage⟩ :=
    firecracker_start_stages_prepared launcher self inputs launch gate vm started
  obtain ⟨initial, after_program, after_kernel,
      hboot, hprogram, hkernel, hinitramfs⟩ :=
    firecracker_stage_boot_handoff root
      (alloc.vec.Vec.deref self.program)
      (alloc.vec.Vec.deref inputs.kernel.bytes)
      (alloc.vec.Vec.deref inputs.initramfs.bytes) staged hstage
  exact ⟨root, initial, after_program, after_kernel, staged,
    hroot, hboot, hprogram, hkernel, hinitramfs⟩

/-- When the prepared value from successful concrete preflight is supplied to
    production start_with, the staged writes receive exactly those images. The
    caller-to-start dispatch and filesystem effects are separate boundaries. -/
theorem firecracker_preflight_start_boot_writes
    {T0 : Type _}
    (launcher : core.ops.function.FnOnce T0 backends.firecracker.StateDir
      (core.result.Result backends.firecracker.Process core.io.error.Error))
    (self : backends.firecracker.Firecracker) (inputs : BootInputs)
    (prepared : backends.firecracker.PreparedFirecracker) (launch : T0)
    (gate : backends.firecracker.ApplicationGate)
    (vm : backends.firecracker.FirecrackerVm)
    (preflight : backends.firecracker.Firecracker.Insts.Tm_vmmVmBackend.preflight
      self inputs = ok (.Ok prepared))
    (started : backends.firecracker.Firecracker.start_with launcher self prepared launch gate =
      ok (.Ok vm)) :
    ∃ root initial after_program after_kernel staged,
      std.path.PathBuf.Insts.CoreOpsDerefDerefPath.deref self.state_root = ok root ∧
      backends.firecracker.StateDir.for_boot root = ok (.Ok initial) ∧
      backends.firecracker.StateDir.write initial (toStr "firecracker") 320#u32
        (alloc.vec.Vec.deref self.program) = ok (.Ok (), after_program) ∧
      backends.firecracker.StateDir.write after_program (toStr "kernel") 256#u32
        (alloc.vec.Vec.deref inputs.kernel.bytes) = ok (.Ok (), after_kernel) ∧
      backends.firecracker.StateDir.write after_kernel (toStr "initramfs") 256#u32
        (alloc.vec.Vec.deref inputs.initramfs.bytes) = ok (.Ok (), staged) := by
  have hvalidated := (firecracker_preflight_keeps_inputs self inputs prepared preflight).1
  exact firecracker_validated_start_boot_writes launcher self inputs prepared
    launch gate vm hvalidated started

#print axioms firecracker_validated_start_boot_writes
#print axioms firecracker_preflight_start_boot_writes
