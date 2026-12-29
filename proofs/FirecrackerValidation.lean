import FirecrackerProof.Funs

open Aeneas Aeneas.Std Result
open tm_vmm
set_option maxHeartbeats 1000000

private theorem fc_bind_inv {α β} {x : Result α} {f : α → Result β} {y : β}
    (h : (do let a ← x; f a) = ok y) : ∃ a, x = ok a ∧ f a = ok y := by
  cases x <;> simp at h
  exact ⟨_, rfl, h⟩

/-- Successful Firecracker validation retains the very same boot inputs after
    checking application shape, the disk-preparation call, native kernel format
    and nonempty initramfs. The disk-preparation I/O remains opaque. This does
    not establish that the backend preflight or stage consumes the inputs. -/
theorem firecracker_validation_keeps_inputs
    (inputs : BootInputs) (prepared : backends.firecracker.PreparedFirecracker)
    (h : backends.firecracker.validate inputs = ok (.Ok prepared)) : prepared = inputs := by
  unfold backends.firecracker.validate at h
  obtain ⟨r, hr, h⟩ := fc_bind_inv h
  cases r with
  | Err error =>
    simp [core.result.Result.Insts.CoreOpsTry.branch,
      core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual] at h
  | Ok app =>
    simp [core.result.Result.Insts.CoreOpsTry.branch] at h
    obtain ⟨r, hdisk, h⟩ := fc_bind_inv h
    cases r with
    | Err error =>
      simp [core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual] at h
    | Ok drive =>
      simp at h
      obtain ⟨s, hk, h⟩ := fc_bind_inv h
      obtain ⟨b, hb, h⟩ := fc_bind_inv h
      split at h
      · obtain ⟨s1, hinit, h⟩ := fc_bind_inv h
        split at h
        · obtain ⟨pe, hpe, h⟩ := fc_bind_inv h
          simp at h
        · simp only [ok.injEq, core.result.Result.Ok.injEq] at h
          exact h.symm
      · obtain ⟨pe, hpe, h⟩ := fc_bind_inv h
        simp at h

/-- A successful concrete backend preflight returns the result of validation
    without replacing the supplied image or disk descriptors. Static executable
    checks and the sandbox probe remain fallible host-side predicates. -/
theorem firecracker_preflight_keeps_inputs
    (self : backends.firecracker.Firecracker) (inputs : BootInputs)
    (prepared : backends.firecracker.PreparedFirecracker)
    (h : backends.firecracker.Firecracker.Insts.Tm_vmmVmBackend.preflight
      self inputs = ok (.Ok prepared)) :
    backends.firecracker.validate inputs = ok (.Ok prepared) ∧ prepared = inputs := by
  unfold backends.firecracker.Firecracker.Insts.Tm_vmmVmBackend.preflight at h
  obtain ⟨r, hval, h⟩ := fc_bind_inv h
  cases r with
  | Err error =>
    simp [core.result.Result.Insts.CoreOpsTry.branch,
      core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual] at h
  | Ok checked =>
    simp [core.result.Result.Insts.CoreOpsTry.branch] at h
    obtain ⟨static, hstatic, h⟩ := fc_bind_inv h
    split at h
    · split at h
      -- The sandbox probe already passed.
      · simp at h
        subst prepared
        exact ⟨hval, firecracker_validation_keeps_inputs inputs checked hval⟩
      · obtain ⟨root, hroot, h⟩ := fc_bind_inv h
        obtain ⟨setup, hsetup, h⟩ := fc_bind_inv h
        obtain ⟨probe, hprobe, h⟩ := fc_bind_inv h
        cases probe with
        | Err error =>
          simp [core.result.Result.Insts.CoreOpsTry.branch,
            core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual] at h
        | Ok unit =>
          simp [core.result.Result.Insts.CoreOpsTry.branch] at h
          subst prepared
          exact ⟨hval, firecracker_validation_keeps_inputs inputs checked hval⟩
    · obtain ⟨error, herr, h⟩ := fc_bind_inv h
      simp at h

#print axioms firecracker_validation_keeps_inputs
#print axioms firecracker_preflight_keeps_inputs
