import FirecrackerProof.Funs

open Aeneas Aeneas.Std Result
open tm_vmm
set_option maxHeartbeats 1000000

private theorem stage_bind_inv {α β} {x : Result α} {f : α → Result β} {y : β}
    (h : (do let a ← x; f a) = ok y) : ∃ a, x = ok a ∧ f a = ok y := by
  cases x <;> simp at h
  exact ⟨_, rfl, h⟩

/-- A successful stage passes the supplied program, kernel and initramfs to
    distinct writes in order. File I/O remains an external boundary; this
    says nothing about crash persistence or what Firecracker executes. -/
theorem firecracker_stage_boot_handoff
    (root : std.path.Path) (program kernel initramfs : Slice Std.U8)
    (staged : backends.firecracker.StateDir)
    (h : backends.firecracker.StateDir.stage_boot root program kernel initramfs = ok (.Ok staged)) :
    ∃ initial after_program after_kernel,
      backends.firecracker.StateDir.for_boot root = ok (.Ok initial) ∧
      backends.firecracker.StateDir.write initial (toStr "firecracker") 320#u32 program =
        ok (.Ok (), after_program) ∧
      backends.firecracker.StateDir.write after_program (toStr "kernel") 256#u32 kernel =
        ok (.Ok (), after_kernel) ∧
      backends.firecracker.StateDir.write after_kernel (toStr "initramfs") 256#u32 initramfs =
        ok (.Ok (), staged) := by
  unfold backends.firecracker.StateDir.stage_boot at h
  obtain ⟨r, hboot, h⟩ := stage_bind_inv h
  cases r with
  | Err error =>
    simp [core.result.Result.Insts.CoreOpsTry.branch,
      core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual] at h
  | Ok initial =>
    simp [core.result.Result.Insts.CoreOpsTry.branch] at h
    obtain ⟨⟨r1, after_program⟩, hprogram, h⟩ := stage_bind_inv h
    cases r1 with
    | Err error =>
      simp [core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual] at h
    | Ok _ =>
      simp at h
      obtain ⟨⟨r2, after_kernel⟩, hkernel, h⟩ := stage_bind_inv h
      cases r2 with
      | Err error =>
        simp [core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual] at h
      | Ok _ =>
        simp at h
        obtain ⟨⟨r3, after_initramfs⟩, hinitramfs, h⟩ := stage_bind_inv h
        cases r3 with
        | Err error =>
          simp [core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual] at h
        | Ok _ =>
          simp at h
          subst staged
          exact ⟨initial, after_program, after_kernel,
            hboot, hprogram, hkernel, hinitramfs⟩

#print axioms firecracker_stage_boot_handoff
