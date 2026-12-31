import LaunchWrapper

open Aeneas Aeneas.Std Result
open tm_runtime
set_option maxHeartbeats 1000000
set_option linter.unusedTactic false

open Lean Elab Tactic Meta
elab "worker_image_witnesses" : tactic => withMainContext do
  let (field, _) ← find_call ``mailbox.worker.read_field
  let (check, _) ← find_call ``tm_vmm.image.BootImage.check
  let values := #[field.getAppArgs[3]!, field.getAppArgs[2]!,
    check.getAppArgs[2]!, check.getAppArgs[3]!]
  for value in values do
    let value ← withTransparency .reducible (whnf value)
    let term ← Lean.PrettyPrinter.delab value
    evalTactic (← `(tactic| refine ⟨$term, ?_⟩))

/-- Worker success comes from a second `BootImage::check` on the same bytes
    its field reader returned. The socket framing and parent-to-worker
    transport remain separate, explicitly trusted boundaries. -/
theorem worker_image_rechecked {T : Type _} {readInst : alloc.io.read.Read T}
    {stream : T} {image after}
    (h : mailbox.worker.native.read_image readInst stream = ok (.Ok image, after)) :
    ∃ bound before bytes digest,
      tm_package.MAX_MEMBER_BYTES = ok bound ∧
      mailbox.worker.read_field readInst before bound = ok (.Ok bytes, after) ∧
      tm_vmm.image.BootImage.check boot.Sha384.Insts.Tm_vmmImageImageHash
        bytes digest = ok (.Ok image) := by
  unfold mailbox.worker.native.read_image at h
  repeat' first
    | caller_bind at h
    | simp only [Aeneas.Std.uncurry] at h
    | split at h
  all_goals try simp only [ok.injEq, Prod.mk.injEq,
    core.result.Result.Ok.injEq, reduceCtorEq] at h
  all_goals first
    | exact (residual_not_ok (by assumption)).elim
    | skip
  all_goals repeat' caller_normalize_success
  all_goals subst_vars
  all_goals first
    | exact h.1.elim
    | skip
  all_goals first
    | exact (residual_not_ok (by assumption)).elim
    | skip
  all_goals rcases h with ⟨rfl, rfl⟩
  all_goals first
    | exact (residual_not_ok (by assumption)).elim
    | skip
  all_goals worker_image_witnesses
  all_goals refine ⟨?_, ?_, ?_⟩
  all_goals assumption

/-- The image returned by the worker retains exactly the bytes it checked. -/
theorem worker_image_bytes {T : Type _} {readInst : alloc.io.read.Read T}
    {stream : T} {image after}
    (h : mailbox.worker.native.read_image readInst stream = ok (.Ok image, after)) :
    ∃ bound before bytes digest,
      tm_package.MAX_MEMBER_BYTES = ok bound ∧
      mailbox.worker.read_field readInst before bound = ok (.Ok bytes, after) ∧
      tm_vmm.image.BootImage.check boot.Sha384.Insts.Tm_vmmImageImageHash
        bytes digest = ok (.Ok image) ∧ image.bytes = bytes := by
  obtain ⟨bound, before, bytes, digest, hb, hf, hc⟩ := worker_image_rechecked h
  refine ⟨bound, before, bytes, digest, hb, hf, hc, ?_⟩
  unfold tm_vmm.image.BootImage.check at hc
  dsimp only at hc
  obtain ⟨_, _, hc⟩ := bind_inv hc
  obtain ⟨_, _, hc⟩ := bind_inv hc
  split at hc
  · obtain ⟨_, _, hc⟩ := bind_inv hc; simp at hc
  · simp only [ok.injEq, core.result.Result.Ok.injEq] at hc
    subst hc
    rfl

/-- Successful boot-image decoding reads the kernel and initramfs in order from
    the same stream. Each successful `read_image` performs the second check
    described by `worker_image_bytes`; stream framing remains opaque. -/
theorem worker_image_pair {T : Type _} {readInst : alloc.io.read.Read T}
    {stream after : T} {kernel initramfs : tm_vmm.image.BootImage}
    (h : mailbox.worker.native.read_boot_images readInst stream =
      ok (.Ok (kernel, initramfs), after)) :
    ∃ middle, mailbox.worker.native.read_image readInst stream =
        ok (.Ok kernel, middle) ∧
      mailbox.worker.native.read_image readInst middle =
        ok (.Ok initramfs, after) := by
  unfold mailbox.worker.native.read_boot_images at h
  obtain ⟨⟨first, middle⟩, hf, h⟩ := bind_inv h
  cases first with
  | Err error =>
    simp [core.result.Result.Insts.CoreOpsTry.branch] at h
    obtain ⟨value, hr, h⟩ := bind_inv h
    simp only [ok.injEq, Prod.mk.injEq] at h
    exact (residual_not_ok (hr.trans (congrArg ok h.1))).elim
  | Ok image =>
    simp [core.result.Result.Insts.CoreOpsTry.branch] at h
    obtain ⟨⟨second, last⟩, hs, h⟩ := bind_inv h
    cases second with
    | Err error =>
      simp at h
      obtain ⟨value, hr, h⟩ := bind_inv h
      simp only [ok.injEq, Prod.mk.injEq] at h
      exact (residual_not_ok (hr.trans (congrArg ok h.1))).elim
    | Ok image2 =>
      simp at h
      rcases h with ⟨rfl, rfl, rfl⟩
      exact ⟨middle, hf, hs⟩

/-- Each image returned by the pair reader is the exact result of a separate
    digest check on bytes obtained from its ordered field read. The field
    reader's I/O semantics and the supplied digest provenance remain opaque. -/
theorem worker_image_pair_bytes {T : Type _} {readInst : alloc.io.read.Read T}
    {stream after : T} {kernel initramfs : tm_vmm.image.BootImage}
    (h : mailbox.worker.native.read_boot_images readInst stream =
      ok (.Ok (kernel, initramfs), after)) :
    ∃ middle kb kbefore kbytes kdigest ib ibefore ibytes idigest,
      mailbox.worker.native.read_image readInst stream = ok (.Ok kernel, middle) ∧
      mailbox.worker.native.read_image readInst middle = ok (.Ok initramfs, after) ∧
      tm_package.MAX_MEMBER_BYTES = ok kb ∧
      mailbox.worker.read_field readInst kbefore kb = ok (.Ok kbytes, middle) ∧
      tm_vmm.image.BootImage.check boot.Sha384.Insts.Tm_vmmImageImageHash
        kbytes kdigest = ok (.Ok kernel) ∧ kernel.bytes = kbytes ∧
      tm_package.MAX_MEMBER_BYTES = ok ib ∧
      mailbox.worker.read_field readInst ibefore ib = ok (.Ok ibytes, after) ∧
      tm_vmm.image.BootImage.check boot.Sha384.Insts.Tm_vmmImageImageHash
        ibytes idigest = ok (.Ok initramfs) ∧ initramfs.bytes = ibytes := by
  obtain ⟨middle, hk, hi⟩ := worker_image_pair h
  obtain ⟨kb, kbefore, kbytes, kdigest, hkb, hkf, hkc, hkbytes⟩ := worker_image_bytes hk
  obtain ⟨ib, ibefore, ibytes, idigest, hib, hif, hic, hibytes⟩ := worker_image_bytes hi
  exact ⟨middle, kb, kbefore, kbytes, kdigest, ib, ibefore, ibytes, idigest,
    hk, hi, hkb, hkf, hkc, hkbytes, hib, hif, hic, hibytes⟩

/-- If the normal-boot caller supplies the pair reader's result to its
    production input constructor, that constructor retains both checked images.
    The `run_session` handoff and subsequent `Hvf.preflight` call are not
    translated: the pair/constructor connection is an explicit premise. -/
theorem worker_boot_inputs_from_pair
    {T : Type _} {readInst : alloc.io.read.Read T}
    {stream after : T} {kernel initramfs : tm_vmm.image.BootImage}
    (protocol : tm_vmm.BootProtocol) (application : Slice Std.U8)
    (digest : Array Std.U8 48#usize)
    (disks : Array (Option tm_vmm.SoftwareDisk) 4#usize)
    (memory : Std.U32) (inputs : tm_vmm.BootInputs)
    (hread : mailbox.worker.native.read_boot_images readInst stream =
      ok (.Ok (kernel, initramfs), after))
    (hmake : mailbox.worker.native.boot_inputs protocol kernel initramfs
      application digest disks memory = ok inputs) :
    inputs.kernel = kernel ∧ inputs.initramfs = initramfs ∧
    inputs.application = application ∧ inputs.application_digest = digest ∧
    inputs.software_disks = disks ∧ inputs.memory_mib = memory ∧
    inputs.protocol = protocol ∧
    ∃ kbytes kd ibytes id,
      tm_vmm.image.BootImage.check boot.Sha384.Insts.Tm_vmmImageImageHash
        kbytes kd = ok (.Ok inputs.kernel) ∧ inputs.kernel.bytes = kbytes ∧
      tm_vmm.image.BootImage.check boot.Sha384.Insts.Tm_vmmImageImageHash
        ibytes id = ok (.Ok inputs.initramfs) ∧ inputs.initramfs.bytes = ibytes := by
  obtain ⟨_, _, _, kbytes, kd, _, _, ibytes, id, _, _, _, _, hkc, hk, _, _, hic, hi⟩ :=
    worker_image_pair_bytes hread
  simp only [mailbox.worker.native.boot_inputs, ok.injEq] at hmake
  subst inputs
  exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, kbytes, kd, ibytes, id, hkc, hk, hic, hi⟩

#print axioms worker_image_rechecked
#print axioms worker_image_bytes
#print axioms worker_image_pair
#print axioms worker_image_pair_bytes
#print axioms worker_boot_inputs_from_pair
