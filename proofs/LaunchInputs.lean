import LaunchIdentity

/- Successful verification must retain the objects accepted by the real checks.
   The tactics below only invert binds, branches and error propagation; the kernel
   checks their proof terms. Operational calls keep the boundary recorded in
   caller-assumptions.txt and, for verify_inputs_images, caller-image-assumptions.txt.
   No operational adapter is assumed to succeed. -/

open Aeneas Aeneas.Std Result
open tm_runtime
set_option maxHeartbeats 1000000
set_option linter.unusedTactic false

theorem residual_not_ok {T E F} {inst : core.convert.From F E}
    {r : core.result.Result Never E} {b : T}
    (h : core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual T inst r
      = ok (.Ok b)) : False := by
  cases r with
  | Ok x => cases x
  | Err e =>
    simp only [core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual] at h
    obtain ⟨_, _, h⟩ := bind_inv h
    simp at h

open Lean Elab Tactic Meta
elab "caller_bind" " at " h:ident : tactic => withMainContext do
  let id ← getFVarId h
  let ty ← instantiateMVars (← id.getType)
  let lhs ← withTransparency .reducible (whnf ty.appFn!.appArg!)
  unless lhs.isAppOf ``Bind.bind || lhs.isAppOf ``Aeneas.Std.bind ||
      lhs.isAppOf ``Data.Coinductive.ITree.bind do
    throwError "not a syntactic bind: {lhs.getAppFn}"
  let value := mkIdent (← mkFreshUserName `value)
  evalTactic (← `(tactic| (replace $h := bind_inv $h; rcases ($h) with ⟨$value, _, $h⟩)))
  withMainContext do
    let valueId ← getFVarId value
    let valueType ← instantiateMVars (← valueId.getType)
    if valueType.isAppOf ``Prod then
      if valueType.appArg!.isAppOf ``Prod then
        evalTactic (← `(tactic| rcases ($value) with ⟨_, _, _⟩))
      else
        evalTactic (← `(tactic| cases ($value)))

elab "caller_normalize_success" : tactic => withMainContext do
  for decl in ← getLCtx do
    let ty ← instantiateMVars decl.type
    unless ty.isAppOfArity ``Eq 3 do continue
    let lhs := ty.appFn!.appArg!
    let rhs := ty.appArg!
    unless rhs.isAppOf ``ok do continue
    let value := rhs.appArg!
    let h := mkIdent decl.userName
    if lhs.isAppOf ``core.result.Result.Insts.CoreOpsTry.branch &&
        value.isAppOf ``core.ops.control_flow.ControlFlow.Continue then
      evalTactic (← `(tactic| (have heq := branch_inv $h; clear $h; subst_vars)))
      return
    if lhs.isAppOf ``core.result.Result.map_err && value.isAppOf ``core.result.Result.Ok then
      evalTactic (← `(tactic| (have heq := map_err_inv $h; clear $h; subst_vars)))
      return
  throwError "no successful branch or error map to normalize"

elab "caller_split_if" " at " h:ident : tactic => withMainContext do
  let id ← getFVarId h
  let ty ← instantiateMVars (← id.getType)
  -- Only beta and let reduction: unfolding further would open the conditional itself.
  let lhs ← whnfCore ty.appFn!.appArg!
  unless lhs.isAppOf ``ite do throwError "not a conditional"
  let goal ← getMainGoal
  replaceMainGoal [← goal.changeLocalDecl id (mkApp (mkApp ty.appFn!.appFn! lhs) ty.appArg!)]
  withMainContext do
    -- The term itself, because parts of a split pair can share one printed name.
    let fact ← mkFreshUserName `hc
    let goal ← getMainGoal
    let sides ← goal.byCases lhs.getAppArgs[1]! fact
    let rest := (← getGoals).tail
    let hc := mkIdent fact
    setGoals [sides.1.mvarId]
    evalTactic (← `(tactic| rw [ite_eq_left $hc:ident] at $h:ident))
    let holds ← getGoals
    setGoals [sides.2.mvarId]
    evalTactic (← `(tactic| rw [ite_eq_right $hc:ident] at $h:ident))
    setGoals (holds ++ (← getGoals) ++ rest)

def find_call (head : Name) (select : Expr → Bool := fun _ => true) :
    TacticM (Expr × Expr) := do
  for decl in ← getLCtx do
    let ty ← instantiateMVars decl.type
    unless ty.isAppOfArity ``Eq 3 do continue
    let lhs := ty.appFn!.appArg!
    let rhs := ty.appArg!
    if lhs.isAppOf head && rhs.isAppOf ``ok && select lhs then
      return (lhs, rhs.appArg!)
  throwError "no successful call to {head}"

private def find_observation (event : Expr) : TacticM Expr := do
  for decl in ← getLCtx do
    let ty ← instantiateMVars decl.type
    unless ty.isAppOfArity ``Eq 3 do continue
    let lhs := ty.appFn!.appArg!
    let rhs := ty.appArg!
    unless lhs.getAppNumArgs ≥ 2 && rhs.isAppOf ``ok do continue
    if ← withTransparency .reducible (isDefEq lhs.appFn!.appArg! event) then
      return rhs.appArg!
  throwError "no successful observation of {event}"

elab "caller_witnesses" : tactic => withMainContext do
  let (timeCall, time) ← find_call ``launch.accepted.latest_time
  let (_, app) ← find_call ``launch.effects.application_bytes
  let (_, base) ← find_call ``launch.effects.base_head
  let (_, head) ← find_call ``boot.verify_head
  let (_, chosen) ← find_call ``launch.choose_base
  let (_, appTrust) ← find_call ``launch.load_trust
    (fun e => e.getAppArgs[1]!.isConstOf ``launch.error.Refusal.ApplicationTrustUnavailable)
  let (_, bootTrust) ← find_call ``launch.load_trust
    (fun e => e.getAppArgs[1]!.isConstOf ``launch.error.Refusal.BootTrustUnavailable)
  let appAudit ← find_observation (mkConst ``tm_audit.event.Event.ApplicationVerified)
  let pinAudit ← find_observation (mkConst ``tm_audit.event.Event.ApplicationPinned)
  let choice ← withTransparency .reducible (whnf (← mkAppM ``Prod.fst #[chosen]))
  let event ← withTransparency .reducible (whnf (← mkAppM ``Prod.snd #[choice.appArg!]))
  let after ← mkAppM ``Prod.fst #[← mkAppM ``Prod.snd #[chosen]]
  let bootAudit ← find_observation event
  let machine ← mkAppM ``Prod.fst #[app.appArg!]
  let rest ← mkAppM ``Prod.snd #[app.appArg!]
  let appBytes ← mkAppM ``Prod.fst #[rest]
  let opened ← mkAppM ``Prod.snd #[rest]
  let baseRead := base.appArg!
  let baseFile ← mkAppM ``Prod.fst #[baseRead]
  let headBytes ← mkAppM ``Prod.snd #[baseRead]
  let appVerified ← mkAppM ``Prod.snd #[appAudit]
  let appPinned ← mkAppM ``Prod.snd #[pinAudit]
  let bootVerified ← mkAppM ``Prod.snd #[bootAudit]
  for witness in #[timeCall.appArg!, time.appArg!, machine, appBytes, opened, headBytes,
      baseFile, appTrust.appArg!, bootTrust.appArg!, head.appArg!, after, event, appVerified,
      appPinned, bootVerified] do
    let witness ← withTransparency .reducible (whnf witness)
    liftMetaTactic1 (some <$> ·.existsIntro witness)

elab "caller_normalize_facts" : tactic => withMainContext do
  let mut locations : Array (TSyntax [`term, `Lean.Parser.Tactic.locationType]) := #[]
  for decl in ← getLCtx do
    let ty ← instantiateMVars decl.type
    unless ty.isAppOfArity ``Eq 3 || ty.isAppOf ``Not do continue
    let h := mkIdent decl.userName
    locations := locations.push ⟨h.raw⟩
  evalTactic (← `(tactic|
    simp only [tm_package.VerifiedPackage.impl.digest,
      tm_package.VerifiedPackage.impl.manifest, boot.VerifiedBootHead.impl.digest,
      launch.Base.head, boot.VerifiedBootBundle.Insts.CoreOpsDerefDerefVerifiedBootHead.deref,
      ok.injEq, ← Bool.eq_false_iff] at $[$locations]*))

variable {Observer : Type _}
  {observeFn : launch.InputObserver Observer}

/-- How a verified head becomes the returned base, and what is recorded about it. Without a lent
    VM, the images passed `with_images` and are returned to be booted. With one there are none. -/
def BaseFrom (file : launch.effects.BaseFile) (head : boot.VerifiedBootHead) (lent : Bool)
    (base : launch.Base) (event : tm_audit.event.Event) : Prop :=
  match lent with
  | true => base = .Lent head ∧ event = .BootManifestVerified
  | false => ∃ kernel initramfs after bundle,
      launch.effects.images file head = ok (.Ok (kernel, initramfs), after) ∧
      boot.VerifiedBootHead.with_images head kernel initramfs = ok (.Ok bundle) ∧
      base = .Boot bundle ∧ event = .BootBundleVerified

theorem base_from_head {file head lent base event} (h : BaseFrom file head lent base event) :
    launch.Base.head base = ok head := by
  cases lent with
  | true => rw [h.1]; rfl
  | false =>
    obtain ⟨_, _, _, bundle, _, hw, hb, _⟩ := h
    rw [hb, ← (with_images_identity hw).1]; rfl

/-- The returned base is the verified head, and its images are missing only if the lender was asked
    for exactly this head's digest and answered yes. -/
theorem choose_base_checks {head file lender base event after final_lender}
    (h : launch.choose_base head file lender
      = ok (.Ok (base, event), after, final_lender)) :
    ∃ lent, launch.Lender.lend lender head.digest = ok (lent, final_lender) ∧
      BaseFrom file head lent base event := by
  unfold launch.choose_base at h
  caller_bind at h
  repeat' first
    | caller_bind at h
    | unfold Aeneas.Std.uncurry at h
    | caller_split_if at h
    | split at h
  all_goals simp only [ok.injEq, Prod.mk.injEq] at h
  all_goals obtain ⟨hr, _, rfl⟩ := h
  all_goals first
    | (subst hr; exact (residual_not_ok (by assumption)).elim)
    | (cases hr; skip)
  all_goals repeat' caller_normalize_success
  all_goals
    simp only [boot.VerifiedBootHead.impl.digest, ok.injEq, Bool.not_eq_true] at *
    subst_vars
  · exact ⟨true, by assumption, rfl, rfl⟩
  · exact ⟨false, by assumption, _, _, _, _, by assumption, by assumption, rfl, rfl⟩

private theorem chosen_head {head file lender after final_lender b}
    {chosen : launch.Base × tm_audit.event.Event}
    (h : launch.choose_base head file lender = ok (.Ok chosen, after, final_lender))
    (hb : launch.Base.head chosen.1 = ok b) : b = head := by
  obtain ⟨_, _, hfrom⟩ := choose_base_checks h
  simpa using hb.symm.trans (base_from_head hfrom)

/-- Caller success witnesses the configured verification calls and all four observation
    callbacks, with the returned artifacts, stamped scope and actual observer state chain.
    What `choose_base` returned is what is recorded and handed on. -/
theorem verify_inputs_checks
    {target request ahead trust root log evidence_signer initial_scope lender_state observer_state
      artifacts final_scope final_lender final_observer}
    (h : launch.verify_inputs observeFn target request ahead trust root log evidence_signer
      initial_scope lender_state observer_state
      = ok (.Ok artifacts, final_scope, final_lender, final_observer)) :
    artifacts.application.digest = trust.expected_application ∧
    ∃ (clock now : U64) (captured_machine : Option machine.MachineFile)
      (app_bytes : alloc.vec.Vec U8)
      (opened : Option (core.result.Result (launch.effects.BaseFile × alloc.vec.Vec U8)
        launch.error.Refusal))
      (head_bytes : alloc.vec.Vec U8) (base_file : launch.effects.BaseFile)
      (app_snapshot boot_snapshot : tm_package.trust.TrustEvidence)
      (head : boot.VerifiedBootHead) (after : launch.effects.BaseFile)
      (event : tm_audit.event.Event)
      (app_verified app_pinned boot_verified : Observer),
      launch.accepted.latest_time root clock = ok (.Ok now) ∧
      launch.effects.application_bytes request ahead
        = ok (.Ok (captured_machine, app_bytes, opened)) ∧
      launch.load_trust trust.application launch.error.Refusal.ApplicationTrustUnavailable
        root log (clock, now) = ok (.Ok app_snapshot) ∧
      tm_package.archive.verify (alloc.vec.Vec.deref app_bytes) app_snapshot
        trust.application.publisher target now trust.application.minimum_generation
        = ok (.Ok artifacts.application) ∧
      launch.load_trust trust.boot_bundle launch.error.Refusal.BootTrustUnavailable
        root log (clock, now) = ok (.Ok boot_snapshot) ∧
      launch.effects.base_head opened request = ok (.Ok (base_file, head_bytes)) ∧
      boot.verify_head head_bytes boot_snapshot trust.boot_bundle.publisher target now
        trust.boot_bundle.minimum_generation = ok (.Ok head) ∧
      launch.choose_base head base_file lender_state
        = ok (.Ok (artifacts.base, event), after, final_lender) ∧
      final_scope = { initial_scope with
          application := some artifacts.application.digest,
          expected_boot_bundle := some artifacts.application.manifest.base_digest,
          boot_bundle := some head.digest } ∧
      observeFn.observe observer_state
        tm_audit.event.Event.ApplicationVerified { initial_scope with
          application := some artifacts.application.digest,
          expected_boot_bundle := some artifacts.application.manifest.base_digest }
        = ok (.Ok (), app_verified) ∧
      observeFn.observe app_verified
        tm_audit.event.Event.ApplicationPinned { initial_scope with
          application := some artifacts.application.digest,
          expected_boot_bundle := some artifacts.application.manifest.base_digest }
        = ok (.Ok (), app_pinned) ∧
      observeFn.observe app_pinned event final_scope = ok (.Ok (), boot_verified) ∧
      launch.pins.check artifacts.application head
        trust.expected_boot_bundle evidence_signer = ok (.Ok ()) ∧
      observeFn.observe boot_verified tm_audit.event.Event.BootBundlePinned final_scope
        = ok (.Ok (), final_observer) := by
  unfold launch.verify_inputs at h
  caller_bind at h
  repeat' first
    | caller_bind at h
    | unfold Aeneas.Std.uncurry at h
    | caller_split_if at h
    | split at h
  all_goals simp only [ok.injEq, Prod.mk.injEq, core.result.Result.Ok.injEq,
    reduceCtorEq, false_and] at h
  all_goals rcases h with ⟨rfl, rfl, rfl, rfl⟩
  all_goals first
    | exact (residual_not_ok (by assumption)).elim
    | skip
  all_goals repeat' caller_normalize_success
  all_goals
    have same := chosen_head (by assumption) (by assumption)
    subst same
    caller_normalize_facts
    subst_vars
    constructor
    · exact ne_false_inv (i := tm_package.PackageDigest.Insts.CoreCmpPartialEqPackageDigest)
        (fun e => (digest_eq e).mp rfl) (by assumption)
    · caller_witnesses
      refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
        first
        | with_reducible rfl
        | with_reducible assumption

/-- The actual caller enforces the application and base pins and separates signer roles,
    using the evidence-signer argument supplied by its caller. This holds for a lent VM too. -/
theorem verify_inputs_pins
    {target request ahead trust root log evidence_signer initial_scope lender_state observer_state
      artifacts final_scope final_lender final_observer}
    (h : launch.verify_inputs observeFn target request ahead trust root log evidence_signer
      initial_scope lender_state observer_state
      = ok (.Ok artifacts, final_scope, final_lender, final_observer)) :
    ∃ head, launch.Base.head artifacts.base = ok head ∧
      artifacts.application.digest = trust.expected_application ∧
      head.digest = artifacts.application.manifest.base_digest ∧
      (∀ pin, trust.expected_boot_bundle = some pin → pin = head.digest) ∧
      artifacts.application.manifest.publisher.key_id ≠ head.manifest.publisher.key_id ∧
      artifacts.application.manifest.publisher.key_id ≠ evidence_signer ∧
      head.manifest.publisher.key_id ≠ evidence_signer := by
  obtain ⟨happ, _, _, _, _, _, _, _, _, _, head, _, _, _, _, _,
    _, _, _, _, _, _, _, hchosen, _, _, _, _, hpins, _⟩ := verify_inputs_checks h
  obtain ⟨_, _, hbase⟩ := choose_base_checks hchosen
  exact ⟨head, base_from_head hbase, happ, pins_identity hpins⟩

/-- `images` is opaque because a launch may read and hash them on another thread. Only
    `boot.boot_image` makes what it returns. Given that, any image that caller success hands out
    has the digest that the verified head's manifest names. -/
theorem verify_inputs_images
    {target request ahead trust root log evidence_signer initial_scope lender_state observer_state
      artifacts final_scope final_lender final_observer bundle}
    (only_hashed : ∀ file head kernel initramfs after,
      launch.effects.images file head = ok (.Ok (kernel, initramfs), after) →
      (∃ bytes digest, boot.boot_image bytes digest = ok (.Ok kernel)) ∧
      ∃ bytes digest, boot.boot_image bytes digest = ok (.Ok initramfs))
    (h : launch.verify_inputs observeFn target request ahead trust root log evidence_signer
      initial_scope lender_state observer_state
      = ok (.Ok artifacts, final_scope, final_lender, final_observer))
    (hb : artifacts.base = .Boot bundle) :
    tm_package.PackageDigest.of (alloc.vec.Vec.deref bundle.kernel.bytes)
      = ok bundle.head.manifest.kernel.digest ∧
    tm_package.PackageDigest.of (alloc.vec.Vec.deref bundle.initramfs.bytes)
      = ok bundle.head.manifest.initramfs.digest := by
  obtain ⟨_, _, _, _, _, _, _, file, _, _, head, _, _, _, _, _,
    _, _, _, _, _, _, _, hchosen, _⟩ := verify_inputs_checks h
  obtain ⟨lent, _, hbase⟩ := choose_base_checks hchosen
  cases lent with
  | true => rw [hb] at hbase; exact absurd hbase.1 (by simp)
  | false =>
    obtain ⟨_, _, _, made, himages, hw, hmade, _⟩ := hbase
    rw [hb] at hmade
    cases hmade
    obtain ⟨⟨_, _, hk⟩, _, _, hi⟩ := only_hashed _ _ _ _ _ himages
    obtain ⟨_, hkd, hk⟩ := boot_image_inv hk
    obtain ⟨_, hid, hi⟩ := boot_image_inv hi
    obtain ⟨hh, hbk, hbi, hkm, him⟩ := with_images_identity hw
    subst hh hbk hbi
    exact ⟨hkm ▸ hkd ▸ hk, him ▸ hid ▸ hi⟩

/-- A return value with a different application digest cannot be a successful verification. -/
theorem verify_inputs_app_mismatch
    {target request ahead trust root log evidence_signer initial_scope lender_state observer_state
      artifacts final_scope final_lender final_observer}
    (mismatch : artifacts.application.digest ≠ trust.expected_application) :
    launch.verify_inputs observeFn target request ahead trust root log evidence_signer
      initial_scope lender_state observer_state
      ≠ ok (.Ok artifacts, final_scope, final_lender, final_observer) := by
  intro h
  exact mismatch (verify_inputs_checks h).1

#print axioms verify_inputs_checks
#print axioms verify_inputs_pins
#print axioms verify_inputs_app_mismatch
#print axioms verify_inputs_images
