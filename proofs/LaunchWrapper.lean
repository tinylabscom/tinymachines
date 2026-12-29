import LaunchInputs

open Aeneas Aeneas.Std Result
open tm_runtime
set_option maxHeartbeats 1000000
set_option linter.unusedTactic false

/-- The production observer stamps the supplied scope and calls the same attempt's journal.
    Journal storage is opaque; neither success nor durability is assumed. -/
theorem journal_observer {attempt event scope after}
    (h : launch.evidence.Attempt.Insts.Tm_runtimeLaunchInputObserver.observe
      attempt event scope = ok (.Ok (), after)) :
    tm_audit.journal.AuditJournal.observe attempt.journal event scope
      = ok (.Ok (), after.journal) ∧
    after = { attempt with journal := after.journal, scope } := by
  unfold launch.evidence.Attempt.Insts.Tm_runtimeLaunchInputObserver.observe
    launch.evidence.Attempt.observe at h
  obtain ⟨⟨r, journal⟩, hj, h⟩ := bind_inv h
  simp only [Aeneas.Std.uncurry, ok.injEq, Prod.mk.injEq] at h
  rcases h with ⟨rfl, rfl⟩
  exact ⟨hj, rfl⟩

/-- Requested is staged on the just-created attempt, without changing its scope. -/
theorem requested_observer {created initial}
    (h : launch.evidence.Attempt.observe created tm_audit.event.Event.Requested
      = ok (.Ok (), initial)) :
    tm_audit.journal.AuditJournal.observe created.journal
      tm_audit.event.Event.Requested created.scope = ok (.Ok (), initial.journal) ∧
    initial = { created with journal := initial.journal } := by
  unfold launch.evidence.Attempt.observe at h
  obtain ⟨⟨r, journal⟩, hj, h⟩ := bind_inv h
  simp only [Aeneas.Std.uncurry, ok.injEq, Prod.mk.injEq] at h
  rcases h with ⟨rfl, rfl⟩
  exact ⟨hj, rfl⟩

open Lean Elab Tactic Meta
elab "wrapper_witnesses" : tactic => withMainContext do
  let (call, result) ← find_call ``launch.verify_inputs
  let (_, signer) ← find_call ``launch.evidence.Attempt.signer
  let (_, baseScope) ← find_call ``tm_audit.event.Scope.Insts.CoreDefaultDefault.default
  let (create, created) ← find_call ``launch.evidence.Attempt.create
  let (_, requested) ← find_call ``launch.evidence.Attempt.observe
  let args := call.getAppArgs
  let rest ← mkAppM ``Prod.snd #[result]
  let scope ← mkAppM ``Prod.fst #[rest]
  let states ← mkAppM ``Prod.snd #[rest]
  let lender ← mkAppM ``Prod.fst #[states]
  let attempt ← mkAppM ``Prod.snd #[states]
  let requestedAttempt ← mkAppM ``Prod.snd #[requested]
  let values := #[args[2]!, args[7]!, signer, create.getAppArgs[3]!, baseScope,
    created.appArg!, requestedAttempt, scope, lender, attempt]
  for value in values do
    let value ← withTransparency .reducible (whnf value)
    liftMetaTactic1 (some <$> ·.existsIntro value)

/-- Wrapper success comes from the proven core with the attempt's actual signer and observer.
    The final scope is copied back onto the attempt returned by that core, and the VM handed on
    is the one its lender took. -/
theorem verify_for_fixture_core
    {arch request trust root key warm ahead verified}
    (h : launch.verify_for_fixture arch request trust root key warm ahead
      = ok (.Ok verified)) :
    ∃ target log signer certified base_scope created initial final_scope final_lender final_attempt,
      tm_audit.event.Scope.Insts.CoreDefaultDefault.default = ok base_scope ∧
      core.option.Option.and_then
        launch.verify_for_fixture.closure.Insts.CoreOpsFunctionFnOnceTuplePairShared8WarmStartPackageDigestOptionPairStringVecU8
        warm () = ok certified ∧
      launch.evidence.Attempt.create root key
        { base_scope with expected_application := trust.expected_application } certified
        = ok (.Ok created) ∧
      launch.evidence.Attempt.observe created tm_audit.event.Event.Requested
        = ok (.Ok (), initial) ∧
      tm_package.GuestTarget.fixture arch = ok target ∧
      tm_audit.journal.AuditJournal.signer_fingerprint initial.journal = ok signer ∧
      launch.verify_inputs launch.evidence.Attempt.Insts.Tm_runtimeLaunchInputObserver
        target request ahead trust root log signer initial.scope
        { «from» := warm, application := trust.expected_application, vm := none } initial
        = ok (.Ok verified.artifacts, final_scope, final_lender, final_attempt) ∧
      verified.lent = final_lender.vm ∧
      verified.attempt = { final_attempt with scope := final_scope } := by
  unfold launch.verify_for_fixture at h
  repeat' first
    | caller_bind at h
    | simp only [Aeneas.Std.uncurry] at h
    | split at h
  all_goals try simp only [ok.injEq, core.result.Result.Ok.injEq, reduceCtorEq] at h
  all_goals first
    | exact (residual_not_ok (by assumption)).elim
    | skip
  all_goals repeat' caller_normalize_success
  all_goals subst_vars
  all_goals wrapper_witnesses
  all_goals refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  all_goals first
    | assumption
    | rfl

/-- Successful artifacts, signer separation and the actual journal-state chain. The base is the
    verified head, and lacks images only if the warm host lent a VM for that head's digest.
    These observations are staged, not assertions of durable admission. -/
def LaunchJournalChecks (warm : Option (launch.warm.WarmStart × tm_package.PackageDigest))
    (trust : launch.LaunchTrust)
    (verified : launch.VerifiedLaunchInputs) : Prop :=
  ∃ (initial : launch.evidence.Attempt) (signer : tm_package.PackageDigest)
    (head : boot.VerifiedBootHead) (file : launch.effects.BaseFile) (lent : Bool)
    (final_lender : launch.Lender) (event : tm_audit.event.Event)
    (app_verified app_pinned boot_verified boot_pinned : launch.evidence.Attempt),
    tm_audit.journal.AuditJournal.signer_fingerprint initial.journal = ok signer ∧
    launch.Lender.lend
      { «from» := warm, application := trust.expected_application, vm := none } head.digest
      = ok (lent, final_lender) ∧
    verified.lent = final_lender.vm ∧
    BaseFrom file head lent verified.artifacts.base event ∧
    verified.artifacts.application.digest = trust.expected_application ∧
    head.digest = verified.artifacts.application.manifest.base_digest ∧
    (∀ pin, trust.expected_boot_bundle = some pin →
      pin = head.digest) ∧
    verified.artifacts.application.manifest.publisher.key_id ≠ head.manifest.publisher.key_id ∧
    verified.artifacts.application.manifest.publisher.key_id ≠ signer ∧
    head.manifest.publisher.key_id ≠ signer ∧
    verified.attempt.scope = { initial.scope with
      application := some verified.artifacts.application.digest,
      expected_boot_bundle := some verified.artifacts.application.manifest.base_digest,
      boot_bundle := some head.digest } ∧
    tm_audit.journal.AuditJournal.observe initial.journal
      tm_audit.event.Event.ApplicationVerified { initial.scope with
        application := some verified.artifacts.application.digest,
        expected_boot_bundle := some verified.artifacts.application.manifest.base_digest }
      = ok (.Ok (), app_verified.journal) ∧
    tm_audit.journal.AuditJournal.observe app_verified.journal
      tm_audit.event.Event.ApplicationPinned { initial.scope with
        application := some verified.artifacts.application.digest,
        expected_boot_bundle := some verified.artifacts.application.manifest.base_digest }
      = ok (.Ok (), app_pinned.journal) ∧
    tm_audit.journal.AuditJournal.observe app_pinned.journal
      event verified.attempt.scope
      = ok (.Ok (), boot_verified.journal) ∧
    tm_audit.journal.AuditJournal.observe boot_verified.journal
      tm_audit.event.Event.BootBundlePinned verified.attempt.scope
      = ok (.Ok (), boot_pinned.journal) ∧
    verified.attempt.journal = boot_pinned.journal

theorem verify_for_fixture_checks
    {arch request trust root key warm ahead verified}
    (h : launch.verify_for_fixture arch request trust root key warm ahead
      = ok (.Ok verified))
    : LaunchJournalChecks warm trust verified := by
  obtain ⟨target, log, signer, _, _, _, initial, scope, final_lender, final_attempt,
    _, _, _, _, _, hsigner, hcore,
    hlent, hattempt⟩ :=
    verify_for_fixture_core h
  obtain ⟨happ, _, _, _, _, _, _, file, _, _, head, _, event, appv, appp, bootv,
    _, _, _, _, _, _, _, hchosen, hscope, hav, hap, hbv, hpins, hbp⟩ := verify_inputs_checks hcore
  obtain ⟨lent, hlend, hfrom⟩ := choose_base_checks hchosen
  obtain ⟨hbase, howner, hab, hae, hbe⟩ := pins_identity hpins
  have hfinalscope : verified.attempt.scope = scope := by rw [hattempt]
  refine ⟨initial, signer, head, file, lent, final_lender, event, appv, appp, bootv,
    final_attempt, hsigner, hlend, hlent, hfrom, happ, hbase, howner, hab, hae, hbe, ?_, (journal_observer hav).1,
    (journal_observer hap).1, ?_, ?_, ?_⟩
  · exact hfinalscope.trans hscope
  · simpa only [hfinalscope] using (journal_observer hbv).1
  · simpa only [hfinalscope] using (journal_observer hbp).1
  · rw [hattempt]

/-- The public cold-launch entry point inherits the proven core and concrete journal adapter.
    It asks no warm host, so it hands on no VM and always the images to boot. -/
theorem verify_for_launch_checks {request trust root key verified}
    (h : launch.verify_for_launch request trust root key = ok (.Ok verified)) :
    LaunchJournalChecks none trust verified ∧
      verified.lent = none ∧ ∃ bundle, verified.artifacts.base = .Boot bundle := by
  unfold launch.verify_for_launch at h
  obtain ⟨ahead, _, h⟩ := bind_inv h
  have checks := verify_for_fixture_checks h
  refine ⟨checks, ?_⟩
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, hlend, hlent, hfrom, _⟩ := checks
  simp only [launch.Lender.lend, ok.injEq, Prod.mk.injEq] at hlend
  obtain ⟨rfl, rfl⟩ := hlend
  obtain ⟨_, _, _, bundle, _, _, hboot, _⟩ := hfrom
  exact ⟨hlent, bundle, hboot⟩

#print axioms journal_observer
#print axioms requested_observer
#print axioms verify_for_launch_checks
