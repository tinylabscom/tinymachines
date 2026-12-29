import LaunchWrapper

open Aeneas Aeneas.Std Result
open tm_runtime
set_option maxHeartbeats 1000000
set_option linter.unusedTactic false

open Lean Elab Tactic Meta
elab "journal_signer_witness" : tactic => withMainContext do
  let (_, result) ← find_call ``tm_audit.wire.Signer.load
  let signer ← Lean.PrettyPrinter.delab result.appArg!
  evalTactic (← `(tactic| refine ⟨$signer, ?_, ?_⟩))

elab "journal_frame_witness" : tactic => withMainContext do
  let (write, pair) ← find_call ``core.io.write.Write.write_all.default
  let (sync, synced) ← find_call ``std.fs.File.sync_data
  let opened ← Lean.PrettyPrinter.delab write.getAppArgs[2]!
  let written ← Lean.PrettyPrinter.delab sync.appArg!
  let writeUnit ← Lean.PrettyPrinter.delab pair.appFn!.appArg!.appArg!
  let syncUnit ← Lean.PrettyPrinter.delab synced.appArg!
  evalTactic (← `(tactic| have hw : $writeUnit = () := Subsingleton.elim _ _))
  evalTactic (← `(tactic| have hs : $syncUnit = () := Subsingleton.elim _ _))
  evalTactic (← `(tactic| refine ⟨$opened, $written, ?_, ?_⟩))
  evalTactic (← `(tactic| rw [←hw]; assumption))
  evalTactic (← `(tactic| rw [←hs]; assumption))

/-- The real audit signer loader forwards the supplied key to the opaque key loader. -/
theorem wire_signer_loads_key {key scope signer}
    (h : tm_audit.wire.Signer.load key scope = ok (.Ok signer)) :
    ∃ raw label, tm_keys.Signer.load key = ok (.Ok raw) ∧
      signer = (raw, label) := by
  unfold tm_audit.wire.Signer.load at h
  obtain ⟨r, hload, h⟩ := bind_inv h
  obtain ⟨mapped, hmap, h⟩ := bind_inv h
  have hmapped := map_err_inv h
  cases r with
  | Ok raw =>
    dsimp [core.result.Result.map,
      tm_audit.wire.Signer.load.closure.Insts.CoreOpsFunctionFnOnceTupleSignerSigner.call_once]
      at hmap
    obtain ⟨loaded, hpair, hmap⟩ := bind_inv hmap
    rw [hmapped] at hmap
    simp only [ok.injEq, core.result.Result.Ok.injEq] at hmap
    obtain ⟨label, _, hpair⟩ := bind_inv hpair
    change ok (raw, label) = ok loaded at hpair
    have heq : (raw, label) = loaded := Result.ok_injective hpair
    exact ⟨raw, label, hload, hmap.symm.trans heq.symm⟩
  | Err err =>
    unfold core.result.Result.map at hmap
    simp_all

/-- Journal creation stores the signer loaded with its supplied evidence key. -/
theorem certified_journal_key {dir attempt key certified reserved journal}
    (h : tm_audit.journal.AuditJournal.create_certified dir attempt key certified reserved
      = ok (.Ok journal)) :
    ∃ signer, tm_audit.wire.Signer.load key attempt = ok (.Ok signer) ∧
      journal.signer = signer := by
  unfold tm_audit.journal.AuditJournal.create_certified at h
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
  all_goals journal_signer_witness
  all_goals first | assumption | rfl

theorem certified_journal_uses_key {dir attempt key certified reserved journal}
    (h : tm_audit.journal.AuditJournal.create_certified dir attempt key certified reserved
      = ok (.Ok journal)) :
    ∃ raw label, tm_keys.Signer.load key = ok (.Ok raw) ∧
      journal.signer = (raw, label) := by
  obtain ⟨signer, hload, hjournal⟩ := certified_journal_key h
  obtain ⟨raw, label, hraw, hsigner⟩ := wire_signer_loads_key hload
  exact ⟨raw, label, hraw, by rw [hjournal, hsigner]⟩

/-- Both certified and fresh-id paths retain exactly the scope supplied at entry. -/
theorem open_retains_scope {T : Type _}
    {stage_fn : core.ops.function.FnOnce T (std.path.Path × Str)
      (core.result.Result Unit tm_audit.error.Error)}
    {root key scope certified stage created}
    (h : launch.evidence.Attempt.open stage_fn root key scope certified stage
      = ok (.Ok created)) :
    created.scope = scope := by
  unfold launch.evidence.Attempt.open at h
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
  all_goals first | assumption | rfl

/-- Both opener paths create the attempt journal with the supplied key. -/
theorem open_uses_key {T : Type _}
    {stage_fn : core.ops.function.FnOnce T (std.path.Path × Str)
      (core.result.Result Unit tm_audit.error.Error)}
    {root key scope certified stage created}
    (h : launch.evidence.Attempt.open stage_fn root key scope certified stage
      = ok (.Ok created)) :
    ∃ raw label, tm_keys.Signer.load key = ok (.Ok raw) ∧
      created.journal.signer = (raw, label) := by
  unfold launch.evidence.Attempt.open at h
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
  all_goals first | exact certified_journal_uses_key (by assumption)

/-- The creation entry point returns exactly what the real opener returned. -/
theorem create_retains_scope {root key scope certified created}
    (h : launch.evidence.Attempt.create root key scope certified = ok (.Ok created)) :
    created.scope = scope := by
  unfold launch.evidence.Attempt.create at h
  exact open_retains_scope h

theorem attempt_create_uses_key {root key scope certified created}
    (h : launch.evidence.Attempt.create root key scope certified = ok (.Ok created)) :
    ∃ raw label, tm_keys.Signer.load key = ok (.Ok raw) ∧
      created.journal.signer = (raw, label) := by
  unfold launch.evidence.Attempt.create at h
  exact open_uses_key h

/-- A staged observation updates records, not the journal's signing identity. -/
theorem observe_preserves_signer {journal event scope result after}
    (h : tm_audit.journal.AuditJournal.observe journal event scope
      = ok (result, after)) :
    after.signer = journal.signer := by
  unfold tm_audit.journal.AuditJournal.observe
    tm_audit.journal.AuditJournal.stage at h
  repeat' first
    | caller_bind at h
    | simp only [Aeneas.Std.uncurry] at h
    | split at h
  all_goals simp only [ok.injEq, Prod.mk.injEq] at h
  all_goals rcases h with ⟨_, rfl⟩
  all_goals rfl

/-- Fingerprinting remains opaque, but receives the same signer after staging. -/
theorem observe_preserves_fingerprint {journal event scope result after}
    (h : tm_audit.journal.AuditJournal.observe journal event scope
      = ok (result, after)) :
    tm_audit.journal.AuditJournal.signer_fingerprint after
      = tm_audit.journal.AuditJournal.signer_fingerprint journal := by
  unfold tm_audit.journal.AuditJournal.signer_fingerprint
  rw [observe_preserves_signer h]

/-- The exact frame is written and data-synced before staged state clears. -/
theorem write_frame_syncs_before_clearing {journal frame after}
    (h : tm_audit.journal.AuditJournal.write_frame journal frame = ok (.Ok (), after)) :
    after.staged = 0#usize ∧
      ∃ opened written : std.fs.File,
        core.io.write.Write.write_all.default
          std.fs.File.Insts.CoreIoWriteWrite opened frame = ok (.Ok (), written) ∧
        std.fs.File.sync_data written = ok (.Ok ()) := by
  unfold tm_audit.journal.AuditJournal.write_frame at h
  cases ht : core.option.Option.take journal.links with
  | mk links rest =>
    rw [ht] at h
    cases links <;> simp at h
    all_goals repeat' first
      | caller_bind at h
      | split at h
      | simp at h
    all_goals try simp only [ok.injEq, Prod.mk.injEq, reduceCtorEq] at h
    all_goals first
      | exact (residual_not_ok (by assumption)).elim
      | skip
    all_goals first
      | (rcases h with ⟨heq, _⟩
         subst_vars
         exact (residual_not_ok (by assumption)).elim)
      | skip
    all_goals repeat' caller_normalize_success
    all_goals try simp_all only [ok.injEq, Prod.mk.injEq, reduceCtorEq,
      true_and, false_and]
    all_goals subst_vars
    all_goals first
      | journal_frame_witness

/-- A pending directory-link thread must return success on the committing path. -/
theorem write_frame_waits_for_links {journal frame after links rest}
    (ht : core.option.Option.take journal.links = (some links, rest))
    (h : tm_audit.journal.AuditJournal.write_frame journal frame = ok (.Ok (), after)) :
    ∃ unit : Unit, tm_audit.journal.join_links links = ok (.Ok unit) := by
  unfold tm_audit.journal.AuditJournal.write_frame at h
  rw [ht] at h
  simp at h
  repeat' first
    | caller_bind at h
    | split at h
    | simp at h
  all_goals try simp only [ok.injEq, Prod.mk.injEq, reduceCtorEq] at h
  all_goals first
    | exact (residual_not_ok (by assumption)).elim
    | skip
  all_goals first
    | (rcases h with ⟨heq, _⟩
       subst_vars
       exact (residual_not_ok (by assumption)).elim)
    | skip
  all_goals repeat' caller_normalize_success
  all_goals try simp_all only [ok.injEq, Prod.mk.injEq, reduceCtorEq,
    true_and, false_and]
  all_goals subst_vars
  all_goals trivial

/-- The pin passed by the operator survives attempt creation, Requested and verification. -/
theorem verify_for_fixture_expected_application {arch request trust root key warm ahead verified}
    (h : launch.verify_for_fixture arch request trust root key warm ahead
      = ok (.Ok verified)) :
    ∃ certified base_scope created initial,
      tm_audit.event.Scope.Insts.CoreDefaultDefault.default = ok base_scope ∧
      core.option.Option.and_then
        launch.verify_for_fixture.closure.Insts.CoreOpsFunctionFnOnceTuplePairShared8WarmStartPackageDigestOptionPairStringVecU8
        warm () = ok certified ∧
      launch.evidence.Attempt.create root key
        { base_scope with expected_application := trust.expected_application } certified
        = ok (.Ok created) ∧
      launch.evidence.Attempt.observe created tm_audit.event.Event.Requested
        = ok (.Ok (), initial) ∧
      created.scope.expected_application = trust.expected_application ∧
      initial.scope.expected_application = trust.expected_application ∧
      verified.attempt.scope.expected_application = trust.expected_application := by
  obtain ⟨_, _, _, certified, base_scope, created, initial, final_scope, _, _,
    hscope, hselection, hcreate, hrequested, _, _, hcore, _, hfinal⟩ :=
    verify_for_fixture_core h
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _,
    _, _, _, _, _, _, _, _, hfinalscope, _, _, _, _, _⟩ := verify_inputs_checks hcore
  have hcreated : created.scope.expected_application = trust.expected_application := by
    rw [create_retains_scope hcreate]
  have hin : initial.scope.expected_application = trust.expected_application := by
    rw [(requested_observer hrequested).2]
    exact hcreated
  refine ⟨certified, base_scope, created, initial, hscope, hselection, hcreate, hrequested,
    hcreated, hin, ?_⟩
  rw [hfinal]
  change final_scope.expected_application = trust.expected_application
  rw [hfinalscope]
  exact hin

/- The key loader and fingerprint remain opaque. The verified object nevertheless
   retains the signer from the key supplied at this wrapper entry, through Requested
   and each of the four staged verification observations. -/
theorem verify_for_fixture_key_custody {arch request trust root key warm ahead verified}
    (h : launch.verify_for_fixture arch request trust root key warm ahead
      = ok (.Ok verified)) :
    ∃ certified base_scope created initial raw label signer,
      tm_audit.event.Scope.Insts.CoreDefaultDefault.default = ok base_scope ∧
      core.option.Option.and_then
        launch.verify_for_fixture.closure.Insts.CoreOpsFunctionFnOnceTuplePairShared8WarmStartPackageDigestOptionPairStringVecU8
        warm () = ok certified ∧
      launch.evidence.Attempt.create root key
        { base_scope with expected_application := trust.expected_application } certified
        = ok (.Ok created) ∧
      launch.evidence.Attempt.observe created tm_audit.event.Event.Requested
        = ok (.Ok (), initial) ∧
      tm_keys.Signer.load key = ok (.Ok raw) ∧
      created.journal.signer = (raw, label) ∧
      initial.journal.signer = (raw, label) ∧
      verified.attempt.journal.signer = (raw, label) ∧
      tm_audit.journal.AuditJournal.signer_fingerprint verified.attempt.journal
        = ok signer ∧
      verified.attempt.scope.expected_application = trust.expected_application ∧
      ∃ head, launch.Base.head verified.artifacts.base = ok head ∧
        verified.artifacts.application.manifest.publisher.key_id ≠ head.manifest.publisher.key_id ∧
        verified.artifacts.application.manifest.publisher.key_id ≠ signer ∧
        head.manifest.publisher.key_id ≠ signer := by
  obtain ⟨_, _, signer, certified, base_scope, created, initial, _, _, final_attempt,
    hscope, hselection, hcreate, hrequested, _, hsigner, hcore, _, hfinal⟩ :=
    verify_for_fixture_core h
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _,
    _, _, _, _, _, _, _, _, _, hav, hap, hbv, _, hbp⟩ := verify_inputs_checks hcore
  obtain ⟨raw, label, hraw, hcreated⟩ := attempt_create_uses_key hcreate
  have hrequested_signer := observe_preserves_signer (requested_observer hrequested).1
  have hfinalsigner : verified.attempt.journal.signer = created.journal.signer := by
    rw [hfinal]
    change final_attempt.journal.signer = created.journal.signer
    rw [observe_preserves_signer (journal_observer hbp).1]
    rw [observe_preserves_signer (journal_observer hbv).1]
    rw [observe_preserves_signer (journal_observer hap).1]
    rw [observe_preserves_signer (journal_observer hav).1]
    exact hrequested_signer
  have hfinalfingerprint :
      tm_audit.journal.AuditJournal.signer_fingerprint verified.attempt.journal
        = ok signer := by
    rw [hfinal]
    change tm_audit.journal.AuditJournal.signer_fingerprint final_attempt.journal
      = ok signer
    rw [observe_preserves_fingerprint (journal_observer hbp).1]
    rw [observe_preserves_fingerprint (journal_observer hbv).1]
    rw [observe_preserves_fingerprint (journal_observer hap).1]
    rw [observe_preserves_fingerprint (journal_observer hav).1]
    exact hsigner
  obtain ⟨_, _, _, _, _, _, _, _, _, _, hpin⟩ :=
    verify_for_fixture_expected_application h
  obtain ⟨head, hhead, _, _, _, hab, hae, hbe⟩ := verify_inputs_pins hcore
  exact ⟨certified, base_scope, created, initial, raw, label, signer,
    hscope, hselection, hcreate, hrequested, hraw, hcreated,
    hrequested_signer.trans hcreated,
    hfinalsigner.trans hcreated, hfinalfingerprint, hpin, head, hhead, hab, hae, hbe⟩

#print axioms wire_signer_loads_key
#print axioms certified_journal_uses_key
#print axioms open_retains_scope
#print axioms open_uses_key
#print axioms create_retains_scope
#print axioms attempt_create_uses_key
#print axioms observe_preserves_signer
#print axioms observe_preserves_fingerprint
#print axioms write_frame_syncs_before_clearing
#print axioms write_frame_waits_for_links
#print axioms verify_for_fixture_expected_application
#print axioms verify_for_fixture_key_custody
