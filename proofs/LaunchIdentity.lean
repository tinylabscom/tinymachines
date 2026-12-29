import BootProof.Funs
open Aeneas Aeneas.Std Result
open tm_runtime
set_option maxHeartbeats 1000000
set_option linter.unusedTactic false

theorem bind_inv {α β} {x : Result α} {f : α → Result β} {y : β}
    (h : (do let a ← x; f a) = ok y) : ∃ a, x = ok a ∧ f a = ok y := by
  cases x <;> simp at h
  exact ⟨_, rfl, h⟩

theorem no_break {T E} {r : core.result.Result Never E} {b : T}
    (h : core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
      T (core.convert.FromSame E) r = ok (.Ok b)) : False := by
  rcases r with v | e
  · cases v
  · simp [core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual] at h

theorem branch_inv {T E} {r : core.result.Result T E} {v : T}
    (h : core.result.Result.Insts.CoreOpsTry.branch r = ok (.Continue v)) : r = .Ok v := by
  cases r <;> simp_all [core.result.Result.Insts.CoreOpsTry.branch]

theorem ok_or_inv {T E} {o : Option T} {e : E} {v : T}
    (h : core.option.Option.ok_or o e = ok (.Ok v)) : o = some v := by
  cases o <;> simp_all [core.option.Option.ok_or]

theorem map_err_inv {T E F O} {i : core.ops.function.FnOnce O E F} {r : core.result.Result T E} {o : O} {v : T}
    (h : core.result.Result.map_err i r o = ok (.Ok v)) : r = .Ok v := by
  cases r <;> simp only [core.result.Result.map_err] at h
  · simpa using h
  · obtain ⟨_, _, h⟩ := bind_inv h; simp at h

theorem add_inv {x y z : Usize} (h : x + y = ok z) : z.val = x.val + y.val := by
  have := UScalar.add_equiv x y
  rw [h] at this
  simp at this
  exact this.2.1

theorem header_val (hsz : core.mem.size_of U32 = ok 4#usize) {n}
    (h : boot.HEADER = ok n) : n.val = 12 := by
  unfold boot.HEADER at h
  simp only [lift] at h
  obtain ⟨s, hs, h⟩ := bind_inv h
  obtain ⟨k, hk, h⟩ := bind_inv h
  rw [hsz] at hk
  simp only [ok.injEq] at hs hk
  subst hs hk
  have := add_inv h
  simpa using this

theorem bytes_eq (l r : List U8) (h : l.length = r.length) :
    List.allM (fun (p : U8 × U8) => do
      let b ← core.cmp.PartialEqU8.ne p.1 p.2; ok (decide ¬ (b = true))) (List.zip l r)
      = ok (decide (l = r)) := by
  induction l generalizing r with
  | nil => cases r <;> simp_all [List.allM] <;> rfl
  | cons x xs ih =>
    cases r with
    | nil => simp at h
    | cons y ys =>
      have := ih ys (by simpa using h)
      by_cases hxy : x = y <;> simp_all [List.allM, core.cmp.PartialEqU8] <;> rfl

theorem digest_eq {a b : Std.Array U8 48#usize} {r : Bool}
    (h : core.array.equality.PartialEqArray.eq core.cmp.PartialEqU8 a b = ok r) :
    r = true ↔ a = b := by
  have hl : a.val.length = b.val.length := by simp
  unfold core.array.equality.PartialEqArray.eq at h
  split at h
  · have := (bytes_eq a.val b.val hl).symm.trans h
    simp only [ok.injEq] at this
    rw [← this, decide_eq_true_iff]
    exact (Std.Array.eq_iff a b).symm
  · rename_i hn; exact (hn (by simp)).elim

theorem ne_false_inv {A} {i : core.cmp.PartialEq A A} {a b : A}
    (heq : i.eq a b = ok true → a = b)
    (h : core.cmp.PartialEq.ne.trait_default i a b = ok false) : a = b := by
  unfold core.cmp.PartialEq.ne.trait_default core.cmp.PartialEq.ne.default at h
  obtain ⟨r, hr, h⟩ := bind_inv h
  cases r <;> simp_all

theorem array_ne_false {a b : Std.Array U8 48#usize}
    (h : core.array.equality.PartialEqArray.ne core.cmp.PartialEqU8 a b = ok false) : a = b := by
  unfold core.array.equality.PartialEqArray.ne at h
  obtain ⟨r, hr, h⟩ := bind_inv h
  cases r <;> simp_all
  exact (digest_eq hr).mp rfl

theorem to_vec_inv {s : Slice U8} {v}
    (h : alloc.slice.Slice.to_vec core.clone.CloneU8 s = ok v) : v.val = s.val := by
  have := alloc.slice.Slice.to_vec_spec core.clone.CloneU8 s (by intro x _; rfl)
  rw [h] at this
  simp at this
  rw [this]; rfl

theorem split_at_inv {s l r : Slice U8} {n}
    (h : core.slice.Slice.split_at s n = ok (l, r)) : s.val = l.val ++ r.val := by
  simp only [core.slice.Slice.split_at] at h
  split at h
  case isFalse => simp at h
  simp only [ok.injEq, Prod.mk.injEq] at h
  rw [← h.1, ← h.2]; simp

/-- `boot_image` hands out its input, and only if the SHA-384 of it is the expected digest. -/
theorem boot_image_inv {v : alloc.vec.Vec U8} {d : tm_package.PackageDigest} {img}
    (h : boot.boot_image v d = ok (.Ok img)) :
    img.bytes = v ∧ img.digest = d ∧
    tm_package.PackageDigest.of (alloc.vec.Vec.deref img.bytes) = ok d := by
  unfold boot.boot_image tm_package.PackageDigest.as_bytes at h
  obtain ⟨a, ha, h⟩ := bind_inv h
  obtain ⟨r, hr, h⟩ := bind_inv h
  have hr' := map_err_inv h
  subst hr'
  simp only [ok.injEq] at ha
  subst ha
  unfold tm_vmm.image.BootImage.check at hr
  dsimp only at hr
  obtain ⟨g, hg, hr⟩ := bind_inv hr
  obtain ⟨n, hn, hr⟩ := bind_inv hr
  split at hr
  · obtain ⟨_, _, hr⟩ := bind_inv hr; simp at hr
  have hn' : n = false := by simp_all
  subst hn'
  simp only [ok.injEq, core.result.Result.Ok.injEq] at hr
  subst hr
  unfold boot.Sha384.Insts.Tm_vmmImageImageHash.hash tm_package.PackageDigest.as_bytes at hg
  obtain ⟨pd, hpd, hg⟩ := bind_inv hg
  simp only [ok.injEq] at hg
  subst hg
  have := array_ne_false hn
  subst this
  exact ⟨rfl, rfl, hpd⟩

/-- `parse` reads the manifest from what follows the twelve-byte header. -/
theorem parse_inv {signed : Slice U8} {m}
    (hsz : core.mem.size_of U32 = ok 4#usize)
    (h : boot.parse signed = ok (.Ok m)) :
    ∃ (encoded : Slice U8) (text : Str) (hdr : List U8),
      hdr.length = 12 ∧ signed.val = hdr ++ encoded.val ∧
      core.str.converts.from_utf8 encoded = ok (.Ok text) ∧
      toml.de.from_str boot.Manifest.Insts.Serde_coreDeDeserialize text = ok (.Ok m) := by
  unfold boot.parse at h
  replace h := bind_inv h; obtain ⟨i, hi, h⟩ := h; try dsimp only at h
  replace h := bind_inv h; obtain ⟨o, ho, h⟩ := h; try dsimp only at h
  replace h := bind_inv h; obtain ⟨r, hr, h⟩ := h; try dsimp only at h
  replace h := bind_inv h; obtain ⟨cf, hcf, h⟩ := h; try dsimp only at h
  split at h
  case h_2 => exact (no_break h).elim
  rename_i encoded
  have e0 := ok_or_inv (branch_inv hcf ▸ hr)
  subst e0
  replace h := bind_inv h; obtain ⟨r1, hr1, h⟩ := h; try dsimp only at h
  replace h := bind_inv h; obtain ⟨r2, hr2, h⟩ := h; try dsimp only at h
  replace h := bind_inv h; obtain ⟨cf1, hcf1, h⟩ := h; try dsimp only at h
  split at h
  case h_2 => exact (no_break h).elim
  rename_i text
  have e1 := map_err_inv (branch_inv hcf1 ▸ hr2)
  subst e1
  replace h := bind_inv h; obtain ⟨r3, hr3, h⟩ := h; try dsimp only at h
  replace h := bind_inv h; obtain ⟨r4, hr4, h⟩ := h; try dsimp only at h
  replace h := bind_inv h; obtain ⟨cf2, hcf2, h⟩ := h; try dsimp only at h
  split at h
  case h_2 => exact (no_break h).elim
  have e2 := map_err_inv (branch_inv hcf2 ▸ hr4)
  subst e2
  split at h
  · simp at h
  replace h := bind_inv h; obtain ⟨_, _, h⟩ := h; try dsimp only at h
  split at h
  · simp at h
  simp only [ok.injEq, core.result.Result.Ok.injEq] at h
  subst h
  have e := header_val hsz hi
  simp only [core.slice.Slice.get, core.slice.index.SliceIndexRangeFromUsizeSlice.get] at ho
  split at ho
  case isFalse => simp at ho
  rename_i hle
  simp only [ok.injEq, Option.some.injEq] at ho
  have hv : encoded.val = signed.val.drop 12 := by
    rw [← ho]; simp [Slice.drop, e]
  refine ⟨encoded, text, signed.val.take 12, ?_, ?_, hr1, hr3⟩
  · simp only [Slice.length] at hle
    rw [List.length_take]; omega
  · rw [hv, List.take_append_drop]

/-- What `verify_head` establishes about the head it hands out: its manifest is parsed from the
    signed prefix of its bytes, that statement was authenticated, and its digest is the SHA-384 of
    all of its bytes. -/
def Authentic (b : boot.VerifiedBootHead) (evidence : tm_package.trust.TrustEvidence) (pub : Str)
    (now gen : U64) : Prop :=
  ∃ (encoded signature signed : Slice U8) (stmt : alloc.vec.Vec U8) (text : Str) (hdr : List U8),
    b.bytes.val = signed.val ++ signature.val ∧
    hdr.length = 12 ∧ signed.val = hdr ++ encoded.val ∧
    core.str.converts.from_utf8 encoded = ok (.Ok text) ∧
    toml.de.from_str boot.Manifest.Insts.Serde_coreDeDeserialize text = ok (.Ok b.manifest) ∧
    alloc.slice.Slice.concat (Slice.Insts.AllocSliceConcatTVec core.clone.CloneU8
      (Shared0T.Insts.CoreBorrowBorrow (Slice U8)))
      (Array.to_slice (Array.make 2#usize [boot.DOMAIN, signed])) = ok stmt ∧
    tm_package.trust.TrustEvidence.verify_statement evidence b.manifest.publisher pub
      (alloc.vec.Vec.deref stmt) signature now gen = ok (.Ok ()) ∧
    tm_package.PackageDigest.of (alloc.vec.Vec.deref b.bytes) = ok b.digest

/-- A warm launch has only this: `verify_head` accepts, and never sees the images. -/
theorem head_identity
    {bytes evidence pub target now gen b}
    -- std: u32 is four bytes
    (hsz : core.mem.size_of U32 = ok 4#usize)
    (h : boot.verify_head bytes evidence pub target now gen = ok (.Ok b)) :
    b.bytes = bytes ∧ Authentic b evidence pub now gen := by
  unfold boot.verify_head at h
  dsimp only at h
  replace h := bind_inv h; obtain ⟨r, _, h⟩ := h; try dsimp only at h
  replace h := bind_inv h; obtain ⟨cf, _, h⟩ := h; try dsimp only at h
  split at h
  case h_2 => exact (no_break h).elim
  split at h
  · simp at h
  replace h := bind_inv h; obtain ⟨i2, _, h⟩ := h; try dsimp only at h
  replace h := bind_inv h; obtain ⟨⟨signed, signature⟩, hsplit, h⟩ := h; try dsimp only at h
  replace h := bind_inv h; obtain ⟨r1, hr1, h⟩ := h; try dsimp only at h
  replace h := bind_inv h; obtain ⟨cf1, hcf1, h⟩ := h; try dsimp only at h
  split at h
  case h_2 => exact (no_break h).elim
  obtain ⟨encoded, text, hdr, hlen, hhdr, htext, hparse⟩ :=
    parse_inv hsz (branch_inv hcf1 ▸ hr1)
  replace h := bind_inv h; obtain ⟨s3, hs3, h⟩ := h; try dsimp only at h
  replace h := bind_inv h; obtain ⟨stmt, hstmt, h⟩ := h; try dsimp only at h
  replace h := bind_inv h; obtain ⟨r5, hr5, h⟩ := h; try dsimp only at h
  replace h := bind_inv h; obtain ⟨cf3, hcf3, h⟩ := h; try dsimp only at h
  split at h
  case h_2 => exact (no_break h).elim
  have e3 := branch_inv hcf3
  subst e3
  -- the target check, then the disk list and image length checks
  replace h := bind_inv h; obtain ⟨_, _, h⟩ := h; try dsimp only at h
  replace h := bind_inv h; obtain ⟨_, _, h⟩ := h; try dsimp only at h
  split at h
  case h_2 => exact (no_break h).elim
  -- the disk list and image length checks: verification stops unless they pass
  replace h := bind_inv h; obtain ⟨_, _, h⟩ := h; try dsimp only at h
  replace h := bind_inv h; obtain ⟨_, _, h⟩ := h; try dsimp only at h
  split at h
  case h_2 => exact (no_break h).elim
  replace h := bind_inv h; obtain ⟨_, _, h⟩ := h; try dsimp only at h
  replace h := bind_inv h; obtain ⟨_, _, h⟩ := h; try dsimp only at h
  split at h
  case h_2 => exact (no_break h).elim
  replace h := bind_inv h; obtain ⟨pd, hpd, h⟩ := h; try dsimp only at h
  simp only [ok.injEq, core.result.Result.Ok.injEq] at h
  subst h
  simp only [lift, ok.injEq] at hs3
  subst hs3
  have hbytes : bytes.val = signed.val ++ signature.val := by
    have := split_at_inv hsplit
    simpa [alloc.vec.Vec.deref] using this
  exact ⟨rfl, encoded, signature, signed, stmt, text, hdr, hbytes, hlen, hhdr, htext, hparse,
    hstmt, hr5, hpd⟩

/-- `with_images` keeps the head and takes only images hashed to the digests its manifest names. -/
theorem with_images_identity {hd kernel initramfs b}
    (h : boot.VerifiedBootHead.with_images hd kernel initramfs = ok (.Ok b)) :
    b.head = hd ∧ b.kernel = kernel ∧ b.initramfs = initramfs ∧
    kernel.digest = hd.manifest.kernel.digest ∧
    initramfs.digest = hd.manifest.initramfs.digest := by
  unfold boot.VerifiedBootHead.with_images tm_vmm.image.BootImage.impl.digest
    tm_package.PackageDigest.as_bytes at h
  replace h := bind_inv h; obtain ⟨a, ha, h⟩ := h
  replace h := bind_inv h; obtain ⟨a1, ha1, h⟩ := h
  replace h := bind_inv h; obtain ⟨n, hn, h⟩ := h
  split at h
  · simp at h
  have hn' : n = false := by simp_all
  subst hn'
  replace h := bind_inv h; obtain ⟨a2, ha2, h⟩ := h
  replace h := bind_inv h; obtain ⟨a3, ha3, h⟩ := h
  replace h := bind_inv h; obtain ⟨n, hn1, h⟩ := h
  split at h
  · simp at h
  have hn' : n = false := by simp_all
  subst hn'
  simp only [ok.injEq, core.result.Result.Ok.injEq] at h ha ha1 ha2 ha3
  subst h ha ha1 ha2 ha3
  exact ⟨rfl, rfl, rfl, array_ne_false hn, array_ne_false hn1⟩

/-- If `verify` accepts, the archive is an authentic head and then exactly the kernel and initramfs
    images it hands out, and each has the digest named by the manifest in that head. -/
theorem image_identity
    {archive evidence pub target now gen b}
    -- std: this splitting function partitions its input
    (hsac : ∀ (s : Slice U8) n l r,
      core.slice.Slice.split_at_checked s n = ok (some (l, r)) → s.val = l.val ++ r.val)
    -- std: u32 is four bytes
    (hsz : core.mem.size_of U32 = ok 4#usize)
    (h : boot.verify archive evidence pub target now gen = ok (.Ok b)) :
    Authentic b.head evidence pub now gen ∧
    archive.val = b.head.bytes.val ++ b.kernel.bytes.val ++ b.initramfs.bytes.val ∧
    tm_package.PackageDigest.of (alloc.vec.Vec.deref b.kernel.bytes)
      = ok b.head.manifest.kernel.digest ∧
    tm_package.PackageDigest.of (alloc.vec.Vec.deref b.initramfs.bytes)
      = ok b.head.manifest.initramfs.digest := by
  unfold boot.verify at h
  replace h := bind_inv h; obtain ⟨r, _, h⟩ := h; try dsimp only at h
  replace h := bind_inv h; obtain ⟨cf, _, h⟩ := h; try dsimp only at h
  split at h
  case h_2 => exact (no_break h).elim
  replace h := bind_inv h; obtain ⟨o, ho, h⟩ := h; try dsimp only at h
  replace h := bind_inv h; obtain ⟨r1, hr1, h⟩ := h; try dsimp only at h
  replace h := bind_inv h; obtain ⟨cf1, hcf1, h⟩ := h; try dsimp only at h
  split at h
  case h_2 => exact (no_break h).elim
  rename_i p
  obtain ⟨front, payload⟩ := p
  have e1 := ok_or_inv (branch_inv hcf1 ▸ hr1)
  subst e1
  replace h := bind_inv h; obtain ⟨v, hv, h⟩ := h; try dsimp only at h
  replace h := bind_inv h; obtain ⟨r2, hr2, h⟩ := h; try dsimp only at h
  replace h := bind_inv h; obtain ⟨cf2, hcf2, h⟩ := h; try dsimp only at h
  split at h
  case h_2 => exact (no_break h).elim
  obtain ⟨hb, hauth⟩ := head_identity hsz (branch_inv hcf2 ▸ hr2)
  replace h := bind_inv h; obtain ⟨_, _, h⟩ := h; try dsimp only at h
  split at h
  · simp at h
  replace h := bind_inv h; obtain ⟨⟨kernel, initramfs⟩, hsplit, h⟩ := h; try dsimp only at h
  replace h := bind_inv h; obtain ⟨v1, hv1, h⟩ := h; try dsimp only at h
  replace h := bind_inv h; obtain ⟨r3, hr3, h⟩ := h; try dsimp only at h
  replace h := bind_inv h; obtain ⟨cf3, hcf3, h⟩ := h; try dsimp only at h
  split at h
  case h_2 => exact (no_break h).elim
  obtain ⟨hk, _, hkd⟩ := boot_image_inv (branch_inv hcf3 ▸ hr3)
  replace h := bind_inv h; obtain ⟨v2, hv2, h⟩ := h; try dsimp only at h
  replace h := bind_inv h; obtain ⟨r4, hr4, h⟩ := h; try dsimp only at h
  replace h := bind_inv h; obtain ⟨cf4, hcf4, h⟩ := h; try dsimp only at h
  split at h
  case h_2 => exact (no_break h).elim
  obtain ⟨hi, _, hid⟩ := boot_image_inv (branch_inv hcf4 ▸ hr4)
  obtain ⟨hh, hbk, hbi, _, _⟩ := with_images_identity h
  subst hh hbk hbi
  refine ⟨hauth, ?_, hkd, hid⟩
  rw [hsac _ _ _ _ ho, split_at_inv hsplit, hb, hk, hi, to_vec_inv hv, to_vec_inv hv1,
    to_vec_inv hv2, List.append_assoc]

/-- `pins::check` accepts only a head with the digest the application signed and,
    if the owner pinned one, the digest the owner pinned, and three pairwise distinct signers. -/
theorem pins_identity {app b owner signer}
    (h : launch.pins.check app b owner signer = ok (.Ok ())) :
    b.digest = app.manifest.base_digest ∧
    (∀ pin, owner = some pin → pin = b.digest) ∧
    app.manifest.publisher.key_id ≠ b.manifest.publisher.key_id ∧
    app.manifest.publisher.key_id ≠ signer ∧ b.manifest.publisher.key_id ≠ signer := by
  unfold launch.pins.check boot.VerifiedBootHead.impl.digest
    tm_package.VerifiedPackage.impl.manifest boot.VerifiedBootHead.signer at h
  replace h := bind_inv h; obtain ⟨d, hd, h⟩ := h
  replace h := bind_inv h; obtain ⟨pm, hpm, h⟩ := h
  simp only [ok.injEq] at hd hpm
  subst hd hpm
  replace h := bind_inv h; obtain ⟨n, hn, h⟩ := h
  split at h
  · simp at h
  have hn' : n = false := by simp_all
  subst hn'
  have hbase := ne_false_inv (fun e => (digest_eq e).mp rfl) hn
  have howner : ∀ pin, owner = some pin → pin = b.digest := by
    intro pin hpin
    subst hpin
    dsimp only at h
    obtain ⟨n, hn, h⟩ := bind_inv h
    split at h
    · simp at h
    have hn' : n = false := by simp_all
    subst hn'
    exact ne_false_inv (fun e => (digest_eq e).mp rfl) hn
  refine ⟨hbase, howner, ?_⟩
  split at h
  on_goal 2 =>
    replace h := bind_inv h; obtain ⟨_, _, h⟩ := h
    split at h
    · simp at h
  all_goals
    replace h := bind_inv h; obtain ⟨bs, hbs, h⟩ := h
    simp only [ok.injEq] at hbs
    subst hbs
    replace h := bind_inv h; obtain ⟨b1, h1, h⟩ := h
    split at h
    · simp at h
    replace h := bind_inv h; obtain ⟨b2, h2, h⟩ := h
    split at h
    · simp at h
    replace h := bind_inv h; obtain ⟨b3, h3, h⟩ := h
    split at h
    · simp at h
    refine ⟨?_, ?_, ?_⟩
    · intro e; exact ‹¬ b1 = true› ((digest_eq h1).mpr e)
    · intro e; exact ‹¬ b2 = true› ((digest_eq h2).mpr e)
    · intro e; exact ‹¬ b3 = true› ((digest_eq h3).mpr e)

/-- A launch that boots the images: once `boot::verify` and `pins::check` accept, the archive is an
    authentic head and then the kernel and initramfs images handed out, those have the digests its
    manifest names, and the head has the digest pinned by the application manifest and, if there is
    one, by the owner. -/
theorem launch_identity
    {archive evidence pub target now gen b app owner signer}
    (hsac : ∀ (s : Slice U8) n l r,
      core.slice.Slice.split_at_checked s n = ok (some (l, r)) → s.val = l.val ++ r.val)
    (hsz : core.mem.size_of U32 = ok 4#usize)
    (hv : boot.verify archive evidence pub target now gen = ok (.Ok b))
    (hp : launch.pins.check app b.head owner signer = ok (.Ok ())) :
    ∃ (kernel initramfs : tm_vmm.image.BootImage),
      boot.VerifiedBootBundle.impl.kernel b = ok kernel ∧
      boot.VerifiedBootBundle.impl.initramfs b = ok initramfs ∧
      Authentic b.head evidence pub now gen ∧
      archive.val = b.head.bytes.val ++ kernel.bytes.val ++ initramfs.bytes.val ∧
      tm_package.PackageDigest.of (alloc.vec.Vec.deref kernel.bytes)
        = ok b.head.manifest.kernel.digest ∧
      tm_package.PackageDigest.of (alloc.vec.Vec.deref initramfs.bytes)
        = ok b.head.manifest.initramfs.digest ∧
      tm_package.PackageDigest.of (alloc.vec.Vec.deref b.head.bytes)
        = ok app.manifest.base_digest ∧
      (∀ pin, owner = some pin →
        tm_package.PackageDigest.of (alloc.vec.Vec.deref b.head.bytes) = ok pin) := by
  obtain ⟨hauth, harch, hk, hi⟩ := image_identity hsac hsz hv
  have ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, hd⟩ := hauth
  exact ⟨_, _, rfl, rfl, hauth, harch, hk, hi, (pins_identity hp).1 ▸ hd,
    fun pin hpin => (pins_identity hp).2.1 pin hpin ▸ hd⟩

#print axioms launch_identity
