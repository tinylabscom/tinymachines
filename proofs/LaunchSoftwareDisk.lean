import LaunchWrapper

open Aeneas Aeneas.Std Result
open tm_runtime
set_option maxHeartbeats 1000000

/-- A disk descriptor passed toward the VMM retains the verified file handle,
    byte range, leaves and root. This proves construction, not that a
    backend presents the descriptor to a guest or that the hasher is SHA-384. -/
theorem verified_disk_descriptor (verified : disk.VerifiedDisk) («name» : Str)
    (made : tm_vmm.SoftwareDisk)
    (h : disk.VerifiedDisk.vmm verified «name» = ok made) :
    made.name = «name» ∧
    made.file = verified.file ∧
    made.offset = verified.offset ∧
    made.len = verified.len ∧
    made.leaves = alloc.vec.Vec.deref verified.tree.leaves ∧
    made.root = verified.root ∧
    disk.software_hash = ok made.hash := by
  unfold disk.VerifiedDisk.vmm at h
  obtain ⟨leaves, hl, h⟩ := bind_inv h
  obtain ⟨root, hr, h⟩ := bind_inv h
  obtain ⟨hash, hh, h⟩ := bind_inv h
  simp only [ok.injEq] at h
  subst made
  simp only [disk.Tree.impl.leaves, ok.injEq] at hl
  simp only [tm_package.PackageDigest.as_bytes, ok.injEq] at hr
  exact ⟨rfl, rfl, rfl, rfl, hl.symm, hr.symm, hh⟩

#print axioms verified_disk_descriptor
