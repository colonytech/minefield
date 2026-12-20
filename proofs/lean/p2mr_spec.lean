/-!
# p2mr_spec — native bip 360 pay-to-merkle-root vault commitment & redemption specification

formalizes native segwit v2 (`op_2 <32-byte merkle root>`) script-tree-only commitments,
refutes segwit v0 p2wsh surrogates, proves depth >= 1 commutative tapbranch inclusion
soundness, and verifies keyless one-time hash-preimage redemption with anti-replay.
-/

namespace leanonme.p2mr_spec

structure witness_program where
  version : Nat
  program_len : Nat
  commitment : Nat
  deriving Repr, DecidableEq

def is_native_p2mr (wp : witness_program) : Prop :=
  wp.version = 2 ∧ wp.program_len = 32

def is_p2wsh_surrogate (wp : witness_program) : Prop :=
  wp.version = 0 ∧ wp.program_len = 32

theorem p2wsh_surrogate_violates_native_p2mr (wp : witness_program)
    (h_surr : is_p2wsh_surrogate wp) :
    ¬ is_native_p2mr wp := by
  intro h_p2mr
  have h0 : wp.version = 0 := h_surr.1
  have h2 : wp.version = 2 := h_p2mr.1
  omega

inductive p2mr_tree (H : Type) where
  | leaf (h : H)
  | branch (left right : p2mr_tree H)

def tree_depth {H : Type} : p2mr_tree H → Nat
  | .leaf _ => 0
  | .branch l r => 1 + max (tree_depth l) (tree_depth r)

def merkle_root {H : Type} (tap_branch : H → H → H) : p2mr_tree H → H
  | .leaf h => h
  | .branch l r => tap_branch (merkle_root tap_branch l) (merkle_root tap_branch r)

def fold_merkle_proof {H : Type} (tap_branch : H → H → H) (cur : H) : List H → H
  | [] => cur
  | sib :: rest => fold_merkle_proof tap_branch (tap_branch cur sib) rest

inductive tree_dir where
  | left
  | right
  deriving Repr, DecidableEq

def extract_leaf_and_proof {H : Type} (tap_branch : H → H → H) :
    p2mr_tree H → List tree_dir → Option (H × List H)
  | .leaf h, [] => some (h, [])
  | .leaf _, _ :: _ => none
  | .branch _ _, [] => none
  | .branch l r, .left :: rest =>
    match extract_leaf_and_proof tap_branch l rest with
    | none => none
    | some (h, sibs) => some (h, sibs ++ [merkle_root tap_branch r])
  | .branch l r, .right :: rest =>
    match extract_leaf_and_proof tap_branch r rest with
    | none => none
    | some (h, sibs) => some (h, sibs ++ [merkle_root tap_branch l])

theorem fold_merkle_proof_append {H : Type} (tap_branch : H → H → H)
    (cur : H) (p1 p2 : List H) :
    fold_merkle_proof tap_branch cur (p1 ++ p2) =
      fold_merkle_proof tap_branch (fold_merkle_proof tap_branch cur p1) p2 := by
  induction p1 generalizing cur with
  | nil => rfl
  | cons s rest ih =>
    simp [fold_merkle_proof, ih]

theorem extract_proof_opens_root {H : Type} (tap_branch : H → H → H)
    (h_comm : ∀ a b : H, tap_branch a b = tap_branch b a)
    (t : p2mr_tree H) (path : List tree_dir) (leaf_h : H) (sibs : List H)
    (h_ext : extract_leaf_and_proof tap_branch t path = some (leaf_h, sibs)) :
    fold_merkle_proof tap_branch leaf_h sibs = merkle_root tap_branch t := by
  induction t generalizing path leaf_h sibs with
  | leaf h =>
    cases path with
    | nil =>
      simp [extract_leaf_and_proof] at h_ext
      rcases h_ext with ⟨rfl, rfl⟩
      rfl
    | cons d rest =>
      simp [extract_leaf_and_proof] at h_ext
  | branch l r ihl ihr =>
    cases path with
    | nil =>
      simp [extract_leaf_and_proof] at h_ext
    | cons d rest =>
      cases d with
      | left =>
        simp only [extract_leaf_and_proof] at h_ext
        cases h_sub : extract_leaf_and_proof tap_branch l rest with
        | none =>
          rw [h_sub] at h_ext
          cases h_ext
        | some val =>
          rcases val with ⟨lh, lsibs⟩
          rw [h_sub] at h_ext
          simp only [Option.some.injEq, Prod.mk.injEq] at h_ext
          rcases h_ext with ⟨rfl, rfl⟩
          rw [fold_merkle_proof_append, ihl rest lh lsibs h_sub]
          rfl
      | right =>
        simp only [extract_leaf_and_proof] at h_ext
        cases h_sub : extract_leaf_and_proof tap_branch r rest with
        | none =>
          rw [h_sub] at h_ext
          cases h_ext
        | some val =>
          rcases val with ⟨rh, rsibs⟩
          rw [h_sub] at h_ext
          simp only [Option.some.injEq, Prod.mk.injEq] at h_ext
          rcases h_ext with ⟨rfl, rfl⟩
          rw [fold_merkle_proof_append, ihr rest rh rsibs h_sub]
          simp [fold_merkle_proof, merkle_root, h_comm]

theorem depth_ge_one_implies_nonempty_proof {H : Type} (tap_branch : H → H → H)
    (t : p2mr_tree H) (path : List tree_dir) (leaf_h : H) (sibs : List H)
    (h_depth : 1 ≤ tree_depth t)
    (h_ext : extract_leaf_and_proof tap_branch t path = some (leaf_h, sibs)) :
    1 ≤ sibs.length := by
  cases t with
  | leaf h =>
    simp [tree_depth] at h_depth
  | branch l r =>
    cases path with
    | nil =>
      simp [extract_leaf_and_proof] at h_ext
    | cons d rest =>
      cases d with
      | left =>
        simp only [extract_leaf_and_proof] at h_ext
        cases h_sub : extract_leaf_and_proof tap_branch l rest with
        | none =>
          rw [h_sub] at h_ext
          cases h_ext
        | some val =>
          rcases val with ⟨lh, lsibs⟩
          rw [h_sub] at h_ext
          simp only [Option.some.injEq, Prod.mk.injEq] at h_ext
          rcases h_ext with ⟨rfl, rfl⟩
          simp
      | right =>
        simp only [extract_leaf_and_proof] at h_ext
        cases h_sub : extract_leaf_and_proof tap_branch r rest with
        | none =>
          rw [h_sub] at h_ext
          cases h_ext
        | some val =>
          rcases val with ⟨rh, rsibs⟩
          rw [h_sub] at h_ext
          simp only [Option.some.injEq, Prod.mk.injEq] at h_ext
          rcases h_ext with ⟨rfl, rfl⟩
          simp

structure p2mr_redemption_witness (preimage script H : Type) where
  wp : witness_program
  committed_root : H
  leaf_script : script
  expected_h_leaf : H
  preimage_val : preimage
  merkle_siblings : List H

def p2mr_redemption_valid {preimage script H : Type}
    (sha256 : preimage → H)
    (tap_leaf : script → H)
    (tap_branch : H → H → H)
    (script_commits_hash : script → H → Prop)
    (w : p2mr_redemption_witness preimage script H) : Prop :=
  is_native_p2mr w.wp ∧
  1 ≤ w.merkle_siblings.length ∧
  script_commits_hash w.leaf_script w.expected_h_leaf ∧
  sha256 w.preimage_val = w.expected_h_leaf ∧
  fold_merkle_proof tap_branch (tap_leaf w.leaf_script) w.merkle_siblings = w.committed_root

theorem p2mr_redemption_rejects_p2wsh {preimage script H : Type}
    (sha256 : preimage → H)
    (tap_leaf : script → H)
    (tap_branch : H → H → H)
    (script_commits_hash : script → H → Prop)
    (w : p2mr_redemption_witness preimage script H)
    (h_surr : is_p2wsh_surrogate w.wp) :
    ¬ p2mr_redemption_valid sha256 tap_leaf tap_branch script_commits_hash w := by
  intro h_val
  exact p2wsh_surrogate_violates_native_p2mr w.wp h_surr h_val.1

theorem p2mr_redemption_rejects_bad_preimage {preimage script H : Type}
    (sha256 : preimage → H)
    (tap_leaf : script → H)
    (tap_branch : H → H → H)
    (script_commits_hash : script → H → Prop)
    (w : p2mr_redemption_witness preimage script H)
    (h_bad : sha256 w.preimage_val ≠ w.expected_h_leaf) :
    ¬ p2mr_redemption_valid sha256 tap_leaf tap_branch script_commits_hash w := by
  intro h_val
  exact h_bad h_val.2.2.2.1

theorem p2mr_redemption_rejects_bad_root {preimage script H : Type}
    (sha256 : preimage → H)
    (tap_leaf : script → H)
    (tap_branch : H → H → H)
    (script_commits_hash : script → H → Prop)
    (w : p2mr_redemption_witness preimage script H)
    (h_bad : fold_merkle_proof tap_branch (tap_leaf w.leaf_script) w.merkle_siblings ≠ w.committed_root) :
    ¬ p2mr_redemption_valid sha256 tap_leaf tap_branch script_commits_hash w := by
  intro h_val
  exact h_bad h_val.2.2.2.2

theorem p2mr_redemption_sound {preimage script H : Type}
    (sha256 : preimage → H)
    (tap_leaf : script → H)
    (tap_branch : H → H → H)
    (script_commits_hash : script → H → Prop)
    (w : p2mr_redemption_witness preimage script H)
    (h_val : p2mr_redemption_valid sha256 tap_leaf tap_branch script_commits_hash w) :
    w.wp.version = 2 ∧
    1 ≤ w.merkle_siblings.length ∧
    sha256 w.preimage_val = w.expected_h_leaf ∧
    fold_merkle_proof tap_branch (tap_leaf w.leaf_script) w.merkle_siblings = w.committed_root := by
  exact ⟨h_val.1.1, h_val.2.1, h_val.2.2.2.1, h_val.2.2.2.2⟩

def non_replayed_spend {H : Type} (consumed : List H) (h_leaf : H) : Prop :=
  h_leaf ∉ consumed

theorem consumed_preimage_blocks_replay {H : Type} (consumed : List H) (h_leaf : H) :
    ¬ non_replayed_spend (h_leaf :: consumed) h_leaf := by
  intro h_fresh
  exact h_fresh (List.mem_cons_self)

#print axioms p2wsh_surrogate_violates_native_p2mr
#print axioms fold_merkle_proof_append
#print axioms extract_proof_opens_root
#print axioms depth_ge_one_implies_nonempty_proof
#print axioms p2mr_redemption_rejects_p2wsh
#print axioms p2mr_redemption_rejects_bad_preimage
#print axioms p2mr_redemption_rejects_bad_root
#print axioms p2mr_redemption_sound
#print axioms consumed_preimage_blocks_replay

end leanonme.p2mr_spec
