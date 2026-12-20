/-!
# mining_spec — consensus authenticity specification (`particleaccelerator` / `minefield`)

fixes authentic `sha256d(header) <= target(bits)` validity and refutes decoupled
hamming `eff_lz` proxy selectors.
-/

namespace leanonme.mining_spec

def consensus_valid {header : Type} (digest_fn : header → Nat) (target : Nat) (h : header) : Prop :=
  digest_fn h ≤ target

def consensus_sound {header : Type} (digest_fn : header → Nat) (target : Nat)
    (admits : header → Bool) : Prop :=
  ∀ h : header, admits h = true → consensus_valid digest_fn target h

theorem proxy_metric_violates_consensus_soundness
    {header : Type} (digest_fn proxy_score : header → Nat)
    (target max_proxy : Nat) (w : header)
    (h_proxy_hit : proxy_score w ≤ max_proxy)
    (h_real_fail : target < digest_fn w) :
    ¬ consensus_sound digest_fn target (fun h => decide (proxy_score h ≤ max_proxy)) := by
  intro h_sound
  have h_true : decide (proxy_score w ≤ max_proxy) = true := decide_eq_true h_proxy_hit
  have h_le : digest_fn w ≤ target := h_sound w h_true
  omega

structure verified_reversible_miner (header cavity_state : Type)
    (digest_fn : header → Nat) (target : Nat) where
  fwd : cavity_state → cavity_state
  inv : cavity_state → cavity_state
  h_zero_erasure : ∀ s, inv (fwd s) = s
  admits : header → Bool
  h_consensus_sound : consensus_sound digest_fn target admits

theorem miner_roundtrip_zero_erasure
    {header cavity_state : Type} {digest_fn : header → Nat} {target : Nat}
    (m : verified_reversible_miner header cavity_state digest_fn target)
    (s : cavity_state) :
    m.inv (m.fwd s) = s :=
  m.h_zero_erasure s

theorem miner_exports_only_valid_blocks
    {header cavity_state : Type} {digest_fn : header → Nat} {target : Nat}
    (m : verified_reversible_miner header cavity_state digest_fn target)
    (h : header) (h_adm : m.admits h = true) :
    consensus_valid digest_fn target h :=
  m.h_consensus_sound h h_adm

#print axioms proxy_metric_violates_consensus_soundness
#print axioms miner_roundtrip_zero_erasure
#print axioms miner_exports_only_valid_blocks

end leanonme.mining_spec
