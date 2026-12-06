import LeanVerify.Invariants
namespace LeanVerify
theorem qmoosa_pqc_hybrid_tls_engine_reentrancy_blocked (st : ContractState) (amt val : Nat)
    (hLock : st.locked != 1) : qmoosa_pqc_hybrid_tls_engineMint st amt val = none := by
  simp [qmoosa_pqc_hybrid_tls_engineMint, hLock]

theorem qmoosa_pqc_hybrid_tls_engine_underpaid_rejected (st : ContractState) (amt val : Nat)
    (hUnder : val < amt * qmoosa_pqc_hybrid_tls_engineUnitCostWei) : qmoosa_pqc_hybrid_tls_engineMint st amt val = none := by
  unfold qmoosa_pqc_hybrid_tls_engineMint
  simp [Nat.not_le_of_lt hUnder]

theorem qmoosa_pqc_hybrid_tls_engine_zero_owner_rejected (st : ContractState) :
    qmoosa_pqc_hybrid_tls_engineAcceptOwner st 0 = none := by
  simp [qmoosa_pqc_hybrid_tls_engineAcceptOwner]
end LeanVerify
