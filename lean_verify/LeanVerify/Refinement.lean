import LeanVerify.Correctness
namespace LeanVerify
def qmoosa_pqc_hybrid_tls_engineInit : ContractState :=
  { owner := 1, pendingOwner := 2, locked := 1, totalSupply := 0, senderBalance := 0 }
example : (qmoosa_pqc_hybrid_tls_engineMint qmoosa_pqc_hybrid_tls_engineInit 2 (2 * qmoosa_pqc_hybrid_tls_engineUnitCostWei)).isSome = true := by decide
example : qmoosa_pqc_hybrid_tls_engineMint { qmoosa_pqc_hybrid_tls_engineInit with locked := 2 } 1 qmoosa_pqc_hybrid_tls_engineUnitCostWei = none := by decide
example : qmoosa_pqc_hybrid_tls_engineAcceptOwner qmoosa_pqc_hybrid_tls_engineInit 0 = none := by decide
end LeanVerify
