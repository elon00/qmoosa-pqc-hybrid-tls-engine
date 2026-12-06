-- Grounded in qmoosa-pqc-hybrid-tls-engine (contracts/core/BaseDappContract.sol, contracts/interfaces/IBaseDapp.sol, test/BaseDappContract.t.sol, tests/reality_check_harness.py)
namespace LeanVerify
def qmoosa_pqc_hybrid_tls_engineUnitCostWei : Nat := 100000
def qmoosa_pqc_hybrid_tls_engineMaxCap : Nat := 10000
def qmoosa_pqc_hybrid_tls_engineDecimals : Nat := 18
inductive QmoosaPqcHybridTlsEngineErr where
  | ok | unauthorized | reentrancyDetected | zeroAddress | underpaid | capExceeded
  deriving Repr, DecidableEq
end LeanVerify
