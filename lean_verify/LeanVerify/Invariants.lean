import LeanVerify.Transitions
namespace LeanVerify
def qmoosa_pqc_hybrid_tls_engineSupplySafe (st : ContractState) : Prop :=
  st.totalSupply <= qmoosa_pqc_hybrid_tls_engineMaxCap ∧ st.senderBalance <= st.totalSupply
end LeanVerify
