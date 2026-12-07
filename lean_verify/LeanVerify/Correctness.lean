import LeanVerify.Security
namespace LeanVerify

theorem update_success (st : ContractState) (caller : Caller)
    (key : RegistryKey) (value : Payload)
    (auth : caller.address = st.owner) (idle : st.locked = 1) (valid : key ≠ 0) :
    updateState st caller key value =
      .ok { st with
        locked := 1
        registry := fun other => if other = key then value else st.registry other } := by
  simp [updateState, enterUpdate, commitUpdate, auth, idle, valid]

theorem update_reads_back_value (st : ContractState) (caller : Caller)
    (key : RegistryKey) (value : Payload)
    (auth : caller.address = st.owner) (idle : st.locked = 1) (valid : key ≠ 0) :
    (updateState st caller key value).toOption.map (fun after => after.registry key) =
      some value := by
  rw [update_success st caller key value auth idle valid]
  simp [Except.toOption]

theorem update_preserves_other_key (st : ContractState) (caller : Caller)
    (key other : RegistryKey) (value : Payload)
    (auth : caller.address = st.owner) (idle : st.locked = 1)
    (valid : key ≠ 0) (different : other ≠ key) :
    (updateState st caller key value).toOption.map (fun after => after.registry other) =
      some (st.registry other) := by
  rw [update_success st caller key value auth idle valid]
  simp [Except.toOption, different]

theorem ownership_two_step (st : ContractState) (current next : Caller)
    (auth : current.address = st.owner) :
    (transferOwnership st current next.address).toOption.map
      (fun nominated => acceptOwnership nominated next) =
        some (.ok { st with owner := next.address, pendingOwner := 0 }) := by
  simp [transferOwnership, acceptOwnership, auth, next.nonzero, Except.toOption]

end LeanVerify
