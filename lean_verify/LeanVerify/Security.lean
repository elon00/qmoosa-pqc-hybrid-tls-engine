import LeanVerify.Invariants
namespace LeanVerify

theorem update_unauthorized_rejected (st : ContractState) (caller : Caller)
    (key : RegistryKey) (value : Payload) (h : caller.address ≠ st.owner) :
    updateState st caller key value = .error .unauthorized := by
  simp [updateState, enterUpdate, h]

theorem update_locked_rejected (st : ContractState) (caller : Caller)
    (key : RegistryKey) (value : Payload)
    (auth : caller.address = st.owner) (busy : st.locked ≠ 1) :
    updateState st caller key value = .error .reentrancyDetected := by
  simp [updateState, enterUpdate, auth, busy]

theorem update_zero_key_rejected (st : ContractState) (caller : Caller)
    (value : Payload) (auth : caller.address = st.owner) (idle : st.locked = 1) :
    updateState st caller 0 value = .error .invalidParameter := by
  simp [updateState, enterUpdate, auth, idle]

theorem entering_sets_lock (st : ContractState) (caller : Caller)
    (auth : caller.address = st.owner) (idle : st.locked = 1) :
    enterUpdate st caller = .ok { st with locked := 2 } := by
  simp [enterUpdate, auth, idle]

theorem nested_update_rejected (st : ContractState) (caller : Caller)
    (auth : caller.address = st.owner) :
    enterUpdate { st with locked := 2 } caller = .error .reentrancyDetected := by
  simp [enterUpdate, auth]

theorem transfer_zero_owner_rejected (st : ContractState) (caller : Caller)
    (auth : caller.address = st.owner) :
    transferOwnership st caller 0 = .error .zeroAddress := by
  simp [transferOwnership, auth]

theorem transfer_unauthorized_rejected (st : ContractState) (caller : Caller)
    (nextOwner : Address) (auth : caller.address ≠ st.owner) :
    transferOwnership st caller nextOwner = .error .unauthorized := by
  simp [transferOwnership, auth]

theorem accept_without_nomination_rejected (creator caller : Caller) :
    acceptOwnership (initialState creator) caller = .error .unauthorized := by
  simp [acceptOwnership, initialState, caller.nonzero]

theorem rejected_call_rolls_back (st : ContractState) (err : CallError) :
    applyResult st (.error err) = st := by
  rfl

end LeanVerify
