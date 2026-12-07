import LeanVerify.Transitions
namespace LeanVerify

def OwnerNonzero (st : ContractState) : Prop := st.owner ≠ 0
def Idle (st : ContractState) : Prop := st.locked = 1

theorem initial_owner_nonzero (creator : Caller) :
    OwnerNonzero (initialState creator) := by
  exact creator.nonzero

theorem initial_lock_idle (creator : Caller) :
    Idle (initialState creator) := by
  rfl

theorem initial_pending_owner_zero (creator : Caller) :
    (initialState creator).pendingOwner = 0 := by
  rfl

theorem initial_registry_empty (creator : Caller) (key : RegistryKey) :
    (initialState creator).registry key = [] := by
  rfl

end LeanVerify
