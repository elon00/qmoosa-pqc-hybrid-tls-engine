import LeanVerify.Types
namespace LeanVerify

structure ContractState where
  owner : Address
  pendingOwner : Address
  locked : Nat
  registry : Registry

abbrev CallResult := Except CallError ContractState

def initialState (creator : Caller) : ContractState :=
  { owner := creator.address, pendingOwner := 0, locked := 1,
    registry := fun _ => [] }

def applyResult (before : ContractState) (result : CallResult) : ContractState :=
  match result with
  | .error _ => before
  | .ok after => after

end LeanVerify
