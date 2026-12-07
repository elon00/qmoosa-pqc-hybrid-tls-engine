import LeanVerify.State
namespace LeanVerify

def enterUpdate (st : ContractState) (caller : Caller) : CallResult :=
  if caller.address = st.owner then
    if st.locked = 1 then .ok { st with locked := 2 }
    else .error .reentrancyDetected
  else .error .unauthorized

def commitUpdate (entered : ContractState) (key : RegistryKey)
    (value : Payload) : ContractState :=
  { entered with
    locked := 1
    registry := fun other => if other = key then value else entered.registry other }

def updateState (st : ContractState) (caller : Caller)
    (key : RegistryKey) (value : Payload) : CallResult :=
  match enterUpdate st caller with
  | .error err => .error err
  | .ok entered =>
      if key = 0 then .error .invalidParameter
      else .ok (commitUpdate entered key value)

def transferOwnership (st : ContractState) (caller : Caller)
    (nextOwner : Address) : CallResult :=
  if caller.address = st.owner then
    if nextOwner = 0 then .error .zeroAddress
    else .ok { st with pendingOwner := nextOwner }
  else .error .unauthorized

def acceptOwnership (st : ContractState) (caller : Caller) : CallResult :=
  if caller.address = st.pendingOwner then
    .ok { st with owner := caller.address, pendingOwner := 0 }
  else .error .unauthorized

end LeanVerify
