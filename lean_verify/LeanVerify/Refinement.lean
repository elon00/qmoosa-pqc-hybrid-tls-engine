import LeanVerify.Correctness
namespace LeanVerify

-- Explicit manual storage-field mapping, not a compiler or bytecode refinement proof.
structure StorageView where
  ownerSlot : Address
  pendingOwnerSlot : Address
  lockSlot : Nat
  registrySlot : Registry

def abstractStorage (storage : StorageView) : ContractState :=
  { owner := storage.ownerSlot, pendingOwner := storage.pendingOwnerSlot,
    locked := storage.lockSlot, registry := storage.registrySlot }

theorem storage_owner_mapping (storage : StorageView) :
    (abstractStorage storage).owner = storage.ownerSlot := by rfl

theorem storage_registry_mapping (storage : StorageView) (key : RegistryKey) :
    (abstractStorage storage).registry key = storage.registrySlot key := by rfl

def sampleCreator : Caller := ⟨1, by decide⟩
def sampleCandidate : Caller := ⟨2, by decide⟩

example : acceptOwnership (initialState sampleCreator) sampleCandidate =
    .error .unauthorized := by
  exact accept_without_nomination_rejected sampleCreator sampleCandidate

example : (updateState (initialState sampleCreator) sampleCreator 1 [7, 8]).toOption.map
    (fun after => after.registry 1) = some [7, 8] := by
  apply update_reads_back_value
  · rfl
  · rfl
  · decide

end LeanVerify
