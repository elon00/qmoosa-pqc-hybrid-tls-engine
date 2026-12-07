import LeanVerify.Refinement
namespace LeanVerify
#print axioms initial_owner_nonzero
#print axioms initial_lock_idle
#print axioms initial_pending_owner_zero
#print axioms initial_registry_empty
#print axioms update_unauthorized_rejected
#print axioms update_locked_rejected
#print axioms update_zero_key_rejected
#print axioms entering_sets_lock
#print axioms nested_update_rejected
#print axioms transfer_zero_owner_rejected
#print axioms transfer_unauthorized_rejected
#print axioms accept_without_nomination_rejected
#print axioms rejected_call_rolls_back
#print axioms update_success
#print axioms update_reads_back_value
#print axioms update_preserves_other_key
#print axioms ownership_two_step
#print axioms storage_owner_mapping
#print axioms storage_registry_mapping
end LeanVerify
