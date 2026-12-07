# BaseDappContract model scope

This model describes the byte-identical `contracts/core/BaseDappContract.sol` at Git blob `92bb58f426d25705bd79c047cd645b111cba58b3`.

It models owner-authorized registry updates, nonzero keys, the idle/entered/released lock stages, failed-call rollback, ownership nomination and acceptance, and zero pending owner at construction. Address and registry-key widths follow the ABI; payloads are byte lists.

The eight modules are an abstract contract specification with an explicit manual storage-field mapping. They are not an automated Solidity-to-Lean translation or an EVM bytecode refinement proof. Gas, ABI decoding, nonpayable checks, event logs, compiler correctness, unrelated project components and deployed state are outside the formal scope.

The Foundry regressions execute the corresponding authorization, registry and ownership properties against the actual Solidity contract. A source-binding check refuses an altered contract until the model is reviewed. No mint, token balance, unit-price or supply-cap property is claimed for this contract.

The caller model explicitly assumes a nonzero caller address. Zero-sender/system-call behavior is outside this abstraction; the executable Solidity tests cover normal nonzero callers.

The public update transition is atomic: it does not expose an intermediate entered state to another call. The guard theorem checks a deliberately constructed locked state; it does not model nested or in-flight EVM execution. A successful update releases the lock to idle (1). The injected-lock Solidity fixture tests the guard predicate, not a reachable reentrancy attack.

In this repository the scope is only the generated BaseDappContract registry. These Lean declarations do not formally verify the authenticated TLS handshake, its key schedule, or the Node/OpenSSL implementation. Those components have a separate executable Node test suite.
