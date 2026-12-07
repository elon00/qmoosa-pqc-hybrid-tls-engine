import Std
namespace LeanVerify

abbrev Address := Fin (2 ^ 160)
abbrev RegistryKey := Fin (2 ^ 256)
abbrev Payload := List UInt8
abbrev Registry := RegistryKey → Payload

structure Caller where
  address : Address
  nonzero : address ≠ 0

inductive CallError where
  | unauthorized
  | reentrancyDetected
  | invalidParameter
  | zeroAddress
  deriving Repr, DecidableEq

end LeanVerify
