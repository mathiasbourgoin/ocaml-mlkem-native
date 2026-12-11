(** ML-KEM key encapsulation using the vendored mlkem-native C implementation.

    This module provides all three FIPS 203 parameter sets. Randomness is
    supplied by the caller through [random], which must use a cryptographically
    secure generator. Its returned buffer is consumed and cleared by this
    module, so it must be fresh and disposable. The deterministic functions
    are for test vectors and controlled integrations; their coins must never
    be reused. Secret keys and shared secrets are mutable OCaml [bytes] and
    must be handled as secrets. The OCaml runtime may copy these buffers, so
    clearing them is best effort rather than a memory-erasure guarantee. *)

type parameter_set = Mlkem512 | Mlkem768 | Mlkem1024

type error =
  | Invalid_length of {name : string; expected : int; actual : int}
  | Invalid_public_key
  | Invalid_secret_key
  | Random_failure
  | Backend_error of int

val public_key_size : parameter_set -> int
val secret_key_size : parameter_set -> int
val ciphertext_size : parameter_set -> int
val shared_secret_size : int

(** [keypair_derand level coins] requires exactly 64 fresh random bytes. *)
val keypair_derand : parameter_set -> bytes -> (bytes * bytes, error) result

(** [encapsulate_derand level public_key coins] requires exactly 32 fresh
    random bytes. A malformed public key is rejected. *)
val encapsulate_derand :
  parameter_set -> bytes -> bytes -> (bytes * bytes, error) result

(** [keypair level ~random] draws 64 bytes from [random]. *)
val keypair :
  parameter_set -> random:(int -> bytes) -> (bytes * bytes, error) result

(** [encapsulate level ~random public_key] draws 32 bytes from [random]. *)
val encapsulate :
  parameter_set -> random:(int -> bytes) -> bytes ->
  (bytes * bytes, error) result

(** A ciphertext of the correct length always produces a shared secret,
    including when it has been modified (FIPS 203 implicit rejection).
    Malformed secret keys are rejected. *)
val decapsulate : parameter_set -> bytes -> bytes -> (bytes, error) result
