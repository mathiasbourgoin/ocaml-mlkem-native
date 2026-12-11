# OCaml bindings

`ocaml-mlkem-native` exposes ML-KEM-512, ML-KEM-768 and ML-KEM-1024 through
the C implementation in this repository. It builds the portable C backend
for all three parameter sets. No cryptographic primitive is implemented in
the binding layer.

The public API is documented in `mlkem_native.mli`. The caller must provide a
cryptographically secure random callback. It returns fresh, disposable
`bytes`; the binding clears that buffer after use. Deterministic entry points
are provided for test vectors and must receive fresh random coins for each
operation in normal use.

```ocaml
let public_key, secret_key =
  Result.get_ok
    (Mlkem_native.keypair Mlkem768 ~random:secure_random)
in
let ciphertext, sender_secret =
  Result.get_ok
    (Mlkem_native.encapsulate Mlkem768 ~random:secure_random public_key)
in
let receiver_secret =
  Result.get_ok (Mlkem_native.decapsulate Mlkem768 secret_key ciphertext)
in
assert (sender_secret = receiver_secret)
```

`secure_random` in this example is an application-provided function of type
`int -> bytes`. It must use a CSPRNG. Secret keys and shared secrets are
OCaml-managed bytes: callers should avoid copies and clear buffers when done.
The OCaml runtime may retain copies, so clearing is not a guaranteed erase.
This binding is not a FIPS-validated module.

Build and run the binding tests from the repository root:

```sh
opam install . --deps-only --with-test
dune build
dune test
```

The binding files are MIT licensed. The upstream C implementation remains
licensed under Apache-2.0 OR ISC OR MIT; see the repository `LICENSE`.
