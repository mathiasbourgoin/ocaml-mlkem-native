(lang dune 3.11)
(name ocaml-mlkem-native)
(generate_opam_files true)

(source (github mathiasbourgoin/ocaml-mlkem-native))
(license MIT)
(authors "Mathias Bourgoin")
(maintainers "Mathias Bourgoin")

(package
 (name ocaml-mlkem-native)
 (synopsis "OCaml bindings to mlkem-native (FIPS 203 ML-KEM)")
 (description "OCaml bindings for ML-KEM-512, ML-KEM-768 and ML-KEM-1024, backed by mlkem-native.")
 (depends
  (ocaml (>= 4.14))
  (digestif :with-test)))
