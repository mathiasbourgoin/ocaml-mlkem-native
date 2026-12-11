open Mlkem_native

let fail message = failwith message
let ok = function Ok x -> x | Error _ -> fail "unexpected ML-KEM error"

let bytes_of_hex hex =
  let length = String.length hex in
  if length mod 2 <> 0 then fail "odd hex length";
  Bytes.init (length / 2) (fun i ->
    Char.chr (int_of_string ("0x" ^ String.sub hex (2 * i) 2)))

let sha256 bytes = Digestif.SHA256.(to_hex (digest_bytes bytes))
let check_hash label expected actual =
  if sha256 actual <> expected then fail (label ^ " KAT mismatch")

let d = bytes_of_hex "934d60b35624d740b30a7f227af2ae7c678e4e04e13c5f509eade2b79aea77e2"
let z = bytes_of_hex "3e2a2ea6c9c476fc4937b013c993a793d6c0ab9960695ba838f649da539ca3d0"
let coins_key = Bytes.cat d z

(* SHA-256 of the full byte arrays in the upstream
   examples/monolithic_build_multilevel/expected_test_vectors_multilevel.h. *)
let cases = [
  (Mlkem512,
   "b8f77f4de93e45f5adf25b00ce8ea53ac8fd043711ca67299b3dd4824c6ae439",
   "653411738c0492a1213e845e88468ef8cd3c479dd76d8dfbbaf26abd790394d7",
   "3ce9e89ea03662261cd2b19c2d47d47acd994e6a4ad8ac26eedffeae40ad6163",
   "55e0d909c29f0f9043a70b3b51100dd22330502ba7fdb9fe38df22f653211257");
  (Mlkem768,
   "c45a699a9efcb1a799578ce95f24b063b0b9ddc0879afdb3967fd9e1e3e8c247",
   "1dc4ab0188bfd90b41bbd91884e40a41ccd0f46e5d3754b615373c9656f6af39",
   "0b99b2af81971943e4ef6e6f17f42be4f3caa9fea18da0f63df1d43639a74743",
   "340f07be0ffe3d996f44bb05f10eecaca6f494c77a3c353cb1872cacb834f596");
  (Mlkem1024,
   "d94b79a33976d1a32cc85e7f217686aa532eb77e3f60de5a09c80959b9991c6c",
   "34d3deb0968f4b0faa9d03fa1d45b8f3f467267e373e36b95baa3b656c93581a",
   "9745d927c03dce34795c0c868afac89387e499b8426bc32dda54158e573e5bb5",
   "a49422eda1e8a03c5ef43d2512eb9c3d6be934729cfce99c85ae2c1c157575d9");
]

let test_case (level, pk_hash, sk_hash, ct_hash, ss_hash) =
  let pk, sk = ok (keypair_derand level coins_key) in
  check_hash "public key" pk_hash pk;
  check_hash "secret key" sk_hash sk;
  let ct, ss = ok (encapsulate_derand level pk d) in
  check_hash "ciphertext" ct_hash ct;
  check_hash "shared secret" ss_hash ss;
  let dec = ok (decapsulate level sk ct) in
  if dec <> ss then fail "decapsulation disagrees";
  let bad_ct = Bytes.copy ct in
  Bytes.set bad_ct 0 (Char.chr (Char.code (Bytes.get bad_ct 0) lxor 1));
  if ok (decapsulate level sk bad_ct) = ss then
    fail "modified ciphertext retained shared secret";
  let bad_pk = Bytes.make (public_key_size level) '\255' in
  if encapsulate_derand level bad_pk d <> Error Invalid_public_key then
    fail "invalid public key accepted";
  let bad_sk = Bytes.copy sk in
  Bytes.set bad_sk (Bytes.length bad_sk - 33) '\000';
  if decapsulate level bad_sk ct <> Error Invalid_secret_key then
    fail "invalid secret key accepted";
  if keypair_derand level (Bytes.make 63 '\000') <>
     Error (Invalid_length {name="coins"; expected=64; actual=63}) then
    fail "short keygen coins accepted";
  if encapsulate_derand level pk (Bytes.make 31 '\000') <>
     Error (Invalid_length {name="coins"; expected=32; actual=31}) then
    fail "short encapsulation coins accepted";
  if encapsulate_derand level (Bytes.make 1 '\000') d <>
     Error (Invalid_length {name="public_key"; expected=public_key_size level; actual=1}) then
    fail "short public key accepted";
  if decapsulate level (Bytes.make 1 '\000') ct <>
     Error (Invalid_length {name="secret_key"; expected=secret_key_size level; actual=1}) then
    fail "short secret key accepted";
  if decapsulate level sk (Bytes.make 1 '\000') <>
     Error (Invalid_length {name="ciphertext"; expected=ciphertext_size level; actual=1}) then
    fail "short ciphertext accepted";
  let random n = if n = 64 then Bytes.copy coins_key else Bytes.copy d in
  let pk2, sk2 = ok (keypair level ~random) in
  if pk2 <> pk || sk2 <> sk then fail "random keygen disagrees";
  let owned_coins = Bytes.copy coins_key in
  ignore (ok (keypair level ~random:(fun _ -> owned_coins)));
  if owned_coins <> Bytes.make 64 '\000' then fail "random coins not cleared";
  let ct2, ss2 = ok (encapsulate level ~random pk) in
  if ct2 <> ct || ss2 <> ss then fail "random encapsulation disagrees";
  if keypair level ~random:(fun _ -> fail "rng failed") <> Error Random_failure then
    fail "random failure not reported";
  if encapsulate level ~random:(fun _ -> Bytes.empty) pk <>
     Error (Invalid_length {name="random"; expected=32; actual=0}) then
    fail "short random output accepted"

let () = List.iter test_case cases
