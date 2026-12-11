type parameter_set = Mlkem512 | Mlkem768 | Mlkem1024

type error =
  | Invalid_length of {name : string; expected : int; actual : int}
  | Invalid_public_key
  | Invalid_secret_key
  | Random_failure
  | Backend_error of int

let index = function Mlkem512 -> 0 | Mlkem768 -> 1 | Mlkem1024 -> 2
let public_key_size = function Mlkem512 -> 800 | Mlkem768 -> 1184 | Mlkem1024 -> 1568
let secret_key_size = function Mlkem512 -> 1632 | Mlkem768 -> 2400 | Mlkem1024 -> 3168
let ciphertext_size = function Mlkem512 -> 768 | Mlkem768 -> 1088 | Mlkem1024 -> 1568
let shared_secret_size = 32

external raw_keypair_derand : int -> bytes -> bytes -> bytes -> int
  = "caml_mlkem_keypair_derand"

external raw_enc_derand : int -> bytes -> bytes -> bytes -> bytes -> int
  = "caml_mlkem_enc_derand"

external raw_dec : int -> bytes -> bytes -> bytes -> int = "caml_mlkem_dec"

let check_length name expected bytes =
  let actual = Bytes.length bytes in
  if actual = expected then Ok ()
  else Error (Invalid_length {name; expected; actual})

let backend_error = function
  | -4 -> Invalid_public_key
  | -5 -> Invalid_secret_key
  | n -> Backend_error n

let keypair_derand level coins =
  match check_length "coins" 64 coins with
  | Error _ as e -> e
  | Ok () ->
      let pk = Bytes.create (public_key_size level) in
      let sk = Bytes.create (secret_key_size level) in
      let rc = raw_keypair_derand (index level) pk sk coins in
      if rc = 0 then Ok (pk, sk)
      else (Bytes.fill sk 0 (Bytes.length sk) '\000'; Error (backend_error rc))

let encapsulate_derand level pk coins =
  match check_length "public_key" (public_key_size level) pk with
  | Error _ as e -> e
  | Ok () ->
      match check_length "coins" 32 coins with
      | Error _ as e -> e
      | Ok () ->
          let ct = Bytes.create (ciphertext_size level) in
          let ss = Bytes.create shared_secret_size in
          let rc = raw_enc_derand (index level) ct ss pk coins in
          if rc = 0 then Ok (ct, ss)
          else (Bytes.fill ss 0 (Bytes.length ss) '\000'; Error (backend_error rc))

let draw random size =
  match (try Ok (random size) with _ -> Error Random_failure) with
  | Error _ as e -> e
  | Ok bytes ->
      match check_length "random" size bytes with
      | Ok () -> Ok bytes
      | Error _ as e -> e

let keypair level ~random =
  match draw random 64 with
  | Error _ as e -> e
  | Ok coins ->
      let result = keypair_derand level coins in
      Bytes.fill coins 0 (Bytes.length coins) '\000';
      result

let encapsulate level ~random pk =
  match check_length "public_key" (public_key_size level) pk with
  | Error _ as e -> e
  | Ok () ->
      match draw random 32 with
      | Error _ as e -> e
      | Ok coins ->
          let result = encapsulate_derand level pk coins in
          Bytes.fill coins 0 (Bytes.length coins) '\000';
          result

let decapsulate level sk ct =
  match check_length "secret_key" (secret_key_size level) sk with
  | Error _ as e -> e
  | Ok () ->
      match check_length "ciphertext" (ciphertext_size level) ct with
      | Error _ as e -> e
      | Ok () ->
          let ss = Bytes.create shared_secret_size in
          let rc = raw_dec (index level) ss ct sk in
          if rc = 0 then Ok ss
          else (Bytes.fill ss 0 (Bytes.length ss) '\000'; Error (backend_error rc))
