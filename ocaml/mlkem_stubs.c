/* SPDX-License-Identifier: MIT */
#include <stdint.h>
#include <caml/mlvalues.h>
#include <caml/memory.h>
#include <caml/alloc.h>

#define MLK_CONFIG_MULTILEVEL_BUILD
#define MLK_CONFIG_NO_RANDOMIZED_API
#define MLK_CONFIG_PARAMETER_SET 512
#include "mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H
#define MLK_CONFIG_PARAMETER_SET 768
#include "mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H
#define MLK_CONFIG_PARAMETER_SET 1024
#include "mlkem_native.h"

static int sizes(int level, mlsize_t *pk, mlsize_t *sk, mlsize_t *ct)
{
  switch (level) {
    case 0: *pk = MLKEM512_PUBLICKEYBYTES; *sk = MLKEM512_SECRETKEYBYTES;
            *ct = MLKEM512_CIPHERTEXTBYTES; return 1;
    case 1: *pk = MLKEM768_PUBLICKEYBYTES; *sk = MLKEM768_SECRETKEYBYTES;
            *ct = MLKEM768_CIPHERTEXTBYTES; return 1;
    case 2: *pk = MLKEM1024_PUBLICKEYBYTES; *sk = MLKEM1024_SECRETKEYBYTES;
            *ct = MLKEM1024_CIPHERTEXTBYTES; return 1;
    default: return 0;
  }
}

CAMLprim value caml_mlkem_keypair_derand(value level, value pk, value sk,
                                         value coins)
{
  CAMLparam4(level, pk, sk, coins);
  mlsize_t pk_len, sk_len, ct_len;
  int rc = -1;
  if (!sizes(Int_val(level), &pk_len, &sk_len, &ct_len) ||
      caml_string_length(pk) != pk_len || caml_string_length(sk) != sk_len ||
      caml_string_length(coins) != 64) CAMLreturn(Val_int(-1));
  switch (Int_val(level)) {
    case 0: rc = PQCP_MLKEM_NATIVE_MLKEM512_keypair_derand(
        (uint8_t *)Bytes_val(pk), (uint8_t *)Bytes_val(sk),
        (const uint8_t *)Bytes_val(coins)); break;
    case 1: rc = PQCP_MLKEM_NATIVE_MLKEM768_keypair_derand(
        (uint8_t *)Bytes_val(pk), (uint8_t *)Bytes_val(sk),
        (const uint8_t *)Bytes_val(coins)); break;
    case 2: rc = PQCP_MLKEM_NATIVE_MLKEM1024_keypair_derand(
        (uint8_t *)Bytes_val(pk), (uint8_t *)Bytes_val(sk),
        (const uint8_t *)Bytes_val(coins)); break;
  }
  CAMLreturn(Val_int(rc));
}

CAMLprim value caml_mlkem_enc_derand(value level, value ct, value ss,
                                     value pk, value coins)
{
  CAMLparam5(level, ct, ss, pk, coins);
  mlsize_t pk_len, sk_len, ct_len;
  int rc = -1;
  if (!sizes(Int_val(level), &pk_len, &sk_len, &ct_len) ||
      caml_string_length(ct) != ct_len || caml_string_length(ss) != 32 ||
      caml_string_length(pk) != pk_len || caml_string_length(coins) != 32)
    CAMLreturn(Val_int(-1));
  switch (Int_val(level)) {
    case 0: rc = PQCP_MLKEM_NATIVE_MLKEM512_enc_derand(
        (uint8_t *)Bytes_val(ct), (uint8_t *)Bytes_val(ss),
        (const uint8_t *)Bytes_val(pk), (const uint8_t *)Bytes_val(coins)); break;
    case 1: rc = PQCP_MLKEM_NATIVE_MLKEM768_enc_derand(
        (uint8_t *)Bytes_val(ct), (uint8_t *)Bytes_val(ss),
        (const uint8_t *)Bytes_val(pk), (const uint8_t *)Bytes_val(coins)); break;
    case 2: rc = PQCP_MLKEM_NATIVE_MLKEM1024_enc_derand(
        (uint8_t *)Bytes_val(ct), (uint8_t *)Bytes_val(ss),
        (const uint8_t *)Bytes_val(pk), (const uint8_t *)Bytes_val(coins)); break;
  }
  CAMLreturn(Val_int(rc));
}

CAMLprim value caml_mlkem_dec(value level, value ss, value ct, value sk)
{
  CAMLparam4(level, ss, ct, sk);
  mlsize_t pk_len, sk_len, ct_len;
  int rc = -1;
  if (!sizes(Int_val(level), &pk_len, &sk_len, &ct_len) ||
      caml_string_length(ss) != 32 || caml_string_length(ct) != ct_len ||
      caml_string_length(sk) != sk_len) CAMLreturn(Val_int(-1));
  switch (Int_val(level)) {
    case 0: rc = PQCP_MLKEM_NATIVE_MLKEM512_dec(
        (uint8_t *)Bytes_val(ss), (const uint8_t *)Bytes_val(ct),
        (const uint8_t *)Bytes_val(sk)); break;
    case 1: rc = PQCP_MLKEM_NATIVE_MLKEM768_dec(
        (uint8_t *)Bytes_val(ss), (const uint8_t *)Bytes_val(ct),
        (const uint8_t *)Bytes_val(sk)); break;
    case 2: rc = PQCP_MLKEM_NATIVE_MLKEM1024_dec(
        (uint8_t *)Bytes_val(ss), (const uint8_t *)Bytes_val(ct),
        (const uint8_t *)Bytes_val(sk)); break;
  }
  CAMLreturn(Val_int(rc));
}
