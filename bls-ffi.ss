;;; -*- Scheme -*-
;;;; Gerbil FFI for blst
;;
;; Implementation of BLS12-381

(export
  blst-pubkey<-bytes
  bytes<-blst-pubkey
  blst-signature<-bytes
  bytes<-blst-signature
  verify-blst-signature
  make-blst-signature
  verify-blst-seckey
  blst-pubkey<-seckey
  blst-aggregate-signatures
  blst-aggregate-public-keys
  blst-keygen
  blst-scalar-alloc
  blst-scalar-serialize
  blst-scalar-deserialize)

(import
  :std/ffi
  :std/assert
  :std/vector/u8vector

  :std/encoding/hex
  :clan/base)

(C-declare #<<END-C
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>
#include <blst.h>

#ifndef ___HAVE_FFI_U8VECTOR
#define ___HAVE_FFI_U8VECTOR
#define U8_DATA(obj) ___CAST (___U8*, ___BODY_AS (obj, ___tSUBTYPED))
#define U8_LEN(obj) ___HD_BYTES (___HEADER (obj))
#endif

static ___SCMOBJ ffi_release_blst_p1 (void *ptr)
{
  free(ptr);
  return ___FIX (___NO_ERR);
}

static ___SCMOBJ ffi_release_blst_p2 (void *ptr)
{
  free(ptr);
  return ___FIX (___NO_ERR);
}

static ___SCMOBJ ffi_release_blst_scalar (void *ptr)
{
  free(ptr);
  return ___FIX (___NO_ERR);
}

static blst_p1* ffi_blst_p1_alloc (void)
{
  return calloc(1, sizeof(blst_p1));
}

static blst_p2* ffi_blst_p2_alloc (void)
{
  return calloc(1, sizeof(blst_p2));
}

static blst_scalar* ffi_blst_scalar_alloc (void)
{
  return calloc(1, sizeof(blst_scalar));
}

static int ffi_blst_keygen(blst_scalar *sk, ___SCMOBJ ikm)
{
  if (U8_LEN(ikm) < 32) return 0;
  blst_keygen(sk, U8_DATA(ikm), U8_LEN(ikm), NULL, 0);
  return 1;
}

static void ffi_blst_sign(blst_p2 *sig, const blst_scalar *sk, ___SCMOBJ msg)
{
  const byte DST[] = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
  blst_hash_to_g2(sig, U8_DATA(msg), U8_LEN(msg), DST, sizeof(DST)-1, NULL, 0);
  blst_sign_pk_in_g1(sig, sig, sk);
}

static int ffi_blst_verify(const blst_p2 *sig, const blst_p1 *pk, ___SCMOBJ msg)
{
  blst_p1_affine pk_aff;
  blst_p2_affine sig_aff;
  blst_p1_to_affine(&pk_aff, pk);
  blst_p2_to_affine(&sig_aff, sig);
  
  const byte DST[] = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
  return blst_core_verify_pk_in_g1(&pk_aff, &sig_aff, 1,
                                  U8_DATA(msg), U8_LEN(msg), 
                                  DST, sizeof(DST)-1,
                                  NULL, 0) == BLST_SUCCESS;
}

static void ffi_blst_p1_serialize(___SCMOBJ out, const blst_p1* p) {
  blst_p1_affine p1_aff;
  blst_p1_to_affine(&p1_aff, p);
  blst_p1_affine_compress(U8_DATA(out), &p1_aff);
}

static void ffi_blst_p2_serialize(___SCMOBJ out, const blst_p2 *p2)
{
  blst_p2_affine p2_aff;
  blst_p2_to_affine(&p2_aff, p2);
  blst_p2_affine_compress(U8_DATA(out), &p2_aff);
}

static int ffi_blst_p1_deserialize(blst_p1 *p1, ___SCMOBJ in) {
  blst_p1_affine p1_aff;
  if (blst_p1_uncompress(&p1_aff, U8_DATA(in)) != BLST_SUCCESS ||
      !blst_p1_affine_in_g1(&p1_aff) || blst_p1_affine_is_inf(&p1_aff)) return 0;
  blst_p1_from_affine(p1, &p1_aff);
  return 1;
}

static int ffi_blst_p2_deserialize(blst_p2 *p2, ___SCMOBJ in)
{
  blst_p2_affine p2_aff;
  if (blst_p2_uncompress(&p2_aff, U8_DATA(in)) != BLST_SUCCESS ||
      !blst_p2_affine_in_g2(&p2_aff) || blst_p2_affine_is_inf(&p2_aff)) return 0;
  blst_p2_from_affine(p2, &p2_aff);
  return 1;
}

static void ffi_blst_p2_aggregate(blst_p2 *out, const blst_p2 *in)
{
  blst_p2_add_or_double(out, out, in);
}

static void ffi_blst_p1_aggregate(blst_p1 *out, const blst_p1 *in)
{
  blst_p1_add_or_double(out, out, in);
}

static void ffi_blst_scalar_serialize(___SCMOBJ out, const blst_scalar* s) {
  blst_bendian_from_scalar(U8_DATA(out), s);
}

static int ffi_blst_scalar_deserialize(blst_scalar* s, ___SCMOBJ in) {
  if (U8_LEN(in) != 32) return 0;
  blst_scalar_from_bendian(s, U8_DATA(in));
  return blst_sk_check(s);
}

END-C
)

(def-C-type blst-p1 "blst_p1")
(def-C-type blst-p1* (pointer blst-p1 (blst-p1*) "ffi_release_blst_p1"))
(def-C-type blst-p2 "blst_p2")
(def-C-type blst-p2* (pointer blst-p2 (blst-p2*) "ffi_release_blst_p2"))
(def-C-type blst-scalar "blst_scalar")
(def-C-type blst-scalar* (pointer blst-scalar (blst-scalar*) "ffi_release_blst_scalar"))

(def-C-lambda blst-p1-alloc () blst-p1* "ffi_blst_p1_alloc")
(def-C-lambda blst-p2-alloc () blst-p2* "ffi_blst_p2_alloc")
(def-C-lambda blst-scalar-alloc () blst-scalar* "ffi_blst_scalar_alloc")

(def-C-lambda raw-blst-keygen (blst-scalar* scheme-object) int "ffi_blst_keygen")
(def-C-lambda blst-sk-to-pk (blst-p1* blst-scalar*) void "blst_sk_to_pk_in_g1")
(def-C-lambda blst-sign (blst-p2* blst-scalar* scheme-object) void "ffi_blst_sign")
(def-C-lambda blst-verify (blst-p2* blst-p1* scheme-object) int "ffi_blst_verify")

(def-C-lambda blst-p1-serialize (scheme-object blst-p1*) void "ffi_blst_p1_serialize")
(def-C-lambda blst-p2-serialize (scheme-object blst-p2*) void "ffi_blst_p2_serialize")
(def-C-lambda blst-p1-deserialize (blst-p1* scheme-object) int "ffi_blst_p1_deserialize")
(def-C-lambda blst-p2-deserialize (blst-p2* scheme-object) int "ffi_blst_p2_deserialize")

(def-C-lambda p1-infinity? (blst-p1*) bool "blst_p1_is_inf")
(def-C-lambda blst-p1-aggregate (blst-p1* blst-p1*) void "ffi_blst_p1_aggregate")
(def-C-lambda p2-infinity? (blst-p2*) bool "blst_p2_is_inf")
(def-C-lambda blst-p2-aggregate (blst-p2* blst-p2*) void "ffi_blst_p2_aggregate")
(def-C-lambda raw-scalar-serialize (scheme-object blst-scalar*) void "ffi_blst_scalar_serialize")
(def-C-lambda scalar-decode (blst-scalar* scheme-object) int "ffi_blst_scalar_deserialize")



;; Create context just once
(def blst-mutex (make-mutex 'blst))

(def (bytes48? x) (and (u8vector? x) (= (u8vector-length x) 48)))
(def (bytes96? x) (and (u8vector? x) (= (u8vector-length x) 96)))

(defrule (with-blst-mutex f a ...)
  (with-lock blst-mutex (lambda () (f a ...))))

(def (new-blst-p1)
  (or (blst-p1-alloc) (error "failed malloc of blst_p1")))

(def (new-blst-p2)
  (or (blst-p2-alloc) (error "failed malloc of blst_p2")))

(def (new-blst-scalar)
  (or (blst-scalar-alloc) (error "failed malloc of blst_scalar")))

;; : PublicKey <- Bytes
(def (blst-pubkey<-bytes bytes)
  (unless (bytes48? bytes)
    (error "bad bytes length" 'blst-pubkey<-bytes bytes))
  (def pubkey (new-blst-p1))
  (unless (= 1 (blst-p1-deserialize pubkey bytes)) (error "Invalid BLS public key"))
  pubkey)

;; : Bytes <- PublicKey
(def (bytes<-blst-pubkey pubkey)
  (def bytes (make-u8vector 48))
  (with-blst-mutex blst-p1-serialize bytes pubkey)
  bytes)

;; : Signature <- Bytes
(def (blst-signature<-bytes bytes)
  (unless (bytes96? bytes)
    (error "bad bytes length" 'blst-signature<-bytes bytes))
  (def sig (new-blst-p2))
  (unless (= 1 (blst-p2-deserialize sig bytes)) (error "Invalid BLS signature"))
  sig)

;; : Bytes <- Signature
(def (bytes<-blst-signature sig)
  (def bytes (make-u8vector 96))
  (blst-p2-serialize bytes sig)
  bytes)

;; : Bool <- Signature Bytes PublicKey
(def (verify-blst-signature sig msg pubkey)
  (assert! (u8vector? msg))
  (= 1 (with-blst-mutex blst-verify sig pubkey msg)))

;; : Signature <- Bytes SecretKey
(def (make-blst-signature msg seckey)
  (def sig (new-blst-p2))
  (assert! (u8vector? msg))
  (def scalar (new-blst-scalar))
  (blst-scalar-deserialize scalar seckey)
  (with-blst-mutex blst-sign sig scalar msg)
  sig)

;; : Bool <- SecretKey
(def (verify-blst-seckey seckey)
  (and (u8vector? seckey) (= 32 (u8vector-length seckey))
       (= 1 (scalar-decode (new-blst-scalar) seckey))))

(def (blst-scalar-deserialize scalar bytes)
  (unless (and (u8vector? bytes) (= 32 (u8vector-length bytes))
               (= 1 (scalar-decode scalar bytes)))
    (error "Invalid BLS secret key")))

;; : PublicKey <- SecretKey
(def (blst-pubkey<-seckey seckey)
  (def scalar (new-blst-scalar))
  (blst-scalar-deserialize scalar seckey)
  (def pubkey (new-blst-p1))
  (with-blst-mutex blst-sk-to-pk pubkey scalar)
  pubkey)

;; : Signature <- (Vector Signature)
(def (blst-aggregate-signatures sig-vector)
  (unless (and (vector? sig-vector) (positive? (vector-length sig-vector)))
    (error "Expected a nonempty vector of signatures"))
  (def result (new-blst-p2))
  (for-each (lambda (sig) (with-blst-mutex blst-p2-aggregate result sig))
            (vector->list sig-vector))
  (when (p2-infinity? result) (error "BLS aggregate is the point at infinity"))
  result)

;; : PublicKey <- (Vector PublicKey)
(def (blst-aggregate-public-keys pk-vector)
  (unless (and (vector? pk-vector) (positive? (vector-length pk-vector)))
    (error "Expected a nonempty vector of public-keys"))
  (def result (new-blst-p1))
  (for-each (lambda (pk) (with-blst-mutex blst-p1-aggregate result pk))
            (vector->list pk-vector))
  (when (p1-infinity? result) (error "BLS aggregate is the point at infinity"))
  result)

(def (blst-keygen sk ikm)
  (unless (and (u8vector? ikm) (>= (u8vector-length ikm) 32))
    (error "BLS key generation needs at least 32 bytes"))
  (raw-blst-keygen sk ikm))

(def (blst-scalar-serialize bytes sk)
  (unless (and (u8vector? bytes) (= 32 (u8vector-length bytes)))
    (error "Expected a 32-byte scalar buffer"))
  (raw-scalar-serialize bytes sk))
