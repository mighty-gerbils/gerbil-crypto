;;; -*- Scheme -*-
;;;; Gerbil FFI for secp256k1
;;
;; To be linked with libsecp256k1: -lsecp256k1

;; TODO: use opaque objects, not arrays, for secret keys and for signatures,
;; and only allow importing / exporting the data as array via marshalling to a standard format.

(export
  secp256k1-pubkey<-bytes
  bytes<-secp256k1-pubkey
  secp256k1-signature<-bytes/compact
  secp256k1-signature<-bytes/der
  bytes<-secp256k1-signature/der
  bytes<-secp256k1-signature/compact
  verify-secp256k1-signature
  normalize-secp256k1-signature
  make-secp256k1-signature
  verify-secp256k1-seckey
  secp256k1-pubkey<-seckey
  negate-secp256k1-seckey!
  negate-secp256k1-pubkey!
  secp256k1-seckey-tweak-add!
  secp256k1-pubkey-tweak-add!
  secp256k1-seckey-tweak-mul!
  secp256k1-pubkey-tweak-mul!
  secp256k1-context-randomize!
  secp256k1-pubkey-combine
  secp256k1-recoverable-signature<-bytes
  convert-secp256k1-recoverable-signature
  bytes<-secp256k1-recoverable-signature
  make-secp256k1-recoverable-signature
  secp256k1-recover)

(import
  (only-in :std/crypto/random random-bytes)
  :std/ffi
  :std/assert
  :std/vector/u8vector

  :std/encoding/hex
  :clan/base)

(C-declare #<<END-C
#include <string.h>
#include <stdlib.h>

#include <secp256k1.h>
#include <secp256k1_recovery.h>

#ifndef ___HAVE_FFI_U8VECTOR
#define ___HAVE_FFI_U8VECTOR
#define U8_DATA(obj) ___CAST (___U8*, ___BODY_AS (obj, ___tSUBTYPED))
#define U8_LEN(obj) ___HD_BYTES (___HEADER (obj))
#endif

static ___SCMOBJ ffi_release_secp256k1_context (void *ptr)
{
  secp256k1_context_destroy ((secp256k1_context*)ptr);
  return ___FIX (___NO_ERR);
}

static ___SCMOBJ ffi_release_secp256k1_value(void *ptr)
{
  free(ptr);
  return ___FIX(___NO_ERR);
}

static secp256k1_pubkey* ffi_secp256k1_ec_pubkey_alloc (void)
{
  return malloc(sizeof(secp256k1_pubkey));
}

static int ffi_secp256k1_ec_pubkey_parse
  (secp256k1_context* ctx, secp256k1_pubkey* pubkey, ___SCMOBJ in)
{
  return secp256k1_ec_pubkey_parse(ctx, pubkey, U8_DATA(in), U8_LEN(in));
}

static int ffi_secp256k1_ec_pubkey_serialize
  (secp256k1_context* ctx, ___SCMOBJ out, secp256k1_pubkey* pubkey)
{
  size_t size = U8_LEN(out);
  int flags = (size == 33) ? SECP256K1_EC_COMPRESSED : SECP256K1_EC_UNCOMPRESSED;
  secp256k1_ec_pubkey_serialize(ctx, U8_DATA(out), &size, pubkey, flags);
  return size;
}

static secp256k1_ecdsa_signature* ffi_secp256k1_ecdsa_signature_alloc(void)
{
  return malloc(sizeof(secp256k1_ecdsa_signature));
}

static int ffi_secp256k1_ecdsa_signature_parse_der
  (secp256k1_context* ctx, secp256k1_ecdsa_signature* sig, ___SCMOBJ in)
{
  return secp256k1_ecdsa_signature_parse_der(ctx, sig, U8_DATA(in), U8_LEN(in));
}

static int ffi_secp256k1_ecdsa_signature_parse_compact
  (secp256k1_context* ctx, secp256k1_ecdsa_signature* sig, ___SCMOBJ in) // u8vector(64)
{
  return secp256k1_ecdsa_signature_parse_compact(ctx, sig, U8_DATA(in));
}

static int ffi_secp256k1_ecdsa_signature_serialize_der
  (secp256k1_context* ctx, ___SCMOBJ out, secp256k1_ecdsa_signature* sig)
{
  size_t size = U8_LEN(out);
  int ret = secp256k1_ecdsa_signature_serialize_der(ctx, U8_DATA(out), &size, sig);
  return size << 1 | (ret&1); // |
}

static int ffi_secp256k1_ecdsa_signature_serialize_compact
  (secp256k1_context* ctx, ___SCMOBJ out, secp256k1_ecdsa_signature* sig) // u8vector(64)
{
  return secp256k1_ecdsa_signature_serialize_compact(ctx, U8_DATA(out), sig);
}

static int ffi_secp256k1_ecdsa_verify(const secp256k1_context* ctx, const secp256k1_ecdsa_signature *sig, ___SCMOBJ msg32, const secp256k1_pubkey *pubkey)
{
  return secp256k1_ecdsa_verify(ctx, sig, U8_DATA(msg32), pubkey);
}

static int ffi_secp256k1_ecdsa_sign(const secp256k1_context* ctx, secp256k1_ecdsa_signature *signature, ___SCMOBJ msg32, ___SCMOBJ seckey)
{
  return secp256k1_ecdsa_sign(ctx, signature, U8_DATA(msg32), U8_DATA(seckey), NULL, NULL);
}

static int ffi_secp256k1_ec_seckey_verify(const secp256k1_context* ctx, ___SCMOBJ seckey)
{
  return secp256k1_ec_seckey_verify(ctx, U8_DATA(seckey));
}

static int ffi_secp256k1_ec_pubkey_create(const secp256k1_context* ctx, secp256k1_pubkey *pubkey, ___SCMOBJ seckey)
{
  return secp256k1_ec_pubkey_create(ctx, pubkey, U8_DATA(seckey));
}

static int ffi_secp256k1_ec_seckey_negate(const secp256k1_context* ctx, ___SCMOBJ seckey)
{
  return secp256k1_ec_seckey_negate(ctx, U8_DATA(seckey));
}

static int ffi_secp256k1_ec_seckey_tweak_add(const secp256k1_context* ctx, ___SCMOBJ seckey, ___SCMOBJ tweak)
{
  return secp256k1_ec_seckey_tweak_add(ctx, U8_DATA(seckey), U8_DATA(tweak));
}

static int ffi_secp256k1_ec_pubkey_tweak_add(const secp256k1_context* ctx, secp256k1_pubkey *pubkey, ___SCMOBJ tweak)
{
  secp256k1_pubkey result = *pubkey;
  int ok = secp256k1_ec_pubkey_tweak_add(ctx, &result, U8_DATA(tweak));
  if (ok) *pubkey = result;
  return ok;
}

static int ffi_secp256k1_ec_seckey_tweak_mul(const secp256k1_context* ctx, ___SCMOBJ seckey, ___SCMOBJ tweak)
{
  return secp256k1_ec_seckey_tweak_mul(ctx, U8_DATA(seckey), U8_DATA(tweak));
}

static int ffi_secp256k1_ec_pubkey_tweak_mul(const secp256k1_context* ctx, secp256k1_pubkey *pubkey, ___SCMOBJ tweak)
{
  secp256k1_pubkey result = *pubkey;
  int ok = secp256k1_ec_pubkey_tweak_mul(ctx, &result, U8_DATA(tweak));
  if (ok) *pubkey = result;
  return ok;
}

// NB: obj is supposed to be a u8vector of length 32
static int ffi_secp256k1_context_randomize (secp256k1_context* ctx, ___SCMOBJ obj)
{
  return secp256k1_context_randomize(ctx, U8_DATA(obj));
}

static int ffi_secp256k1_ec_pubkey_combine(const secp256k1_context* ctx, secp256k1_pubkey *out, ___SCMOBJ ins)
{
  const secp256k1_pubkey* cpks[1024];
  int size = ___INT(___VECTORLENGTH(ins));
  int count;
  if (size > 1024) { return 0; }
  for (count = 0; count < size; count++) {
        cpks[count] = ___CAST(secp256k1_pubkey*,___FIELD(FOREIGN,___VECTORREF(ins,___FIX(count)),___FOREIGN_PTR));
    if (cpks[count] == NULL) return 0;
  }
  return secp256k1_ec_pubkey_combine(ctx, out, cpks, size);
}

/* Scheme represents a recoverable signature as compact r,s followed by recid. */
static int load_recoverable(const secp256k1_context *ctx,
                            secp256k1_ecdsa_recoverable_signature *sig, ___SCMOBJ bytes)
{
  int recid = U8_DATA(bytes)[64];
  return recid <= 3 && secp256k1_ecdsa_recoverable_signature_parse_compact(
      ctx, sig, U8_DATA(bytes), recid);
}

static int ffi_secp256k1_ecdsa_recoverable_signature_parse_compact
  (const secp256k1_context *ctx, ___SCMOBJ out, ___SCMOBJ compact, int recid)
{
  secp256k1_ecdsa_recoverable_signature sig;
  if (!secp256k1_ecdsa_recoverable_signature_parse_compact(ctx, &sig, U8_DATA(compact), recid)) return 0;
  memcpy(U8_DATA(out), U8_DATA(compact), 64);
  U8_DATA(out)[64] = recid;
  return 1;
}

static int ffi_secp256k1_ecdsa_recoverable_signature_convert
  (const secp256k1_context *ctx, secp256k1_ecdsa_signature *out, ___SCMOBJ bytes)
{
  secp256k1_ecdsa_recoverable_signature sig;
  return load_recoverable(ctx, &sig, bytes) && secp256k1_ecdsa_recoverable_signature_convert(ctx, out, &sig);
}

static int ffi_secp256k1_ecdsa_recoverable_signature_serialize_compact
  (const secp256k1_context *ctx, ___SCMOBJ out, ___SCMOBJ bytes)
{
  secp256k1_ecdsa_recoverable_signature sig;
  if (!load_recoverable(ctx, &sig, bytes)) return 0;
  int recid;
  if (!secp256k1_ecdsa_recoverable_signature_serialize_compact(ctx, U8_DATA(out), &recid, &sig)) return 0;
  return (recid << 1) | 1;
}

static int ffi_secp256k1_ecdsa_sign_recoverable
  (const secp256k1_context *ctx, ___SCMOBJ out, ___SCMOBJ msg32, ___SCMOBJ seckey)
{
  secp256k1_ecdsa_recoverable_signature sig;
  int recid;
  if (!secp256k1_ecdsa_sign_recoverable(ctx, &sig, U8_DATA(msg32), U8_DATA(seckey), NULL, NULL)
      || !secp256k1_ecdsa_recoverable_signature_serialize_compact(ctx, U8_DATA(out), &recid, &sig)) return 0;
  U8_DATA(out)[64] = recid;
  return 1;
}

static int ffi_secp256k1_ecdsa_recover
  (const secp256k1_context *ctx, secp256k1_pubkey *out, ___SCMOBJ bytes, ___SCMOBJ msg32)
{
  secp256k1_ecdsa_recoverable_signature sig;
  return load_recoverable(ctx, &sig, bytes) && secp256k1_ecdsa_recover(ctx, out, &sig, U8_DATA(msg32));
}

END-C
)

(def-C-type secp256k1-context "secp256k1_context")
(def-C-type secp256k1-context*
               (pointer secp256k1-context (secp256k1-context*) "ffi_release_secp256k1_context"))
(def-C-type secp256k1-pubkey "secp256k1_pubkey")
(def-C-type secp256k1-pubkey* (pointer secp256k1-pubkey (secp256k1-pubkey*) "ffi_release_secp256k1_value"))
(def-C-type secp256k1-ecdsa-signature "secp256k1_ecdsa_signature")
(def-C-type secp256k1-ecdsa-signature* (pointer secp256k1-ecdsa-signature (secp256k1-ecdsa-signature*) "ffi_release_secp256k1_value"))
;(def-C-type secp256k1-seckey "unsigned char[32]")
;(def-C-type secp256k1-tweak "unsigned char[32]")
(def-C-type secp256k1-ecdsa-recoverable-signature "secp256k1_ecdsa_recoverable_signature")

;; flags to pass to secp256k1_context_create
(def-C-const SECP256K1_CONTEXT_NONE)
(def-C-const SECP256K1_CONTEXT_VERIFY)
(def-C-const SECP256K1_CONTEXT_SIGN)
;; flags for 33-byte vs 65-byte pubkeys / signatures
;(def-C-const SECP256K1_EC_COMPRESSED)
;(def-C-const SECP256K1_EC_UNCOMPRESSED)

(def-C-lambda secp256k1-context-create
  (int) secp256k1-context*
  "secp256k1_context_create")
(def-C-lambda secp256k1-context-randomize
  (secp256k1-context* scheme-object) int ;; -> bool
  "ffi_secp256k1_context_randomize")
(def-C-lambda secp256k1-context-clone
  (secp256k1-context*) secp256k1-context*
  "secp256k1_context_clone") ;; TODO: error when NULL ?

(def-C-lambda secp256k1-ec-pubkey-alloc
  () secp256k1-pubkey*
  "ffi_secp256k1_ec_pubkey_alloc")
(def-C-lambda secp256k1-ec-pubkey-parse
  (secp256k1-context* secp256k1-pubkey* scheme-object) int ;; u8vector -> bool
  "ffi_secp256k1_ec_pubkey_parse")
(def-C-lambda secp256k1-ec-pubkey-serialize
  (secp256k1-context* scheme-object secp256k1-pubkey*) int ;; ... u8vector ... -> bool ;; flags implicit
  "ffi_secp256k1_ec_pubkey_serialize")
(def-C-lambda secp256k1-ecdsa-signature-parse-der
  (secp256k1-context* secp256k1-ecdsa-signature* scheme-object) int
  "ffi_secp256k1_ecdsa_signature_parse_der")
(def-C-lambda secp256k1-ecdsa-signature-parse-compact
  (secp256k1-context* secp256k1-ecdsa-signature* scheme-object) int
  "ffi_secp256k1_ecdsa_signature_parse_compact")
(def-C-lambda secp256k1-ecdsa-signature-serialize-der
  (secp256k1-context* scheme-object secp256k1-ecdsa-signature*) int
  "ffi_secp256k1_ecdsa_signature_serialize_der")
(def-C-lambda secp256k1-ecdsa-signature-serialize-compact
  (secp256k1-context* scheme-object secp256k1-ecdsa-signature*) int
  "ffi_secp256k1_ecdsa_signature_serialize_compact")

(def-C-lambda secp256k1-ecdsa-signature-alloc
  () secp256k1-ecdsa-signature*
  "ffi_secp256k1_ecdsa_signature_alloc")
(def-C-lambda secp256k1-ecdsa-verify
  (secp256k1-context* secp256k1-ecdsa-signature* scheme-object secp256k1-pubkey*) int
  "ffi_secp256k1_ecdsa_verify")
(def-C-lambda secp256k1-ecdsa-signature-normalize
  (secp256k1-context* secp256k1-ecdsa-signature* secp256k1-ecdsa-signature*) int
  "secp256k1_ecdsa_signature_normalize")
(def-C-lambda secp256k1-ecdsa-sign
  (secp256k1-context* secp256k1-ecdsa-signature* scheme-object scheme-object) int
  "ffi_secp256k1_ecdsa_sign")

(def-C-lambda secp256k1-ec-seckey-verify
  (secp256k1-context* scheme-object) int ;; -> bool
  "ffi_secp256k1_ec_seckey_verify")
(def-C-lambda secp256k1-ec-pubkey-create
  (secp256k1-context* secp256k1-pubkey* scheme-object) int ;; -> bool
  "ffi_secp256k1_ec_pubkey_create")
(def-C-lambda secp256k1-ec-seckey-negate
  (secp256k1-context* scheme-object) int
  "ffi_secp256k1_ec_seckey_negate")
(def-C-lambda secp256k1-ec-pubkey-negate
  (secp256k1-context* secp256k1-pubkey*) int
  "secp256k1_ec_pubkey_negate")
(def-C-lambda secp256k1-ec-seckey-tweak-add
  (secp256k1-context* scheme-object scheme-object) int ;; -> bool
  "ffi_secp256k1_ec_seckey_tweak_add")
(def-C-lambda secp256k1-ec-pubkey-tweak-add
  (secp256k1-context* secp256k1-pubkey* scheme-object) int ;; -> bool
  "ffi_secp256k1_ec_pubkey_tweak_add")
(def-C-lambda secp256k1-ec-seckey-tweak-mul
  (secp256k1-context* scheme-object scheme-object) int ;; -> bool
  "ffi_secp256k1_ec_seckey_tweak_mul")
(def-C-lambda secp256k1-ec-pubkey-tweak-mul
  (secp256k1-context* secp256k1-pubkey* scheme-object) int ;; -> bool
  "ffi_secp256k1_ec_pubkey_tweak_mul")
(def-C-lambda secp256k1-ec-pubkey-combine
  (secp256k1-context* secp256k1-pubkey* scheme-object) int ;; -> bool
  "ffi_secp256k1_ec_pubkey_combine")

(def-C-lambda secp256k1-ecdsa-recoverable-signature-parse-compact
  (secp256k1-context* scheme-object scheme-object int) int
  "ffi_secp256k1_ecdsa_recoverable_signature_parse_compact")
(def-C-lambda secp256k1-ecdsa-recoverable-signature-convert
  (secp256k1-context* secp256k1-ecdsa-signature* scheme-object) int
  "ffi_secp256k1_ecdsa_recoverable_signature_convert")
(def-C-lambda secp256k1-ecdsa-recoverable-signature-serialize-compact
  (secp256k1-context* scheme-object scheme-object) int
  "ffi_secp256k1_ecdsa_recoverable_signature_serialize_compact")
(def-C-lambda secp256k1-ecdsa-sign-recoverable
  (secp256k1-context* scheme-object scheme-object scheme-object) int
  "ffi_secp256k1_ecdsa_sign_recoverable")
(def-C-lambda secp256k1-ecdsa-recover
  (secp256k1-context* secp256k1-pubkey* scheme-object scheme-object) int
  "ffi_secp256k1_ecdsa_recover")



(def secp256k1-ctx
  (let (ctx (secp256k1-context-create (bitwise-ior SECP256K1_CONTEXT_VERIFY SECP256K1_CONTEXT_SIGN)))
    (unless (and ctx (= 1 (secp256k1-context-randomize ctx (random-bytes 32))))
      (error "Cannot initialize secp256k1 signing context"))
    ctx))

(def secp256k1-mutex (make-mutex 'secp256k1))

(def (bytesN? x n) (and (u8vector? x) (= (u8vector-length x) n)))
(def (bytes32? x) (bytesN? x 32))
(def (bytes33? x) (bytesN? x 33))
(def (bytes64? x) (bytesN? x 64))
(def (bytes65? x) (bytesN? x 65))

(defrule (with-secp256k1-ctx f a ...)
  (with-lock secp256k1-mutex (lambda () (f secp256k1-ctx a ...))))
(defrule (with-secp256k1-ctx/check f a ...)
  (let ((n (with-secp256k1-ctx f a ...)))
    (if (even? n) (error "secp256k1 error" 'f) (fxarithmetic-shift n -1))))

(def (new-secp256k1-pubkey)
  (or (secp256k1-ec-pubkey-alloc) (error "failed malloc of pubkey")))

;; : Pubkey <- Bytes
(def (secp256k1-pubkey<-bytes bytes)
  (unless (or (bytes33? bytes) (bytes65? bytes))
    (error "bad bytes length" 'secp256k1-pubkey<-bytes bytes))
  (def pubkey (new-secp256k1-pubkey))
  (with-secp256k1-ctx/check secp256k1-ec-pubkey-parse pubkey bytes)
  pubkey)

;; : Bytes <- Pubkey Bool
(def (bytes<-secp256k1-pubkey pubkey (compressed? #f))
  (def bytes (make-u8vector (if compressed? 33 65)))
  (with-secp256k1-ctx secp256k1-ec-pubkey-serialize bytes pubkey)
  bytes)

(def (new-secp256k1-signature)
  (or (secp256k1-ecdsa-signature-alloc) (error "failed malloc of ecdsa-signature")))

;; Sig <- Bytes64
(def (secp256k1-signature<-bytes/compact bytes)
  (assert! (bytes64? bytes))
  (def sig (new-secp256k1-signature))
  (with-secp256k1-ctx/check secp256k1-ecdsa-signature-parse-compact sig bytes)
  sig)

;; : Sig <- Bytes
(def (secp256k1-signature<-bytes/der bytes)
  (assert! (u8vector? bytes))
  (def sig (new-secp256k1-signature))
  (with-secp256k1-ctx/check secp256k1-ecdsa-signature-parse-der sig bytes)
  sig)

;; : Bytes <- Sig
(def (bytes<-secp256k1-signature/der sig)
  (def bytes (make-u8vector 72))
  (def len (with-secp256k1-ctx/check secp256k1-ecdsa-signature-serialize-der bytes sig))
  (if (= len 72) bytes (subu8vector bytes 0 len)))

;; : Bytes64 <- Sig
(def (bytes<-secp256k1-signature/compact sig)
  (def bytes (make-u8vector 64))
  (with-secp256k1-ctx secp256k1-ecdsa-signature-serialize-compact bytes sig)
  bytes)

;; : Bool <- Sig Bytes32 Pubkey
(def (verify-secp256k1-signature sig msg32 pubkey)
  (assert! (bytes32? msg32))
  (= 1 (with-secp256k1-ctx secp256k1-ecdsa-verify sig msg32 pubkey)))

;; Return two values: a boolean that is true if the previous signature was *not* normalized,
;; and the normalized signature
;; : Bool Sig <- Sig
(def (normalize-secp256k1-signature sigin)
  (def sigout (new-secp256k1-signature))
  (values (= 1 (with-secp256k1-ctx secp256k1-ecdsa-signature-normalize sigout sigin)) sigout))

;; : Sig <- Bytes32 Seckey
(def (make-secp256k1-signature msg32 seckey)
  (assert! (and (bytes32? msg32) (bytes32? seckey)))
  (def sig (new-secp256k1-signature))
  (with-secp256k1-ctx/check secp256k1-ecdsa-sign sig msg32 seckey)
  sig)

;; : Bool <- Seckey
(def (verify-secp256k1-seckey seckey)
  (assert! (bytes32? seckey))
  (= 1 (with-secp256k1-ctx secp256k1-ec-seckey-verify seckey)))

;; : Pubkey <- Seckey
(def (secp256k1-pubkey<-seckey seckey)
  (assert! (bytes32? seckey))
  (def pubkey (new-secp256k1-pubkey))
  (with-secp256k1-ctx/check secp256k1-ec-pubkey-create pubkey seckey)
  pubkey)

(defrule (update-seckey! operation seckey arg ...)
  (with-lock secp256k1-mutex
    (lambda ()
      (let (copy (u8vector-copy seckey))
        (try
         (let (status (operation secp256k1-ctx copy arg ...))
           (unless (= status 1) (error "secp256k1 error" 'operation))
           (subu8vector-move! copy 0 32 seckey 0)
           0) ;; Match the result of with-secp256k1-ctx/check on success.
         (finally (u8vector-fill! copy 0)))))))

;; <- Seckey
(def (negate-secp256k1-seckey! seckey)
  (assert! (bytes32? seckey))
  (update-seckey! secp256k1-ec-seckey-negate seckey))

;; <- Pubkey
(def (negate-secp256k1-pubkey! pubkey)
  (with-secp256k1-ctx/check secp256k1-ec-pubkey-negate pubkey))

;; <- Seckey Bytes32
(def (secp256k1-seckey-tweak-add! seckey tweak32)
  (assert! (and (bytes32? seckey) (bytes32? tweak32)))
  (update-seckey! secp256k1-ec-seckey-tweak-add seckey tweak32))

;; <- Pubkey Bytes32
(def (secp256k1-pubkey-tweak-add! pubkey tweak32)
  (assert! (bytes32? tweak32))
  (with-secp256k1-ctx/check secp256k1-ec-pubkey-tweak-add pubkey tweak32))

;; <- Seckey Bytes32
(def (secp256k1-seckey-tweak-mul! seckey tweak32)
  (assert! (and (bytes32? seckey) (bytes32? tweak32)))
  (update-seckey! secp256k1-ec-seckey-tweak-mul seckey tweak32))

;; <- Pubkey Bytes32
(def (secp256k1-pubkey-tweak-mul! pubkey tweak32)
  (assert! (and (bytes32? tweak32)))
  (with-secp256k1-ctx/check secp256k1-ec-pubkey-tweak-mul pubkey tweak32))

;; <- Bytes32
(def (secp256k1-context-randomize! seed32)
  (assert! (bytes32? seed32))
  (with-secp256k1-ctx/check secp256k1-context-randomize seed32))

;; Pubkey <- (Vector Pubkey)
(def (secp256k1-pubkey-combine keys)
  (assert! (and (vector? keys) (<= 1 (vector-length keys) 1024)))
  (def pubkey-vector (vector-copy keys))
  (assert! (andmap (lambda (key)
                     (and (foreign? key) (equal? (foreign-tags key) '(secp256k1-pubkey*))))
                   (vector->list pubkey-vector)))
  (def pubkey (new-secp256k1-pubkey))
  (with-secp256k1-ctx/check secp256k1-ec-pubkey-combine pubkey pubkey-vector)
  pubkey)

;; RSig <- Bytes64 UInt2
(def (secp256k1-recoverable-signature<-bytes bytes recid)
  (assert! (and (bytes64? bytes) (fixnum? recid) (<= 0 recid 3)))
  (def ersig (make-u8vector 65))
  (with-secp256k1-ctx/check secp256k1-ecdsa-recoverable-signature-parse-compact ersig bytes recid)
  ersig)

;; Sig <- RSig
(def (convert-secp256k1-recoverable-signature rsig)
  (assert! (bytes65? rsig))
  (def sig (new-secp256k1-signature))
  (with-secp256k1-ctx/check secp256k1-ecdsa-recoverable-signature-convert sig rsig)
  sig)

;; Bytes64 UInt2 <- RSig
;; see https://bitcoin.stackexchange.com/questions/38351/ecdsa-v-r-s-what-is-v
;; for information about recovery id
(def (bytes<-secp256k1-recoverable-signature rsig)
  (assert! (bytes65? rsig))
  (def bytes (make-u8vector 64))
  (values bytes
          (with-secp256k1-ctx/check secp256k1-ecdsa-recoverable-signature-serialize-compact bytes rsig)))

;; RSig <- Bytes32 Seckey
(def (make-secp256k1-recoverable-signature msg32 seckey)
  (assert! (and (bytes32? msg32) (bytes32? seckey)))
  (def rsig (make-u8vector 65))
  (with-secp256k1-ctx/check secp256k1-ecdsa-sign-recoverable rsig msg32 seckey)
  rsig)

;; Pubkey <- RSig Bytes32
(def (secp256k1-recover rsig msg32)
  (assert! (and (bytes65? rsig) (bytes32? msg32)))
  (def pubkey (new-secp256k1-pubkey))
  (with-secp256k1-ctx/check secp256k1-ecdsa-recover pubkey rsig msg32)
  pubkey)
