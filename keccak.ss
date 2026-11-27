;;; -*- Scheme -*-
;;;; Gerbil FFI for keccak-tiny by David Leon Gil
;;
;; To be linked with: keccak-tiny.c OR keccak-tiny-unrolled.c from
;;     https://github.com/coruus/keccak-tiny
;; This file is released under CC0, after keccak-tiny itself.
;;     https://creativecommons.org/publicdomain/zero/1.0/
;; NB: The C files were extracted from upstream commit 64b6647514212b76ae7bca0dea9b7b197d1d8186
;;
;; Yes, keccak-tiny is limited, it requires the input data to be a single
;; contiguous memory buffer, preventing incremental hashing, or hashing of large files;
;; but for our intended purpose of decentralized applications the rules of which are
;; enforced by a "smart contract", we're limited by said "smart contracts",
;; that can only afford to handle a dozen kilobytes of data or two at once at the very most,
;; so we have to use Merkle trees to do anything deeper, any way.
;; On the upside, keccak-tiny is short and simple and easier to assess and to interface to.
;; In the future, we may or may not replace it with another implementation.

(export keccak256<-bytes keccak256<-string sha3-256<-bytes sha3-256<-string
        ffi-shake-128 ffi-shake-256
        ffi-sha3-224 ffi-sha3-256 ffi-sha3-384 ffi-sha3-512
        ffi-keccak-224 ffi-keccak-256 ffi-keccak-384 ffi-keccak-512)

(import
  :std/ffi
  :std/vector/u8vector :std/encoding/hex
  :clan/base)

;; Return an u8vector of length 32 that represents the digest of the input bytes
;; (taken from the given u8vector with given start and end positions, by default the entire u8vector),
;; using the keccak256 algorithm used by Ethereum, as per the original entry that won
;; the SHA-3 competition by NIST, but differing from the later SHA-3 standard
;; in the value of a padding byte.
;; Note that the standard text representation of the digest can be obtained using function
;; std/text/hex#hex-encode, and that Ethereum usually precedes that representation by 0x
;; when transmitting digests in JSON-RPC, as per function glow/ethereum/hex#0x<-data.
;; : Bytes32 <- Bytes
(def (keccak256<-bytes b (start 0) (end (u8vector-length b)))
  (unless (and (u8vector? b) (<= 0 start end (u8vector-length b))) (error 'keccak256 b start end))
  (let ((result (make-u8vector 32)))
    (ffi-keccak-256 result 0 32 b start end)
    result))

;; Convenience function to compute the keccak256 hash of a string, as first reduced to bytes,
;; using the UTF-8 encoding by default. This function should probably only be used for debugging.
;; : Bytes32 <- String ?EncodingSymbol
(def (keccak256<-string s (encoding 'UTF-8))
  (keccak256<-bytes (string->bytes s encoding)))


;; : Bytes32 <- Bytes
(def (sha3-256<-bytes b (start 0) (end (u8vector-length b)))
  (unless (and (u8vector? b) (<= 0 start end (u8vector-length b))) (error 'sha3-256 b start end))
  (let ((result (make-u8vector 32)))
    (ffi-sha3-256 result 0 32 b start end)
    result))

;; : Bytes32 <- String ?EncodingSymbol
(def (sha3-256<-string s (encoding 'UTF-8))
  (sha3-256<-bytes (string->bytes s encoding)))


;; TODO: once our API is stable enough, also support other digests in this family,
;; using some macro to generate all the support.

(C-declare #<<END-C
#include "keccak-tiny-unrolled.c"

#ifndef ___HAVE_FFI_U8VECTOR
#define ___HAVE_FFI_U8VECTOR
#define U8_DATA(obj) ___CAST (___U8*, ___BODY_AS (obj, ___tSUBTYPED))
#define U8_LEN(obj) ___HD_BYTES (___HEADER (obj))
#endif

#define ffifun(fun) \
  static int ffi_ ## fun (___SCMOBJ out_bytes, size_t out_start, size_t out_end, ___SCMOBJ in_bytes, size_t in_start, size_t in_end) { \
    return fun (U8_DATA (out_bytes) + out_start, out_end - out_start, \
                U8_DATA (in_bytes) + in_start, in_end - in_start); \
  }

ffifun(shake128)
ffifun(shake256)
ffifun(sha3_224)
ffifun(sha3_256)
ffifun(sha3_384)
ffifun(sha3_512)
ffifun(keccak_224)
ffifun(keccak_256)
ffifun(keccak_384)
ffifun(keccak_512)
END-C
)

(defrule (define-hash-ffi name raw-hash c-name)
  (begin
    (def-C-lambda raw-hash (scheme-object size_t size_t scheme-object size_t size_t) int c-name)
    (def (name out start end in from to)
      (unless (and (u8vector? out) (fixnum? start) (fixnum? end)
                   (<= 0 start end (u8vector-length out))
                   (u8vector? in) (fixnum? from) (fixnum? to)
                   (<= 0 from to (u8vector-length in)))
        (error "Invalid hash byte range"))
      (unless (zero? (raw-hash out start end in from to))
        (error "Invalid hash output length"))
      (void))))

(define-hash-ffi ffi-shake-128 raw-shake-128 "ffi_shake128")
(define-hash-ffi ffi-shake-256 raw-shake-256 "ffi_shake256")
(define-hash-ffi ffi-sha3-224 raw-sha3-224 "ffi_sha3_224")
(define-hash-ffi ffi-sha3-256 raw-sha3-256 "ffi_sha3_256")
(define-hash-ffi ffi-sha3-384 raw-sha3-384 "ffi_sha3_384")
(define-hash-ffi ffi-sha3-512 raw-sha3-512 "ffi_sha3_512")
(define-hash-ffi ffi-keccak-224 raw-keccak-224 "ffi_keccak_224")
(define-hash-ffi ffi-keccak-256 raw-keccak-256 "ffi_keccak_256")
(define-hash-ffi ffi-keccak-384 raw-keccak-384 "ffi_keccak_384")
(define-hash-ffi ffi-keccak-512 raw-keccak-512 "ffi_keccak_512")
