;;; -*- Scheme -*-
;;;; Gerbil simplified API for BLAKE2 cryptographic hashing functions
;;;; Functionality imported from std/crypto/digest

(export #t)

(import
  :std/vector/u8vector
  :std/crypto/digest)

;; : Bytes64 <- Bytes
(def (blake2b<-bytes b (start 0) (end (u8vector-length b)))
  (unless (and (u8vector? b) (fixnum? start) (fixnum? end) (<= 0 start end (u8vector-length b))) (error 'blake2b b start end))
  (blake2b512 (if (and (zero? start) (= end (u8vector-length b))) b (subu8vector b start end))))

;; Convenience function to compute the blake2b hash of a string, as first reduced to bytes,
;; using the UTF-8 encoding by default. This function should probably only be used for debugging.
;; : Bytes64 <- String ?EncodingSymbol
(def (blake2b<-string s (encoding 'UTF-8))
  (blake2b<-bytes (string->bytes s encoding)))
