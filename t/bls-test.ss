(export bls-test)
(import :std/test :std/encoding/hex :clan/poo/mop (only-in :clan/poo/io bytes<- <-bytes) ../bls ../bls-ffi)

(def bls-test
  (test-suite "BLS12-381"
    ;; ethereum/bls12-381-tests v0.1.2, sign_case_7055381f640f2c1d
    (test-case "empty aggregates and independent exports"
      (check-exception (aggregate-signatures '#()) true)
      (check-exception (aggregate-public-keys '#()) true)
      (def key (generate-secret-key))
      (def saved (export-secret-key/json key))
      (u8vector-fill! (export-secret-key/bytes key) 0)
      (check (export-secret-key/json key) => saved))
    (test-case "Ethereum proof-of-possession ciphersuite signing vector"
      (def key (import-secret-key/bytes (hex-decode "328388aff0d4a5b7dc9205abd374e7e98f3cd9f3418edb4eafda5fb16473d216")))
      (def message (make-u8vector 32 0))
      (def expected (hex-decode (string-append
        "948a7cb99f76d616c2c564ce9bf4a519f1bea6b0a624a02276443c245854219fabb8d4ce061d255af5330b078d538068"
        "1751aa7053da2c98bae898edc218c75f07e24d8802a17cd1f6833b71e58f5eb5b94208b4d0bb3848cecb075ea21be115")))
      (check (bytes<- Signature (make-message-signature key message)) => expected)
      (check (verify-signature (<-bytes Signature expected) message (derive-public-key key)) => #t))
    (test-case "scalar one derives the compressed G1 generator"
      (def one (make-u8vector 32 0))
      (u8vector-set! one 31 1)
      (def pk (derive-public-key (import-secret-key/bytes one)))
      (check (hex-encode (bytes<-blst-pubkey pk))
             => "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb")
      (check-exception (import-secret-key/bytes (make-u8vector 32 0)) true)
      (check-exception (import-secret-key/bytes #u8(1)) true)
      (check-exception (blst-pubkey<-bytes (make-u8vector 48 0)) true)
      (check-exception (blst-signature<-bytes (make-u8vector 96 0)) true))
    (test-case "sign, serialize and verify"
      (def sk (generate-secret-key))
      (def pk (derive-public-key sk))
      (def sig (make-message-signature sk #u8(1)))
      (def raw (bytes<- Signature sig))
      (check (element? Signature sig) => #t)
      (check (u8vector-length raw) => 96)
      (check (verify-signature (<-bytes Signature raw) #u8(1)
                               (blst-pubkey<-bytes (bytes<-blst-pubkey pk))) => #t)
      (check (verify-signature sig #u8(2) pk) => #f))
    (test-case "same-message aggregation and different-message batch"
      (def a (generate-secret-key))
      (def b (generate-secret-key))
      (def keys (vector (derive-public-key a) (derive-public-key b)))
      (def sa (make-message-signature a #u8(1)))
      (def sb (make-message-signature b #u8(1)))
      (check (verify-aggregate-signature (aggregate-signatures (vector sa sb))
                                         #u8(1) (aggregate-public-keys keys)) => #t)
      (def signatures (vector sa (make-message-signature b #u8(2))))
      (check (batch-verify-signatures signatures '#(#u8(1) #u8(2)) keys) => #t)
      (check (batch-verify-signatures signatures '#(#u8(2) #u8(1)) keys) => #f)
      (check (batch-verify-signatures '#() '#() '#()) => #f))))
