# BLS12-381 signatures

```scheme
(import :clan/crypto/bls)
```

```scheme
(generate-secret-key) => bls-seckey
(import-secret-key/bytes bytes) => bls-seckey
(export-secret-key/bytes key) => :u8vector
(derive-public-key key) => public-key
(make-message-signature key message) => bls-sig
(verify-signature signature message public-key) => :boolean
(aggregate-public-keys public-keys) => public-key
(aggregate-signatures signatures) => bls-sig
(verify-aggregate-signature signature message public-key) => :boolean
(batch-verify-signatures signatures messages public-keys) => :boolean
```

Secret keys are 32-byte big-endian scalars. Public keys use compressed G1 (48 bytes) and signatures use compressed G2 (96 bytes). Messages are bytevectors of arbitrary length. The implementation uses the proof-of-possession ciphersuite.

For a common message, aggregate the signatures and the corresponding public keys separately. The caller must establish possession of each private key before trusting a fast aggregate verification. For separate messages, `batch-verify-signatures` verifies each corresponding triple in three equally sized, nonempty vectors.
