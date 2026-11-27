(export #t)

(import
  (only-in :std/crypto/random random-bytes)
  (only-in :std/number/misc n-bits->n-u8)
  (only-in :std/vector/u8vector u8vector->uint))

(def (randomUIntN n-bits)
  (let (n-bytes (n-bits->n-u8 n-bits))
    (extract-bit-field n-bits 0 (u8vector->uint (random-bytes n-bytes)))))

(def (randomUInt256) (randomUIntN 256))
