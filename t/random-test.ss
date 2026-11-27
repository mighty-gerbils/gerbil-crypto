(export #t)

(import
        :std/assert :std/iter :std/test
        ../random)

(def random-test
  (test-suite "test suite for clan/crypto/random"
    (test-case "random"
      (check (randomUIntN 0) => 0)
      (for ((_ (in-range 100)))
        (assert! (< -1 (randomUInt256) (expt 2 256)))))))
