(export password-test)
(import :std/test :clan/poo/mop ../password)

(def password-test
  (test-suite "Password"
    (test-case "explicit export and redacted representation"
      (def p (import-password/string "example secret"))
      (check (element? Password p) => #t)
      (check (export-password/string p) => "example secret")
      (check (sexp<- Password p) => '(invalid "Not showing password"))
      (check-exception (json<- Password p) true))))
