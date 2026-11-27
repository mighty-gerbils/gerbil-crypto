(export password-test)
(import :std/test :clan/poo/mop ../password)

(def password-test
  (test-suite "Password"
    (test-case "password import and export copy mutable strings"
      (def input (string-copy "example"))
      (def p (import-password/string input))
      (string-fill! input #\x)
      (string-fill! (export-password/string p) #\y)
      (check (export-password/string p) => "example"))
    (test-case "explicit export and redacted representation"
      (def p (import-password/string "example secret"))
      (check (element? Password p) => #t)
      (check (export-password/string p) => "example secret")
      (check (sexp<- Password p) => '(invalid "Not showing password"))
      (check-exception (json<- Password p) true))))
