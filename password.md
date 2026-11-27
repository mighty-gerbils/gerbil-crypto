# Password values

```scheme
(import :clan/crypto/password)
```

```scheme
(import-password/string string) => password
(export-password/string password) => :string
```

The `Password` type descriptor redacts its S-expression representation and rejects generic JSON and byte conversion. Use the explicit export function when the underlying string is required.

Explicit import and export each copy the string. The low-level `password-string` accessor returns the stored string directly.
