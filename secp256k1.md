# Recoverable secp256k1 signatures

```scheme
(import :clan/crypto/secp256k1)
```

```scheme
(generate-secret-key-data) => :u8vector
(import-secret-key/bytes bytes) => secp256k1-seckey
(export-secret-key/bytes key) => :u8vector
(make-message-signature key digest) => secp256k1-sig
(recover-signer-public-key signature digest) => public-key-or-false
(vrs<-signature signature) => (values v r s)
(signature<-vrs v r s) => secp256k1-sig
```

Signing takes a 32-byte digest. The signature wire format consists of the 32-byte big-endian values `r` and `s`, followed by the recovery ID plus 27. The `PublicKey` type uses the 64 unprefixed coordinate bytes. The lower-level public-key serializer includes the SEC encoding prefix.

The explicit byte import and export procedures use independent buffers. JSON secret-key import takes exactly 64 hexadecimal digits. Raw struct accessors expose the underlying storage.
