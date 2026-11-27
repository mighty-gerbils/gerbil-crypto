# blst bindings

```scheme
(import :clan/crypto/bls-ffi)

(blst-pubkey<-bytes compressed) => :foreign
(bytes<-blst-pubkey key) => :u8vector
(blst-signature<-bytes compressed) => :foreign
(bytes<-blst-signature signature) => :u8vector
(verify-blst-seckey bytes) => :boolean
(blst-pubkey<-seckey bytes) => :foreign
(make-blst-signature message secret-key-bytes) => :foreign
(verify-blst-signature signature message public-key) => :boolean
```

Parsing accepts compressed subgroup points and rejects infinity. A public key occupies 48 bytes and a signature occupies 96 bytes. Secret-key operations take a nonzero 32-byte scalar below the subgroup order, encoded big-endian. The foreign point returned by a parser can be passed directly to verification.
