# libsecp256k1 bindings

```scheme
(import :clan/crypto/secp256k1-ffi)

(secp256k1-pubkey<-seckey secret) => :foreign
(secp256k1-pubkey<-bytes encoded) => :foreign
(bytes<-secp256k1-pubkey key [compressed?]) => :u8vector
(make-secp256k1-signature digest secret) => :foreign
(verify-secp256k1-signature signature digest key) => :boolean
(secp256k1-signature<-bytes/compact compact) => :foreign
(bytes<-secp256k1-signature/compact signature) => :u8vector
(secp256k1-signature<-bytes/der der) => :foreign
(bytes<-secp256k1-signature/der signature) => :u8vector
```

Digests and secret scalars occupy 32 bytes. Public-key serialization defaults to the 65-byte uncompressed form. Pass `#t` for the 33-byte compressed form. Compact signatures occupy 64 bytes. DER signatures have variable length.

```scheme
(make-secp256k1-recoverable-signature digest secret) => :u8vector
(bytes<-secp256k1-recoverable-signature signature) => (values compact recovery-id)
(secp256k1-recoverable-signature<-bytes compact recovery-id) => :u8vector
(secp256k1-recover signature digest) => :foreign
```

The low-level 65-byte representation contains compact `r || s` followed by the recovery ID (0–3). Native operations parse those bytes through libsecp256k1. The high-level `Signature` wire format still adds 27 to the recovery ID. If you persisted raw native bytes from an earlier release, export them with that release’s compact serializer before upgrading.

```scheme
(secp256k1-seckey-tweak-add! key tweak)
(secp256k1-seckey-tweak-mul! key tweak)
(secp256k1-pubkey-tweak-add! key tweak)
(secp256k1-pubkey-tweak-mul! key tweak)
```

Tweaks update the receiver only after libsecp256k1 accepts the result. A rejected tweak raises an error and preserves the original key.
