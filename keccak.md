# Keccak-256 and SHA3-256

```scheme
(import :clan/crypto/keccak)
```

```scheme
(keccak256<-bytes bytes [start end]) => :u8vector
(sha3-256<-bytes bytes [start end]) => :u8vector
(keccak256<-string string [encoding]) => :u8vector
(sha3-256<-string string [encoding]) => :u8vector
```

Both hashes return 32 bytes. Ethereum uses Keccak-256. SHA3-256 uses the standardized SHA-3 padding. Byte ranges are half-open and default to the entire input. The default string encoding is UTF-8.
