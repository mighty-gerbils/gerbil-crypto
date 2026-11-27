# BLAKE2b-512

```scheme
(import :clan/crypto/blake2)
```

```scheme
(blake2b<-bytes bytes [start end]) => :u8vector
(blake2b<-string string [encoding]) => :u8vector
```

Hashes the half-open byte range from `start` to `end` and returns 64 bytes. The range defaults to the entire input. String input defaults to UTF-8.
