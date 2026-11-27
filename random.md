# Random unsigned integers

```scheme
(import :clan/crypto/random)
```

```scheme
(randomUIntN bits) => :integer
(randomUInt256) => :integer
```

Draws from the Gerbil cryptographic random byte source. The result is between zero inclusive and `2^bits` exclusive. Zero bits gives zero.
