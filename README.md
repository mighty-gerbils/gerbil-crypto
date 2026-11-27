# Gerbil-Crypto

Gerbil-crypto is collection of cryptographic primitives that complement
those included in Gerbil itself (as interfaced from OpenSSL).

This branch targets Gerbil v0.19. Module references live beside their sources.

- [Keccak and SHA-3](keccak.md), [BLAKE2b](blake2.md), and [random integers](random.md)
- [secp256k1](secp256k1.md), [Ed25519](ed25519.md), and [BLS12-381](bls.md)
- [Password values](password.md)

## Copyright and License

Copyright 2020 MuKn Inc All rights reserved.
Gerbil-crypto is distributed under the Apache License, version 2.0. See the file [LICENSE](LICENSE).

## Installation instructions

### Dependencies

You need to first install the [Gerbil Scheme](https://cons.io) compiler.
Gerbil depends on `openssl` so you'll have it installed.

Then you must install the [Gerbil Clan](https://git.cons.io/mighty-gerbils/gerbil-utils) utilities
and the [Gerbil-POO](https://git.cons.io/mighty-gerbils/gerbil-poo) object system,
which `gxpkg` may automatically download for you.

Finally, you need to install the following libraries:

- `libsecp256k1`: On Debian/Ubuntu, install with `apt install libsecp256k1-dev`
- `libsodium`: On Debian/Ubuntu, install with `apt install libsodium-dev`
- `libblst`: You might have to install with `git clone https://github.com/supranational/blst.git`

The nix recipe for `gerbil-crypto` installs these dependencies automatically.
YMMV on other Linux distributions.

If you need to install the `blst` library from git, you might proceed as follows:
```
# Clone the repository
git clone https://github.com/supranational/blst.git

# Build the library
cd blst && ./build.sh -fPIC

# Copy the library and headers
sudo cp libblst.a /usr/local/lib/ && sudo cp bindings/blst.h bindings/blst_aux.h /usr/local/include/

# Clean up
cd .. && rm -rf blst

# Export paths for the library so GCC can find it, if not already in your environment
# You might want to edit your ~/.bashrc ~/.zshenv or some such to include these:
export C_INCLUDE_PATH=/usr/local/include
export LIBRARY_PATH=/usr/local/lib
```

### Building

Once all dependencies are installed, you may build with:

    ./build.ss

Test with:

    ./unit-tests.ss
