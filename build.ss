#!/usr/bin/env gxi
;; -*- Gerbil -*-
;; This is the build file for Gerbil-crypto. Invoke it using
;; ./build.ss [cmd]
;; where [cmd] is typically left empty (same as "compile")
;; Note that may you need to first:
;;   gxpkg install git.cons.io/mighty-gerbils/gerbil-utils@gerbil-v0.19
;;   gxpkg install git.cons.io/mighty-gerbils/gerbil-poo@gerbil-v0.19

(import
  :std/cli/multicall
  :std/string/path :std/source :std/misc/process
  :clan/building
  :clan/filesystem :clan/versioning)

(def here (path-parent (this-source-file)))

(def (crypto-spec)
  [[static-include: "keccak-tiny-unrolled.c"]
   [gxc: "keccak" "-cc-options" (string-append "-I" here)]
   "blake2"
   [gxc: "bls-ffi" "-ld-options" "-lblst"] "bls"
   "ed25519-ffi" "ed25519"
   "secp256k1-ffi" "secp256k1"
   "password" "random" "version"])

(init-build-environment!
 name: "Gerbil-crypto"
 deps: '("clan" "clan/poo")
 spec: crypto-spec
 pkg-config-libs: '("libsecp256k1" "libsodium")
 nix-deps: '("secp256k1" "libsodium" "blst"))

(define-entry-point (nix)
  (help: "Build using nix-build" getopt: [])
  (create-version-file)
  (run-process ["nix-build"])
  (void))
