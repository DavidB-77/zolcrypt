# Changelog

All notable changes to zolcrypt will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

zolcrypt is pre-1.0 software; `1.0.0` is reserved for a milestone that includes
an external audit and published benchmark numbers (see README "Contributing").
Entries here stay at the package-consumer level.

## Unreleased

### Crypto
#### Changes
* **Edwards25519 point decoding now matches Agave.** New `edwards_decode` module (`src/ed25519/edwards_decode.zig`, exported from the package root), a statement-level port of curve25519-dalek 4.1.3 `CompressedEdwardsY::decompress`. It accepts a non-canonical y and x = 0 with the sign bit set, and adds no small-order or identity check, as Agave does. The Ed25519 precompile now decodes the public key with it, so an on-curve key with y >= p reaches the signature equation and fails there instead of being rejected at decode (the instruction fails either way). `verifyCore` uses it for the public key and for R. The standard library decoder is no longer used for this because its accept set changes between Zig releases. Tested against vectors printed by the real Agave crates: 5,261 decode vectors and 274 precompile vectors (23 accept, 251 reject), new step `test-edwards-decode`.
* **Ed25519 strict verify rejects a non-canonical R.** `verifyStrict` now returns false when R's y is not below p, as Agave's `verify_dalek` does by comparing the recomputed `R.compress()` with the signature's R bytes. Lenient mode is unchanged. The new test `AGAVE VECTORS: verifyStrict accepts exactly what Agave verify_dalek accepts` runs the 274 precompile vectors from the real Agave crates (23 accept).
* **NOTICE** now declares the dalek port and carries the full curve25519-dalek 4.1.3 BSD-3-Clause license text.

## 0.2.0
### Crypto
#### Changes
* **Ed25519 precompile**: fixed a cofactored-vs-cofactorless signature-verification divergence. The precompile previously checked the cofactored equation `8*(R - [S]B + [H]A) == O` (Zig stdlib's default); real Agave's precompile calls `ed25519-dalek` 1.0.1's `verify_strict` unconditionally, which checks the cofactorless equation `R == [S]B - [H]A` exactly. Fixed to reject low-order `R` or `A`, require canonical `S < L`, and compare `[S]B - [H]A` against `R` by exact byte equality. Verified against the full 19,292-fixture `firedancer-io/test-vectors` corpus (328 previously-mismatched fixtures now correct) and re-verified with an independent from-scratch Python twisted-Edwards oracle over 2,446 genuine single-signature fixtures, with zero false-accepts and zero false-rejects. 7 new KATs added (RFC 8032 vectors, corpus fixtures, Agave's malleability test vector, a small-order-A vector, and randomized round-trips).
* **BN254 (alt_bn128) pairing**: fixed Miller-loop preprocessing T-update order — the two line-evaluation steps must be subtract-then-add with the T-update on the add call; the prior add-then-subtract order silently corrupted every subsequent doubling/add in the loop. Root-caused via a bilinearity check plus a `py_ecc` cross-check. KAT added.
* **secp256k1**: `recoverPublicKey` now rejects `s=0` (and `r=0`) as `InvalidSignature`, per SEC1's `1 <= s < n` requirement.

## 0.1.0 — initial buildout
### Crypto
#### Changes
* Package scaffolding: build system, Apache-2.0 license, NOTICE, README.
* Core hashes: SHA-256 types, LtHash lattice hash, BLAKE3 wrapper.
* Pure-Zig Ed25519 core, precompile-free verify/sign, and KAT corpus.
* Pure-Zig BN254 (alt_bn128) group ops, pairing, Poseidon, and KATs.
* Ed25519/secp256k1/secp256r1 precompile parsers and verifiers.
* Package root re-exporting all modules, with an aggregate KAT test.
* Adversarial/edge/fuzz cross-check test suite; BUILDING.md and TESTING.md.

<a name="adding-to-this-changelog"></a>
## Adding to this changelog
When you make a consumer-facing change, add a bullet to the `## Unreleased`
block at the top, under `### Crypto`, inside `#### Breaking`, `#### Deprecations`,
or `#### Changes`. On release, the `## Unreleased` block is renamed to the
version number.
