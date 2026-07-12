# zolcrypt

**The pure-Zig, FFI-free cryptography that a live Solana validator runs — extracted, unmodified, with its byte-exactness proof.**

`zolcrypt` is the cryptographic leaf of [Vexor](https://github.com/) — an independent, Zig-native Solana validator — carved out as a standalone package. Every module here is `std`-only: **zero C FFI, zero external build graph, no vendored `.a` archives.** It is the exact code that runs in Vexor's production binary and votes on Solana testnet, and every output is gated byte-for-byte against the canonical reference implementations by the KAT (Known-Answer-Test) corpus carried alongside it.

The KATs are the point. A Solana validator cannot afford a single wrong bit in these routines — one differing byte in `alt_bn128`, Poseidon, or the account lattice hash forks the node off consensus. So this package ships the vectors that prove parity, not just the code.

## What's in it

```
src/
  root.zig               re-exports every module below
  hash.zig               SHA-256 Hash + Pubkey/Signature 32/64-byte types
  lthash.zig             2048-byte / 1024-lane u16 lattice hash (LtHash), @Vector-accelerated
  blake3.zig             pure-Zig std.crypto BLAKE3 wrapper (accountLtHash hot path)
  ed25519.zig            consensus verify() (std.crypto) + drop-safe AVX-512 verifyShred + sign
  ed25519/
    root.zig             Vexor-authored doubleBaseMul / w-NAF / 3 verify predicates / signPureZig
    avx512.zig           AVX-512 IFMA (vpmadd52) field backend  [credited floor: dalek via Sig]
    generic.zig          portable @Vector fallback              [credited floor: dalek via Sig]
    wycheproof.zig       Google Wycheproof EDDSA KAT corpus (150 vectors)
    kat.zig              wycheproof strict-verdict + ACCEPT + 3-way strictness matrix
  ed25519_precompile.zig Ed25519SigVerify111… batch precompile parser/verifier
  secp256k1.zig          KeccakSecp256k1… ECDSA-Keccak recover + eth-address precompile
  secp256r1.zig          Secp256r1SigVerify… (SIMD-0075) P-256 batch verify + low-S
  bn254/
    fiat_fp.zig          BN254 base-field Fp Montgomery reduction  [verbatim fiat-crypto artifact]
    field.zig            Fp / Fp2 / Fp6 / Fp12 tower
    curve.zig            G1 / G2 group law
    pairing.zig          optimal-ate Miller loop + final exponentiation
    poseidon.zig         Poseidon-BN254 permutation
    poseidon_params.zig  round constants (ark) + MDS, de-Montgomery'd to normal Fr
    root.zig             alt_bn128 syscall surface: g1/g2 add·mul, pairing, compress/decompress
    kat.zig              byte-exact vectors (see verification below)
  bn254.zig              pure-Zig backend dispatch for the alt_bn128 / poseidon leaf
```

Not included: the BLS12-381 syscall module from the source tree links the vendored `blst` C library through FFI, so it is deliberately left behind — `zolcrypt` is FFI-free by construction.

## Verification story

Run `zig build test` and every one of the following is proven, byte-for-byte:

| Module | What is pinned | Against |
| --- | --- | --- |
| **ed25519 core** | strict-verify verdict on all 150 Wycheproof EDDSA vectors; ACCEPT round-trips; a 3-way `consensus / strict / lenient` verdict matrix (the fork-class regression guard) | Google Project Wycheproof; dalek `verify_strict`; std.crypto (Agave/dalek/cluster) |
| **ed25519 sign** | `signPureZig` output identical to std.crypto RFC 8032 signing | Zig std.crypto |
| **bn254 g1/g2 add·mul, pairing** | absolute concrete vectors + an independent oracle | Firedancer `test_bn254.c`; go-ethereum EIP-196/197 fixtures (`bn256Add`/`ScalarMul`/`Pairing`); py_ecc-computed G2 vectors |
| **bn254 compress/decompress** | flag=0, flag=1 (negated), and point-at-infinity round-trips | solana-bn254 v3.2.1 published constants |
| **Poseidon-BN254** | single-input (LE+BE), N-ones (N=1..12), and the FLIST cumulative chain | Firedancer `test_poseidon.c` |
| **precompiles** | parser layout, offset/bounds validation, low-S enforcement, sign→verify round-trips | Agave acceptance semantics (SIMD-0075 for secp256r1) |

The BN254 "independent oracle" vectors matter: go-ethereum (Go), py_ecc (Python, Ethereum Foundation), and solana-bn254 (Rust/ark-bn254) are three codebases with no shared lineage with Vexor's Zig or with each other — agreeing with all three is strong evidence of correctness, not just self-consistency.

```
$ zig build test --summary all
Build Summary: 15/15 steps succeeded; 131/131 tests passed
```

Per-module gates are individually runnable: `zig build test-ed25519-core`, `test-bn254`, `test-secp256k1`, `test-secp256r1`, `test-ed25519-precompile`, `test-ed25519`.

## Quickstart

Requires **Zig 0.15.2**.

```sh
zig build test          # run the whole KAT corpus
zig fmt --check src build.zig
```

As a dependency (`build.zig.zon`):

```zig
.dependencies = .{
    .zolcrypt = .{ .path = "../zolcrypt" }, // or a git/tarball url + hash
},
```

```zig
// build.zig
const zolcrypt = b.dependency("zolcrypt", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("zolcrypt", zolcrypt.module("zolcrypt"));
```

```zig
const zc = @import("zolcrypt");

// Ed25519 — consensus-semantics verify (cofactored, matches Agave/dalek/cluster)
const ok = zc.verify(&sig, &pubkey, message);

// alt_bn128 G1 add (big-endian wire, EIP-197 layout)
var out: [64]u8 = undefined;
_ = zc.bn254.g1Add(&out, input_128_bytes, true);

// Poseidon-BN254 over a set of 32-byte inputs
var digest: [32]u8 = undefined;
_ = zc.bn254.poseidonHash(&digest, inputs, true, enforce_padding);

// Lattice hash accumulator
var lt = zc.LtHash.init();
lt.wrappingAdd(&other);
```

## Provenance & honest status

This is **extracted, live-proven code, not a from-scratch clean-room library.** See `NOTICE` for the full attribution ledger. In short:

- The Ed25519 **API, sign path, w-NAF double-base multiply, and strictness matrix** are Vexor's own; the **field/point vector kernels** (`avx512.zig`, `generic.zig`) and the **Wycheproof corpus** are carried as a credited verbatim floor (dalek curve25519-dalek via Syndica's Sig; Google Wycheproof).
- The BN254 **base-field reduction** (`fiat_fp.zig`) is the verbatim, formally-verified **fiat-crypto** artifact. The **tower, group law, pairing, serialization, and Poseidon** are Vexor-authored against published algorithms, informed by Sig / Firedancer Ballet / solana-bn254, and gated byte-exact.
- The consensus `ed25519.verify()` path is deliberately bare `std.crypto` (cofactored) — **never** routed through the strict predicates, because routing consensus through `verify_strict` once caused a live bank-hash divergence. `verifyShred` (AVX-512 strict) is used only on the drop-safe shred path.

Status: **verified and live** — this exact code ships in a validator that holds parity with the Solana testnet cluster. It is a byte-compatibility artifact reimplemented with Agave / Firedancer / solana-bn254 as references; it does not claim novelty over prior pure-Zig Solana crypto (Syndica's Sig ships one too, and is credited).

Licensed under Apache-2.0 (`LICENSE`).
