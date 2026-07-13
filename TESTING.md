# Testing zolcrypt

The tests are the point of this package. A Solana validator cannot afford a
single wrong bit in these routines — one differing byte in `alt_bn128`,
Poseidon, Ed25519 verification, or the account lattice hash forks the node off
consensus. So `zolcrypt` ships the vectors and property tests that prove parity,
not just the code, and **every primitive is exercised by `zig build test`**.

This document describes the test architecture, the coverage categories, and how
to run each gate. For build/toolchain details see [BUILDING.md](BUILDING.md);
for the provenance of every vector source see [`NOTICE`](NOTICE) and
[README.md](README.md#verification--correctness).

## The canonical entry point

```sh
zig build test                          # Debug
zig build test -Doptimize=ReleaseSafe   # ReleaseSafe — REQUIRED, exercises AVX-512 IFMA
zig fmt --check src build.zig           # formatting gate
```

Both optimize modes must be green. `zig build test` compiles and runs one test
artifact per root file (defined in [`build.zig`](build.zig)); each is also
runnable on its own as `zig build test-<name>`, so a regression in one primitive
fails loudly and specifically rather than as an opaque aggregate failure.

## Test artifacts

| Artifact | Root file | Covers |
| --- | --- | --- |
| `test-root` | `src/root.zig` | Aggregate: SHA-256 core types, LtHash algebra, BLAKE3, and all package re-exports |
| `test-ed25519` | `src/ed25519.zig` | Call-site API: `verify` / `verifyShred` / `sign` / `generateKeypair` round-trips |
| `test-ed25519-core` | `src/ed25519/kat.zig` | Wycheproof strict-verdict matrix + ACCEPT round-trips + 3-way consensus/strict/lenient matrix |
| `test-ed25519-crosscheck` | `src/ed25519/crosscheck.zig` | **Generic-vs-AVX512-IFMA backend cross-consistency** + `std.crypto` oracle |
| `test-ed25519-fuzz` | `src/ed25519/fuzz.zig` | Adversarial/edge/fuzz: malformed inputs never panic, garbage → reject |
| `test-ed25519-precompile` | `src/ed25519_precompile.zig` | `Ed25519SigVerify` precompile parser + batch verify |
| `test-secp256k1` | `src/secp256k1.zig` | `KeccakSecp256k1` ECDSA-recover + eth-address precompile |
| `test-secp256r1` | `src/secp256r1.zig` | `Secp256r1SigVerify` (SIMD-0075) P-256 precompile + low-S |
| `test-bn254` | `src/bn254/kat.zig` | BN254/`alt_bn128` + Poseidon byte-exact absolute + independent-oracle vectors |
| `test-bn254-fuzz` | `src/bn254/fuzz.zig` | BN254 adversarial/edge/fuzz + algebraic group laws: not-on-curve reject, round-trips, never-panic |

## Coverage categories

The suite layers several distinct kinds of evidence:

### 1. Known-answer tests (byte-exact)

For every KAT the test asserts the pure-Zig output is **bit-for-bit identical**
to a published reference output — not "close," not "same result modulo
encoding," but the exact byte sequence a reference implementation produces for
the same input. BN254 in particular is checked against **three
independent-lineage oracles** (go-ethereum in Go, py_ecc in Python from the
Ethereum Foundation, solana-bn254/ark-bn254 in Rust — no shared code, author, or
ancestry), which is materially stronger than self-consistency against one
reference. Ed25519 carries the full Google Project Wycheproof EDDSA corpus.

### 2. Curve / structural edge cases

Identity / point-at-infinity, all-zero and all-`0xFF` inputs, non-canonical
scalars (`S == L`, `S > L`), small-order / low-order (E[8] torsion) public keys,
coordinate ≥ field modulus, zero and max scalars, and empty / boundary-length
messages. These pin the behavior a fixed KAT list does not fully cover.

### 3. Negative / adversarial parser inputs

Every verify / group-op / compression / Poseidon entry point must turn hostile
or malformed input into a **clean `false` / typed error, never a crash and never
a spurious accept**: over-long inputs, undersized output buffers, wrong-length
signatures (the Wycheproof decode-invalid groups, length-gated), not-on-curve
points, single-bit flips of an otherwise-valid signature, and Poseidon
soft-fail cases (empty input list, >32-byte segment, value ≥ scalar modulus,
enforce-padding violations).

### 4. Seeded fuzz harnesses (never panic)

`ed25519/fuzz.zig` and `bn254/fuzz.zig` sweep every public entry point with
seeded pseudo-random garbage (deterministic `DefaultPrng`, varied by iteration,
so any failure reproduces from the printed seed). The property: garbage in →
`verify = false` / soft-fail out, **never a panic or UB**. Run under ReleaseSafe
these become hard traps on integer overflow, out-of-bounds, and `unreachable`.

### 5. Algebraic laws (no external oracle needed)

The BN254 fuzz gate checks the group laws that must hold for *any* correct
implementation, so they need no reference vector: doubling `== 2·P`, `0·P == ∞`,
`1·P == P`, additive identity `P + ∞ == P`, and commutativity — on both G1 and
G2, in both endiannesses. LtHash checks the abelian-group laws of its `u16`
lattice accumulator (add/sub inverse, commutativity, associativity, identity,
wrapping-overflow correctness) **and** that the `@Vector(32, u16)` SIMD path
equals a plain scalar reference lane-for-lane.

### 6. Round-trip consistency

sign → verify under every predicate; BLAKE3 streaming vs one-shot; BN254
compress → decompress reproduces the original point (including the
point-at-infinity), in both big- and little-endian wire forms.

### 7. Generic-vs-AVX512-IFMA cross-check (the critical one)

The pure-Zig Ed25519 core has **two interchangeable field/point backends**:

- `src/ed25519/generic.zig` — portable `@Vector` code, always compiled.
- `src/ed25519/avx512.zig` — AVX-512 IFMA (`vpmadd52`) lane-packed kernels,
  selected only when `use_avx512_ifma` is true (an AVX-512-IFMA-capable x86_64
  target **and** the LLVM backend — i.e. a ReleaseSafe build on `znver4`).

A silent divergence between the two on the same point operation is a real,
consensus-forking bug class: the AVX-512 path runs the drop-safe shred verify in
production. `src/ed25519/crosscheck.zig` proves they cannot diverge by:

1. checking **each** backend's `dbl` / `addCached` / `subCached` / `mulByPow2`
   and the full `doubleBaseMul` against an **independent** oracle
   (`std.crypto.ecc.Edwards25519`) over many deterministic points, and
2. when the AVX-512 backend is actually compiled in, asserting the generic and
   AVX-512 results are **byte-identical to each other**.

> **This is why the suite must run under both Debug and ReleaseSafe.** In Debug
> (self-hosted backend) `use_avx512_ifma` is false, so the IFMA arm reports
> `SkipZigTest` — the generic backend is still fully checked against the std
> oracle. Only the ReleaseSafe LLVM build on an IFMA-capable host actually
> compiles the `vpmadd52` kernels and runs the byte-for-byte generic-vs-IFMA
> arm. Skipping ReleaseSafe leaves the production shred-verify backend
> unexercised.

## Expected results (this revision)

Produced with `zig-0.15.2`, cores 28-31, `nice -n 19 ionice -c3 taskset`:

```
Build Summary: 21/21 steps succeeded; 190/191 tests passed; 1 skipped     (Debug)
Build Summary: 21/21 steps succeeded; 246/246 tests passed                (ReleaseSafe)
```

The single Debug "skipped" is the AVX-512 IFMA cross-check arm, correctly
skipped on the self-hosted backend (see category 7). Under ReleaseSafe it runs
and passes, and the higher total (246) reflects the `avx512.zig` kernels'
own inline declarations being pulled into the compiled graph plus
`refAllDecls`-style expansion under LLVM — the same source-level tests,
exercised more thoroughly.

Per-module breakdown (Debug):

| Artifact | Tests |
| --- | --- |
| `test-root` | 76 |
| `test-ed25519` | 12 |
| `test-ed25519-core` | 14 |
| `test-ed25519-crosscheck` | 13 (+1 skipped) |
| `test-ed25519-fuzz` | 18 |
| `test-ed25519-precompile` | 12 |
| `test-secp256k1` | 8 |
| `test-secp256r1` | 10 |
| `test-bn254` | 14 |
| `test-bn254-fuzz` | 13 |
| **Total** | **190 passed, 1 skipped** |

## Running individual gates

```sh
nice -n 19 ionice -c3 taskset -c 28-31 zig build test-ed25519-crosscheck
nice -n 19 ionice -c3 taskset -c 28-31 zig build test-ed25519-crosscheck -Doptimize=ReleaseSafe  # runs the IFMA arm
nice -n 19 ionice -c3 taskset -c 28-31 zig build test-bn254-fuzz
nice -n 19 ionice -c3 taskset -c 28-31 zig build test-ed25519-fuzz
```

## Adding a new primitive

Follow the existing per-module pattern in `build.zig`: add a `TestTarget` entry
so your new root gets its own named, individually runnable `zig build test-<name>`
gate rather than being folded silently into `test-root`. Gate it KAT-first,
byte-exact against an independent published reference, and make sure
`zig build test` passes under **both** Debug and ReleaseSafe before proposing
the change.
