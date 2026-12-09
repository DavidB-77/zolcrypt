//! zolcrypt — the pure-Zig, FFI-free cryptography a live Solana validator runs.
//!
//! Extracted verbatim from the Vexor validator's `src/vex_crypto/` leaf (the
//! stack that ships in production and votes on Solana testnet). Every module
//! here is `std`-only: zero C FFI, zero external build graph. The byte-exactness
//! proof is the point — the carried KATs (`ed25519/kat.zig`, `bn254/kat.zig`,
//! and the per-precompile tests) pin every output against the canonical
//! reference implementations. See README.md + PROVENANCE section of NOTICE.
//!
//! The FFI-coupled siblings from the source tree (bls12_381.zig /
//! bls12_381_syscall.zig, which link the vendored `blst` C library) are
//! deliberately NOT part of this package — it is FFI-free by construction.

// ── Hashes / core types ───────────────────────────────────────────────────────
pub const hash_mod = @import("hash.zig");
pub const lthash_mod = @import("lthash.zig");
/// Pure-Zig BLAKE3 with batched extendable output on supported SIMD targets.
pub const blake3 = @import("blake3.zig");

// ── Signature verification ────────────────────────────────────────────────────
pub const ed25519 = @import("ed25519.zig");
pub const ed25519_precompile = @import("ed25519_precompile.zig");
// Edwards25519 point decoding with curve25519-dalek (Agave) semantics. Use this,
// not `std.crypto.ecc.Edwards25519.fromBytes`, wherever a compressed Edwards
// point is decoded for consensus: the std accept set changes between Zig releases.
pub const edwards_decode = @import("ed25519/edwards_decode.zig");
pub const secp256k1 = @import("secp256k1.zig");
pub const secp256r1 = @import("secp256r1.zig");

// ── BN254 (alt_bn128) group ops + compression + pairing + Poseidon ────────────
pub const bn254 = @import("bn254.zig");

// ── Flat re-exports (Vexor call-site surface) ─────────────────────────────────
pub const Hash = hash_mod.Hash;
pub const Pubkey = hash_mod.Pubkey;
pub const Signature = hash_mod.Signature;
pub const LtHash = lthash_mod.LtHash;
pub const verify = ed25519.verify;
/// AVX-512-accelerated verify_strict (drop-safe shred path; see ed25519.zig).
pub const verifyShred = ed25519.verifyShred;

// ── Aggregate KAT / test surface ──────────────────────────────────────────────
// `zig build test` roots a test artifact here and at each KAT file; referencing
// every module forces analysis so all carried KATs (wycheproof strict-verdict
// matrix, the 3-way ed25519 semantic matrix, the BN254 absolute/independent-
// oracle vectors, Poseidon FD vectors, and the precompile parsers) run.
test {
    _ = @import("hash.zig");
    _ = @import("lthash.zig");
    _ = @import("blake3.zig");
    _ = @import("blake3_v3.zig");
    _ = @import("ed25519.zig");
    _ = @import("ed25519/kat.zig");
    _ = @import("ed25519/edwards_decode_kat.zig");
    _ = @import("ed25519_precompile.zig");
    _ = @import("secp256k1.zig");
    _ = @import("secp256r1.zig");
    _ = @import("bn254.zig");
    _ = @import("bn254/kat.zig");
}
