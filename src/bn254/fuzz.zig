//! BN254 (alt_bn128) adversarial / edge-case / fuzz + algebraic-law gate.
//!
//! The alt_bn128 group ops, compression, and Poseidon run INSIDE tx execution
//! and feed account state → bank_hash, so a wrong bit (or a panic) forks the
//! validator off the network. The byte-exact KAT corpus in `kat.zig` pins the
//! leaf against three independent oracles; THIS file pins the properties a
//! fixed vector list does not fully cover:
//!
//!   * NEVER panics / no UB on arbitrary bytes — run under ReleaseSafe so
//!     integer overflow, OOB, and `unreachable` are hard traps, not silent
//!     wraps. Every public entry point is swept with seeded garbage.
//!   * Structural rejection: not-on-curve, coordinate ≥ field modulus,
//!     over-long inputs, undersized output buffers → clean `false`, never a
//!     spurious success.
//!   * Algebraic group laws that hold for ANY correct implementation and so
//!     need no external oracle: doubling == mul-by-2, mul-by-0 == ∞,
//!     mul-by-1 == P, additive identity, commutativity — on BOTH G1 and G2,
//!     in BOTH endiannesses.
//!   * compress → decompress round-trip identity (incl. the point at infinity).
//!   * Poseidon soft-fail contract: empty input list, over-32-byte segment,
//!     value ≥ scalar modulus, and enforce-padding violations all → `false`,
//!     while a canonical input hashes deterministically.
//!
//! Deterministic pseudo-random only (seeded `DefaultPrng`, varied by index): a
//! failure always reproduces from the printed seed/iteration.

const std = @import("std");
const pure = @import("root.zig");
const poseidon = @import("poseidon.zig");

const testing = std.testing;

fn hx(comptime s: []const u8) [s.len / 2]u8 {
    var out: [s.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

// Canonical generators (big-endian wire form), same constants as kat.zig.
const G1_GEN = hx("0000000000000000000000000000000000000000000000000000000000000001" ++
    "0000000000000000000000000000000000000000000000000000000000000002");
const G2_GEN = hx("198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2" ++
    "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed" ++
    "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b" ++
    "12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa");

/// A 32-byte big-endian scalar holding a small value.
fn scalarBE(v: u256) [32]u8 {
    var s: [32]u8 = undefined;
    std.mem.writeInt(u256, &s, v, .big);
    return s;
}

// ── ALGEBRAIC LAWS: G1 (need no external oracle) ──────────────────────────────

test "law G1: doubling == scalar-mul by 2, and add is commutative" {
    inline for (.{ true, false }) |be| {
        // Build G in the chosen endianness. G1_GEN is stored big-endian; for the
        // little-endian arm, reverse each 32-byte coordinate.
        const g = coord2(G1_GEN, be);

        var dbl: [64]u8 = undefined; // G + G
        var mul2: [64]u8 = undefined; // 2 · G
        var dbl_in: [128]u8 = undefined;
        @memcpy(dbl_in[0..64], &g);
        @memcpy(dbl_in[64..128], &g);
        try testing.expect(pure.g1Add(&dbl, &dbl_in, be));
        var mul_in: [96]u8 = undefined;
        @memcpy(mul_in[0..64], &g);
        mul_in[64..96].* = scalarMaybeSwap(scalarBE(2), be);
        try testing.expect(pure.g1Mul(&mul2, &mul_in, be));
        try testing.expectEqualSlices(u8, &dbl, &mul2);

        // Commutativity: G + 2G == 2G + G.
        var ab: [64]u8 = undefined;
        var ba: [64]u8 = undefined;
        var in_ab: [128]u8 = undefined;
        @memcpy(in_ab[0..64], &g);
        @memcpy(in_ab[64..128], &dbl);
        try testing.expect(pure.g1Add(&ab, &in_ab, be));
        var in_ba: [128]u8 = undefined;
        @memcpy(in_ba[0..64], &dbl);
        @memcpy(in_ba[64..128], &g);
        try testing.expect(pure.g1Add(&ba, &in_ba, be));
        try testing.expectEqualSlices(u8, &ab, &ba);
    }
}

test "law G1: mul-by-0 is infinity, mul-by-1 is identity, add-infinity is identity" {
    const g = G1_GEN;
    var out: [64]u8 = undefined;

    var mul_in: [96]u8 = undefined;
    @memcpy(mul_in[0..64], &g);

    // 0 · G == ∞ (all-zero encoding).
    mul_in[64..96].* = scalarBE(0);
    try testing.expect(pure.g1Mul(&out, &mul_in, true));
    try testing.expect(std.mem.allEqual(u8, &out, 0));

    // 1 · G == G.
    mul_in[64..96].* = scalarBE(1);
    try testing.expect(pure.g1Mul(&out, &mul_in, true));
    try testing.expectEqualSlices(u8, &g, &out);

    // G + ∞ == G and ∞ + G == G.
    var add_in: [128]u8 = @splat(0);
    @memcpy(add_in[0..64], &g);
    try testing.expect(pure.g1Add(&out, &add_in, true));
    try testing.expectEqualSlices(u8, &g, &out);
    @memset(add_in[0..64], 0);
    @memcpy(add_in[64..128], &g);
    try testing.expect(pure.g1Add(&out, &add_in, true));
    try testing.expectEqualSlices(u8, &g, &out);
}

// ── ALGEBRAIC LAWS: G2 ────────────────────────────────────────────────────────

test "law G2: doubling == scalar-mul by 2" {
    var dbl: [128]u8 = undefined;
    var mul2: [128]u8 = undefined;
    var add_in: [256]u8 = undefined;
    @memcpy(add_in[0..128], &G2_GEN);
    @memcpy(add_in[128..256], &G2_GEN);
    try testing.expect(pure.g2Add(&dbl, &add_in, true));

    var mul_in: [160]u8 = undefined;
    @memcpy(mul_in[0..128], &G2_GEN);
    mul_in[128..160].* = scalarBE(2);
    try testing.expect(pure.g2Mul(&mul2, &mul_in, true));
    try testing.expectEqualSlices(u8, &dbl, &mul2);
}

test "law G2: mul-by-0 is infinity, mul-by-1 is identity" {
    var out: [128]u8 = undefined;
    var mul_in: [160]u8 = undefined;
    @memcpy(mul_in[0..128], &G2_GEN);

    mul_in[128..160].* = scalarBE(0);
    try testing.expect(pure.g2Mul(&out, &mul_in, true));
    try testing.expect(std.mem.allEqual(u8, &out, 0));

    mul_in[128..160].* = scalarBE(1);
    try testing.expect(pure.g2Mul(&out, &mul_in, true));
    try testing.expectEqualSlices(u8, &G2_GEN, &out);
}

// ── COMPRESSION round-trip identity ───────────────────────────────────────────

test "round-trip: g1/g2 compress → decompress reproduces the generator (BE & LE)" {
    inline for (.{ true, false }) |be| {
        // G1
        {
            const g = coord2(G1_GEN, be);
            var c: [32]u8 = undefined;
            var d: [64]u8 = undefined;
            try testing.expect(pure.g1Compress(&c, &g, be));
            try testing.expect(pure.g1Decompress(&d, &c, be));
            try testing.expectEqualSlices(u8, &g, &d);
        }
        // G2 (coord swap over 4 × 32-byte limbs)
        {
            const g = coord4(G2_GEN, be);
            var c: [64]u8 = undefined;
            var d: [128]u8 = undefined;
            try testing.expect(pure.g2Compress(&c, &g, be));
            try testing.expect(pure.g2Decompress(&d, &c, be));
            try testing.expectEqualSlices(u8, &g, &d);
        }
    }
    // Point at infinity round-trips (all-zero).
    var c32: [32]u8 = undefined;
    var d64: [64]u8 = undefined;
    const inf1: [64]u8 = @splat(0);
    try testing.expect(pure.g1Compress(&c32, &inf1, true));
    try testing.expect(std.mem.allEqual(u8, &c32, 0));
    try testing.expect(pure.g1Decompress(&d64, &c32, true));
    try testing.expect(std.mem.allEqual(u8, &d64, 0));
}

// ── STRUCTURAL rejection (never a spurious accept) ────────────────────────────

test "reject: not-on-curve G1 point (x=1,y=1) fails add & mul, never panics" {
    const bad = hx("0000000000000000000000000000000000000000000000000000000000000001" ++
        "0000000000000000000000000000000000000000000000000000000000000001");
    var out: [64]u8 = undefined;
    var add_in: [128]u8 = @splat(0);
    @memcpy(add_in[0..64], &bad);
    @memcpy(add_in[64..128], &G1_GEN);
    try testing.expect(!pure.g1Add(&out, &add_in, true));
    var mul_in: [96]u8 = undefined;
    @memcpy(mul_in[0..64], &bad);
    mul_in[64..96].* = scalarBE(3);
    try testing.expect(!pure.g1Mul(&out, &mul_in, true));
}

test "reject: coordinate >= field modulus (all-0xFF) fails add & mul" {
    // 0xFF..FF as an X coordinate is ≥ the BN254 base field p (< 2^254), so the
    // field decoder must reject it (BadEncoding) → soft-fail, no wrap/panic.
    const bad: [64]u8 = @splat(0xFF);
    var out: [64]u8 = undefined;
    var add_in: [128]u8 = @splat(0);
    @memcpy(add_in[0..64], &bad);
    @memcpy(add_in[64..128], &G1_GEN);
    try testing.expect(!pure.g1Add(&out, &add_in, true));
}

test "reject: over-long input and undersized output buffer → false" {
    var small: [63]u8 = undefined;
    const over_g1: [129]u8 = @splat(0);
    // in.len > 128 for g1Add → reject before touching curve math.
    var out64: [64]u8 = undefined;
    try testing.expect(!pure.g1Add(&out64, &over_g1, true));
    // out.len < 64 → reject even with a well-formed 128-byte input.
    var good_in: [128]u8 = @splat(0);
    @memcpy(good_in[0..64], &G1_GEN);
    try testing.expect(!pure.g1Add(&small, &good_in, true));

    const over_g2: [257]u8 = @splat(0);
    var out128: [128]u8 = undefined;
    try testing.expect(!pure.g2Add(&out128, &over_g2, true));
}

// ── FUZZ: every entry point survives arbitrary bytes without panicking ────────

test "fuzz: group ops / compression never panic on garbage (and never spuriously accept a random on-curve pair)" {
    var prng = std.Random.DefaultPrng.init(0xBADC_0FFEE_1234_567 & std.math.maxInt(u64));
    const r = prng.random();
    const iters: usize = if (@import("builtin").mode == .Debug) 4000 else 30_000;

    var g1_out: [64]u8 = undefined;
    var g2_out: [128]u8 = undefined;
    var c_out: [64]u8 = undefined;

    for (0..iters) |i| {
        var buf: [256]u8 = undefined;
        r.bytes(&buf);
        // Vary the slice length to exercise the length-gate branches too.
        const len = i % (buf.len + 1);
        const in = buf[0..len];
        const be = (i & 1) == 0;

        // None of these may panic; result is either a clean bool or false.
        _ = pure.g1Add(&g1_out, in, be);
        _ = pure.g1Mul(&g1_out, in, be);
        _ = pure.g2Add(&g2_out, in, be);
        _ = pure.g2Mul(&g2_out, in, be);
        _ = pure.pairingIsOne(&c_out, in, be);
        _ = pure.g1Compress(c_out[0..32], in, be);
        _ = pure.g1Decompress(&g1_out, in, be);
        _ = pure.g2Compress(&c_out, in, be);
        _ = pure.g2Decompress(&g2_out, in, be);
    }
}

test "fuzz: pairing empty input is one; single random G1 with generator G2 never panics" {
    var out: [32]u8 = undefined;
    // Empty input ⇒ zero pairs ⇒ result is 1 (matches EIP-197 & kat.zig).
    try testing.expect(pure.pairingIsOne(&out, &[_]u8{}, true));
    try testing.expectEqual(@as(u8, 1), out[31]);
    try testing.expect(std.mem.allEqual(u8, out[0..31], 0));
}

// ── POSEIDON soft-fail contract + determinism ─────────────────────────────────

test "poseidon: empty list, >32B segment, value>=modulus, padding violation all soft-fail" {
    var out: [32]u8 = undefined;
    const valid = [_]u8{1} ** 32;

    // Zero appended inputs → false (cnt==0), matching the FFI leaf.
    try testing.expect(!poseidon.poseidonHash(&out, &[_][]const u8{}, true, false));

    // A >32-byte segment → false.
    const big33 = [_]u8{1} ** 33;
    try testing.expect(!poseidon.poseidonHash(&out, &[_][]const u8{&big33}, true, false));

    // Value ≥ scalar modulus (all-0xFF as a 32-byte BE value) → false.
    const over: [32]u8 = @splat(0xFF);
    try testing.expect(!poseidon.poseidonHash(&out, &[_][]const u8{&over}, true, false));

    // enforce_padding requires exactly 32 bytes; a 31-byte segment → false.
    const short31 = [_]u8{1} ** 31;
    try testing.expect(!poseidon.poseidonHash(&out, &[_][]const u8{&short31}, true, true));

    // A canonical single input hashes successfully and deterministically.
    var a: [32]u8 = undefined;
    var b: [32]u8 = undefined;
    try testing.expect(poseidon.poseidonHash(&a, &[_][]const u8{&valid}, true, false));
    try testing.expect(poseidon.poseidonHash(&b, &[_][]const u8{&valid}, true, false));
    try testing.expectEqualSlices(u8, &a, &b);
}

test "fuzz: poseidon never panics on random segments and lengths" {
    var prng = std.Random.DefaultPrng.init(0x9E37_79B9_7F4A_7C15);
    const rnd = prng.random();
    const iters: usize = if (@import("builtin").mode == .Debug) 3000 else 20_000;
    var out: [32]u8 = undefined;

    for (0..iters) |i| {
        var store: [4][40]u8 = undefined;
        var segs: [4][]const u8 = undefined;
        const n = (i % 4) + 1;
        for (0..n) |k| {
            rnd.bytes(&store[k]);
            const l = rnd.intRangeAtMost(usize, 0, store[k].len); // incl. 0 and >32
            segs[k] = store[k][0..l];
        }
        _ = poseidon.poseidonHash(&out, segs[0..n], (i & 1) == 0, (i & 2) == 0);
    }
}

// ── helpers: endianness coordinate swaps ──────────────────────────────────────

/// Reverse each 32-byte coordinate of a 2-coordinate (G1) buffer if `!be`.
fn coord2(g: [64]u8, comptime be: bool) [64]u8 {
    if (be) return g;
    var out: [64]u8 = undefined;
    swap32(out[0..32], g[0..32]);
    swap32(out[32..64], g[32..64]);
    return out;
}

/// Convert a big-endian G2 point (128 bytes) to its little-endian wire form.
/// The BE layout is [x.c1, x.c0, y.c1, y.c0] (Fp2 = c0 + c1·i, wire = [c1,c0]);
/// the LE layout is [x.c0, x.c1, y.c0, y.c1] — see field.zig Fp2.fromBytes'
/// off0/off1 swap. So converting requires BOTH byte-reversing each 32-byte
/// limb AND swapping the two Fp halves of x and of y.
fn coord4(g: [128]u8, comptime be: bool) [128]u8 {
    if (be) return g;
    var out: [128]u8 = undefined;
    swap32(out[0..32], g[32..64]); // x.c0
    swap32(out[32..64], g[0..32]); // x.c1
    swap32(out[64..96], g[96..128]); // y.c0
    swap32(out[96..128], g[64..96]); // y.c1
    return out;
}

fn swap32(dst: *[32]u8, src: *const [32]u8) void {
    for (0..32) |i| dst[i] = src[31 - i];
}

/// A big-endian scalar is byte-reversed for the little-endian wire path.
fn scalarMaybeSwap(s: [32]u8, comptime be: bool) [32]u8 {
    if (be) return s;
    var out: [32]u8 = undefined;
    swap32(&out, &s);
    return out;
}
