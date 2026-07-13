//! Ed25519 backend cross-consistency gate.
//!
//! The pure-Zig ed25519 core has TWO interchangeable field/point backends:
//!   * `generic.zig` — portable `@Vector` code (always compiled).
//!   * `avx512.zig`  — AVX-512 IFMA (`vpmadd52`) lane-packed kernels, only
//!                     selected when `use_avx512_ifma` (znver4 + LLVM backend).
//! `root.zig` picks ONE at comptime via `namespace`. A divergence between the two
//! on the same input is a real, silent, consensus-forking bug class — the AVX-512
//! path runs the drop-safe shred verify in production, so if it ever disagreed
//! with the portable path on a point operation the two would accept/reject
//! different shreds.
//!
//! This gate proves they cannot diverge by:
//!   (1) checking EACH backend's point ops against an INDEPENDENT oracle —
//!       `std.crypto.ecc.Edwards25519`'s own `add`/`dbl`/`sub`/`mul` — over many
//!       deterministic pseudo-random points, and
//!   (2) when the AVX-512 backend is actually compiled in (ReleaseSafe on this
//!       znver4 box; the Debug self-hosted backend does NOT select it), asserting
//!       the generic and AVX-512 results are BYTE-IDENTICAL to each other.
//!
//! Run under BOTH Debug and ReleaseSafe: only ReleaseSafe exercises arm (2)
//! because `use_avx512_ifma` requires the LLVM backend. See TESTING.md.

const std = @import("std");
const core = @import("root.zig");
const generic = @import("generic.zig");

// Mirror root.zig's guard exactly: only reference avx512.zig when the target
// actually selects it, else its vpmadd52 intrinsics fail to legalize.
const avx512 = if (core.use_avx512_ifma) @import("avx512.zig") else void;

const Edwards25519 = std.crypto.ecc.Edwards25519;
const testing = std.testing;

/// A deterministic prime-order-subgroup point from a seed: [s]·B. Never uses
/// Math.random — inputs vary by seed so any failure reproduces exactly.
fn pointFromSeed(seed: u64) Edwards25519 {
    var prng = std.Random.DefaultPrng.init(seed);
    var s: [32]u8 = undefined;
    prng.random().bytes(&s);
    Edwards25519.scalar.clamp(&s); // keep it non-zero / in-range
    return Edwards25519.basePoint.mul(s) catch Edwards25519.basePoint;
}

/// Run every backend point op for one (P,Q) pair and assert it matches the std
/// Edwards25519 oracle. Returns the op-result bytes so the caller can also
/// cross-check two backends against each other.
fn backendVsOracle(comptime NS: type, p: Edwards25519, q: Edwards25519) !struct {
    dbl: [32]u8,
    add: [32]u8,
    sub: [32]u8,
    pow3: [32]u8,
} {
    const EP = NS.ExtendedPoint;
    const CP = NS.CachedPoint;

    const ep = EP.fromPoint(p);
    const cq = CP.fromExtended(EP.fromPoint(q));

    const got_dbl = ep.dbl().toPoint().toBytes();
    const got_add = ep.addCached(cq).toPoint().toBytes();
    const got_sub = ep.subCached(cq).toPoint().toBytes();
    const got_pow3 = ep.mulByPow2(3).toPoint().toBytes();

    // Independent oracle: std.crypto Edwards25519.
    try testing.expectEqualSlices(u8, &p.dbl().toBytes(), &got_dbl);
    try testing.expectEqualSlices(u8, &p.add(q).toBytes(), &got_add);
    try testing.expectEqualSlices(u8, &p.sub(q).toBytes(), &got_sub);
    try testing.expectEqualSlices(u8, &p.dbl().dbl().dbl().toBytes(), &got_pow3);

    return .{ .dbl = got_dbl, .add = got_add, .sub = got_sub, .pow3 = got_pow3 };
}

test "generic backend point ops match std.crypto Edwards25519 oracle" {
    for (0..128) |i| {
        const p = pointFromSeed(i *% 0x9E3779B97F4A7C15 +% 1);
        const q = pointFromSeed(i *% 0xC2B2AE3D27D4EB4F +% 3);
        _ = try backendVsOracle(generic, p, q);
    }
}

test "AVX-512 IFMA backend point ops match std oracle AND the generic backend byte-for-byte" {
    // `core.use_avx512_ifma` is comptime-known, so exactly one branch is
    // analyzed — the else branch never references `avx512` (which is `void` when
    // the IFMA backend is not selected, e.g. the Debug self-hosted build).
    if (core.use_avx512_ifma) {
        for (0..128) |i| {
            const p = pointFromSeed(i *% 0x9E3779B97F4A7C15 +% 5);
            const q = pointFromSeed(i *% 0xC2B2AE3D27D4EB4F +% 7);
            const g = try backendVsOracle(generic, p, q);
            const a = try backendVsOracle(avx512, p, q);
            // Both already matched the oracle; now pin them identical to each other.
            try testing.expectEqualSlices(u8, &g.dbl, &a.dbl);
            try testing.expectEqualSlices(u8, &g.add, &a.add);
            try testing.expectEqualSlices(u8, &g.sub, &a.sub);
            try testing.expectEqualSlices(u8, &g.pow3, &a.pow3);
        }
    } else {
        // The IFMA backend is not compiled in on this target (self-hosted /
        // non-znver4). The ReleaseSafe LLVM run exercises the cross-check arm.
        return error.SkipZigTest;
    }
}

test "identity element: E.fromPoint(identity) is a true additive neutral in each backend" {
    // generic is always present; avx512 only when selected.
    try identityNeutral(generic);
    if (core.use_avx512_ifma) try identityNeutral(avx512);
}

fn identityNeutral(comptime NS: type) !void {
    const EP = NS.ExtendedPoint;
    const CP = NS.CachedPoint;
    const p = pointFromSeed(42);
    const id_cached = CP.fromExtended(EP.identityElement);
    // P + 0 == P
    const p_plus_id = EP.fromPoint(p).addCached(id_cached).toPoint().toBytes();
    try testing.expectEqualSlices(u8, &p.toBytes(), &p_plus_id);
}

test "doubleBaseMul (active backend) matches std.mulDoubleBasePublic over random inputs" {
    // doubleBaseMul(a, A, b) computes a·A + b·B (B = basepoint). The std oracle
    // mulDoubleBasePublic(A, a, B, b) computes the same combination independently.
    // This exercises the ACTUAL compiled backend (whichever namespace root.zig
    // selected) through the full w-NAF double-base-mul used by verify + sign.
    for (0..96) |i| {
        var prng = std.Random.DefaultPrng.init(i *% 0x2545F4914F6CDD1D +% 11);
        const A = pointFromSeed(i *% 7 +% 100);

        var a: [32]u8 = undefined;
        var b: [32]u8 = undefined;
        prng.random().bytes(&a);
        prng.random().bytes(&b);
        // Reduce to canonical scalars so both paths agree on the scalar value.
        a = Edwards25519.scalar.reduce(a);
        b = Edwards25519.scalar.reduce(b);

        const got = core.doubleBaseMul(a, A, b);
        const want = Edwards25519.mulDoubleBasePublic(A, a, Edwards25519.basePoint, b) catch continue;
        try testing.expectEqualSlices(u8, &want.toBytes(), &got.toBytes());
    }
}
