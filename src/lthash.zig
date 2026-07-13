const std = @import("std");

// @prov:crypto.lthash
/// Vexor 2048-byte Lattice Hash (LtHash).
/// 1024 wrapping 16-bit integers.
/// Uses @Vector for SIMD acceleration on AVX-512 (Zen4).
pub const LtHash = struct {
    elements: [1024]u16 align(64),

    pub fn init() LtHash {
        return .{ .elements = [_]u16{0} ** 1024 };
    }

    /// Add another LtHash (wrapping u16 addition per lane).
    /// Compiles to vpaddw on AVX-512 capable targets.
    pub fn wrappingAdd(self: *LtHash, other: *const LtHash) void {
        // Process 32 elements at a time via @Vector (512-bit / 16-bit = 32 lanes)
        const Vec = @Vector(32, u16);
        var i: usize = 0;
        while (i < 1024) : (i += 32) {
            const a: Vec = self.elements[i..][0..32].*;
            const b: Vec = other.elements[i..][0..32].*;
            self.elements[i..][0..32].* = a +% b;
        }
    }

    /// Subtract another LtHash (wrapping u16 subtraction per lane).
    /// Compiles to vpsubw on AVX-512 capable targets.
    pub fn wrappingSub(self: *LtHash, other: *const LtHash) void {
        const Vec = @Vector(32, u16);
        var i: usize = 0;
        while (i < 1024) : (i += 32) {
            const a: Vec = self.elements[i..][0..32].*;
            const b: Vec = other.elements[i..][0..32].*;
            self.elements[i..][0..32].* = a -% b;
        }
    }

    /// Raw bytes view (2048 bytes) for SHA256 input in bank hash computation.
    pub fn asBytes(self: *const LtHash) *const [2048]u8 {
        return @ptrCast(&self.elements);
    }
};

// ═══════════════════════════════════════════════════════════════════════════════
// TESTS — algebraic properties of the LtHash accumulator (@Vector path).
//
// LtHash accumulates account state into bank_hash: elements are removed by
// wrappingSub and re-added by wrappingAdd, so the *group* laws must hold exactly
// (per-lane wrapping-u16 abelian group): add/sub inverse, commutativity,
// associativity, identity, and — critically — the @Vector(32,u16) path must
// equal a plain scalar reference implementation lane-for-lane. A divergence
// between the SIMD lanes and the scalar reference is exactly the bug class that
// forks a validator on the account-hash input to bank_hash.
// ═══════════════════════════════════════════════════════════════════════════════

const testing = std.testing;

/// Deterministic, index-varied fill (no Math.random) so failures reproduce.
fn seededLtHash(seed: u64) LtHash {
    var prng = std.Random.DefaultPrng.init(seed);
    const r = prng.random();
    var lt = LtHash.init();
    for (&lt.elements) |*e| e.* = r.int(u16);
    return lt;
}

/// Scalar (non-@Vector) reference for wrappingAdd, to catch SIMD/scalar drift.
fn scalarAdd(a: LtHash, b: LtHash) LtHash {
    var out = LtHash.init();
    for (0..1024) |i| out.elements[i] = a.elements[i] +% b.elements[i];
    return out;
}

fn eqlLt(a: *const LtHash, b: *const LtHash) bool {
    return std.mem.eql(u16, &a.elements, &b.elements);
}

test "LtHash.init is the additive identity (all-zero)" {
    const zero = LtHash.init();
    try testing.expect(std.mem.allEqual(u16, &zero.elements, 0));
    var a = seededLtHash(1);
    const snapshot = a;
    a.wrappingAdd(&zero);
    try testing.expect(eqlLt(&a, &snapshot));
    a.wrappingSub(&zero);
    try testing.expect(eqlLt(&a, &snapshot));
}

test "LtHash: add then sub is the identity (inverse), across seeds" {
    for (0..64) |s| {
        var acc = seededLtHash(s *% 2654435761 +% 1);
        const original = acc;
        const delta = seededLtHash(s *% 40503 +% 7);
        acc.wrappingAdd(&delta);
        try testing.expect(!eqlLt(&acc, &original)); // delta is non-zero w.h.p.
        acc.wrappingSub(&delta);
        try testing.expect(eqlLt(&acc, &original));
    }
}

test "LtHash: wrappingAdd is commutative" {
    for (0..32) |s| {
        const a = seededLtHash(s + 100);
        const b = seededLtHash(s + 900);
        var ab = a;
        ab.wrappingAdd(&b);
        var ba = b;
        ba.wrappingAdd(&a);
        try testing.expect(eqlLt(&ab, &ba));
    }
}

test "LtHash: wrappingAdd is associative" {
    const a = seededLtHash(11);
    const b = seededLtHash(22);
    const c = seededLtHash(33);
    var left = a; // (a+b)+c
    left.wrappingAdd(&b);
    left.wrappingAdd(&c);
    var right = b; // a+(b+c)
    right.wrappingAdd(&c);
    var right2 = a;
    right2.wrappingAdd(&right);
    try testing.expect(eqlLt(&left, &right2));
}

test "LtHash: @Vector add matches scalar reference lane-for-lane" {
    for (0..48) |s| {
        const a = seededLtHash(s *% 7 + 3);
        const b = seededLtHash(s *% 13 + 5);
        var simd = a;
        simd.wrappingAdd(&b);
        const ref = scalarAdd(a, b);
        try testing.expect(eqlLt(&simd, &ref));
    }
}

test "LtHash: sub is add of the wrapping negation (x - y == x + (0 - y))" {
    const x = seededLtHash(0xABCDEF);
    const y = seededLtHash(0x123456);
    var neg = LtHash.init();
    neg.wrappingSub(&y); // 0 - y
    var lhs = x;
    lhs.wrappingSub(&y);
    var rhs = x;
    rhs.wrappingAdd(&neg);
    try testing.expect(eqlLt(&lhs, &rhs));
}

test "LtHash: wrapping overflow is correct at u16 boundary (all-0xFFFF + 1)" {
    var a = LtHash.init();
    @memset(&a.elements, 0xFFFF);
    var one = LtHash.init();
    @memset(&one.elements, 1);
    a.wrappingAdd(&one);
    try testing.expect(std.mem.allEqual(u16, &a.elements, 0)); // 0xFFFF +% 1 == 0
}

test "LtHash.asBytes aliases the 2048-byte element buffer (LE u16 view)" {
    var lt = LtHash.init();
    lt.elements[0] = 0x0201;
    lt.elements[1023] = 0x0403;
    const bytes = lt.asBytes();
    try testing.expectEqual(@as(usize, 2048), bytes.len);
    // Native little-endian layout: low byte first.
    try testing.expectEqual(@as(u8, 0x01), bytes[0]);
    try testing.expectEqual(@as(u8, 0x02), bytes[1]);
    try testing.expectEqual(@as(u8, 0x03), bytes[2046]);
    try testing.expectEqual(@as(u8, 0x04), bytes[2047]);
}
