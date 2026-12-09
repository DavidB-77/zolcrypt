const std = @import("std");
const Blake3 = @import("blake3.zig").Blake3;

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

// The Vexor size sweep measured this slower band before SIMD XOF batching.
// Keep the legacy path on targets where batching is unavailable.
const legacy_blake3_min_data_len: usize = 3065;
const legacy_blake3_max_data_len: usize = 8183;

/// Hash an account's lamports, data, executable flag, owner and address.
/// Zero-lamport accounts contribute the additive identity.
pub fn accountLtHash(
    pubkey: *const [32]u8,
    owner: *const [32]u8,
    lamports: u64,
    executable: bool,
    data: []const u8,
) LtHash {
    if (lamports == 0) return LtHash.init();
    if (!Blake3.has_batched_xof and
        data.len >= legacy_blake3_min_data_len and data.len <= legacy_blake3_max_data_len)
    {
        return accountLtHashWithBlake3(std.crypto.hash.Blake3, pubkey, owner, lamports, executable, data);
    }
    return accountLtHashWithBlake3(Blake3, pubkey, owner, lamports, executable, data);
}

inline fn accountLtHashWithBlake3(
    comptime Hasher: type,
    pubkey: *const [32]u8,
    owner: *const [32]u8,
    lamports: u64,
    executable: bool,
    data: []const u8,
) LtHash {
    var b3 = Hasher.init(.{});
    var lamports_le: [8]u8 = undefined;
    std.mem.writeInt(u64, &lamports_le, lamports, .little);
    b3.update(&lamports_le);
    b3.update(data);
    b3.update(&[_]u8{@intFromBool(executable)});
    b3.update(owner);
    b3.update(pubkey);

    var out: [2048]u8 = undefined;
    b3.final(&out);
    var lt: LtHash = undefined;
    for (&lt.elements, 0..) |*element, i| {
        element.* = std.mem.readInt(u16, out[i * 2 ..][0..2], .little);
    }
    return lt;
}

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

const xof_len = 2048;
const max_input_len = 1024 * 1024;

test "LtHash: account known answers" {
    const input = try testing.allocator.alloc(u8, max_input_len);
    for (input, 0..) |*byte, i| byte.* = @intCast(i % 251);
    defer std.testing.allocator.free(input);

    const owner: [32]u8 = @splat(0x5a);
    const pubkey: [32]u8 = @splat(0xc3);
    const lamports = 0x0123456789abcdef;
    // SHA-256 of the 2048-byte XOF output from BLAKE3's b3sum 1.2.0.
    // Input: little-endian lamports, repeating 0..250 data, executable flag,
    // owner, and pubkey. The executable flag alternates across the cases.
    const cases = [_]struct { len: usize, sha256: *const [64]u8 }{
        .{ .len = 0, .sha256 = "961287ff1ea6b0a14222630384b72877b1f57a6fb6be7d08da58e811e8e3c96a" },
        .{ .len = 1, .sha256 = "d670b169412c746797b0e507f5c1347b864c25fd8593f0b68522d1c724b1198f" },
        .{ .len = 165, .sha256 = "bcbbf78954edfb041f96cfd725b15b0ae44c5fee8d586443fb85a81a08472f6c" },
        .{ .len = 1024, .sha256 = "e6f21c1b549caced38ee20d6ce53ca69cd01b3a487b6e4475593504a1bb93e71" },
        .{ .len = 3762, .sha256 = "b9e571e70ff82b7654ea54f5a6bdaf2fd374350ee594118fc9cd2dba47e715df" },
        .{ .len = 10240, .sha256 = "710e3b516e811ebf59532cbcf75d8f379e17c11488e6460d72ac577a6ca8a377" },
        .{ .len = max_input_len, .sha256 = "f1cf13e90861f2037de66316fe00093fd8e83793635f6bde053e4ce1131dd3ed" },
    };
    for (cases, 0..) |case, index| {
        errdefer std.debug.print("Account LtHash mismatch at {d} data bytes\n", .{case.len});
        const lt_hash = accountLtHash(&pubkey, &owner, lamports, index % 2 != 0, input[0..case.len]);
        var bytes: [xof_len]u8 = undefined;
        for (lt_hash.elements, 0..) |lane, i| {
            std.mem.writeInt(u16, bytes[i * 2 ..][0..2], lane, .little);
        }
        var actual: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(&bytes, &actual, .{});
        var expected: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&expected, case.sha256);
        try std.testing.expectEqualSlices(u8, &expected, &actual);
    }
    std.debug.print("PASS account LtHash: {d}/{d} sizes\n", .{ cases.len, cases.len });
}

test "LtHash: both backends agree at the size-selection boundaries" {
    const first = legacy_blake3_min_data_len;
    const last = legacy_blake3_max_data_len;
    const sizes = [_]usize{ first - 1, first, first + 1, last - 1, last, last + 1 };
    const pubkey: [32]u8 = @splat(0xc3);
    const owner: [32]u8 = @splat(0x5a);
    var input: [last + 1]u8 = undefined;
    for (&input, 0..) |*byte, i| byte.* = @intCast(i % 251);

    for (sizes) |size| {
        errdefer std.debug.print("Account LtHash boundary mismatch at {d} data bytes\n", .{size});
        const data = input[0..size];
        const old = accountLtHashWithBlake3(std.crypto.hash.Blake3, &pubkey, &owner, 42, true, data);
        const new = accountLtHashWithBlake3(Blake3, &pubkey, &owner, 42, true, data);
        const selected = accountLtHash(&pubkey, &owner, 42, true, data);
        try testing.expectEqualSlices(u16, &old.elements, &new.elements);
        try testing.expectEqualSlices(u16, &old.elements, &selected.elements);
    }
    const zero = accountLtHash(&pubkey, &owner, 0, true, &input);
    try testing.expectEqualSlices(u16, &LtHash.init().elements, &zero.elements);
    std.debug.print("PASS Account LtHash selection boundaries: {d}/{d} sizes\n", .{ sizes.len, sizes.len });
}
