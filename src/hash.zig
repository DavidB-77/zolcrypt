const std = @import("std");

/// The core 32-byte SHA-256 hash used pervasively in the Vexor SVM execution model.
pub const Hash = extern struct {
    data: [32]u8,

    pub const SIZE = 32;
    pub const ZERO = Hash{ .data = [_]u8{0} ** 32 };

    pub fn init(data_bytes: [32]u8) Hash {
        return .{ .data = data_bytes };
    }

    pub fn fromBytes(bytes: [32]u8) Hash {
        return .{ .data = bytes };
    }

    pub fn fromSlice(slice: []const u8) !Hash {
        if (slice.len != 32) return error.InvalidLength;
        var hash: Hash = undefined;
        @memcpy(&hash.data, slice);
        return hash;
    }

    /// Default (all zeros)
    pub fn default() Hash {
        return ZERO;
    }

    /// Computes the SHA-256 hash of the provided bytes
    pub fn compute(data_bytes: []const u8) Hash {
        var out: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(data_bytes, &out, .{});
        return Hash.init(out);
    }

    pub fn eql(self: *const Hash, other: *const Hash) bool {
        return std.mem.eql(u8, &self.data, &other.data);
    }
};

/// A 32-byte Ed25519 public key.
pub const Pubkey = extern struct {
    data: [32]u8,

    pub const SIZE = 32;

    pub fn init(data_bytes: [32]u8) Pubkey {
        return .{ .data = data_bytes };
    }

    pub fn fromBytes(bytes: [32]u8) Pubkey {
        return .{ .data = bytes };
    }

    pub fn fromSlice(slice: []const u8) !Pubkey {
        if (slice.len != 32) return error.InvalidLength;
        var pubkey: Pubkey = undefined;
        @memcpy(&pubkey.data, slice);
        return pubkey;
    }

    pub fn default() Pubkey {
        return .{ .data = [_]u8{0} ** 32 };
    }

    pub fn eql(self: *const Pubkey, other: *const Pubkey) bool {
        return std.mem.eql(u8, &self.data, &other.data);
    }

    pub fn isDefault(self: *const Pubkey) bool {
        return std.mem.allEqual(u8, &self.data, 0);
    }
};

/// A 64-byte Ed25519 signature.
pub const Signature = extern struct {
    data: [64]u8,

    pub const SIZE = 64;

    pub fn fromBytes(bytes: [64]u8) Signature {
        return .{ .data = bytes };
    }

    pub fn fromSlice(slice: []const u8) !Signature {
        if (slice.len != 64) return error.InvalidLength;
        var sig: Signature = undefined;
        @memcpy(&sig.data, slice);
        return sig;
    }

    pub fn isDefault(self: *const Signature) bool {
        return std.mem.allEqual(u8, &self.data, 0);
    }
};

// ═══════════════════════════════════════════════════════════════════════════════
// TESTS — SHA-256 known-answer vectors + core-type invariants.
//
// Threat/property covered: the SHA-256 that backs `Hash.compute` feeds the
// bank_hash pipeline, so a wrong byte here forks consensus. The KAT vectors are
// the canonical NIST/FIPS-180-4 test digests (empty string, "abc", the 448-bit
// two-block message, and a millon-'a' long input) — checked byte-for-byte.
// ═══════════════════════════════════════════════════════════════════════════════

test "Hash.compute: FIPS-180-4 SHA-256 known-answer vectors (byte-exact)" {
    const Vec = struct { msg: []const u8, digest: []const u8 };
    const vecs = [_]Vec{
        .{ .msg = "", .digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
        .{ .msg = "abc", .digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" },
        .{ .msg = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", .digest = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1" },
    };
    for (vecs) |v| {
        var want: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&want, v.digest);
        const got = Hash.compute(v.msg);
        try std.testing.expectEqualSlices(u8, &want, &got.data);
    }
}

fn hexToArr8(comptime hex: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    return out;
}

test "Hash.compute: million-'a' SHA-256 vector (multi-block, streaming boundary)" {
    var buf: [1_000_000]u8 = undefined;
    @memset(&buf, 'a');
    const got = Hash.compute(&buf);
    const want = hexToArr8("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    try std.testing.expectEqualSlices(u8, &want, &got.data);
}

test "Hash: fromSlice length validation + round-trip + eql + ZERO" {
    // Wrong-length slices must be rejected, never truncate/overrun.
    try std.testing.expectError(error.InvalidLength, Hash.fromSlice(&[_]u8{0} ** 31));
    try std.testing.expectError(error.InvalidLength, Hash.fromSlice(&[_]u8{0} ** 33));
    try std.testing.expectError(error.InvalidLength, Hash.fromSlice(&[_]u8{}));

    const raw = hexToArr8("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
    const a = try Hash.fromSlice(&raw);
    const b = Hash.fromBytes(raw);
    try std.testing.expect(a.eql(&b));
    try std.testing.expectEqualSlices(u8, &raw, &a.data);

    // eql must be sensitive to a single bit.
    var raw2 = raw;
    raw2[31] ^= 1;
    const c = Hash.fromBytes(raw2);
    try std.testing.expect(!a.eql(&c));

    // ZERO / default consistency.
    try std.testing.expect(Hash.default().eql(&Hash.ZERO));
    try std.testing.expect(std.mem.allEqual(u8, &Hash.ZERO.data, 0));
}

test "Pubkey / Signature: fromSlice validation, isDefault, eql" {
    try std.testing.expectError(error.InvalidLength, Pubkey.fromSlice(&[_]u8{0} ** 31));
    try std.testing.expectError(error.InvalidLength, Signature.fromSlice(&[_]u8{0} ** 63));

    var pk = Pubkey.default();
    try std.testing.expect(pk.isDefault());
    pk.data[0] = 1;
    try std.testing.expect(!pk.isDefault());

    const pk_a = Pubkey.fromBytes([_]u8{7} ** 32);
    const pk_b = try Pubkey.fromSlice(&[_]u8{7} ** 32);
    try std.testing.expect(pk_a.eql(&pk_b));

    var sig = Signature.fromBytes([_]u8{0} ** 64);
    try std.testing.expect(sig.isDefault());
    sig.data[63] = 0xff;
    try std.testing.expect(!sig.isDefault());
    const sig2 = try Signature.fromSlice(&sig.data);
    try std.testing.expectEqualSlices(u8, &sig.data, &sig2.data);
}
