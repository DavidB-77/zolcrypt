//! Vexor BLAKE3 wrapper — pure-Zig stdlib BLAKE3.
//!
//! ITEM K (2026-05-04): The load-bearing accountLtHash BLAKE3 hot path in
//! src/vex_svm/bank.zig is routed through this wrapper, which is std.crypto's
//! pure-Zig BLAKE3. (The former Firedancer Ballet AVX-512 FFI backend was
//! removed 2026-07-12 — Vexor now runs a fully FFI-free crypto leaf.)

const std = @import("std");

pub const Backend = enum { stdlib };

pub const active_backend: Backend = .stdlib;

// Pure-Zig stdlib BLAKE3. Exposes .init(.{}) → .update(data) → .final(out).
pub const Blake3 = std.crypto.hash.Blake3;

// ── Boot-time self-test hook ──────────────────────────────────────────────────
// Historically cross-validated stdlib vs the Ballet FFI backend at boot. With
// the FFI backend removed there is a single (stdlib) implementation, so this is
// a no-op retained as a stable boot-sequence entry point (called from main.zig).
pub fn runBalletSelfTest() void {}

// ═══════════════════════════════════════════════════════════════════════════════
// TESTS — official BLAKE3 known-answer vectors + streaming/oneshot consistency.
//
// These vectors come from the BLAKE3 team's own `test_vectors.json`
// (github.com/BLAKE3-team/BLAKE3), an oracle independent of Zig's stdlib: the
// input of length N is the repeating byte sequence i % 251, and each expected
// digest below is the first 32 bytes of that file's `hash` field. Pinning them
// proves the accountLtHash BLAKE3 hot path is byte-exact, not merely
// self-consistent with std.crypto.
// ═══════════════════════════════════════════════════════════════════════════════

const testing = std.testing;

/// BLAKE3 official test-vector input: byte i == i % 251.
fn fillPattern(buf: []u8) void {
    for (buf, 0..) |*b, i| b.* = @intCast(i % 251);
}

fn hx32(comptime hex: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    return out;
}

test "BLAKE3: official BLAKE3-team test vectors (byte-exact, 32-byte digest)" {
    const Vec = struct { len: usize, digest: []const u8 };
    const vecs = [_]Vec{
        .{ .len = 0, .digest = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262" },
        .{ .len = 1, .digest = "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213" },
        .{ .len = 2, .digest = "7b7015bb92cf0b318037702a6cdd81dee41224f734684c2c122cd6359cb1ee63" },
        .{ .len = 3, .digest = "e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f" },
        .{ .len = 64, .digest = "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98" },
        .{ .len = 1023, .digest = "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11" },
        .{ .len = 1024, .digest = "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7" },
        .{ .len = 2048, .digest = "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a" },
    };
    var buf: [2048]u8 = undefined;
    fillPattern(&buf);
    for (vecs) |v| {
        var out: [32]u8 = undefined;
        var h = Blake3.init(.{});
        h.update(buf[0..v.len]);
        h.final(&out);
        var want: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&want, v.digest);
        try testing.expectEqualSlices(u8, &want, &out);
    }
}

test "BLAKE3: incremental (chunked) update equals one-shot" {
    var buf: [4096]u8 = undefined;
    fillPattern(&buf);

    var oneshot: [32]u8 = undefined;
    var h1 = Blake3.init(.{});
    h1.update(&buf);
    h1.final(&oneshot);

    // Feed the same bytes in awkward, prime-sized chunks.
    var chunked: [32]u8 = undefined;
    var h2 = Blake3.init(.{});
    var i: usize = 0;
    const steps = [_]usize{ 1, 7, 13, 64, 127, 255, 511, 1000 };
    var si: usize = 0;
    while (i < buf.len) {
        const step = @min(steps[si % steps.len], buf.len - i);
        h2.update(buf[i .. i + step]);
        i += step;
        si += 1;
    }
    h2.final(&chunked);
    try testing.expectEqualSlices(u8, &oneshot, &chunked);
}

test "BLAKE3: empty input matches the len-0 vector via runBalletSelfTest boot hook" {
    runBalletSelfTest(); // no-op boot hook must not crash
    var out: [32]u8 = undefined;
    var h = Blake3.init(.{});
    h.final(&out);
    try testing.expectEqualSlices(u8, &hx32("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"), &out);
    try testing.expectEqual(Backend.stdlib, active_backend);
}
