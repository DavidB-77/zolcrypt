//! Zig standard-library BLAKE3 backport with Vexor's SIMD XOF batching.

const std = @import("std");

pub const Backend = enum { stdlib };

pub const active_backend: Backend = .stdlib;

pub const Blake3 = @import("blake3_v3.zig").Blake3;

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
        try h2.writer().writeAll(buf[i .. i + step]);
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

const xof_len = 2048;
const max_input_len = 1024 * 1024;

fn checkXofParity(input: []const u8) !void {
    errdefer std.debug.print("BLAKE3 XOF mismatch for {d} input bytes\n", .{input.len});
    var expected: [xof_len]u8 = undefined;
    var actual: [xof_len]u8 = undefined;
    std.crypto.hash.Blake3.hash(input, &expected, .{});
    Blake3.hash(input, &actual, .{});
    try std.testing.expectEqualSlices(u8, &expected, &actual);

    var old = std.crypto.hash.Blake3.init(.{});
    var new = Blake3.init(.{});
    const split_sizes = [_]usize{ 1, 63, 65, 897, 2048, 4097 };
    var rest = input;
    var split: usize = 0;
    while (rest.len != 0) : (split += 1) {
        const len = @min(rest.len, split_sizes[split % split_sizes.len]);
        old.update(rest[0..len]);
        new.update(rest[0..len]);
        rest = rest[len..];
    }
    old.update(rest);
    new.update(rest);
    var old_split: [xof_len]u8 = undefined;
    old.final(&old_split);
    new.final(&actual);
    try std.testing.expectEqualSlices(u8, &expected, &old_split);
    try std.testing.expectEqualSlices(u8, &expected, &actual);
}

test "BLAKE3 v3: 2048-byte XOF parity for one-shot and split updates" {
    const input = try testing.allocator.alloc(u8, max_input_len);
    fillPattern(input);
    defer std.testing.allocator.free(input);

    const short_count = 4201;
    const long_sizes = [_]usize{ 5000, 8191, 8192, 8193, 65536, 100000, max_input_len };
    for (0..short_count) |len| try checkXofParity(input[0..len]);
    for (long_sizes) |len| try checkXofParity(input[0..len]);
    std.debug.print("PASS BLAKE3 XOF: {d}/{d} sizes in both update modes\n", .{
        short_count + long_sizes.len, short_count + long_sizes.len,
    });
}
