//! Ed25519 adversarial / edge-case / fuzz gate.
//!
//! Correctness-under-hostile-input for every ed25519 verify/sign entry point.
//! The properties asserted here are the ones a signature verifier MUST hold that
//! a fixed KAT corpus does not fully pin:
//!   * Never panics / no UB on arbitrary bytes (run under ReleaseSafe so integer
//!     overflow, OOB, and unreachable are hard traps, not silent wraps).
//!   * Garbage in → `false` / clean error out, never a spurious accept.
//!   * Structural edge cases: all-zero, all-0xFF, identity/small-order points,
//!     non-canonical scalars, empty and boundary-length messages, max scalar.
//!   * Round-trip: sign → verify under every predicate.
//!   * Cross-predicate consistency between consensus (std.crypto), our strict,
//!     and our lenient/cofactorless verifiers.
//!   * The Wycheproof groups the strict-verdict KAT skips at the decode stage
//!     (non-64-byte signatures) — pinned here as length-gated rejections.
//!
//! Deterministic pseudo-random only (seeded `DefaultPrng`, varied by index): a
//! failure always reproduces from the printed seed/iteration.

const std = @import("std");
const core = @import("root.zig");
const wycheproof = @import("wycheproof.zig");

const Ed25519 = std.crypto.sign.Ed25519;
const testing = std.testing;

/// The consensus predicate (bare std.crypto) that ed25519.zig `verify()` uses.
fn verifyConsensus(sig: *const [64]u8, pk: *const [32]u8, msg: []const u8) bool {
    const signature = Ed25519.Signature.fromBytes(sig.*);
    const public_key = Ed25519.PublicKey.fromBytes(pk.*) catch return false;
    signature.verify(msg, public_key) catch return false;
    return true;
}

/// Length-gated wrapper: mirrors how a caller must reject a non-64/32-byte
/// signature/pubkey before it can reach the fixed-array verify API.
fn verifyLenGated(sig: []const u8, pk: []const u8, msg: []const u8) bool {
    if (sig.len != 64 or pk.len != 32) return false;
    return core.verifyStrict(sig[0..64], pk[0..32], msg);
}

// ── FUZZ: every verify entry point survives arbitrary bytes and never accepts ──

test "fuzz: verify/verifyStrict/verifyLenient/consensus never panic and reject garbage" {
    var prng = std.Random.DefaultPrng.init(0xF0F0_1234_5678_9ABC);
    const r = prng.random();
    // Kept modest so the Debug (self-hosted, unoptimized) run stays fast; the
    // ReleaseSafe run is far quicker per-iteration and covers the same space.
    const iters: usize = if (@import("builtin").mode == .Debug) 3000 else 20_000;
    for (0..iters) |i| {
        var sig: [64]u8 = undefined;
        var pk: [32]u8 = undefined;
        var msg: [96]u8 = undefined;
        r.bytes(&sig);
        r.bytes(&pk);
        r.bytes(&msg);
        const mlen = i % msg.len;
        const m = msg[0..mlen];

        // None of these may panic. A random (sig,pk) verifying is a ~2^-128
        // event; assert every predicate rejects.
        try testing.expect(!core.verifyStrict(&sig, &pk, m));
        try testing.expect(!core.verifyLenientCofactorless(&sig, &pk, m));
        try testing.expect(!verifyConsensus(&sig, &pk, m));
    }
}

test "edge: all-zero and all-0xFF sig/pubkey are rejected, no crash" {
    const zero_sig: [64]u8 = @splat(0);
    const zero_pk: [32]u8 = @splat(0);
    const ff_sig: [64]u8 = @splat(0xFF);
    const ff_pk: [32]u8 = @splat(0xFF);
    const msgs = [_][]const u8{ "", "x", &([_]u8{0} ** 32), &([_]u8{0xFF} ** 100) };
    for (msgs) |m| {
        inline for (.{ zero_sig, ff_sig }) |s| {
            inline for (.{ zero_pk, ff_pk }) |p| {
                // Strict and consensus MUST reject: strict rejects the
                // identity/low-order A and R; consensus rejects the weak key.
                try testing.expect(!core.verifyStrict(&s, &p, m));
                try testing.expect(!verifyConsensus(&s, &p, m));
                // NOTE: the lenient/cofactorless verifier is DELIBERATELY
                // permissive on identity/low-order points (its whole distinction
                // from strict — see the 3-way matrix in kat.zig). With an
                // all-zero pubkey (the identity) and all-zero signature it
                // legitimately ACCEPTS. We therefore only require that it does
                // not panic here, not that it rejects.
                _ = core.verifyLenientCofactorless(&s, &p, m);
            }
        }
    }
}

// ── EDGE: non-canonical scalar S (malleability) ────────────────────────────────

test "edge: non-canonical S (S == L and S > L) rejected by all predicates" {
    // ed25519 group order L (little-endian).
    const L_le = [32]u8{
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7,
        0xa2, 0xde, 0xf9, 0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
    };
    // Build a real keypair + valid R, then splice a non-canonical S in.
    var seed: [32]u8 = @splat(7);
    const kp = try Ed25519.KeyPair.generateDeterministic(seed);
    const pk = kp.public_key.toBytes();
    const good = (try kp.sign("hi", null)).toBytes();

    inline for (.{ L_le, [_]u8{0xFF} ** 32 }) |bad_s| {
        var sig = good;
        sig[32..64].* = bad_s; // S = L (or all-FF, both ≥ L)
        try testing.expect(!core.verifyStrict(&sig, &pk, "hi"));
        try testing.expect(!core.verifyLenientCofactorless(&sig, &pk, "hi"));
        try testing.expect(!verifyConsensus(&sig, &pk, "hi"));
    }
    _ = &seed;
}

// ── EDGE: identity / small-order public keys ──────────────────────────────────

test "edge: identity and small-order pubkeys rejected by strict; consensus rejects weak key" {
    // The 8 canonical low-order ed25519 point encodings (E[8] torsion subgroup).
    const low_order = [_][32]u8{
        // identity (order 1)
        .{ 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        // order 2 / order 4 / order 8 representatives (well-known encodings)
        .{ 0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f },
        .{ 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        .{ 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80 },
    };
    var sig: [64]u8 = @splat(0);
    for (low_order) |pk| {
        // Strict verify MUST reject a low-order A regardless of the signature.
        try testing.expect(!core.verifyStrict(&sig, &pk, "msg"));
        // Consensus (std) rejects weak public keys too (WeakPublicKeyError).
        try testing.expect(!verifyConsensus(&sig, &pk, "msg"));
    }
}

// ── ROUND-TRIP: sign → verify under every predicate, incl. empty/long msgs ────

test "round-trip: signPureZig → verifyStrict + consensus, empty & boundary-length messages" {
    var big: [4096]u8 = undefined;
    for (&big, 0..) |*b, i| b.* = @intCast(i & 0xff);
    const lengths = [_]usize{ 0, 1, 31, 32, 33, 63, 64, 65, 127, 128, 255, 1024, 4096 };

    for (0..24) |i| {
        var seed: [32]u8 = undefined;
        var prng = std.Random.DefaultPrng.init(i *% 0x1000_0001 +% 1);
        prng.random().bytes(&seed);
        const kp = Ed25519.KeyPair.generateDeterministic(seed) catch continue;
        const pk = kp.public_key.toBytes();
        var secret: [64]u8 = undefined;
        secret[0..32].* = seed;
        secret[32..64].* = pk;

        for (lengths) |len| {
            const m = big[0..len];
            const sig = core.signPureZig(secret, m);
            // Byte-identical to std sign, and verifies under every predicate.
            const std_sig = (kp.sign(m, null) catch unreachable).toBytes();
            try testing.expectEqualSlices(u8, &std_sig, &sig);
            try testing.expect(core.verifyStrict(&sig, &pk, m));
            try testing.expect(core.verifyLenientCofactorless(&sig, &pk, m));
            try testing.expect(verifyConsensus(&sig, &pk, m));

            // Flip one message byte (if any) → all reject.
            if (len > 0) {
                var m2buf: [4096]u8 = undefined;
                @memcpy(m2buf[0..len], m);
                m2buf[len - 1] ^= 0x80;
                try testing.expect(!core.verifyStrict(&sig, &pk, m2buf[0..len]));
                try testing.expect(!verifyConsensus(&sig, &pk, m2buf[0..len]));
            }
        }
    }
}

test "adversarial: single-bit flips of a valid signature are always rejected" {
    var seed: [32]u8 = @splat(0x5A);
    const kp = try Ed25519.KeyPair.generateDeterministic(seed);
    const pk = kp.public_key.toBytes();
    const msg = "flip-every-bit";
    const good = (try kp.sign(msg, null)).toBytes();
    try testing.expect(core.verifyStrict(&good, &pk, msg));

    for (0..64) |byte_i| {
        for (0..8) |bit| {
            var sig = good;
            sig[byte_i] ^= (@as(u8, 1) << @intCast(bit));
            // A flipped valid signature must never verify under strict.
            try testing.expect(!core.verifyStrict(&sig, &pk, msg));
        }
    }
    _ = &seed;
}

// ── BATCH verify ──────────────────────────────────────────────────────────────

test "verifyBatchStrict: per-item results correct; all-valid → true; any-invalid → false" {
    const N = 16;
    var sigs: [N][64]u8 = undefined;
    var pks: [N][32]u8 = undefined;
    var msgs: [N][]const u8 = undefined;
    var msg_store: [N][8]u8 = undefined;
    var expected: [N]bool = undefined;

    for (0..N) |i| {
        var seed: [32]u8 = undefined;
        var prng = std.Random.DefaultPrng.init(i + 777);
        prng.random().bytes(&seed);
        const kp = Ed25519.KeyPair.generateDeterministic(seed) catch unreachable;
        pks[i] = kp.public_key.toBytes();
        for (&msg_store[i], 0..) |*b, j| b.* = @intCast(i * 8 + j);
        msgs[i] = &msg_store[i];
        sigs[i] = (kp.sign(msgs[i], null) catch unreachable).toBytes();
        // Corrupt the odd-indexed signatures.
        if (i % 2 == 1) {
            sigs[i][0] ^= 0xff;
            expected[i] = false;
        } else {
            expected[i] = true;
        }
    }

    var results: [N]bool = undefined;
    const all_ok = core.verifyBatchStrict(&sigs, &pks, &msgs, &results);
    try testing.expect(!all_ok); // half are corrupt
    for (0..N) |i| try testing.expectEqual(expected[i], results[i]);

    // Now an all-valid batch must return true with every result set.
    for (0..N) |i| {
        if (i % 2 == 1) {
            const kp = Ed25519.KeyPair.generateDeterministic(blk: {
                var s: [32]u8 = undefined;
                var prng = std.Random.DefaultPrng.init(i + 777);
                prng.random().bytes(&s);
                break :blk s;
            }) catch unreachable;
            sigs[i] = (kp.sign(msgs[i], null) catch unreachable).toBytes();
        }
    }
    const all_ok2 = core.verifyBatchStrict(&sigs, &pks, &msgs, &results);
    try testing.expect(all_ok2);
    for (results) |ok| try testing.expect(ok);
}

// ── Wycheproof decode-invalid groups (the ones the strict-verdict KAT skips) ──

test "wycheproof: every non-64-byte-signature case is invalid and is length-gate rejected" {
    var checked: usize = 0;
    for (wycheproof.groups) |group| {
        var pk_buf: [32]u8 = undefined;
        const pk = std.fmt.hexToBytes(&pk_buf, group.pubkey) catch continue;
        if (pk.len != 32) continue;
        for (group.cases) |case| {
            const sig_bytes = case.sig.len / 2; // hex → bytes
            if (sig_bytes == 64) continue; // covered by the strict-verdict KAT
            // Every decode-invalid (wrong-length signature) case in the corpus
            // is expected INVALID — pin that classification…
            try testing.expect(case.expected == .invalid);

            // …and confirm the length gate rejects it without ever constructing
            // a fixed [64]u8 out of a wrong-length buffer.
            var msg_buf: [1024]u8 = undefined;
            const mlen = case.msg.len / 2;
            const msg = std.fmt.hexToBytes(msg_buf[0..mlen], case.msg) catch continue;
            var sig_buf: [96]u8 = undefined;
            if (sig_bytes > sig_buf.len) {
                // Over-long: still must be rejected by the length gate.
                try testing.expect(!verifyLenGated(&([_]u8{0} ** 96), pk, msg));
            } else {
                const sig = std.fmt.hexToBytes(sig_buf[0..sig_bytes], case.sig) catch continue;
                try testing.expect(!verifyLenGated(sig, pk, msg));
            }
            checked += 1;
        }
    }
    std.debug.print("[fuzz] wycheproof decode-invalid (non-64B sig) cases length-gated: {d}\n", .{checked});
    try testing.expect(checked >= 10);
}
