//! Vexor Ed25519 Implementation
//!
//! SIMD-optimized Ed25519 signature verification.
//! Targets AVX2/AVX-512 on x86_64 and NEON on ARM.

const std = @import("std");

const builtin = @import("builtin");

/// Vexor's OWN pure-Zig ed25519 core (vendored from Sig + decoupled; see
/// ed25519/root.zig and src/vex_crypto/NOTICE). Drives the sign path and both
/// verify paths below: the shred path via the backend selector, and the
/// consensus path directly (see `verify()`, corrected 2026-07-29).
const pure = @import("ed25519/root.zig");

/// Verify a single Ed25519 signature — CONSENSUS-PATH default. Used by transaction sigverify
/// (tx_ingest), gossip/CRDS, keypair, precompile.
///
/// CORRECTED 2026-07-29: this used to route to the cofactored stdlib verify on the claim that
/// Agave/dalek accepts small-order-R signatures that strict verification rejects. That claim was
/// wrong. Agave's actual `Signature::verify()` (perf/src/sigverify.rs: `signature.verify(...)`,
/// which for solana-signature 2.3.0/3.4.0 resolves to `publickey.verify_strict(...)`) IS strict
/// verification. Cofactored verify accepts signatures Agave rejects, so using it on the consensus
/// path means executing transactions the rest of the cluster invalidates — an
/// attacker-constructible bank_hash divergence, not a safety margin.
///
/// The incident this comment previously cited was real but misattributed: it came from routing
/// this path through a separate FFI verify_strict implementation with its own bug, not from
/// strictness as a policy. Agave itself runs strict continuously without wedging. Route the
/// consensus verifier at `pure.verifyStrict` (differential-tested against dalek/ed25519-speccheck
/// vectors) to match.
pub fn verify(sig: *const [64]u8, pubkey: *const [32]u8, message: []const u8) bool {
    return pure.verifyStrict(sig, pubkey, message);
}

/// SHRED-PATH verify (perf#1, scoped 2026-06-15). Under `-Dpure_zig` this uses Vexor's own pure-Zig
/// verify_strict (AVX-512 IFMA on znver4, generic @Vector fallback) — the high-volume 8-worker shred
/// sigverify hot path. Strict verification is provably safe here on independent grounds from the
/// consensus path (see `verify()`): shred signatures are leader-signed and canonical, and a rejected
/// shred is DROP-SAFE — it just triggers FEC recovery / repair and can NEVER cause a bank_hash
/// divergence (a shred is data availability, not consensus state). Falls back to stdlib otherwise.
pub fn verifyShred(sig: *const [64]u8, pubkey: *const [32]u8, message: []const u8) bool {
    switch (active_backend) {
        // Vexor's own pure-Zig verify_strict (AVX-512 IFMA on znver4, generic
        // @Vector fallback). Differential-KAT-proven byte-identical to the
        // canonical verify_strict on canonical vectors (ed25519/kat.zig).
        .pure_zig => return pure.verifyStrict(sig, pubkey, message),
        .stdlib => return verifyStdlib(sig, pubkey, message),
    }
}

/// Zig stdlib cofactored verify. NOT Agave-equivalent (see `verify()` above) — retained only as
/// the `.stdlib` backend fallback for `verifyShred`/`sign`, not used on the consensus path.
fn verifyStdlib(sig: *const [64]u8, pubkey: *const [32]u8, message: []const u8) bool {
    const Ed25519 = std.crypto.sign.Ed25519;

    const signature = Ed25519.Signature.fromBytes(sig.*);
    const public_key = Ed25519.PublicKey.fromBytes(pubkey.*) catch return false;

    signature.verify(message, public_key) catch return false;
    return true;
}

// Backend selector — comptime, so the unused path is dead-stripped. The
// shred-strict-verify + sign paths route unconditionally through Vexor's OWN
// pure-Zig ed25519 core (FFI-free). `.stdlib` is retained in the enum as a
// portable fallback but is not selected. The consensus verify() path above
// calls `pure.verifyStrict` directly, independent of this selector.
const Backend = enum { stdlib, pure_zig };
const active_backend: Backend = .pure_zig;

/// Sign a message.
/// secret_key is Solana format: [32-byte seed][32-byte public key]
///
/// Build-time dispatch:
/// - `-Dpure_zig`: Vexor's own pure-Zig RFC 8032 sign.
/// - default: Zig stdlib (portable, ~154µs/sign on Zen4).
pub fn sign(secret_key: [64]u8, message: []const u8) [64]u8 {
    switch (active_backend) {
        // Vexor's own pure-Zig RFC 8032 sign (KAT-proven byte-identical to
        // std.crypto sign, ed25519/root.zig test).
        .pure_zig => return pure.signPureZig(secret_key, message),
        .stdlib => return signStdlib(secret_key, message),
    }
}

/// Stdlib Zig fallback path. Used when -Dpure_zig is absent.
fn signStdlib(secret_key: [64]u8, message: []const u8) [64]u8 {
    const Ed25519 = std.crypto.sign.Ed25519;
    const seed: [32]u8 = secret_key[0..32].*;
    const key_pair = Ed25519.KeyPair.generateDeterministic(seed) catch {
        return [_]u8{0} ** 64;
    };
    const sig = key_pair.sign(message, null) catch {
        return [_]u8{0} ** 64;
    };
    return sig.toBytes();
}

/// Generate a new keypair
pub fn generateKeypair() struct { public: [32]u8, secret: [64]u8 } {
    const Ed25519 = std.crypto.sign.Ed25519;
    const key_pair = Ed25519.KeyPair.generate();
    return .{
        .public = key_pair.public_key.toBytes(),
        .secret = key_pair.secret_key.toBytes(),
    };
}

// ═══════════════════════════════════════════════════════════════════════════════
// TESTS
// ═══════════════════════════════════════════════════════════════════════════════
test "ed25519 sign and verify" {
    const keypair = generateKeypair();
    const message = "Hello, Vexor!";

    const signature = sign(keypair.secret, message);
    const valid = verify(&signature, &keypair.public, message);

    try std.testing.expect(valid);
}

test "ed25519 verify invalid" {
    const keypair = generateKeypair();
    const message = "Hello, Vexor!";
    const wrong_message = "Wrong message";

    const signature = sign(keypair.secret, message);
    const valid = verify(&signature, &keypair.public, wrong_message);

    try std.testing.expect(!valid);
}

test "consensus default is verify_strict: cofactored-only case rejected" {
    // Pins Port 1 (2026-07-29): the public consensus entrypoint `verify()`
    // above must be strict, not stdlib-cofactored. If it is ever silently
    // reverted to `verifyStdlib`, this test fails — nothing else in the suite
    // exercises `verify()` against a case where strict and stdlib-cofactored
    // disagree.
    //
    // Reuses cofactored case #4 from ed25519/kat.zig's LENIENT test / MATRIX:
    // the plain Zig-stdlib cofactored verifier ACCEPTS it, verify_strict
    // REJECTS it.
    var msg: [32]u8 = undefined;
    const msg_hex = "e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec4011eaccd55b53f56c";
    const msg_len = msg_hex.len / 2;
    _ = try std.fmt.hexToBytes(msg[0..msg_len], msg_hex);
    var pk: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&pk, "cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d");
    var sig: [64]u8 = undefined;
    _ = try std.fmt.hexToBytes(&sig, "160a1cb0dc9c0258cd0a7d23e94d8fa878bcb1925f2c64246b2dee1796bed5125ec6bc982a269b723e0668e540911a9a6a58921d6925e434ab10aa7940551a09");

    try std.testing.expect(!verify(&sig, &pk, msg[0..msg_len]));

    // Prove the test is checking strictness, not something broken: a normal
    // valid signature must still be ACCEPTED by the same entrypoint.
    const keypair = generateKeypair();
    const valid_msg = "consensus default pin: ordinary valid signature";
    const valid_sig = sign(keypair.secret, valid_msg);
    try std.testing.expect(verify(&valid_sig, &keypair.public, valid_msg));
}
