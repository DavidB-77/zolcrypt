const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // ── Library module ────────────────────────────────────────────────────────
    // The public `zolcrypt` module: `@import("zolcrypt")` → src/root.zig.
    const zolcrypt = b.addModule("zolcrypt", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    _ = zolcrypt;

    // ── Test surface ──────────────────────────────────────────────────────────
    // One test artifact per KAT root, so `zig build test` prints per-module
    // pass counts. Each is core-pinned by the caller (nice/ionice/taskset).
    const test_step = b.step("test", "Run ALL carried KATs (ed25519 + bn254 + precompiles + hashes)");

    const TestTarget = struct { name: []const u8, root: []const u8, desc: []const u8 };
    const targets = [_]TestTarget{
        .{ .name = "test-root", .root = "src/root.zig", .desc = "Aggregate: hashes + lthash + blake3 + all re-exports" },
        .{ .name = "test-ed25519", .root = "src/ed25519.zig", .desc = "ed25519 sign/verify round-trip" },
        .{ .name = "test-ed25519-core", .root = "src/ed25519/kat.zig", .desc = "Pure-Zig ed25519 core: wycheproof + ACCEPT + 3-way strictness matrix" },
        .{ .name = "test-ed25519-crosscheck", .root = "src/ed25519/crosscheck.zig", .desc = "Ed25519 generic-vs-AVX512-IFMA backend cross-consistency (+ std oracle)" },
        .{ .name = "test-ed25519-fuzz", .root = "src/ed25519/fuzz.zig", .desc = "Ed25519 adversarial/edge/fuzz: malformed inputs never panic, garbage → reject" },
        .{ .name = "test-edwards-decode", .root = "src/ed25519/edwards_decode_kat.zig", .desc = "Edwards25519 point decoder: real curve25519-dalek / Agave vectors (5,261 decode, 274 precompile)" },
        .{ .name = "test-ed25519-precompile", .root = "src/ed25519_precompile.zig", .desc = "Ed25519SigVerify precompile parser + batch verify" },
        .{ .name = "test-secp256k1", .root = "src/secp256k1.zig", .desc = "secp256k1 ECDSA-Keccak recover + eth-address precompile" },
        .{ .name = "test-secp256r1", .root = "src/secp256r1.zig", .desc = "secp256r1 (P-256) SIMD-0075 precompile + low-S" },
        .{ .name = "test-bn254", .root = "src/bn254/kat.zig", .desc = "BN254/alt_bn128 + Poseidon byte-exact vectors" },
        .{ .name = "test-bn254-fuzz", .root = "src/bn254/fuzz.zig", .desc = "BN254 adversarial/edge/fuzz: not-on-curve reject, round-trips, algebraic laws, never-panic" },
    };

    inline for (targets) |t| {
        const test_art = b.addTest(.{
            .name = t.name,
            .root_module = b.createModule(.{
                .root_source_file = b.path(t.root),
                .target = target,
                .optimize = optimize,
            }),
        });
        const run = b.addRunArtifact(test_art);
        const step = b.step(t.name, t.desc);
        step.dependOn(&run.step);
        test_step.dependOn(&run.step);
    }

    // `zig fmt --check` is run directly by the gate; no build step needed.
}
