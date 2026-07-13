# Building zolcrypt

`zolcrypt` is a pure-Zig, `std`-only package: **no C toolchain, no vendored
`.a`/`.so`, no external build graph.** If you have the pinned Zig compiler, you
can build and test it with nothing else installed.

## Prerequisites

- **Zig 0.15.2**, exactly. The version is pinned in
  [`build.zig.zon`](build.zig.zon) via `minimum_zig_version = "0.15.2"`, and the
  package is developed and tested only against that toolchain. Other 0.15.x
  point releases, 0.14.x, and nightly are **not** validated.
- Nothing else. There is no `cc`, `blst`, `libsecp256k1`, `pkg-config`, or
  system-library requirement anywhere in the build.

Check your compiler:

```sh
zig version   # must print 0.15.2
```

This repository was developed against an explicit compiler path
(`/home/davidb/zig-0.15.2/zig`); substitute your own path if `zig` is not the
0.15.2 build on your `PATH`.

## Build targets

The build graph is defined entirely in [`build.zig`](build.zig). There are two
kinds of steps:

| Step | What it does |
| --- | --- |
| *(default)* `zig build` | Builds the public `zolcrypt` module (`src/root.zig`). Produces no artifact of its own — it exists so downstream `b.dependency(...)` consumers can import it. |
| `zig build test` | Compiles and runs **every** KAT/fuzz test root (see [TESTING.md](TESTING.md)). This is the canonical correctness entry point. |
| `zig build test-<name>` | Runs one individual test artifact (e.g. `test-bn254`, `test-ed25519-crosscheck`). Each maps 1:1 to a KAT/fuzz root file so a regression fails loudly and specifically. |

List every step with:

```sh
zig build --help
```

## Optimize modes

`zolcrypt` respects the standard `-Doptimize=` flag:

- **Debug** (default) — safety checks on; the Ed25519 backend runs the portable
  `@Vector` (`generic.zig`) path because the self-hosted backend does not select
  the AVX-512 IFMA kernels.
- **ReleaseSafe** — safety checks *still on* (overflow, bounds, `unreachable`
  are hard traps), LLVM backend. On an AVX-512-IFMA-capable x86_64 host
  (`znver4` and similar) this is the mode that compiles and exercises the
  `avx512.zig` (`vpmadd52`) Ed25519 kernels. **Always run the test suite in
  ReleaseSafe as well as Debug** — the generic-vs-IFMA cross-check only runs
  here (see [TESTING.md](TESTING.md)).
- **ReleaseFast / ReleaseSmall** — supported for downstream consumers; the
  fuzz/edge tests are intended to run under ReleaseSafe so that adversarial
  inputs trip a safety trap rather than silently wrapping.

```sh
zig build test                          # Debug
zig build test -Doptimize=ReleaseSafe   # ReleaseSafe (exercises AVX-512 IFMA)
```

## Cross-compilation

Because the package is FFI-free, `-Dtarget=` cross-compilation Just Works — no
prebuilt native archive to break it:

```sh
zig build -Dtarget=aarch64-linux
zig build -Dtarget=x86_64-linux-gnu -Dcpu=znver4
```

On a target that lacks AVX-512 IFMA, `src/ed25519/root.zig` automatically and
correctly falls back to the portable `generic.zig` `@Vector` backend — this is
a comptime feature-gate, never a hard compile error. See the guard comment in
`src/ed25519/root.zig` for the exact `use_avx512_ifma` condition
(`avx512ifma + avx512vl + LLVM backend`).

## Using zolcrypt as a dependency

```sh
zig fetch --save git+https://github.com/DavidB-77/zolcrypt.git
```

then in your `build.zig`:

```zig
const zolcrypt_dep = b.dependency("zolcrypt", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("zolcrypt", zolcrypt_dep.module("zolcrypt"));
```

A path dependency (`.zolcrypt = .{ .path = "../zolcrypt" }`) works for
monorepo/local development. See [README.md](README.md#install) for the full
consumer wiring and the public API surface.

## Formatting

Formatting is part of the gate. The whole tree must be clean under:

```sh
zig fmt --check src build.zig
```

## Shared-host build discipline

The reference machine is a shared box. Builds and tests here are pinned to a
dedicated core set at low CPU/IO priority so a long fuzz run never starves other
work — **run one build/test at a time**, never in parallel:

```sh
nice -n 19 ionice -c3 taskset -c 28-31 zig build test
nice -n 19 ionice -c3 taskset -c 28-31 zig build test -Doptimize=ReleaseSafe
```

Adjust the core list (`-c 28-31`) to whatever is free on your host.
