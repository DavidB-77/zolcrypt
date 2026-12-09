# Contributing to zolcrypt

Thanks for your interest. This is a single-maintainer project. Please open
an issue before starting a large rewrite so we can agree on the direction.

## Pull requests

- Keep pull requests focused and use an imperative title.
- Describe the problem, why the fix works, and how you tested it.
- Format changed Zig files with `zig fmt` and run `zig build test` with
  Zig 0.15.2 before submitting.

Add a known-answer test for changes to cryptographic behavior. Cite the
source of any reference vectors and document upstream attribution in
[`NOTICE`](NOTICE) where applicable.
