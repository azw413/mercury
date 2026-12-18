# Bytecode fixtures and verification

`box2d.hbc` is the committed version-96 fixture used by the semantic editing
milestone. The default CLI integration test decodes all 983 functions, rebuilds
and decodes the file, checks the semantic text, edits a string and loop bound,
and checks deterministic output. No sibling repositories or runtime executable
are needed for this test.

Run the self-contained suite:

```sh
cargo test --workspace --all-features
```

Run the execution check with a Hermes executable that reports
`HBC bytecode version: 96` in `-version`:

```sh
HERMES_BIN=/absolute/path/to/hermes \
  cargo test -p mercury-hbc --features cli --test box2d_roundtrip -- --ignored
```

This check executes the original and unchanged rebuild and requires identical
stdout (`Completed step 0` through `Completed step 19`). It then changes the
message to `Edited step ` and the loop limit to 3, rebuilds, and requires exactly
three edited output lines. A missing or incompatible runtime fails the explicitly
requested check; it is not silently skipped.

The runtime used to verify this milestone reports Hermes release `0.12.0`,
HBC version `96`, and has SHA-256
`7321943526c4142a0c1d688de72d9292dd3f98ebbfbd8955d85896b1c766325a`.
The HBC version, rather than the release label alone, determines compatibility.

Three legacy parser checks use `hermes-dec/tests/sample.hbc` (version 94), and
one spec comparison uses the same external checkout. They are explicit opt-in
checks, configured with `HERMES_DEC_ROOT`. To run every check, including runtime
execution and external comparisons:

```sh
HERMES_BIN=/absolute/path/to/hermes \
HERMES_DEC_ROOT=/absolute/path/to/hermes-dec \
  cargo test --workspace --all-features -- --include-ignored
```

The external checks were verified against hermes-dec commit
`04f1a69a733135a9da632030c2403ea36a44387e`.

Large-container parser coverage is generated in memory by the binary parser
tests, including mass overflowed function headers, exception metadata, overflow
strings, regex entries, and nonempty CommonJS and function-source tables.
`hex.hbc` now covers compact version-96 header parsing and byte-equal header
writing; the small-file layout detection bug was fixed during SWC integration.
The former `/tmp/hex.semantic.current.txt` dependency has been replaced by the
committed Box2D CLI round-trip test and focused assembler regressions.

The SWC module adds self-contained source/AST and bytecode tests plus optional
execution tests requiring matching Hermes compilers and runtimes. See
[the module instructions](../crates/swc/README.md).

For each bytecode version, its corpus roundtrip test recursively compiles 12
focused JavaScript fixtures and 75 deterministic generated programs with
`hermesc` at `-O0` and `-O` — 174 cases for HBC 98, and 166 for HBC 96, where
four fixtures use syntax only the newer compiler accepts. The programs include
calculation kernels, language and runtime features, and several size stress
families. Each reference is rebuilt through Mercury's HBC-to-SWC-to-native-HBC
path and must produce the same status, stdout, and normalized stderr. Run the
HBC 96 matrix with:

```sh
HERMESC_BIN=/absolute/path/to/hermesc96 HERMES_BIN=/absolute/path/to/hermes96 \
  cargo test --locked -p mercury-hbc --test corpus_roundtrip \
  hermesc_javascript_corpus_roundtrips_with_identical_execution -- --ignored --nocapture
```

Run HBC 98 separately with its matching toolchain:

```sh
HERMESC_BIN=/absolute/path/to/hermesc98 HERMES98_BIN=/absolute/path/to/hermes98 \
  cargo test --locked -p mercury-hbc --test corpus_roundtrip \
  hermesc_hbc98_javascript_corpus_roundtrips_with_identical_execution -- --ignored --nocapture
```

Both commands run `-O0` and `-O` unless `MERCURY_HERMESC_MODES` overrides the
modes. `MERCURY_JS_CORPUS` can point at a larger standalone JavaScript corpus;
see the module README for filtering and limiting controls.

The [HBC corpus workflow](../.github/workflows/hbc-corpus.yml) runs both jobs on
GitHub Actions. Each job builds `hermesc` and `hermes` from the same immutable
Hermes commit recorded in the workflow, verifies the reported HBC version, and
runs all cases.
