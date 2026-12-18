# Changelog

All notable changes to Mercury are documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses semantic versioning.

## [0.2.4] - 2026-12-18

### Changed

- Relicensed Mercury under Apache-2.0. Releases published before this version remain governed by the license terms under which they were originally published.
- Declared Rust 1.88 as the minimum supported Rust version.
- Replaced the large third-party binary parser smoke fixture with deterministic synthetic container tests that provide deeper structural assertions.
- Reorganized binary parse errors into a dedicated module so binary domain modules no longer depend back on the container parser orchestrator.

### Fixed

- Hardened container, table, function-metadata, instruction, and decompilation input handling against malformed bytecode. Out-of-range counts, offsets, sizes, references, overlapping function bodies, and truncated instruction operands now produce deterministic errors rather than panicking, wrapping arithmetic, or triggering unvalidated allocations.
- Permitted exactly duplicated function-body ranges because Hermes deliberately deduplicates identical function bodies, while continuing to reject partial overlaps.

### Internal

- Added a fast CI workflow for formatting, checking, tests, clippy, documentation, examples, packaging, and Rust 1.88 compatibility.
- Added an independent cargo-fuzz workspace with seeded container-parser, module-decoder, and instruction-decoder targets. The instruction target also checks lossless decode/encode consistency.
- Updated the locked `pin-project-lite` dependency from a yanked release.

## [0.2.3] - 2026-11-03

Earlier releases did not have a consolidated changelog. Consult the Git history and release notes for changes before 0.2.4.
