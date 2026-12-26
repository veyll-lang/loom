# Changelog

All notable changes to **Loom** (`veyll-lang/loom`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-26

### Added
- `loom-core`: `veyl.toml` and `veyl.lock` parity with `veylc::manifest`, canonical deterministic `.vylpkg` (zstd + tar) packer/unpacker, BLAKE3 checksum verification, Ed25519 provenance attestations, and sparse index schemas (`#![forbid(unsafe_code)]`).
- `loom-resolver`: Deterministic `BTreeMap`/`BTreeSet` backtracking SemVer + temporal constraint solver, diamond conflict resolution, cycle detection, yanked-version handling, and lockfile diffing (`#![forbid(unsafe_code)]`).
- `loom-storage`: Content-addressed `~/.loom/cache`, `credentials.toml`, sparse HTTP index client, `loom vendor`, and persistent `ServerStorage`.
- `loom-web` & `loom-server`: Self-hostable sparse index and REST registry server with offline zero-CDN web portal using Veyll Verified Mint (`#34D399`) tokens and WCAG 2.1 AA markers (`●`, `▲`, `✕`).
- `loom`: Full CLI (`init`, `add`, `remove`, `install`, `lock`, `update`, `check`, `verify`, `tree`, `pack`, `publish`, `yank`, `search`, `info`, `audit`, `vendor`, `cache`, `login`, `logout`, `serve`) with `--json`, SARIF v2.1.0, JUnit XML, DOT, and Mermaid exports.

[Unreleased]: https://github.com/veyll-lang/loom/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/veyll-lang/loom/releases/tag/v0.1.0
