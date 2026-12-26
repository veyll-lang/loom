<div align="center">

<img alt="Loom — Weave verified modules. Lock every constraint." src="./assets/veyll-loom.svg" width="84">

<h1>Veyll Loom</h1>

<p><strong>Weave verified modules. Lock every constraint.</strong></p>

<p>
  <a href="https://github.com/veyll-lang/loom/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/veyll-lang/loom/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="License: MIT OR Apache-2.0" src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-34D399">
  <img alt="Registry: loom.veyll.org" src="https://img.shields.io/badge/registry-loom.veyll.org-34D399">
</p>

</div>

---

**Loom** (`veyll-lang/loom`) is the official package registry, constraint-aware dependency resolver, and temporal module manager for the **Veyll** programming language.

Conventional package managers resolve only SemVer version ranges—they have no awareness of the mathematical invariants a module assumes or guarantees. Loom resolves **SemVer + Temporal Contracts** together, emits bit-for-bit deterministic `veyl.lock` files, packs canonical BLAKE3-addressed `.vylpkg` archives, and ships a self-hostable sparse index server with an offline, zero-CDN web portal.

---

## Core Guarantees

| Capability | Mechanism | Guarantee |
| :--- | :--- | :--- |
| **Constraint-Aware Resolution** | Backtracking SemVer + `[constraints]` solver | Verifies `required_constraints ⊆ exported_constraints` across diamond dependencies and rejects missing invariants with minimal conflict diagnostics (`✕`). |
| **Deterministic Lockfiles** | `BTreeMap` / `BTreeSet` everywhere | Identical `veyl.toml` + registry snapshots yield byte-identical `veyl.lock` files across Linux, macOS, and Windows, 100% compatible with `veyl lock --check`. |
| **Canonical `.vylpkg` Archives** | Sorted tar + LF normalization + `mtime = 0` + zstd | Content-addressed by `blake3:<64-hex>`; verified on publish, download, cache read, and `loom verify --strict`. |
| **Zero-Trust Provenance** | Ed25519 attestations + `veyl check --timeline=all` | Signed release receipts, yanked-version warnings (`▲`), and SARIF v2.1.0 / JUnit XML security & soundness audits. |
| **Offline-First & Self-Hostable** | `~/.loom/cache` + `loom vendor` + `loom serve` | Full air-gapped vendoring, sparse HTTP index (`/index/<prefix>/<name>`), and zero-CDN web UI. |

---

## Workspace Architecture

| Crate | Responsibility |
| :--- | :--- |
| [`loom-core`](crates/loom-core) | `veyl.toml` / `veyl.lock` schema (parity with `veylc::manifest`), canonical `.vylpkg` packer/unpacker, BLAKE3 checksums, Ed25519 attestations (`#![forbid(unsafe_code)]`). |
| [`loom-resolver`](crates/loom-resolver) | Deterministic SemVer + temporal constraint backtracking solver, diamond conflict diagnostics, cycle detection, lockfile diffing (`#![forbid(unsafe_code)]`). |
| [`loom-storage`](crates/loom-storage) | Content-addressed `~/.loom/cache`, `credentials.toml`, sparse HTTP index client, `loom vendor`, and persistent `ServerStorage`. |
| [`loom-server`](crates/loom-server) | Self-hostable sparse index & REST registry server (`loom-server` / `loom serve`) with auth tokens and rate limiting. |
| [`loom-web`](crates/loom-web) | Offline zero-CDN web portal using Veyll's Verified Mint (`#34D399`) design tokens and WCAG 2.1 AA `●` / `▲` / `✕` markers. |
| [`loom`](crates/loom) | Primary `loom` CLI binary with `--json` support across read/diagnostic commands. |

---

## Supported File Formats

- <img src="./assets/icons/veyll-manifest-icon.svg" width="16" align="absmiddle"> **`veyl.toml`** — Package manifest (`[package]`, `[dependencies]`, `[constraints]`).
- <img src="./assets/icons/veyll-lock-icon.svg" width="16" align="absmiddle"> **`veyl.lock`** — Deterministic BLAKE3 lockfile shared with `veyl`.
- <img src="./assets/icons/veyll-vylpkg-icon.svg" width="16" align="absmiddle"> **`.vylpkg`** — Canonical zstd-compressed, BLAKE3-addressed package archive.
- <img src="./assets/icons/veyll-loomtoml-icon.svg" width="16" align="absmiddle"> **`loom.toml`** — Loom registry & workspace configuration.
- <img src="./assets/icons/veyll-vyl-icon.svg" width="16" align="absmiddle"> **`.vyl`** — Veyll temporal source module.
- <img src="./assets/icons/veyll-vylspec-icon.svg" width="16" align="absmiddle"> **`.vylspec`** — Formal temporal specification module.
- <img src="./assets/icons/veyll-vyltest-icon.svg" width="16" align="absmiddle"> **`.vyltest`** — Deterministic temporal test suite.

---

## Quick Start

```sh
# Scaffold a new Veyll package
loom init --name my-ledger --lib
cd my-ledger

# Add a dependency with required temporal constraints
loom add ledger-core@^1.0 --require-constraint NonNeg

# Verify temporal constraint compatibility & lockfile determinism
loom check
loom lock --check
loom verify --strict

# Inspect the dependency & constraint DAG
loom tree --constraints --format mermaid

# Pack, verify, and publish to a Loom registry
loom pack
loom publish

# Start a self-hosted registry + offline web portal
loom serve --bind 127.0.0.1:7420 --data-dir ./loom-data
```

---

## CLI Reference

| Command | Purpose |
| :--- | :--- |
| `loom init [--name=<pkg>] [--lib \| --bin]` | Scaffold `veyl.toml` (`edition = "2026"`) and `src/lib.vyl` or `src/main.vyl`. |
| `loom add <pkg>[@<req>] [--path=<dir>] [--require-constraint=<Name>...] [--dry-run]` | Add dependency, resolve SemVer + temporal constraints, update `veyl.lock`. |
| `loom remove <pkg> [--dry-run]` | Remove dependency from `veyl.toml` and prune `veyl.lock`. |
| `loom install [--locked \| --frozen] [--offline]` | Materialize verified `.vylpkg` dependencies into `.loom/deps/`. |
| `loom lock [--check] [--repair] [--workspace] [-p <pkg>] [--offline] [--json]` | Deterministically resolve `veyl.toml` → `veyl.lock`, repair conflicted lockfiles, or verify zero drift. |
| `loom update [<pkg>] [--dry-run] [--json]` | Upgrade dependencies within SemVer & constraint bounds and show diff. |
| `loom check [--workspace] [-p <pkg>] [--json]` | Verify `required_constraints ⊆ exported_constraints` and cycle freedom. |
| `loom verify [--strict] [--proofs] [--allow-unproven] [--workspace] [-p <pkg>] [--json]` | Recompute BLAKE3 checksums and verify `META/proofs.json` receipts. |
| `loom tree [--workspace] [--duplicates] [--constraints] [--format text\|dot\|mermaid\|json]` | Render deterministic dependency & constraint DAG. |
| `loom why [<pkg>] [--constraint=<Name>] [--json]` | Trace why a package or temporal constraint is present in `veyl.lock`. |
| `loom compat <old> <new> [--json]` | Classify temporal contract compatibility (`●`/`▲`/`✕`) and required SemVer bump. |
| `loom pack [--out=<file.vylpkg>] [--with-proofs] [--workspace] [-p <pkg>]` | Build a reproducible canonical `.vylpkg` archive. |
| `loom publish [--dry-run] [--skip-verify] [--check-semver] [--allow-unproven] [--workspace] [-p <pkg>] [--sign-key=<hex>]` | Verify `veyl check --timeline=all`, pack, optionally sign, and publish. |
| `loom yank [--undo] <pkg>@<ver> [--reason=<msg>]` | Mark or unmark a published version as yanked (`▲`). |
| `loom search [--constraint=<Name>] [--limit=<N>] [--json] <query>` | Search registry packages by name, keyword, or exported constraint. |
| `loom info [--json] <pkg>[@<ver>]` | Inspect package versions, BLAKE3 checksums, and exported constraints. |
| `loom audit [--format text\|json\|sarif\|junit]` | Audit `veyl.lock` against advisories, yanked versions, and checksums. |
| `loom vendor [--out=vendor/]` | Vendor `.vylpkg` archives for air-gapped builds. |
| `loom cache <stats\|clean\|verify>` | Inspect, clean, or verify `~/.loom/cache`. |
| `loom login` / `loom logout` | Manage registry bearer tokens in `~/.loom/credentials.toml`. |
| `loom owner <list\|add\|remove\|transfer>` | Manage package or `@org` namespace ownership and transfers. |
| `loom mirror <sync\|serve>` | Incrementally mirror an upstream registry (`ETag`/`304`) or serve a local mirror. |
| `loom bundle <create\|import>` | Create or import single-file air-gapped `.vylbundle` archives. |
| `loom serve [--bind=127.0.0.1:7420] [--data-dir=./loom-data]` | Launch self-hosted sparse index, REST API, and offline web UI. |

---

## Veyll Ecosystem

| Repository | Role | Accent |
| :--- | :--- | :--- |
| [`veyll-lang/veyll`](https://github.com/veyll-lang/veyll) | Core language, `veylc` compiler, temporal solver, runtime, `veyl` CLI | `#5B6BF8` |
| [`veyll-lang/loom`](https://github.com/veyll-lang/loom) | Package registry, constraint-aware resolver, and module manager | `#34D399` |
| [`veyll-lang/prism`](https://github.com/veyll-lang/prism) | Official IDE for `.vyl` and branching timeline visualization | `#2CC7D0` |
| [`veyll-lang/trace`](https://github.com/veyll-lang/trace) | Temporal debugger and deterministic replay engine | `#E5A93C` |

---

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
