<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/readme/veyll-loom-animated-banner-dark.gif" />
  <source media="(prefers-color-scheme: light)" srcset="./assets/readme/veyll-loom-animated-banner-light.gif" />
  <img alt="Veyll Loom — Resolve invariants, not just versions." src="./assets/readme/veyll-loom-animated-banner-dark.gif" width="100%">
</picture>

<br><br>

[![CI](https://github.com/veyll-lang/loom/actions/workflows/ci.yml/badge.svg)](https://github.com/veyll-lang/loom/actions/workflows/ci.yml)
[![Security](https://github.com/veyll-lang/loom/actions/workflows/security.yml/badge.svg)](https://github.com/veyll-lang/loom/actions/workflows/security.yml)
[![Portal](https://github.com/veyll-lang/loom/actions/workflows/pages.yml/badge.svg)](https://github.com/veyll-lang/loom/actions/workflows/pages.yml)
<img alt="vylpkg v1.0.0" src="assets/readme/badges/badge-vylpkg.svg" height="20">
<img alt="constraints solved" src="assets/readme/badges/badge-constraints.svg" height="20">
<img alt="determinism strict" src="assets/readme/badges/badge-determinism.svg" height="20">
<img alt="WCAG 2.1 AA" src="assets/readme/badges/badge-wcag.svg" height="20">
<img alt="MIT / Apache-2.0" src="assets/readme/badges/badge-license.svg" height="20">

<br><br>

<p>
  <a href="https://veyll-lang.github.io/loom/">Public Portal</a> ·
  <a href="docs/CONTRACTS_V1.md">Contracts &amp; LTS</a> ·
  <a href="spec/VylPkgSpec.md"><code>.vylpkg</code> Spec</a> ·
  <a href="spec/LoomRegistrySpec.md">Registry API</a> ·
  <a href="docs/MIGRATION_AND_OPERATORS.md">Operators Guide</a> ·
  <a href="docs/SECURITY_AUDIT.md">Security Audit</a> ·
  <a href="docs/WCAG_AUDIT.md">WCAG Audit</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="ROADMAP.md">Roadmap</a>
</p>

</div>

---

**Veyll Loom** (`loom`, `loom-server`) is the official package registry, temporal constraint-aware dependency resolver, and cryptographic supply-chain manager for the [Veyll](https://github.com/veyll-lang/veyll) programming language.

Conventional package managers resolve only SemVer version ranges—they have no awareness of the mathematical invariants a module assumes or guarantees. **Loom** resolves **SemVer + Temporal Contracts** together, emits bit-for-bit deterministic `veyl.lock` lockfiles, packs canonical BLAKE3-addressed `.vylpkg` archives, and provides a self-hostable sparse index server alongside an offline-first, zero-CDN web registry portal.

---

## Core Capabilities

| Capability | Mechanism | Guarantee |
| :--- | :--- | :--- |
| **Constraint-Aware Resolution** | Backtracking SemVer + `[constraints]` solver | Enforces `required_constraints ⊆ exported_constraints` across diamond dependencies and surfaces minimal conflict derivations (`✕`). |
| **Deterministic Lockfiles** | `BTreeMap` / `BTreeSet` across all core & solver paths | Identical `veyl.toml` + index snapshots produce byte-identical `veyl.lock` files across Linux and Windows, matching `veyl lock --check`. |
| **Canonical `.vylpkg` Archives** | Sorted tar + LF normalization + `mtime = 0` + zstd | Content-addressed by `blake3:<64-hex>`; verified on publish, download, cache read, and `loom verify --strict`. |
| **Proof-Carrying Verification** | Embedded `META/proofs.json` + `loom compat` | Captures `veyl check --timeline=all` receipts and classifies contract changes as Preserving (`●`), Strengthening (`▲`), or Breaking (`✕`). |
| **Zero-Trust Supply Chain** | Ed25519 attestations + M-of-N multi-sig + `loom-tlog` | Verifies Merkle inclusion/consistency proofs, signed security advisories, and emits SARIF v2.1.0, JUnit XML, CycloneDX, and SPDX. |
| **Offline-First & Federated** | `~/.loom/cache` + `loom vendor` + `loom mirror` | Supports air-gapped `.vylbundle` archives, `ETag`/`304` incremental mirroring, and scoped `@org/pkg` namespaces. |

<div align="center">
  <br>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/readme/loom-architecture-diagram.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./assets/readme/loom-architecture-diagram-light.svg" />
    <img alt="Veyll Loom Constraint-Aware Resolution & Verification Architecture" src="./assets/readme/loom-architecture-diagram.svg" width="760">
  </picture>
</div>

---

## Package Taxonomy

Every `.vylpkg` archive published to Loom is classified into one of three architectural classes (automatically inferred from `veyl.toml` and `.vyl` sources when omitted):

| Class | Role | Semantics | Examples |
| :--- | :--- | :--- | :--- |
| **`knot`** | Pure Constraint & Invariant Packs | Zero mutable runtime state; exports `constraint` / `invariant` specifications and proof schemas only. | `@veyll/non-neg`, `@veyll/conservation` |
| **`strand`** | Temporal Data Structures | Tick-indexed collections, reversible `~>` state transitions, and timeline/consensus primitives. | `@core/temporal-map`, `@veyll/quorum` |
| **`weave`** | Verified Domain Modules & Tooling | Composite proof-carrying modules, math kernels, solvers, crypto adapters, and CI exporters. | `@veyll/ledger`, `@veyll/blake3` |

---

## Supported File Formats

- <img src="./assets/icons/veyll-manifest-icon.svg" width="16" align="absmiddle"> **`veyl.toml`** — Package and workspace manifest (`[package]`, `[dependencies]`, `[constraints]`, `[patch]`).
- <img src="./assets/icons/veyll-lock-icon.svg" width="16" align="absmiddle"> **`veyl.lock`** — Deterministic BLAKE3 dependency lockfile shared bit-for-bit with `veyl`.
- <img src="./assets/icons/veyll-vylpkg-icon.svg" width="16" align="absmiddle"> **`.vylpkg`** — Canonical zstd-compressed, BLAKE3-addressed package archive.
- <img src="./assets/icons/veyll-loomtoml-icon.svg" width="16" align="absmiddle"> **`loom.toml`** — Loom registry, mirror, and credential configuration.
- <img src="./assets/icons/veyll-vyl-icon.svg" width="16" align="absmiddle"> **`.vyl`** — Veyll temporal source module.
- <img src="./assets/icons/veyll-vylspec-icon.svg" width="16" align="absmiddle"> **`.vylspec`** — Formal temporal specification module.
- <img src="./assets/icons/veyll-vyltest-icon.svg" width="16" align="absmiddle"> **`.vyltest`** — Deterministic temporal test suite.

---

## Installation

### Toolchain Installer (`veylup` / `loomup`)

Install via the unified Veyll toolchain installer (`veyl`, `veylc`, `veyl-trace`, and optional `loom` + `loom-server`) or standalone via `loomup`:

**Linux:**
```sh
curl -fsSL https://raw.githubusercontent.com/veyll-lang/loom/main/scripts/loomup.sh | sh
```

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/veyll-lang/loom/main/scripts/loomup.ps1 | iex
```

### Prebuilt Binaries (GitHub Releases)

Signed release archives for **Linux** (`x86_64`, `aarch64`) and **Windows** (`x86_64`, `aarch64`) are published on [GitHub Releases](https://github.com/veyll-lang/loom/releases) with `SHA256SUMS`, CycloneDX `loom.cdx.json`, and Sigstore Cosign signatures (`SHA256SUMS.sig`, `SHA256SUMS.pem`):

```sh
sha256sum -c SHA256SUMS --ignore-missing
cosign verify-blob \
  --signature SHA256SUMS.sig \
  --certificate SHA256SUMS.pem \
  --certificate-identity-regexp 'https://github.com/veyll-lang/loom/.*' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  SHA256SUMS
```

*(Prebuilt macOS binaries are scheduled for restoration in `v2.0.0`.)*

### Build from Source (Rust 1.88+)

```sh
cargo install --git https://github.com/veyll-lang/loom loom loom-server
```

---

## Quick Start

```sh
# Scaffold a new Veyll package (veyl.toml with edition = "2026")
loom init --name my-ledger --class weave --lib
cd my-ledger

# Add a dependency with required temporal constraints
loom add ledger-core@^1.0 --require-constraint NonNeg

# Verify temporal constraint compatibility, lockfile determinism, and proofs
loom check
loom lock --check
loom verify --strict --proofs

# Inspect the dependency & constraint DAG
loom tree --constraints --format mermaid

# Pack, generate a GitHub OIDC publish workflow, or publish directly
loom pack --with-proofs
loom publish --init-workflow
loom publish --strict-classes
```

```text
$ loom verify --strict --proofs

  ● root checksum verified (blake3:9a4f..e21c)
  ● ledger-core@1.2.0 [weave] · archive intact · META/proofs.json verified
  ▲ legacy-adapter@0.9.4 [weave] · yanked (upgrade to >=1.0.0 recommended)

  Result: 2 packages verified · 0 tampered · 1 yanked warning
```

In compliance with **WCAG 2.1 AA**, Loom pairs status colours with geometric markers everywhere: `●` Verified / Compatible, `▲` Diamond / Warning / Yanked, and `✕` Conflict / Tampered / Violation.

---

## Public Registry & Self-Hosting

- **Public Portal:** [`https://veyll-lang.github.io/loom/`](https://veyll-lang.github.io/loom/) — supports developer accounts, Google Sign-In, RFC 6238 TOTP 2FA with recovery codes, editable `@handle`/bio/website, public `#/u/<handle>` developer profiles, interactive 1:2-slope dependency DAGs, client-side Merkle verification, and GitHub OIDC/PR publishing workflows.
- **Self-Hosted Registry (`loom serve` / `loom-server`):**
  ```sh
  loom serve --bind 127.0.0.1:7420 --data-dir ./loom-data --open
  ```
- **Container & Cloud Deployment:** Ready-to-deploy [`Dockerfile`](Dockerfile) and [`render.yaml`](render.yaml) supporting `PORT`, CORS (`LOOM_CORS_ORIGIN`), SQLite WAL / PostgreSQL DDL (`loom-server migrate`), S3 blob storage, and `.env` configuration ([`.env.example`](.env.example)).

### Visual Tour

<div align="center">
  <img alt="Veyll Loom CLI — Constraint Resolution & BLAKE3 Verification" src="./assets/readme/demos/loom-cli-demo.gif" width="100%">
  <p><em>Resolving SemVer + temporal contracts (<code>loom lock</code>, <code>loom check</code>, <code>loom tree --constraints</code>) and verifying BLAKE3 integrity (<code>loom verify --strict</code>).</em></p>
</div>

| Web Registry Portal — Dark | Web Registry Portal — Light &amp; 1:2-Slope DAG |
| :---: | :---: |
| <img alt="Loom Web Registry Portal (Dark)" src="./assets/readme/screenshots/web-portal-dark.png" width="100%"> | <img alt="Loom Web Registry Portal (Light)" src="./assets/readme/screenshots/web-portal-light.png" width="100%"> |

---

## CLI Reference

| Command | Purpose |
| :--- | :--- |
| `loom init [--name=<pkg>] [--class knot\|strand\|weave] [--lib \| --bin]` | Scaffold `veyl.toml` (`edition = "2026"`) and starter `.vyl` module. |
| `loom add <pkg>[@<req>] [--path=<dir>] [--require-constraint=<Name>...] [--dry-run]` | Add dependency, resolve SemVer + temporal constraints, update `veyl.lock`. |
| `loom remove <pkg> [--dry-run]` | Remove dependency from `veyl.toml` and prune `veyl.lock`. |
| `loom install [--locked \| --frozen] [--offline] [--jobs <N>]` | Materialize verified `.vylpkg` dependencies into `.loom/deps/`. |
| `loom lock [--check] [--repair] [--workspace] [-p <pkg>] [--offline] [--json]` | Deterministically resolve `veyl.toml` → `veyl.lock` or repair lockfile conflicts. |
| `loom update [<pkg>] [--dry-run] [--json]` | Upgrade dependencies within SemVer & constraint bounds and show diff. |
| `loom check [--strict-classes] [--workspace] [-p <pkg>] [--json]` | Verify `required_constraints ⊆ exported_constraints`, class layering, and cycles. |
| `loom verify [--strict] [--proofs] [--tlog] [--allow-unproven] [--json]` | Recompute BLAKE3 checksums, verify `META/proofs.json`, and check `loom-tlog`. |
| `loom tree [--workspace] [--duplicates] [--constraints] [--format text\|dot\|mermaid\|json]` | Render deterministic dependency & constraint DAG. |
| `loom why [<pkg>] [--constraint=<Name>] [--json]` | Trace why a package or temporal constraint is present in `veyl.lock`. |
| `loom compat <old> <new> [--json]` | Classify temporal contract compatibility (`●`/`▲`/`✕`) and required SemVer bump. |
| `loom pack [--out=<file.vylpkg>] [--with-proofs] [--workspace] [-p <pkg>]` | Build a reproducible canonical `.vylpkg` archive. |
| `loom publish [--oidc] [--init-workflow] [--dry-run] [--check-semver] [--strict-classes]` | Verify `veyl check --timeline=all`, pack, sign, and publish to a registry. |
| `loom yank [--undo] <pkg>@<ver> [--reason=<msg>]` | Mark or unmark a published version as yanked (`▲`). |
| `loom search [--class <c>] [--constraint=<Name>] [--limit=<N>] [--json] <query>` | Search registry packages by name, class, keyword, or exported constraint. |
| `loom info [--json] <pkg>[@<ver>]` | Inspect package versions, class, BLAKE3 checksums, and exported constraints. |
| `loom audit [--format text\|json\|sarif\|junit]` | Audit `veyl.lock` against signed advisories, yanked versions, and checksums. |
| `loom sbom [--format cyclonedx\|spdx] [--deterministic] [-o <path>]` | Generate deterministic CycloneDX 1.5 or SPDX 2.3 SBOMs. |
| `loom vendor [--out=vendor/]` | Vendor `.vylpkg` archives for air-gapped builds. |
| `loom cache <stats\|clean\|verify>` | Inspect, clean, or verify `~/.loom/cache`. |
| `loom login` / `loom logout` | Manage registry bearer tokens in `~/.loom/credentials.toml`. |
| `loom owner <list\|add\|remove\|transfer>` | Manage package or `@org` namespace ownership and transfers. |
| `loom mirror <sync\|serve>` / `loom bundle <create\|import>` | Incrementally mirror registries (`ETag`/`304`) or build air-gapped `.vylbundle`s. |
| `loom tlog <checkpoint\|entries\|verify>` | Inspect and verify transparency log checkpoints and Merkle inclusion proofs. |
| `loom doctor` / `loom self-update` / `loom uninstall` | Verify local installation health, self-update binaries, or cleanly uninstall. |
| `loom completions <shell>` / `loom manpage` | Generate shell completions (`clap_complete`) and Troff man pages (`clap_mangen`). |
| `loom serve [--bind=127.0.0.1:7420] [--data-dir=./loom-data]` | Launch self-hosted sparse index, REST API, and offline web UI. |

---

## Workspace Architecture

| Crate | Responsibility | Safety |
| :--- | :--- | :--- |
| [`loom-core`](crates/loom-core) | `veyl.toml` / `veyl.lock` schema, canonical `.vylpkg` packer/unpacker, BLAKE3, Ed25519 attestations, SBOMs, `loom-tlog` Merkle proofs. | `#![forbid(unsafe_code)]` |
| [`loom-resolver`](crates/loom-resolver) | Deterministic SemVer + temporal constraint solver, PubGrub diagnostics, `--strict-classes`, lockfile diffing. | `#![forbid(unsafe_code)]` |
| [`loom-storage`](crates/loom-storage) | Content-addressed `~/.loom` cache, `ServerStorage` (SQLite WAL / Postgres DDL / S3), user accounts, TOTP 2FA, sparse index client. | `#![forbid(unsafe_code)]` |
| [`loom-server`](crates/loom-server) | HTTP sparse index, REST API, OIDC/Google/TOTP auth, rate limiting, Prometheus `/metrics`, security headers. | — |
| [`loom-web`](crates/loom-web) | Offline zero-CDN web registry UI (`Dark` / `Light`, 1:2-slope DAG, `#/u/<handle>` profiles, publishing workbench). | Zero external CDNs |
| [`loom`](crates/loom) | Primary `loom` CLI binary with `--json` output on read and diagnostic commands. | — |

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

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/readme/footer-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./assets/readme/footer-light.svg" />
    <img alt="Veyll Loom — Resolve invariants, not just versions." src="./assets/readme/footer-dark.svg" width="100%" />
  </picture>
</p>
