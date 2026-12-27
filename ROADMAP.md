# Veyll Loom Roadmap (`v0.1.0` → `v1.0.0`)

**Last updated:** 2026-12-26  
**Repository:** `veyll-lang/loom`  
**Accent Colour:** `#34D399` *(Verified Mint)* / Light: `#0F8A5F` *(Forest Mint)*

This roadmap defines the release progression for **Veyll Loom** (`loom`, `loom-server`, `loom-core`, `loom-resolver`, `loom-storage`, `loom-web`) from `0.1.0` to `1.0.0`. Loom interoperates bit-for-bit with `veyl.toml` and `veyl.lock` produced and consumed by [`veyll-lang/veyll`](https://github.com/veyll-lang/veyll) without duplicating the compiler.

---

## Phase Overview

| Phase | Status | Focus |
| :--- | :--- | :--- |
| **0.1.0** | Completed | Core 6-crate workspace, `veyl.toml`/`veyl.lock` parity, canonical `.vylpkg`, BLAKE3 + Ed25519, SemVer + temporal constraint solver, CLI, `loom-server`, offline `loom-web` |
| **0.2.0** | Completed | Multi-package workspaces, `[patch]` overrides, PubGrub-style conflict derivation (`loom why`), lockfile repair |
| **0.3.0** | Completed | Semantic temporal contract verification, proof-carrying `.vylpkg` bundles, constraint SemVer compatibility checker (`loom compat`) |
| **0.4.0** | Completed | Federated multi-registry routing, scoped `@org/pkg` namespaces, incremental `loom mirror` & air-gapped transfer bundles |
| **0.5.0** | Planned | Production `loom-server` (SQLite WAL + Postgres/S3 backends), scoped RBAC tokens, OIDC Trusted Publishing, Prometheus metrics |
| **0.6.0** | Planned | Zero-trust supply chain: append-only Merkle transparency log (`loom-tlog`), Sigstore/Cosign + threshold multi-sig, CycloneDX/SPDX SBOMs |
| **0.7.0** | Planned | Interactive `loom-web` workbench (1:2-slope zoom/pan DAG, version & constraint diff viewer, client-side proof verifier, rendered `veyl doc` tabs) |
| **0.8.0** | Planned | Scale & performance: parallel pipelined downloads, CoW/reflink materialization, binary index cache, `criterion` benchmarks & `cargo-fuzz` |
| **0.9.0** | Planned | Release candidate: archive/HTTP/auth security audit, WCAG 2.1 AA & `NO_COLOR` audit, shell completions, man pages, signed Tier-1 binaries |
| **1.0.0** | Planned | General Availability: frozen `.vylpkg` v1 / Sparse Index v1 / CLI JSON contracts, standalone conformance corpus, SemVer & 18-month LTS |

---

## Releases (`0.1.0` → `1.0.0`)

### 0.1.0 — Core Registry, Constraint Resolver & CLI Foundation (Completed)

- [x] 6-crate Rust workspace (`loom-core`, `loom-resolver`, `loom-storage`, `loom-web`, `loom-server`, `loom`) with strict `BTreeMap`/`BTreeSet` determinism and `#![forbid(unsafe_code)]` in `loom-core` and `loom-resolver`
- [x] Exact `veyl.toml` and `veyl.lock` parity with `veylc::manifest` (`compute_package_checksum`, `.vyl` `constraint`/`invariant` scanner, `edition = "2026"`)
- [x] Canonical `.vylpkg` (`tar.zst`) packer/unpacker with sorted paths, LF normalization, fixed `mtime = 0`, BLAKE3 verification, and path-traversal rejection
- [x] Ed25519 provenance attestations (`sign_attestation`, `verify_attestation`)
- [x] Deterministic backtracking SemVer + temporal constraint solver (`required_constraints ⊆ exported_constraints`), diamond resolution, cycle detection, and yanked-version handling
- [x] Content-addressed `~/.loom/cache`, `credentials.toml`, sparse HTTP index client with `--offline` mode, `loom vendor`, and persistent `ServerStorage`
- [x] Self-hostable `loom-server` (`loom serve`) + offline zero-CDN `loom-web` portal with Verified Mint (`#34D399`) tokens and `●`/`▲`/`✕` markers
- [x] Full `loom` CLI (`init`, `add`, `remove`, `install`, `lock`, `update`, `check`, `verify`, `tree`, `pack`, `publish`, `yank`, `search`, `info`, `audit`, `vendor`, `cache`, `login`, `logout`, `serve`) with `--json`, DOT/Mermaid, and SARIF/JUnit exports

### 0.2.0 — Multi-Package Workspaces, Patch Overrides & PubGrub Diagnostics (Completed)

- [x] **Workspaces (`[workspace]`):** Root `veyl.toml` supporting `members`, `exclude`, `[workspace.dependencies]`, `[workspace.constraints]`, shared root `veyl.lock`, and `--workspace` / `-p <pkg>` flags across `lock`, `check`, `verify`, `pack`, and `publish`
- [x] **Patch & Override Tables:** `[patch.<registry>]` and local path overrides so teams can test patched dependencies without mutating downstream `veyl.toml` files
- [x] **PubGrub Conflict Derivation & `loom why`:** Minimal incompatibility chains explaining *why* a version or constraint was selected or rejected (`loom why <pkg>`, `loom why --constraint <Name>`) with actionable remediation hints
- [x] **Workspace Dependency Graph Export:** `loom tree --workspace` and `--duplicates` to spot diamond versions (`▲`) across workspace members
- [x] **Dry-Run Mode for Mutating Commands:** `--dry-run` on `add`, `remove`, `update`, and `publish` so CI and maintainers can inspect lockfile and constraint deltas before committing
- [x] **Fixes & Hardening:** Canonical relative-path normalization for nested `path+` dependencies across Windows/POSIX, `loom lock --repair` for git merge conflicts in `veyl.lock`, and cycle-chain formatting with full version labels

### 0.3.0 — Semantic Temporal Contracts & Proof-Carrying `.vylpkg` Bundles (Completed)

- [x] **Semantic Contract Checking:** Upgrade beyond constraint-name matching to parse and compare normalized constraint signatures (state types, quantifier domains, `requires`/`ensures` polarity) so incompatible redefinitions of an identically named constraint fail resolution
- [x] **Proof-Carrying Archives:** Embed `veyl check --verify` SMT proof receipts and `.vyltrace` verification summaries into `.vylpkg` (`META/proofs.json`) and validate them on `loom publish` and `loom verify --proofs`
- [x] **Proof Caching by Contract Hash:** Skip re-running `veyl check --verify` when a dependency's normalized constraint signature and proof receipt hash match `~/.loom/cache`
- [x] **Graceful Partial-Proof Mode (`--allow-unproven`):** Let teams adopt proof-carrying packages incrementally with explicit `▲` warnings before enforcing strict verification in CI
- [x] **Constraint SemVer Compatibility (`loom compat`):** Compare two versions (`loom compat pkg@1.0.0 pkg@1.1.0`) to classify changes as constraint-preserving (`●`), strengthening (`▲`), or breaking (`✕`), with `loom publish --check-semver` gating accidental breaking changes
- [x] **Fixes & Hardening:** Strict validation of `.vyl` constraint syntax during `loom pack`, and deterministic sorting of `[constraints]` expressions in sparse index metadata

### 0.4.0 — Federated Registries, Scoped Namespaces & Air-Gapped Mirroring (Completed)

- [x] **Multi-Registry Federation:** `~/.loom/config.toml` and `[registries]` in `veyl.toml` enabling per-dependency `registry = "enterprise"` routing and fallback registry chains
- [x] **Scoped Namespaces (`@org/pkg`):** First-class org/team scopes in package naming, sparse index routing (`/index/@org/<prefix>/<pkg>`), and namespace ownership ACLs in `loom-server`
- [x] **Namespace Ownership & Transfer Policy:** `loom owner add|remove|transfer` making `@org/pkg` ownership lifecycle and transfers explicit
- [x] **Source Replacement Rules:** Registry-wide redirect/mirror config allowing enterprises to swap `loom.veyll.org` for an internal mirror without modifying `veyl.toml`
- [x] **Incremental Mirroring (`loom mirror`):** `loom mirror sync` and `loom mirror serve` with `ETag` / `If-None-Match` (HTTP `304`) delta index syncing, allowlist/denylist filters, and single-file `loom bundle` archives for air-gapped transfer
- [x] **Fixes & Hardening:** Automatic fallback resolution chain (`.loom/deps` → `vendor/` → `~/.loom/cache` → mirror → upstream) and cross-registry diamond isolation checks

### 0.5.0 — Production `loom-server`, SQLite/Postgres Backends & OIDC Auth (Completed)

- [x] **Pluggable Storage Backends:** SQLite WAL metadata backend for single-node self-hosting plus PostgreSQL + S3/GCS-compatible object storage backend for multi-replica HA (`loom.veyll.org`)
- [x] **Database Migration CLI (`loom-server migrate`):** Idempotent, reversible schema migrations with backup/restore guidance for SQLite and PostgreSQL upgrades
- [x] **Scoped RBAC & Token Lifecycle:** Fine-grained tokens (`publish:pkg`, `yank:pkg`, `advisory:write`, `admin`), expiration/revocation (`loom token create|list|revoke`), and per-namespace maintainer roles
- [x] **OIDC Trusted Publishing:** Short-lived JWT exchange for GitHub Actions and GitLab CI so packages publish with zero long-lived secrets
- [x] **Observability, Rate Limiting & Hardening:** Token-bucket rate limiting and abuse controls on publish/search/download and unauthenticated sparse index reads, Prometheus `/metrics`, structured JSON audit logs, configurable archive size/decompression quotas, and graceful shutdown draining

### 0.6.0 — Zero-Trust Supply Chain, Transparency Log & SBOMs (Completed)

- [x] **Merkle Transparency Log (`loom-tlog`):** Append-only BLAKE3 Merkle log of every publish/yank event with verifiable inclusion and consistency proofs (`loom verify --tlog`)
- [x] **Sigstore / Cosign & Multi-Sig:** Keyless OIDC attestation verification alongside Ed25519 keys, plus configurable `M-of-N` maintainer threshold signatures for high-assurance packages
- [x] **Key Rotation & Revocation Workflow:** Seamless maintainer Ed25519 key rotation and revocation without breaking historical `.vylpkg` verification
- [x] **Tamper-Evident Advisory Distribution:** Sign security and soundness advisories using the same `loom-tlog` / Ed25519 verification path used for packages
- [x] **Native SBOMs & Policy Auditing:** `loom sbom --format cyclonedx|spdx` (CycloneDX 1.5 / SPDX 2.3 including temporal constraint edges) and policy flags (`loom audit --deny-yanked --deny-unverified --fail-on high`)
- [x] **Fixes & Hardening:** Constant-time token comparison, revocation list enforcement, and offline advisory database caching

### 0.7.0 — Interactive Web Registry Portal (`loom-web`) & Constraint Explorer (Completed)

- [x] **Scalable 1:2-Slope Dependency & Constraint DAG:** Interactive pan/zoom SVG/Canvas graph supporting 1,000+ nodes, diamond highlighting (`▲`), and constraint edge tooltips
- [x] **Version & Constraint Diff Viewer:** Side-by-side browser diff of `.vyl` sources and `[constraints]` contracts between any two published versions
- [x] **Client-Side Verification & Docs:** Interactive `MerkleProof` / Ed25519 / `loom-tlog` verifier panel, reverse-dependency ("Used By") explorer, and rendered `veyl doc` tabs—all served 100% offline with zero external CDNs
- [x] **Searchable Constraint Index & Copyable Snippets:** Filter packages by exported constraint/invariant name or signature, and one-click copy exact `loom add` / `veyl.toml` snippets for pinned versions and scoped registries
- [x] **Accessibility Polish:** Full keyboard navigation, deep-linkable URL fragments, and verified dark/light/`prefers-reduced-motion` parity

### 0.8.0 — Performance at Scale, Parallel Materialization, Fuzzing & Benchmarks (Completed)

- [x] **Parallel Pipelines & CoW Materialization:** Pipelined HTTP downloads and parallel zstd extraction with deterministic lockfile ordering, plus CoW/reflink (`clonefile`/hardlink) materialization from `~/.loom/cache` and cross-process advisory file locking
- [x] **Resolver Scalability:** Binary local index cache (`.loom-idx`) and memoized solver state targeting sub-100ms resolution on 10,000+ package graphs
- [x] **Benchmarks & Fuzzing:** `criterion` benchmarks (`resolver_bench`, `pkg_bench`) and `cargo-fuzz` targets (`fuzz_manifest`, `fuzz_lockfile`, `fuzz_vylpkg`, `fuzz_sparse_index`, `fuzz_http_router`)
- [x] **Cross-Platform Determinism CI Gate:** Verify bit-for-bit identical `veyl.lock` and `.vylpkg` BLAKE3 checksums across `x86_64` Linux, `aarch64` macOS, and Windows
- [x] **Memory-Ceiling Regression Tests:** Assert peak RSS stays bounded during `loom install` of large graphs and streaming `.vylpkg` extraction
- [x] **Fixes & Hardening:** Decompression-bomb (`max_unpacked_bytes` / ratio) protection and bounded memory streaming for large `.vylpkg` uploads/downloads

### 0.9.0 — Release Candidate, Security & WCAG Audits, Release Engineering (Completed)

- [x] **Security Audit (`docs/SECURITY_AUDIT.md`):** Formal audit of `.vylpkg` extraction, HTTP routing, CSP/security headers, OIDC/Ed25519 verification, and credential storage permissions
- [x] **WCAG 2.1 AA & `NO_COLOR` Audit (`docs/WCAG_AUDIT.md`):** Full verification of geometric markers (`●`, `▲`, `✕`), contrast ratios, screen-reader landmarks, and `NO_COLOR=1` CLI output
- [x] **Developer Ergonomics & Release Pipeline:** `loom completions <bash|zsh|fish|powershell|elvish>`, `loom manpage`, reproducible & signed Tier-1 binaries (`x86_64`/`aarch64` Linux, macOS, Windows) for `loom` and `loom-server`, CycloneDX SBOM, and `SHA256SUMS`
- [x] **Upgrade Drill (`0.8 → 0.9 → 1.0`):** End-to-end RC sign-off testing live `loom-server` SQLite/PostgreSQL schema migrations and `veyl.lock` compatibility

### 1.0.0 — General Availability & Long-Term Stability Guarantee (Completed)

- [x] **Frozen Public Contracts (`docs/CONTRACTS_V1.md`):** Stability guarantees for `loom` CLI flags, `--json` schemas, `veyl.lock` v1, `.vylpkg` v1 (`spec/VylPkgSpec.md`), and Sparse Index HTTP API v1 (`spec/LoomRegistrySpec.md`)
- [x] **Standalone Conformance Suite (`conformance/`):** Language-agnostic `.vylpkg` and sparse-index test vectors so third-party registries and tools can validate Loom v1.0.0 compatibility
- [x] **SemVer & 18-Month LTS:** Strict Semantic Versioning across all 6 crates and a `0.x → 1.0` migration & self-hosting operator guide (`docs/MIGRATION_AND_OPERATORS.md`) aligned with `veyll-lang/veyll` 1.0.0
- [x] **Deprecation & Security Backport Policy:** Explicit SLA for CVE fixes and critical lockfile/solver bug backports during the 18-month LTS window

### 2.0.0 — Next-Generation Registry & Platform Expansion (Planned)

- [ ] **macOS Tier-1 CI & Release Restoration:** Re-enable `macos-latest` (`aarch64-apple-darwin` and `x86_64-apple-darwin`) across CI test matrices, cross-platform `.vylpkg`/`veyl.lock` determinism gates, and signed Release binaries
- [ ] **Post-Quantum Hybrid Attestations:** Add ML-DSA / Ed25519 hybrid signatures for `.vylpkg` provenance receipts and `loom-tlog` checkpoints
- [ ] **Multi-Region Active-Active Registry Replication:** Geo-distributed sparse index replication with conflict-free transparency log synchronization

---

## Cross-Cutting Standards

- **Strict Determinism:** All state maps, lockfiles, diff outputs, and archive entries use `BTreeMap` / `BTreeSet`—never `HashMap` / `HashSet` in any resolved, hashed, or serialized path.
- **Memory Safety:** `#![forbid(unsafe_code)]` enforced in `loom-core` and `loom-resolver`.
- **WCAG 2.1 AA Accessibility:** Never encode status by colour alone; always pair colour with `●` (Verified/Resolved), `▲` (Yanked/Diamond/Warning), and `✕` (Conflict/Tampered/Advisory).
- **Offline-First Web UI:** `loom-web` must never perform external network requests or rely on external CDNs.

---

*Roadmap is a living document aligned with [`veyll-lang/.github/ROADMAP.md`](https://github.com/veyll-lang/.github/blob/main/ROADMAP.md).*
