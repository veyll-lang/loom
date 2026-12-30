# Changelog

All notable changes to **Loom** (`veyll-lang/loom`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.6] - 2026-12-30

### Fixed
- **`loom add` Scoped Package Parsing & Missing Manifest Error (`loom` CLI):** Fixed `@scope/pkg` parsing in `loom add` and surfaced a clear message when `veyl.toml` is missing in the current directory.
- **Monorepo & Workspace Support (`loom-server`, `loom-web`):** Added flexible GitHub URL parsing (`/tree/<tag>/<subdir>`), optional `subdir`, and root `[workspace]` discovery + batch import (`knot -> strand -> weave`) for Add from GitHub.

## [1.0.5] - 2026-12-30

### Added
- **Monorepo & Subdirectory Support (`loom-server`, `loom-web`):** Added `subdir` / `path` resolution, `/tree/<ref>/<subdir>` URL parsing, and root `[workspace]` discovery + topological (`knot -> strand -> weave`) batch import in **Add from GitHub**.
- **GitHub-Backed `loom publish` (`loom`, `loom-storage`):** Added `--github`, `--repo`, `--tag`, and `--subdir` flags and automatic fallback to `POST /api/v1/packages/github/submit` when the public registry rejects direct binary uploads (`403`), auto-detecting the repository URL, exact git tag (or `v<version>`), and monorepo subdirectory from git.

## [1.0.4] - 2026-12-29

### Fixed
- **Windows `loom self-update` Binary Replacement (`scripts/loomup.ps1`):** Staged running `loom.exe` and `loom-server.exe` to `.old` before copying updated binaries so `loom self-update` no longer fails with `Access is denied` / `being used by another process`.
- **Default Registry & Portal URLs (`loom-core`, `loom-resolver`, `loom`):** Replaced all remaining `https://loom.veyll.org` defaults with `https://loom-ahzk.onrender.com` (registry/API/OIDC) and `https://veyll-lang.github.io/loom` (SBOM/SARIF URIs).

## [1.0.3] - 2026-12-29

### Fixed
- **Public Registry `loom login` URL (`loom` CLI):** `loom login` now opens `https://veyll-lang.github.io/loom/#/settings/tokens/new` when logging into the public registry instead of the unreachable `https://loom.veyll.org/settings/tokens/new` or a non-hash GitHub Pages path.

## [1.0.2] - 2026-12-29

### Added
- **Public Registry UI & GPU Scroll Choreography (`loom-web`):** Awwwards-caliber frosted-glass obsidian/alabaster interface with masked headline reveals, reversible scroll choreography, radial theme transition, cursor-reactive package class cards, plain-language `Safety Check` details, and clean sub-view isolation.
- **Public Auth, 2FA, Settings, Profiles & GitHub-Backed Publishing (`loom-server`, `loom-storage`, `loom-web`):** Full Google & GitHub OAuth 2.0 + PKCE, RFC 6238 TOTP 2FA with local SVG QR codes and 10 single-use backup codes, 10-minute sudo mode, Active Devices, Scoped API Tokens, Ed25519 Signing Keys, Activity Log, 2-column Developer Settings, Public `/@handle` Profiles, and GitHub-backed package listings (`/api/v1/packages/github/preview|submit`).
- **Encrypted Remote SQLite State Sync (`loom-server`, `render.yaml`):** Automatic encrypted + zstd-compressed SQLite snapshot backup/restore to a private GitHub repository (`LOOM_STATE_GITHUB_REPO`, `LOOM_STATE_GITHUB_TOKEN`) so user accounts, sessions, tokens, and listings survive ephemeral Render Free-tier redeploys.

### Security
- **Resolved RustSec Advisories & Offline Web Invariant:** Upgraded `tiny_http` to `0.12.2` (fixing `RUSTSEC-2026-0729` and `RUSTSEC-2026-0730`) and removed literal external URL strings from `loom-web` offline assets.

## [1.0.1] - 2026-12-28

### Added
- **Dark & Light Social Metadata Kits (`assets/social/`, `loom-web`, `loom-server`):** Integrated Open Graph, Twitter Card, PWA `site.webmanifest`, and `prefers-color-scheme` dark/light favicons and `theme-color` meta tags while keeping `crates/loom-web` zero-CDN offline-first; added static routes on `loom-server` and canonical absolute social image/URL injection in `.github/workflows/pages.yml`.

### Fixed
- **Windows Toolchain Self-Deletion (`loom uninstall`):** Staged the running `loom.exe` and scheduled detached cleanup on Windows so `loom uninstall` no longer fails with `Access is denied (os error 5)`, and silenced the non-Windows unused-variable warning in `toolchain.rs`.

### Changed
- **Dependency & CI Maintenance:** Migrated workspace HTTP clients and tests to `ureq` 3.6 alongside `toml` 1.2, `zstd` 0.14, `thiserror` 2.0, `walkdir` 3.1, `base64` 0.23, `criterion` 0.8, `clap_mangen` 0.3, and updated GitHub Actions workflow pins.

## [1.0.0] - 2026-12-27

### Added
- **Frozen Public Contracts & Normative Specifications (`docs/CONTRACTS_V1.md`, `spec/`):** Formal v1.0.0 stability guarantees for CLI flags, exit codes, `--json` schemas, `veyl.lock` v1, `.vylpkg` canonical `tar.zst` archives (`spec/VylPkgSpec.md`), and sparse index / HTTP registry endpoints (`spec/LoomRegistrySpec.md`) with an 18-month LTS commitment (`2026-12-27` – `2028-06-27`).
- **Standalone Conformance Suite (`conformance/`):** Language-agnostic JSON test vectors for sparse index prefixing/validation, `.vylpkg` canonical determinism, and `loom-tlog` Merkle inclusion/consistency proofs (`test_v100_conformance_suite_vectors`).
- **3-Class Package Taxonomy (`knot`, `strand`, `weave`):** Domain-aware classification and automatic inference across `loom-core`, `loom-resolver` (`--strict-classes`), `loom-storage`, `loom-server`, `loom` CLI, and `loom-web` (legacy `spool` aliased to `weave`).
- **Developer Accounts, Google Sign-In, TOTP 2FA & Public Profiles (`loom-storage`, `loom-server`, `loom-web`):** Persistent SQLite/PostgreSQL user accounts with salted 100k-round BLAKE3 passwords, Google OAuth 2.0 + PKCE, RFC 6238 TOTP 2FA with single-use recovery codes, brute-force lockout, editable `@handle`/bio/website, active session management, and public `#/u/<handle>` developer profiles.
- **GitHub-Native Publishing & Cloud Deployment:** Added `POST /api/v1/packages/preflight`, `loom publish --oidc | --init-workflow`, reusable `.github/workflows/publish-package.yml` and `.github/workflows/registry-publish-gate.yml`, `Dockerfile`, `render.yaml`, and CORS/`LOOM_API_BASE_URL` support for GitHub Pages.
- **CLI Lifecycle & Diagnostics (`loom`):** Added `loom doctor`, `loom self-update` / `loom update --self`, cached update reminders, `loom uninstall`, and `scripts/loomup.sh` / `scripts/loomup.ps1`.
- **Migration, Operator & LTS Guide (`docs/MIGRATION_AND_OPERATORS.md`):** `0.x -> 1.0.0` upgrade checklist, SQLite WAL + Postgres/S3 HA runbook, OIDC trusted publishing, air-gapped mirroring, and security backport SLA.

### Security
- Enforced `#![forbid(unsafe_code)]` across `loom-core`, `loom-resolver`, and `loom-storage`; upgraded `ed25519-dalek` (`3.0`) and `rusqlite` (`0.44`) resolving all RustSec advisories (`0` vulnerabilities); hardened HTTP headers (`HSTS`, `CSP`, `X-Frame-Options`, `Permissions-Policy`, `Referrer-Policy`).

## [0.9.0] - 2026-12-26

### Added
- **CLI Completions & Manpage (`loom`)**: Added `loom completions <bash|zsh|fish|powershell|elvish>` (`clap_complete`) and `loom manpage [--out <dir>]` (`clap_mangen`).
- **CSP Security Header Hardening (`loom-server`)**: Attached `Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'` to all server HTTP responses.
- **Formal Audits & Release Pipeline**: Added `docs/SECURITY_AUDIT.md` and `docs/WCAG_AUDIT.md`; expanded `.github/workflows/release.yml` to a 6-target reproducible Tier-1 matrix (`x86_64`/`aarch64` Linux, macOS, Windows) with `SHA256SUMS`, CycloneDX SBOM, and Cosign signing.
- **RC Upgrade Drill (`loom`)**: Added `test_v09_rc_completions_manpage_csp_nocolor_and_upgrade_drill` in `crates/loom/tests/integration.rs`.

## [0.8.3] - 2026-12-26

### Tests
- **0.8.x Patch Cycle Regressions (`loom`)**: Added `test_v08_patch_cycle_regressions` verifying deterministic `installed` parity between `loom install --jobs 1` and `--jobs 8`, `--locked --offline` CoW cache reuse, and `loom cache stats --json` blob/unpacked counts.

## [0.8.2] - 2026-12-26

### Fixed
- **Bounded Streaming Archive Downloads (`loom-storage`)**: Updated `RegistryClient::download_archive` to read HTTP responses through `Read::take(MAX_UNPACKED_ARCHIVE_BYTES + 1)` and return `StorageError::PayloadTooLarge` if exceeded.

## [0.8.1] - 2026-12-26

### Performance
- **Memoized Federated Index (`loom`)**: Wrapped `make_federated_client` in `loom_resolver::MemoizedPackageIndex` so `loom lock` and `loom check` memoize repeated index lookups across backtracking passes.

### Tests
- **Advisory File Lock Contention (`loom-storage`)**: Added `test_cache_file_lock_contention_and_release` verifying contention timeout and clean lockfile cleanup on drop.

## [0.8.0] - 2026-12-26

### Added
- **Parallel Materialization, CoW Hardlinks & Advisory File Locking (`loom-storage`, `loom`)**: Added `CacheFileLock`, `LocalCache::materialize_to` (streaming unpack + `hard_link` with copy fallback), `materialize_lockfile_parallel`, and `loom install --jobs <N>`.
- **Resolver Scalability & Binary Index Cache (`loom-resolver`, `loom-storage`)**: Added `MemoizedPackageIndex` for deep backtracking and `BinaryIndexCache` (`.loom-idx` zstd-compressed deterministic index with BLAKE3 integrity trailer).
- **Decompression-Bomb Protection & Streaming Unpack (`loom-core`)**: Added `MAX_DECOMPRESSION_RATIO` (`100x` above 64 KiB floor) and `unpack_package_streaming` with bounded `BoundedReader`.
- **Benchmarks, Fuzzing & CI Determinism Gate**: Added `criterion` benchmarks (`pkg_bench`, `resolver_bench`), 5 `cargo-fuzz` targets under `fuzz/`, and cross-platform determinism verification in `.github/workflows/ci.yml`.

## [0.7.3] - 2026-12-26

### Tests
- **0.7.x Patch Cycle Regressions (`loom`)**: Added `test_v07_patch_cycle_regressions` covering scoped `@acme/portal-lib` `/dependents`, `/graph`, `/docs`, and same-version `/diff` fast-path, constraint expression substring search, and deterministic `(constraint, package)` sorting in `/api/v1/constraints`.

## [0.7.2] - 2026-12-26

### Fixed
- **Deterministic Constraint Index & Same-Version Diff Fast-Path (`loom-storage`)**: Sorted `ServerStorage::list_constraints` deterministically by `(constraint, package)` before truncation and short-circuited `ServerStorage::diff_versions` when `from_ver == to_ver` without reading blobs.

## [0.7.1] - 2026-12-26

### Fixed
- **Canvas Pan Drag & Keyboard Tab Activation (`loom-web`)**: Added pointer pan dragging to the Canvas fallback DAG renderer and `Enter`/`Space` keyboard activation on package detail tabs.

## [0.7.0] - 2026-12-26

### Added
- **Portal Query APIs (`loom-core`, `loom-storage`, `loom-server`)**: Added `extract_archive_text_files` in `loom-core`, `ServerStorage::list_constraints`, `reverse_dependencies`, `dependency_graph` (with diamond detection), `diff_versions` (semantic contract compat + `.vyl` line diffs), and `package_docs`, exposed via `GET /api/v1/constraints`, `/api/v1/packages/<name>/dependents`, `/diff`, `/<ver>/graph`, and `/<ver>/docs`.
- **Interactive Zero-CDN Web Registry Portal (`loom-web`)**: Upgraded the offline portal with a Searchable Constraint Index (`#/constraints`), deep-linkable hash routes, keyboard navigation (`/` search, `Esc` home, arrow keys on ARIA tabs), copyable `loom add` and `veyl.toml` snippets, interactive 1:2-slope pan/zoom SVG/Canvas DAG with `▲` diamond highlighting and edge tooltips, version/constraint diff viewer, client-side `loom-tlog` / Ed25519 / Proof verifier tab, "Used By" dependents explorer, and rendered `veyl doc` module viewer.

## [0.6.4] - 2026-12-26

### Tests
- **0.6.x Patch Cycle Regressions (`loom`)**: Added `test_v06_patch_cycle_regressions` covering deterministic CycloneDX SBOM reproducibility, `X-Loom-MultiSig` 2-of-2 threshold enforcement (`403` vs `200`), `loom tlog entries --json`, and tampered signed advisory rejection (`400`).

## [0.6.3] - 2026-12-26

### Added
- **Transparency Log Entries CLI & Checkpoint Cross-Check (`loom-storage`, `loom`)**: Added `RegistryClient::tlog_entries`, `loom tlog entries [--limit <N>] [--json]`, and live `tlog_checkpoint` root/size cross-verification inside `loom verify --tlog`.

## [0.6.2] - 2026-12-26

### Added
- **Multi-Sig HTTP Publish Wiring (`loom-server`, `loom-storage`)**: Added `X-Loom-MultiSig` header parsing on `PUT /api/v1/packages/new` (routing to `ServerStorage::publish_with_multisig`) and `RegistryClient::publish_archive_with_multisig`.

## [0.6.1] - 2026-12-26

### Added
- **Reproducible SBOM Timestamps (`loom-core`, `loom`)**: Added `generate_cyclonedx_1_5_with_timestamp`, `generate_spdx_2_3_with_timestamp`, and `loom sbom --deterministic` (pinning `1970-01-01T00:00:00Z`) for bit-for-bit reproducible SBOM exports.

## [0.6.0] - 2026-12-26

### Added
- **Merkle Transparency Log (`loom-tlog`) (`loom-core`, `loom-storage`, `loom-server`, `loom`)**: Added append-only domain-separated BLAKE3 Merkle tree (`TlogEntry`, `TlogCheckpoint`, `InclusionProof`, `ConsistencyProof`) recording publish, yank, unyank, advisory, key rotation, and key revocation events, exposed at `/api/v1/tlog/*` with `loom verify --tlog` and `loom tlog checkpoint|verify-inclusion|verify-consistency`.
- **Multi-Sig Attestations & Key Lifecycle (`loom-core`, `loom-storage`, `loom-server`, `loom`)**: Added `M-of-N` maintainer threshold attestations (`MultiSigAttestation`, `verify_multisig_attestation`), `MaintainerKeyRecord` rotation/revocation preserving historical `.vylpkg` verification, `PUT /api/v1/policies/multisig/{target}`, and `loom key register|rotate|revoke|list`.
- **Tamper-Evident Signed Advisories & Offline Advisory Cache (`loom-core`, `loom-storage`)**: Added Ed25519 `sign_advisory` / `verify_advisory_signature`, server-side signature verification on `add_advisory`, and `~/.loom/cache/advisories.json` offline advisory caching.
- **Native SBOMs & Policy Auditing (`loom-core`, `loom`)**: Added `loom sbom --format cyclonedx|spdx` (CycloneDX 1.5 & SPDX 2.3 with temporal constraint metadata) and `loom audit --deny-yanked --deny-unverified --fail-on <severity>`.
- **Hardening (`loom-storage`, `loom-server`)**: Enforced `constant_time_eq` in `ServerStorage::authenticate_token`, maintainer key revocation checks on publish, Migration `v4` (`tlog_entries`, `maintainer_keys`, `multisig_policies`), and Prometheus `loom_tlog_tree_size` gauge.

## [0.5.5] - 2026-12-26

### Tests
- **0.5.x Patch Cycle Regressions (`loom`)**: Added `test_v05_patch_cycle_regressions` covering advisory SemVer rejection/acceptance (`400`/`200`), conditional `ETag`/`304` archive downloads with HTTP security headers, scoped `@acme/vault-core` vendoring and `--offline` install fallback, and `loom token audit-logs --json`.

## [0.5.4] - 2026-12-26

### Added
- **CLI Audit Log Inspection & OIDC Env Fallback (`loom`)**: Added `loom token audit-logs [--limit <N>] [--json]` and `LOOM_OIDC_JWT` environment variable support on `loom oidc exchange --jwt`.

## [0.5.3] - 2026-12-26

### Fixed
- **Scoped Package Vendoring & Manifest Verification (`loom-storage`)**: Updated `vendor_packages` to create parent scope directories (e.g. `vendor/@org/`) when vendoring scoped `@org/pkg` archives, and updated `verify_vendored` to cross-check `vendor-manifest.json` entries against `veyl.lock`.

## [0.5.2] - 2026-12-26

### Added
- **Conditional `ETag` Downloads & HTTP Security Headers (`loom-server`)**: Added BLAKE3 `ETag` / `If-None-Match` (`304 Not Modified`) support on `GET /api/v1/packages/{name}/{version}/download` and attached `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer` headers to all server responses.

## [0.5.1] - 2026-12-26

### Fixed
- **Advisory SemVer Validation & Constant-Time Comparison (`loom-storage`)**: Added `constant_time_eq` in `auth` and enforced `semver::VersionReq` + non-empty `id`/`package` validation in `ServerStorage::add_advisory` (returning `400` via `InvalidInput` on malformed advisory ranges).

## [0.5.0] - 2026-12-26

### Added
- **SQLite WAL & Pluggable Object Storage (`loom-storage`, `loom-server`)**: Upgraded `ServerStorage` to a transactional SQLite WAL metadata store (`loom.db`) with automatic one-time import of legacy `0.4.x` JSON/index stores, paired with a pluggable `BlobStore` supporting local filesystem blobs and S3/GCS-compatible HTTP object storage (`--s3-endpoint`, `--s3-bucket`, `--s3-prefix`).
- **Database Migration CLI (`loom-server migrate`)**: Added `status`, `up`, `down`, `backup`, `restore`, and `sql --dialect sqlite|postgres` subcommands for idempotent, reversible schema migrations and SQLite WAL backups/restores.
- **Scoped RBAC & Token Lifecycle (`loom-storage`, `loom-server`, `loom`)**: Added fine-grained tokens (`admin`, `publish:<pkg>`, `publish:@org/*`, `yank:<pkg>`, `advisory:write`, `owner:<target>`), TTL expiration, revocation, per-namespace/package owner ACL enforcement, and `loom token create|list|revoke` CLI commands.
- **OIDC Trusted Publishing (`loom-storage`, `loom-server`, `loom`)**: Added EdDSA (Ed25519) JWT verification, JWK registration (`POST /api/v1/oidc/jwks`), trust policy management (`loom oidc trust add|list|remove`), and short-lived token exchange (`loom oidc exchange --jwt ...`).
- **Observability, Quotas & Rate Limiting (`loom-server`)**: Replaced fixed-window limiting with tiered `TokenBucketLimiter` (Read / Write / Auth) and `X-RateLimit-*` headers, added Prometheus `/metrics`, structured JSON audit logs (SQLite `audit_logs` + `--audit-log` JSONL file + `GET /api/v1/audit-logs`), bounded upload (`413`) and decompression (`--max-archive-bytes`, `--max-unpacked-bytes`) quotas, and graceful shutdown draining with WAL checkpointing.

## [0.4.4] - 2026-12-26

### Fixed
- **Scoped Package URL Encoding (`loom-web`)**: Updated `openDetail(name)` in `loom.js` to encode each path segment (`name.split("/").map(encodeURIComponent).join("/")`) so scoped `@org/pkg` detail fetches preserve the `/` separator.

### Tests
- **0.4.x Patch Cycle Regressions (`loom`)**: Added `test_v04_patch_cycle_regressions` covering `loom owner` invalid-target rejection, `loom install --locked --offline` fallback via `vendor/` with an empty `LOOM_HOME`, `loom bundle verify` (valid and tampered), and `GET /api/v1/packages/@acme/vault-core`.

## [0.4.3] - 2026-12-26

### Added
- **Air-Gapped Bundle Verification (`loom-storage`, `loom`)**: Added `verify_airgap_bundle` and `loom bundle verify <file.vylbundle> [--json]` to verify `bundle-manifest.json` presence, archive count, and BLAKE3 checksums of every contained `.vylpkg` without importing into a registry directory.

## [0.4.2] - 2026-12-26

### Added
- **Automatic `vendor/` Fallback (`loom-storage`, `loom`)**: Added `RegistryClient::with_vendor_dir` so `loom install` automatically falls back to local `vendor/<name>-<version>.vylpkg` archives when the local cache is cold or in `--offline` mode, verifying BLAKE3 checksums and populating the cache.
- **Mirror Sync Summary (`loom-storage`, `loom`)**: Added `MirrorSyncReport::summary_line` and wired it into `loom mirror sync`.

## [0.4.1] - 2026-12-26

### Fixed
- **Strict Owner Target Validation (`loom-core`, `loom`)**: Added `validate_scope_or_package` in `loom-core` and enforced it across `loom owner list|add|remove|transfer` so invalid `@org` scopes and malformed package names are rejected locally before hitting the registry.

## [0.4.0] - 2026-12-26

### Added
- `loom-core`: Added scoped `@org/pkg` package names (`split_package_scope`, `sparse_index_rel_path`) and `[registries]` configuration in `VeylManifest` and `WorkspaceConfig`.
- `loom-resolver`: Added federated `PackageIndex` routing (`get_versions_from`, `resolve_source_url`) and cross-registry diamond isolation (`ConflictCause::CrossRegistryDiamond`).
- `loom-storage` & `loom-server`: Added `LoomConfig` (`~/.loom/config.toml` + `loom.toml` with `source_replace` and `fallback_registries`), `FederatedClient`, `fetch_index_delta` (`If-None-Match` `304`), `/api/v1/owners/*` ownership & transfer persistence, `sync_mirror`, and `.vylbundle` air-gapped transfer bundles (`create_airgap_bundle`, `import_airgap_bundle`).
- `loom`: Added `loom owner <list|add|remove|transfer>`, `loom mirror <sync|serve>`, `loom bundle <create|import>`, and transparent `loom.toml` / `~/.loom/config.toml` source replacement.

## [0.3.4] - 2026-12-26

### Added
- `loom-web`: Displayed `● Proof` verification badges on package cards (`pkg.proof_verified`) and version history rows (`v.proof_receipt_hash`).
- `loom` & `tests`: Wired `CompatReport::summary_line()` into `loom compat` and added `test_v03_patch_cycle_regressions` verifying `proof_count`, `proof_verified`, and `loom compat --json`.

## [0.3.3] - 2026-12-26

### Added
- `loom-storage`: Added `proof_count` to `CacheStats` (surfaced in `loom cache stats`) and `proof_verified` to `PackageSummary` in `GET /api/v1/packages`.

## [0.3.2] - 2026-12-26

### Added
- `loom-resolver`: Enforced semantic `required_constraint_sigs` compatibility on local `path+` dependencies and intra-workspace member edges, emitting `ConflictCause::IncompatibleContract` on polarity or domain mismatches.

## [0.3.1] - 2026-12-26

### Fixed & Added
- `loom-core`: Rejected narrowing an unbounded `forall t:` contract to a bounded `forall t in lo..hi:` in `signatures_compatible()`, and added `CompatReport::summary_line()`.

## [0.3.0] - 2026-12-26

### Added
- `loom-core`: Added semantic temporal contract parsing & comparison (`contracts.rs`: `ConstraintSignature`, `parse_constraint_signature`, `validate_vyl_constraint_syntax`, `signatures_compatible`, `compare_contracts`, `compute_contract_bundle_hash`) and proof-carrying archive receipts (`proof.rs`: `ProofBundle`, `ProofStatus`, `META/proofs.json` embedding in `pack_package_with_proofs` and verification in `inspect_archive`).
- `loom-storage`: Added `~/.loom/cache/proofs/` caching keyed by `contract_bundle_hash` (`put_proof_bundle`, `get_proof_bundle`) and `ServerStorage` indexing of `contract_hashes`, `proof_receipt_hash`, and `required_constraint_sigs`.
- `loom-resolver`: Added semantic contract signature enforcement (`required_constraint_sigs`) with `ConflictCause::IncompatibleContract` backtracking diagnostics.
- `loom`: Added `loom compat <old> <new> [--json]`, `loom verify --proofs [--allow-unproven]`, `loom pack --with-proofs`, and `loom publish --check-semver [--allow-unproven]` with contract-hash proof caching.

## [0.2.5] - 2026-12-26

### Added
- `fixtures/workspace-demo`: Added real multi-package workspace fixture (`vault-core` + `vault-cli`) exercising `[workspace.dependencies]` and `[workspace.constraints]`.
- `tests`: Added `test_v02_patch_hardening_and_fixtures` covering `/assets/vylpkg-icon.svg`, sparse index `ETag` / `304 Not Modified`, corrupt zstd archive rejection, atomic cache writes, and deterministic workspace lockfile generation.

## [0.2.4] - 2026-12-26

### Added
- `loom-web`: Added keyboard shortcuts (`/` to search, `Escape` to return), one-click `Copy` snippet button for `loom add <pkg>@<ver>`, and unit tests enforcing zero external CDNs, Verified Mint (`#34D399` / `#0F8A5F`) tokens, and `●`/`▲`/`✕` markers.
- `loom`: Enriched `loom audit --format sarif` results with structured `properties` (`package`, `version`, `kind`, `severity`).

## [0.2.3] - 2026-12-26

### Added & Fixed
- `loom-storage`: Switched `LocalCache::put_archive` and `LocalCache::put_index_ndjson` to atomic temp-file writes and renames.
- `loom-server`: Added deterministic `ETag` (`"blake3:<16-hex>"`) and `304 Not Modified` (`If-None-Match`) support on `GET /index/<prefix>/<name>`, plus `Retry-After: 60` on HTTP `429` rate-limit responses.

## [0.2.2] - 2026-12-26

### Added
- `loom-resolver`: Added `LockDiff::summary_line()`, `ConflictReport::summary_line()`, transitive dependency tracing in `explain_why_constraint()`, and wired diff summaries into `loom update`, `loom add --dry-run`, and `loom remove --dry-run`.

## [0.2.1] - 2026-12-26

### Fixed & Added
- `loom-core`: Enforced bounded zstd decompression (`MAX_UNPACKED_ARCHIVE_BYTES`, `MAX_ARCHIVE_FILES`) in `unpack_package` and `inspect_archive`, added `normalize_manifest`, and verified `pub constraint` / `pub invariant` / escaped-string handling in `extract_constraints_from_source`.

## [0.2.0] - 2026-12-26

### Added
- `loom-core`: Multi-package `[workspace]` support (`members`, `exclude`, `[workspace.dependencies]`, `[workspace.constraints]`, `workspace = true` inheritance, and deterministic Kahn topological member ordering), `[patch]` table parsing, canonical `normalize_rel_path` for cross-platform `path+` sources, and `detect_lockfile_conflicts` / `extract_conflict_hints` for lockfile repair.
- `loom-resolver`: Unified `resolve_workspace` solver, `[patch.<registry>]` local path and version overrides (`▲ PatchedDependency` warnings), minimal PubGrub-style `DerivationStep` conflict chains with Levenshtein `"did you mean ...?"` and upgrade remediation hints, full `name@version` cycle chains, and `explain_why_package` / `explain_why_constraint`.
- `loom`: Added `loom why [<pkg>] [--constraint <Name>] [--json]`, `--workspace` and `-p / --package` flags across `lock`/`check`/`verify`/`tree`/`pack`/`publish`, `loom tree --workspace --duplicates`, `--dry-run` for `add` and `remove`, and `loom lock --repair` for recovering from Git-conflicted `veyl.lock` files.

## [0.1.0] - 2026-12-26

### Added
- `loom-core`: `veyl.toml` and `veyl.lock` parity with `veylc::manifest`, canonical deterministic `.vylpkg` (zstd + tar) packer/unpacker, BLAKE3 checksum verification, Ed25519 provenance attestations, and sparse index schemas (`#![forbid(unsafe_code)]`).
- `loom-resolver`: Deterministic `BTreeMap`/`BTreeSet` backtracking SemVer + temporal constraint solver, diamond conflict resolution, cycle detection, yanked-version handling, and lockfile diffing (`#![forbid(unsafe_code)]`).
- `loom-storage`: Content-addressed `~/.loom/cache`, `credentials.toml`, sparse HTTP index client, `loom vendor`, and persistent `ServerStorage`.
- `loom-web` & `loom-server`: Self-hostable sparse index and REST registry server with offline zero-CDN web portal using Veyll Verified Mint (`#34D399`) tokens and WCAG 2.1 AA markers (`●`, `▲`, `✕`).
- `loom`: Full CLI (`init`, `add`, `remove`, `install`, `lock`, `update`, `check`, `verify`, `tree`, `pack`, `publish`, `yank`, `search`, `info`, `audit`, `vendor`, `cache`, `login`, `logout`, `serve`) with `--json`, SARIF v2.1.0, JUnit XML, DOT, and Mermaid exports.

[Unreleased]: https://github.com/veyll-lang/loom/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/veyll-lang/loom/compare/v0.3.4...v0.4.0
[0.3.4]: https://github.com/veyll-lang/loom/compare/v0.3.3...v0.3.4
[0.3.3]: https://github.com/veyll-lang/loom/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/veyll-lang/loom/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/veyll-lang/loom/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/veyll-lang/loom/compare/v0.2.5...v0.3.0
[0.2.5]: https://github.com/veyll-lang/loom/compare/v0.2.4...v0.2.5
[0.2.4]: https://github.com/veyll-lang/loom/compare/v0.2.3...v0.2.4
[0.2.3]: https://github.com/veyll-lang/loom/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/veyll-lang/loom/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/veyll-lang/loom/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/veyll-lang/loom/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/veyll-lang/loom/releases/tag/v0.1.0
