# Veyll Loom Patch Batches Playbook (`PATCHES.md`)

> **Tagline:** Weave verified modules. Lock every constraint.  
> **Scope:** Version-agnostic guide for designing, sequencing, and shipping incremental patch batches between any two minor releases of `veyll-lang/loom`.

---

## 1. Philosophy & Scope

Minor releases deliver major architectural milestones (workspaces, semantic contract checking, federated registries, production HA storage, transparency logs, interactive web workbenches, and stability contracts). **Patch releases** bridge the gap between minor releases by steadily paying down technical debt, hardening `.vylpkg` and `veyl.lock` determinism, sharpening solver conflict diagnostics, improving cache/server resilience, and closing UX parity gaps across `loom`, `loom-server`, and `loom-web`.

Every patch batch MUST follow four rules:

1. **Strictly Additive & Non-Breaking:** Patches never break existing `loom` CLI flags, `--json` output schemas, `veyl.toml`/`veyl.lock` parity with `veylc::manifest`, `.vylpkg` archive compatibility, or sparse index HTTP endpoints.
2. **Version-Agnostic & Demand-Driven:** No workstream or batch is pinned to a specific release number beforehand. Patch counts between two minor releases are **not fixed**—a cycle may ship 4, 5, 9, or more patches depending on real-world necessity, surfaced edge cases, and downstream `veyll-lang/veyll` integration needs.
3. **Zero Ambient Nondeterminism & Safe Rust Core:** Every patch preserves `BTreeMap`/`BTreeSet` ordering (never `HashMap`/`HashSet` in resolved, hashed, or serialized paths), `#![forbid(unsafe_code)]` in `loom-core` and `loom-resolver`, and zero external CDNs in `loom-web`.
4. **Atomic & Independently Verified:** Each patch ships one cohesive slice with its own unit/integration tests, a `CHANGELOG.md` entry, and clean `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` passes.

---

## 2. Evergreen Patch Workstreams

### Workstream A — Manifest, Lockfile & `.vylpkg` Core Hardening (`loom-core`)
Strengthen manifest parsing, archive canonicalization, and cryptographic verification without breaking `veylc` parity:

- **Manifest & Constraint Extraction Polish:**
  - Harden `scan_vyl_constraints` / `extract_constraints_from_source` against edge cases in `.vyl` comments, raw/escaped strings, and multi-line `constraint` / `invariant` declarations.
  - Improve `veyl.toml` validation diagnostics (invalid package names, malformed SemVer requirements, unknown fields or duplicate constraint keys) with exact file paths.
  - Add helper utilities for normalizing optional metadata (`license`, `repository`, `authors`, `keywords`) deterministically.
- **Canonical `.vylpkg` Archive Hardening:**
  - Expand path-traversal and symlink/special-file rejection tests in `unpack_package` and `inspect_archive`.
  - Enforce bounded decompression limits and malformed-header checks on untrusted `.vylpkg` inputs.
  - Verify CRLF/LF normalization and `mtime = 0` / `uid = 0` / `gid = 0` invariants across additional text extensions.
- **Attestation & Checksum Utilities:**
  - Enrich `PackageAttestation` validation error messages (expired/mismatched timestamps, wrong package/version binding, malformed hex keys).
  - Add batch checksum verification helpers for root manifests and nested `.vylspec`/`.vyltest` files.

---

### Workstream B — Constraint Resolver, Conflict Diagnostics & Lockfile Diffing (`loom-resolver`)
Deepen resolution accuracy, conflict explainability, and upgrade planning:

- **Conflict Explainability:**
  - Enrich `ConflictReport` messages with full dependency chains (`root -> A -> B -> C`), showing both the required SemVer range and the exact missing temporal constraints alongside what the candidate exports.
  - Distinguish clearly between "no version matches SemVer", "SemVer matches but required constraint is missing", and "all matching versions are yanked".
- **Backtracking & Diamond Edge Cases:**
  - Improve candidate ordering and pruning heuristics so diamond backtracking fails fast on unsatisfiable constraint combinations.
  - Harden cycle detection across mixed `path+` and `registry+` dependency graphs.
  - Refine `upgrade_targets` handling when transitive dependencies also have pinned versions in `veyl.lock`.
- **Lockfile Diffing & Reporting:**
  - Expand `LockDiff` / `PackageChange` summaries with constraint-delta details (added/removed `exported_constraints` and `dependencies`).
  - Ensure `ConstraintCheckResult` records cover every transitive edge uniformly.

---

### Workstream C — Local Cache, Vendoring & Offline Resilience (`loom-storage`)
Keep `~/.loom/cache`, `credentials.toml`, and `vendor/` fast, tamper-evident, and reliable in air-gapped environments:

- **Cache Integrity & Hygiene:**
  - Improve `LocalCache::verify_all` reporting to distinguish corrupted blobs, truncated `.vylpkg` files, and unexpected non-blob artifacts.
  - Add safe partial-write protection (write-to-temp + atomic rename) when caching `.vylpkg` blobs and sparse index NDJSON files.
  - Refine `cache clean` / `cache stats` ergonomics and `--json` telemetry.
- **Client & Offline Fallback:**
  - Improve `RegistryClient` error messages for timeouts, TLS/DNS failures, and HTTP `401`/`403`/`404`/`409`/`429` responses.
  - Harden `--offline` mode to surface exact missing index or blob identifiers so air-gapped users know what to mirror or vendor.
- **Vendoring Refinements:**
  - Validate `vendor-manifest.json` consistency during `verify_vendored` and support clean re-vendoring when `veyl.lock` updates.

---

### Workstream D — Registry Server, Sparse Index & Storage Operations (`loom-server`, `loom-storage`)
Harden self-hosted and public registry reliability, concurrency, and API ergonomics:

- **Storage Concurrency & Atomicity:**
  - Audit all `ServerStorage` read/write paths for atomic temp-file replacement and clean recovery if a publish is interrupted.
  - Validate incoming `.vylpkg` archives thoroughly before mutating `blobs/`, `index/`, or `meta/packages.json`.
- **HTTP API & Sparse Index Polish:**
  - Support conditional `ETag` / `If-None-Match` headers on sparse index reads and archive downloads.
  - Improve query parameter parsing, URL-decoding edge cases, and consistent JSON error payloads across all `/api/v1/*` routes.
  - Refine per-IP rate-limiting headers (`Retry-After`, `X-RateLimit-*`) and structured request logging.
- **Advisory & Yank Lifecycle:**
  - Validate advisory SemVer ranges on `POST /api/v1/advisories` and ensure yank/unyank operations preserve immutable archive blobs.

---

### Workstream E — CLI Ergonomics, CI Exporters & Offline Web Portal (`loom`, `loom-web`)
Refine developer workflows, machine-readable outputs, and the zero-CDN web UI while preserving Veyll's understated, scientific aesthetic:

- **CLI & Exporter Polish (`loom`):**
  - Ensure `--json` output schemas are consistent, complete, and deterministic across all read/diagnostic subcommands (`lock`, `check`, `verify`, `tree`, `search`, `info`, `audit`, `cache`, `pack`).
  - Enrich `loom tree` (`text`, `dot`, `mermaid`, `json`) with clearer diamond (`▲`) deduplication markers and constraint annotations.
  - Refine `loom audit` SARIF v2.1.0 and JUnit XML outputs with richer rule metadata, severity mappings, and clean XML escaping.
  - Improve `loom publish` pre-flight feedback when `veyl` is invoked for `veyl check --timeline=all` vs skipped.
- **Offline Web Portal (`loom-web`):**
  - Enforce zero external network requests (`http://` / `https://` CDN checks in tests).
  - Refine constraint filter pills, version history tables, SVG dependency DAG legibility, and keyboard focus states.
  - Keep dark/light `[data-theme]` tokens synchronized with `assets/veyll-tokens.css` (`#34D399` Verified Mint / `#0F8A5F` Forest Mint) and honour `prefers-reduced-motion: reduce`.

---

### Workstream F — Real Fixtures, Determinism & Regression Hardening (`fixtures/`, `tests/`)
Continuously expand the verification safety net between minor releases:

- **Real `.vyl` Workspace Fixtures:**
  - Add realistic multi-package `.vyl` fixtures exercising diamonds, constraint conflicts, yanked versions, advisories, and nested `path+` dependencies.
- **Determinism & Cross-Platform Gates:**
  - Assert bit-for-bit identical `.vylpkg` bytes and BLAKE3 checksums across repeated runs and LF/CRLF inputs.
  - Assert byte-for-byte identical `veyl.lock` outputs across repeated `loom lock` runs and parity with `veyl lock --check`.
- **Parser & Archive Fuzz/Property Coverage:**
  - Add adversarial tests for malformed `veyl.toml`, malformed `veyl.lock`, corrupt zstd streams, path-traversal tar headers, and malformed HTTP query strings (never panic).
- **WCAG 2.1 AA Accessibility:**
  - Audit every new CLI, TUI/Web, and diagnostic output to ensure status is never encoded by colour alone—always pair colour with `●` (Verified/Resolved), `▲` (Yanked/Diamond/Warning), and `✕` (Conflict/Tampered/Advisory).

---

## 3. Structuring Variable-Length Patch Cycles Between Minor Releases

Patch cycles between any two minor releases are **sized by necessity, not a fixed quota**—one cycle may need 4 focused patches, another 5, another 9 or more. Interleave workstreams so core correctness, frontend/CLI ergonomics, and regression coverage advance together:

| Batch Role | Focus | Typical Cadence |
| :--- | :--- | :--- |
| **Core & Resolver Hardening** | Close manifest, `.vylpkg`, or solver edge cases and sharpen conflict diagnostics | Early in patch cycle |
| **Storage & Server Resilience** | Improve cache atomicity, offline fallbacks, sparse index headers, or server validation | Mid-cycle (repeatable) |
| **CLI, Exporters & Web UX** | Expand `--json`/SARIF/JUnit/DOT/Mermaid parity and polish `loom-web` offline UI | Mid-cycle |
| **Fixtures & Regression Gate** | Add real `.vyl` fixtures, determinism/tamper tests, fuzz cases, and WCAG/zero-CDN checks | End of patch cycle |

---

## 4. Mandatory Per-Patch Quality Gate Checklist

Before committing and pushing any patch:

- [ ] **Scoped & Deterministic:** Changes are minimal, modular, free of `HashMap`/`HashSet` in resolved/hashed/serialized paths, and preserve `#![forbid(unsafe_code)]` in `loom-core` and `loom-resolver`.
- [ ] **Offline & Accessible:** `loom-web` contains zero external CDN references, and all CLI/Web outputs pair semantic colours with `●`/`▲`/`✕` markers.
- [ ] **All Checks Pass:** `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` pass with **0 compiler warnings**.
- [ ] **Docs & Metadata:** `Cargo.toml` workspace version is bumped and `CHANGELOG.md` has a dated entry.
- [ ] **Commit Hygiene:** Commit uses `.gitmessage` conventional format (`<type>(<scope>): <subject>`) without embedding version numbers, phases, or tiers in commit titles.
