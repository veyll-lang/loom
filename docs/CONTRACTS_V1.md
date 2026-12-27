# Veyll Loom v1.0.0 — Frozen Public Contracts

This document defines the normative stability guarantees for **Veyll Loom v1.0.0** across the CLI, machine-readable JSON outputs, lockfile format, package archive format, and registry HTTP protocol. All `1.x` minor and patch releases maintain backward compatibility with these contracts.

---

## 1. Crate & Semantic Versioning Guarantees

All six workspace crates follow **Semantic Versioning 2.0.0** (`1.0.0` baseline):

| Crate | Role | Public API Guarantee |
| :--- | :--- | :--- |
| `loom-core` | Manifests, lockfiles, `.vylpkg` canonical archives, BLAKE3, Ed25519, transparency log | `#![forbid(unsafe_code)]`; deterministic `BTreeMap`/`BTreeSet` types |
| `loom-resolver` | SemVer + temporal constraint solver, PubGrub-style conflict diagnostics | `#![forbid(unsafe_code)]`; deterministic resolution outputs |
| `loom-storage` | Content-addressed cache, vendoring, sparse index client, SQLite/filesystem/Postgres backends | `#![forbid(unsafe_code)]`; backward-compatible schema migrations |
| `loom-server` | HTTP registry server, sparse index, OIDC/token auth, rate limits, advisories | Wire-compatible with `spec/LoomRegistrySpec.md` v1 |
| `loom-web` | Zero-CDN offline web registry portal | Served statically with strict CSP headers (`script-src 'self'`) |
| `loom` | Developer CLI (`loom`) | Stable subcommands, flags, exit codes, and `--json` schemas |

---

## 2. CLI Surface & Exit Code Contract

### Stable Subcommands (v1.0.0)
- `loom init [--name=<pkg>] [--lib | --bin]`
- `loom add <pkg>[@<req>] [--path=<dir>] [--require-constraint=<Name>...] [--registry=<url>] [--dry-run]`
- `loom remove <pkg> [--dry-run]`
- `loom install [--locked | --frozen] [--offline]`
- `loom lock [--check] [--repair] [--json]`
- `loom update [<pkg>] [--dry-run]`
- `loom check [--json]`
- `loom verify [--strict] [--json]`
- `loom tree [--workspace] [--duplicates] [--constraints] [--format text|dot|mermaid|json]`
- `loom why <pkg>`
- `loom compat <pkg>[@<ver>]`
- `loom pack [--out=<file.vylpkg>]`
- `loom publish [--registry=<url>] [--dry-run] [--skip-verify]`
- `loom yank [--undo] <pkg>@<ver>`
- `loom search [--limit=<N>] [--constraint=<Name>] [--json] <query>`
- `loom info [--json] <pkg>[@<ver>]`
- `loom audit [--format text|json|sarif|junit]`
- `loom vendor [--out=vendor/]`
- `loom cache <stats|clean|verify>`
- `loom owner <add|remove|transfer|list>`
- `loom login [--registry=<url>]` / `loom logout`
- `loom serve [--bind=127.0.0.1:7420] [--data-dir=./loom-data] [--open]`
- `loom completions <bash|zsh|fish|powershell>` / `loom manpage`

### Exit Codes
| Code | Meaning |
| :--- | :--- |
| `0` | Success (including `--check` with zero drift, `verify` with zero tampering, `audit` with zero advisories) |
| `1` | Operational, network, I/O, resolution conflict, constraint mismatch, or checksum verification failure |
| `2` | CLI argument / usage error |

### Global Environment Variables
- `LOOM_HOME`: Overrides `~/.loom` cache and credential directory.
- `LOOM_TOKEN`: Non-interactive bearer token for registry authentication.
- `NO_COLOR`: Disables ANSI colour output while preserving geometric status markers (`●`, `▲`, `✕`).

---

## 3. `--json` Schema Stability

Every read command (`lock --json`, `check --json`, `verify --json`, `tree --format json`, `search --json`, `info --json`, `audit --format json`) emits valid UTF-8 JSON to `stdout`:
- Existing top-level and nested field names and types are **frozen** across `1.x`.
- New optional fields may be added in `1.x` minor releases; consumers must ignore unknown fields.
- Diagnostics and progress messages are written to `stderr` so `stdout` remains cleanly parseable.

---

## 4. `veyl.toml` & `veyl.lock` v1 Parity Contract

`veyl.toml` and `veyl.lock` (`version = 1`) are bit-for-bit interoperable with `veyll-lang/veyll` (`veylc::manifest`):
- `veyl.lock` uses `version = 1`, `root_package`, `root_checksum` (`blake3:<64-hex>` or 64-hex matching `veylc::manifest::compute_package_checksum`), and sorted `[packages.<name>]` tables (`BTreeMap`).
- Identical `veyl.toml` + registry index snapshots produce **byte-identical** `veyl.lock` files across Linux, macOS, and Windows (LF line endings).

---

## 5. Wire Format & Protocol References

- **Package Archive Format (`.vylpkg` v1):** Frozen in [`spec/VylPkgSpec.md`](../spec/VylPkgSpec.md).
- **Sparse Index & HTTP Registry API v1:** Frozen in [`spec/LoomRegistrySpec.md`](../spec/LoomRegistrySpec.md).
- **Conformance Vectors:** Executable test vectors live in [`conformance/`](../conformance/README.md).
