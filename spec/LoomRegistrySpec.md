# Loom Registry & Sparse Index Protocol Specification (v1.0.0)

Status: **Frozen (v1)**

## 1. Package Naming & Scope Rules

- **Unscoped package names:** 1–64 ASCII characters matching `[a-z0-9][a-z0-9_-]*` (lowercase alphanumeric start, followed by lowercase alphanumeric, `-`, or `_`).
- **Scoped package names:** `@<org>/<name>`, where both `<org>` and `<name>` satisfy the unscoped naming rule.

## 2. Sparse Index Layout (`/index/...`)

Index entries are served as newline-delimited JSON (**NDJSON**), one JSON object per published version, sorted deterministically by version.

### Prefix Mapping
Let `n` be the character length of `<name>` (for scoped `@org/<name>`, compute prefix on `<name>` and prepend `@org/`):

| Length `n` | Prefix | Relative Index Path (unscoped) | Relative Index Path (scoped `@org/<name>`) |
| :--- | :--- | :--- | :--- |
| `0` | `0` | `0/<name>` | `@org/0/<name>` |
| `1` | `1` | `1/<name>` | `@org/1/<name>` |
| `2` | `2` | `2/<name>` | `@org/2/<name>` |
| `3` | `3/<c0>` | `3/<c0>/<name>` | `@org/3/<c0>/<name>` |
| `>= 4` | `<c0..2>/<c2..4>` | `<c0..2>/<c2..4>/<name>` | `@org/<c0..2>/<c2..4>/<name>` |

### Index Line Schema (v1)
Each NDJSON line MUST be a valid JSON object containing:
- `name` (string): Package name (including `@org/` if scoped).
- `vers` (string): SemVer 2.0.0 version string.
- `deps` (array): Dependency descriptors (`name`, `req`, `required_constraints`, optional `registry`).
- `cksum` (string): Canonical `.vylpkg` checksum (`blake3:<64-hex>`).
- `exported_constraints` (object): Map of exported temporal constraint names to expressions.
- `yanked` (boolean): Whether this version is yanked (`▲ YANKED`).
- `yanked_reason` (string | null): Optional reason for yanking.
- `published_at` (string): RFC 3339 UTC timestamp.

### Caching & Delta Sync
- Servers SHOULD return `ETag` and `Last-Modified` headers on `/index/...` responses.
- Clients SHOULD send `If-None-Match` and honor `304 Not Modified`.

## 3. REST API Endpoints (v1)

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `GET` | `/health` | Liveness/readiness check (`200 OK`, JSON status) |
| `GET` | `/index/{prefix}/{name}` | Sparse index NDJSON for package `<name>` |
| `GET` | `/api/v1/packages` | Paginated search (`?q=...&constraint=...&limit=...`) |
| `GET` | `/api/v1/packages/{name}` | Package metadata, versions, and exported constraints |
| `GET` | `/api/v1/packages/{name}/{version}/download` | Streams immutable `.vylpkg` archive |
| `PUT` | `/api/v1/packages/new` | Authenticated publish of `.vylpkg` + metadata |
| `DELETE` | `/api/v1/packages/{name}/{version}/yank` | Authenticated yank (or undo yank) |
| `GET` | `/api/v1/advisories` | Security and soundness advisories (with optional Ed25519 signature) |
| `GET` | `/api/v1/tlog/entries` | Transparency log inclusion & consistency proofs |

## 4. Security & Transport Headers

- Web UI routes served by `loom-web` MUST include a strict Content-Security-Policy (`default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'`) with zero external CDNs.
- Mutating endpoints (`PUT /api/v1/packages/new`, `DELETE .../yank`, owner mutations) MUST enforce Bearer token or OIDC-exchanged scoped token authentication and rate limiting.
