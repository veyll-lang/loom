# Veyll Loom Security Audit (`docs/SECURITY_AUDIT.md`)

**Scope:** `loom-core`, `loom-resolver`, `loom-storage`, `loom-server`, `loom-web`, `loom` CLI  
**Target Release:** v0.9.0-rc (Release Candidate)

---

## 1. Memory Safety & Determinism Boundaries

- `#![forbid(unsafe_code)]` is enforced at the crate/module root of `loom-core`, `loom-resolver`, and `loom-storage`.
- All serialized manifests, lockfiles, sparse index lines, Merkle tree leaves, and SBOMs use `BTreeMap` / `BTreeSet` (never `HashMap` / `HashSet`).

## 2. `.vylpkg` Archive Extraction & Decompression-Bomb Protection

- **Path Traversal & Special Files:** `unpack_package` and `unpack_package_streaming` (`crates/loom-core/src/pkg.rs`) reject `..`, root prefixes (`/`), Windows drive prefixes (`C:`), symlinks, hardlinks, and non-regular tar entries via `validate_safe_rel_path`.
- **Size & Ratio Quotas:** `BoundedReader` enforces `MAX_UNPACKED_ARCHIVE_BYTES` (`128 MiB`), `MAX_ARCHIVE_FILES` (`10,000`), and `MAX_DECOMPRESSION_RATIO` (`100x` above a `64 KiB` floor) before tar extraction completes.
- **HTTP Download & Upload Limits:** `loom-server` enforces `max_archive_bytes` (`413 Payload Too Large`), and `RegistryClient::download_archive` bounds HTTP reads via `Read::take(MAX_UNPACKED_ARCHIVE_BYTES + 1)`.

## 3. HTTP Routing, Rate Limiting & Security Headers (`loom-server`)

- **Security Headers:** Every HTTP response includes:
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
  - `Referrer-Policy: no-referrer`
  - `Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'`
- **Tiered Token-Bucket Rate Limiting:** Separate per-IP buckets for `Read`, `Write`, and `Auth` tiers returning `429 Too Many Requests` with `Retry-After: 60` and `X-RateLimit-*` headers.
- **Offline Portal Isolation:** `loom-web` assets are embedded at compile time and verified by `test_zero_external_cdns_and_veyll_tokens` to contain zero `https://`, CDN, or external font requests.

## 4. Authentication, RBAC, OIDC & Supply-Chain Verification

- **Token Storage & Comparison:** API tokens are hashed with BLAKE3 prior to SQLite WAL storage and verified using constant-time byte-slice comparison (`constant_time_eq`).
- **Scoped RBAC & Owner ACLs:** Tokens enforce action/target scopes (`admin`, `publish:<pkg>`, `publish:@org/*`, `yank:<pkg>`, `advisory:write`, `owner:<target>`), TTL expiration, and revocation (`401`/`403`).
- **OIDC Trusted Publishing:** Short-lived CI JWT exchange verifies RFC 8037 EdDSA (`Ed25519`) signatures against registered JWKs (`kid`, `exp`, `iss`, `aud`, `sub` glob matching).
- **Cryptographic Provenance (`loom-tlog`):** Domain-separated (`0x00` leaf / `0x01` node) BLAKE3 Merkle transparency log records publish, yank, advisory, key rotation, and revocation events; `M-of-N` multi-sig and `MaintainerKeyRecord` revocation preserve historical pre-revocation signatures while rejecting post-revocation signatures.

## 5. Credential Storage & Audit Logging

- Client credentials in `~/.loom/credentials.toml` are written with restrictive permissions (`0600` on Unix) and never logged.
- Server mutations emit structured JSON records to SQLite `audit_logs` and optional append-only `--audit-log` JSONL files.
