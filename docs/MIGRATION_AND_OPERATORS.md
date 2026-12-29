# Migration (`0.x → 1.0.0`), Self-Hosting Operator Guide & LTS Policy

This guide covers upgrading existing `0.x` projects and `loom-server` deployments to **Veyll Loom v1.0.0**, operating high-availability registries, and the **18-month Long-Term Support (LTS)** guarantee.

---

## 1. Migrating Projects from `0.x` to `1.0.0`

1. **Manifest (`veyl.toml`) & Lockfile (`veyl.lock`):**
   - `veyl.toml` and `veyl.lock` (`version = 1`) are unchanged in v1.0.0 and remain bit-for-bit compatible with `veyll` v1.0.0 (`veyl lock --check`).
   - Run `loom lock --check` followed by `loom verify --strict` to confirm existing lockfiles and cached `.vylpkg` archives pass v1.0.0 integrity checks.
2. **Scoped Packages & Patch Overrides:**
   - Replace any ad-hoc path overrides used for internal mirrors with `[patch."https://loom-ahzk.onrender.com"]` or registry source-replacement rules in `~/.loom/config.toml`.
3. **CI / Shell Integration:**
   - Use `loom audit --format sarif` for GitHub Code Scanning integration or `--format junit` for test-runner dashboards.
   - Generate shell completions via `loom completions <bash|zsh|fish|powershell>`.

---

## 2. Self-Hosting Operator Guide (`loom-server` / `loom serve`)

### Storage Backends & Migrations
- **Single-Node / Team Registry (SQLite WAL + Filesystem):**
  ```sh
  loom-server migrate --data-dir /var/lib/loom
  loom serve --bind 0.0.0.0:7420 --data-dir /var/lib/loom
  ```
  Always take a verified snapshot before upgrading `loom-server`; `loom-server migrate` is idempotent and reversible across `0.8 → 0.9 → 1.0`.
- **High-Availability Cloud Registry (PostgreSQL + S3-Compatible Object Store):**
  - Configure `LOOM_DATABASE_URL=postgres://...` and `LOOM_STORAGE_BUCKET=s3://...` so multiple stateless `loom-server` replicas share metadata, rate-limit counters, and immutable `.vylpkg` blobs.

### Authentication & OIDC Trusted Publishing
- Interactive / CI tokens use `LOOM_TOKEN` or `~/.loom/credentials.toml` (`0600` permissions).
- For keyless CI publishing, configure OIDC trust policies mapping repository/workflow claims to scoped publish tokens with short TTLs.

### Air-Gapped Mirroring & Vendoring
- Export an air-gapped registry bundle on a connected machine:
  ```sh
  loom vendor --out vendor/
  ```
- On offline build hosts, run:
  ```sh
  loom install --frozen --offline
  loom verify --strict
  ```

---

## 3. 18-Month LTS, Deprecation & Security Backport Policy

**Veyll Loom v1.0.0** is a Long-Term Support (LTS) release supported for **18 months** from GA release (`2026-12-26` through `2028-06-26`):

1. **Security & Soundness Backport SLA:**
   - **Critical CVEs / Supply-Chain Bypass / Archive Tampering:** Patch release within **48 hours** of confirmed disclosure, backported to the `1.0.x` LTS branch.
   - **High-Severity Lockfile / Resolver / Server Vulnerabilities:** Patch release within **7 days**, backported to `1.0.x`.
   - **Medium/Low Bugs:** Included in the next scheduled `1.0.x` maintenance release.
2. **Deprecation Policy:**
   - No stable CLI flag, `--json` field, `veyl.lock` v1 field, `.vylpkg` v1 rule, or Sparse Index v1 endpoint may be removed in `1.x`.
   - Any feature slated for future removal in `2.0` must emit a `▲` deprecation warning for at least **2 minor releases** (or 6 months) before removal.
3. **Key Rotation & Revocation:**
   - Maintainers may rotate or revoke compromised Ed25519 signing keys via the transparency log (`loom-tlog`) without invalidating historical `.vylpkg` archives signed prior to the revocation timestamp.
