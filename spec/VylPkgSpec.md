# `.vylpkg` Archive Format Specification (v1.0.0)

Status: **Frozen (v1)**

## 1. Overview

A `.vylpkg` file is a **canonical, content-addressed, zstd-compressed POSIX `tar` archive** designed for bit-for-bit reproducibility across operating systems and filesystems.

## 2. Canonical Tar Layout

1. **Path Normalization:**
   - All archive member paths MUST be relative UTF-8 paths using forward slashes (`/`), with no leading `./` or `/`.
   - Directory traversal segments (`..`) and symlinks escaping the package root are **forbidden**.
2. **Lexicographical Ordering:**
   - Entries MUST be sorted in strict byte-wise UTF-8 lexicographical order of their normalized relative path.
3. **Excluded Paths:**
   - `.git/`
   - `target/`
   - `.veyll-cache/`
   - `*.vylpkg`
4. **Deterministic Header Metadata:**
   - `mtime`: `0` (1970-01-01T00:00:00Z)
   - `uid`: `0`, `gid`: `0`
   - `uname`: `""`, `gname`: `""`
   - `mode`: `0o644` for regular files, `0o755` for executable scripts/binaries.
5. **Line Endings:**
   - Text/source files (`*.vyl`, `*.vylspec`, `*.vyltest`, `veyl.toml`, `veyl.lock`, `*.json`, `*.md`, `*.txt`) are normalized to LF (`\n`) during canonicalization.

## 3. Compression & Addressing

- The canonical `tar` byte stream is compressed with **Zstandard (`zstd`)** using deterministic single-frame compression parameters.
- The canonical package checksum is computed over the exact `.vylpkg` bytes using **BLAKE3**:
  ```text
  checksum = "blake3:<64-lowercase-hex-chars>"
  ```
- Any single-bit modification to file contents, paths, or permissions MUST alter the BLAKE3 digest and fail `loom verify --strict`.

## 4. Required & Optional Archive Members

- **Required:** `veyl.toml` at the archive root.
- **Optional Proof-Carrying Bundle Metadata:** `META/proofs.json` containing contract hashes, `veyl check --timeline=all` verification receipts, and Ed25519 / Sigstore-compatible provenance attestations.
