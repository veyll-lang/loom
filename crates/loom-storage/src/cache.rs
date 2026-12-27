#![forbid(unsafe_code)]

use crate::error::StorageError;
use crate::home::LoomHome;
use crate::lock::CacheFileLock;
use loom_core::{
    sparse_index_rel_path, unpack_package_streaming, verify_archive_checksum, Advisory, IndexEntry,
    LoomError, ProofBundle, MAX_UNPACKED_ARCHIVE_BYTES,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Summary statistics for `~/.loom/cache`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CacheStats {
    pub root: String,
    pub blob_count: usize,
    pub blob_bytes: u64,
    pub unpacked_count: usize,
    pub index_entries: usize,
    pub proof_count: usize,
}

/// Verification report for all blobs in `~/.loom/cache/blobs`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CacheVerifyReport {
    pub verified: usize,
    pub corrupted: Vec<String>,
}

/// Content-addressed local package cache.
#[derive(Debug, Clone)]
pub struct LocalCache {
    home: LoomHome,
}

impl LocalCache {
    pub fn new(home: LoomHome) -> Self {
        Self { home }
    }

    pub fn home(&self) -> &LoomHome {
        &self.home
    }

    fn blob_path(&self, checksum: &str) -> PathBuf {
        let hex_part = checksum.strip_prefix("blake3:").unwrap_or(checksum);
        self.home.blobs_dir().join(format!("{}.vylpkg", hex_part))
    }

    /// Store a `.vylpkg` archive in the content-addressed cache after verifying its BLAKE3 digest.
    pub fn put_archive(
        &self,
        bytes: &[u8],
        expected_checksum: Option<&str>,
    ) -> Result<String, StorageError> {
        self.home.ensure_dirs()?;
        let actual = if let Some(exp) = expected_checksum {
            verify_archive_checksum(bytes, exp)?
        } else {
            format!("blake3:{}", hex::encode(blake3::hash(bytes).as_bytes()))
        };
        let path = self.blob_path(&actual);
        if !path.exists() {
            atomic_write_file(&path, bytes)?;
        }
        Ok(actual)
    }

    /// Read a `.vylpkg` archive from cache, verifying its BLAKE3 checksum on every read.
    pub fn get_archive(&self, expected_checksum: &str) -> Result<Option<Vec<u8>>, StorageError> {
        let path = self.blob_path(expected_checksum);
        if !path.exists() {
            return Ok(None);
        }
        let bytes = std::fs::read(&path)?;
        verify_archive_checksum(&bytes, expected_checksum)?;
        Ok(Some(bytes))
    }

    pub fn has_archive(&self, expected_checksum: &str) -> bool {
        self.blob_path(expected_checksum).exists()
    }

    /// Unpack a cached `.vylpkg` into `dest_dir` using advisory file locking,
    /// streaming extraction, and CoW/hardlink materialization (falling back to copy).
    pub fn materialize_to(
        &self,
        expected_checksum: &str,
        dest_dir: &Path,
    ) -> Result<(), StorageError> {
        let hex_part = expected_checksum
            .strip_prefix("blake3:")
            .unwrap_or(expected_checksum);
        let unpacked_dir = self.home.cache_dir().join("unpacked");
        let unpacked_root = unpacked_dir.join(hex_part);
        let lock_path = unpacked_dir.join(format!("{}.lock", hex_part));

        if !unpacked_root.is_dir() {
            let _guard = CacheFileLock::acquire(&lock_path, std::time::Duration::from_secs(30))?;
            if !unpacked_root.is_dir() {
                let bytes = self
                    .get_archive(expected_checksum)?
                    .ok_or_else(|| StorageError::NotFound(expected_checksum.to_string()))?;
                let tmp_unpack =
                    unpacked_dir.join(format!("{}.tmp-{}", hex_part, std::process::id()));
                if tmp_unpack.exists() {
                    let _ = std::fs::remove_dir_all(&tmp_unpack);
                }
                unpack_package_streaming(
                    &bytes,
                    &tmp_unpack,
                    Some(expected_checksum),
                    MAX_UNPACKED_ARCHIVE_BYTES,
                )?;
                if !unpacked_root.exists() {
                    std::fs::rename(&tmp_unpack, &unpacked_root)?;
                } else {
                    let _ = std::fs::remove_dir_all(&tmp_unpack);
                }
            }
        }

        if dest_dir.exists() {
            std::fs::remove_dir_all(dest_dir)?;
        }
        hardlink_or_copy_dir(&unpacked_root, dest_dir)?;
        Ok(())
    }

    /// Cache sparse index NDJSON for a package.
    pub fn put_index_ndjson(&self, name: &str, ndjson: &str) -> Result<(), StorageError> {
        self.home.ensure_dirs()?;
        let path = self.home.index_dir().join(sparse_index_rel_path(name));
        atomic_write_file(&path, ndjson.as_bytes())?;
        Ok(())
    }

    /// Cache the HTTP `ETag` associated with a sparse index entry.
    pub fn put_index_etag(&self, name: &str, etag: &str) -> Result<(), StorageError> {
        self.home.ensure_dirs()?;
        let mut path = self.home.index_dir().join(sparse_index_rel_path(name));
        let fname = format!(
            "{}.etag",
            path.file_name().and_then(|s| s.to_str()).unwrap_or("pkg")
        );
        path.set_file_name(fname);
        atomic_write_file(&path, etag.as_bytes())
    }

    /// Read the cached `ETag` for a sparse index entry, if present.
    pub fn get_index_etag(&self, name: &str) -> Option<String> {
        let mut path = self.home.index_dir().join(sparse_index_rel_path(name));
        let fname = format!(
            "{}.etag",
            path.file_name().and_then(|s| s.to_str()).unwrap_or("pkg")
        );
        path.set_file_name(fname);
        std::fs::read_to_string(path)
            .ok()
            .map(|s| s.trim().to_string())
    }

    /// Read cached sparse index entries for a package.
    pub fn get_index_entries(&self, name: &str) -> Result<Option<Vec<IndexEntry>>, StorageError> {
        let path = self.home.index_dir().join(sparse_index_rel_path(name));
        if !path.exists() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(&path)?;
        let mut out = Vec::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                out.push(serde_json::from_str::<IndexEntry>(trimmed)?);
            }
        }
        Ok(Some(out))
    }

    /// Cache a verified `ProofBundle` keyed by its `contract_bundle_hash`.
    pub fn put_proof_bundle(&self, bundle: &ProofBundle) -> Result<(), StorageError> {
        bundle.verify_integrity()?;
        self.home.ensure_dirs()?;
        let hex_part = bundle
            .contract_bundle_hash
            .strip_prefix("blake3:")
            .unwrap_or(&bundle.contract_bundle_hash);
        let path = self.home.proofs_dir().join(format!("{}.json", hex_part));
        let json = serde_json::to_string_pretty(bundle)?;
        atomic_write_file(&path, json.as_bytes())
    }

    /// Load a cached `ProofBundle` by `contract_bundle_hash`, verifying its receipt integrity.
    pub fn get_proof_bundle(
        &self,
        contract_bundle_hash: &str,
    ) -> Result<Option<ProofBundle>, StorageError> {
        let hex_part = contract_bundle_hash
            .strip_prefix("blake3:")
            .unwrap_or(contract_bundle_hash);
        let path = self.home.proofs_dir().join(format!("{}.json", hex_part));
        if !path.exists() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(&path)?;
        let bundle: ProofBundle = serde_json::from_str(&raw)?;
        bundle.verify_integrity()?;
        Ok(Some(bundle))
    }

    pub fn stats(&self) -> Result<CacheStats, StorageError> {
        let mut blob_count = 0usize;
        let mut blob_bytes = 0u64;
        if self.home.blobs_dir().exists() {
            for entry in std::fs::read_dir(self.home.blobs_dir())? {
                let entry = entry?;
                let meta = entry.metadata()?;
                if meta.is_file() {
                    blob_count += 1;
                    blob_bytes += meta.len();
                }
            }
        }
        let mut unpacked_count = 0usize;
        if self.home.src_dir().exists() {
            for entry in std::fs::read_dir(self.home.src_dir())? {
                if entry?.metadata()?.is_dir() {
                    unpacked_count += 1;
                }
            }
        }
        let mut index_entries = 0usize;
        if self.home.index_dir().exists() {
            for entry in walkdir::WalkDir::new(self.home.index_dir())
                .into_iter()
                .filter_map(|e| e.ok())
            {
                if entry.file_type().is_file() {
                    index_entries += 1;
                }
            }
        }
        let mut proof_count = 0usize;
        if self.home.proofs_dir().exists() {
            for entry in std::fs::read_dir(self.home.proofs_dir())? {
                let entry = entry?;
                if entry.metadata()?.is_file()
                    && entry.path().extension().and_then(|e| e.to_str()) == Some("json")
                {
                    proof_count += 1;
                }
            }
        }
        Ok(CacheStats {
            root: self.home.cache_dir().display().to_string(),
            blob_count,
            blob_bytes,
            unpacked_count,
            index_entries,
            proof_count,
        })
    }

    pub fn clean(&self) -> Result<(), StorageError> {
        if self.home.cache_dir().exists() {
            std::fs::remove_dir_all(self.home.cache_dir())?;
        }
        self.home.ensure_dirs()?;
        Ok(())
    }

    /// Re-verify every `.vylpkg` blob in `cache/blobs` against its filename digest.
    pub fn verify_all(&self) -> Result<CacheVerifyReport, StorageError> {
        let mut verified = 0usize;
        let mut corrupted = Vec::new();
        if self.home.blobs_dir().exists() {
            for entry in std::fs::read_dir(self.home.blobs_dir())? {
                let entry = entry?;
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                let bytes = std::fs::read(&path)?;
                match verify_archive_checksum(&bytes, stem) {
                    Ok(_) => verified += 1,
                    Err(LoomError::ChecksumMismatch { .. }) => {
                        corrupted.push(path.display().to_string());
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ok(CacheVerifyReport {
            verified,
            corrupted,
        })
    }

    /// Cache the registry advisory database for offline `loom audit` execution.
    pub fn put_advisories(&self, advisories: &[Advisory]) -> Result<(), StorageError> {
        self.home.ensure_dirs()?;
        let path = self.home.cache_dir().join("advisories.json");
        let bytes = serde_json::to_vec_pretty(advisories)?;
        atomic_write_file(&path, &bytes)
    }

    /// Read cached advisories when operating offline.
    pub fn get_advisories(&self) -> Result<Option<Vec<Advisory>>, StorageError> {
        let path = self.home.cache_dir().join("advisories.json");
        if !path.is_file() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(&path)?;
        Ok(Some(serde_json::from_str(&raw)?))
    }
}

fn hardlink_or_copy_dir(src: &Path, dst: &Path) -> Result<(), StorageError> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if ty.is_dir() {
            hardlink_or_copy_dir(&src_path, &dst_path)?;
        } else if ty.is_file() && std::fs::hard_link(&src_path, &dst_path).is_err() {
            std::fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

fn atomic_write_file(path: &Path, bytes: &[u8]) -> Result<(), StorageError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}
