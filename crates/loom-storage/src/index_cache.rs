#![forbid(unsafe_code)]

use crate::error::StorageError;
use loom_core::IndexEntry;
use std::collections::BTreeMap;
use std::io::Cursor;
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"LOOMIDX1";

/// Binary local index cache (`.loom-idx`) storing zstd-compressed `BTreeMap<String, Vec<IndexEntry>>`
/// with a 32-byte BLAKE3 integrity trailer.
#[derive(Debug, Clone)]
pub struct BinaryIndexCache {
    path: PathBuf,
}

impl BinaryIndexCache {
    pub fn at_dir(dir: &Path) -> Self {
        Self {
            path: dir.join(".loom-idx"),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn save(&self, map: &BTreeMap<String, Vec<IndexEntry>>) -> Result<(), StorageError> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_vec(map)?;
        let compressed = zstd::stream::encode_all(Cursor::new(&json), 3)?;
        let mut payload = Vec::with_capacity(MAGIC.len() + compressed.len() + 32);
        payload.extend_from_slice(MAGIC);
        payload.extend_from_slice(&compressed);
        let hash = blake3::hash(&payload);
        payload.extend_from_slice(hash.as_bytes());

        let tmp = self.path.with_extension("loom-idx.tmp");
        std::fs::write(&tmp, &payload)?;
        if self.path.exists() {
            let _ = std::fs::remove_file(&self.path);
        }
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    pub fn load(&self) -> Result<Option<BTreeMap<String, Vec<IndexEntry>>>, StorageError> {
        if !self.path.is_file() {
            return Ok(None);
        }
        let bytes = std::fs::read(&self.path)?;
        if bytes.len() < MAGIC.len() + 32 || &bytes[..MAGIC.len()] != MAGIC {
            return Err(StorageError::InvalidInput(
                "invalid .loom-idx magic header".to_string(),
            ));
        }
        let body_end = bytes.len() - 32;
        let expected_hash = blake3::hash(&bytes[..body_end]);
        if expected_hash.as_bytes() != &bytes[body_end..] {
            return Err(StorageError::InvalidInput(
                ".loom-idx BLAKE3 integrity trailer mismatch".to_string(),
            ));
        }
        let decompressed = zstd::stream::decode_all(Cursor::new(&bytes[MAGIC.len()..body_end]))?;
        let map: BTreeMap<String, Vec<IndexEntry>> = serde_json::from_slice(&decompressed)?;
        Ok(Some(map))
    }
}
