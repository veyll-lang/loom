#![forbid(unsafe_code)]

use crate::error::StorageError;
use std::path::{Path, PathBuf};

/// Resolves Loom's local home directory (`LOOM_HOME` env var or `~/.loom`).
#[derive(Debug, Clone)]
pub struct LoomHome {
    root: PathBuf,
}

impl LoomHome {
    pub fn resolve() -> Result<Self, StorageError> {
        if let Ok(val) = std::env::var("LOOM_HOME") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Ok(Self {
                    root: PathBuf::from(trimmed),
                });
            }
        }
        let home = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        Ok(Self {
            root: home.join(".loom"),
        })
    }

    pub fn from_path(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn cache_dir(&self) -> PathBuf {
        self.root.join("cache")
    }

    pub fn blobs_dir(&self) -> PathBuf {
        self.cache_dir().join("blobs")
    }

    pub fn src_dir(&self) -> PathBuf {
        self.cache_dir().join("src")
    }

    pub fn index_dir(&self) -> PathBuf {
        self.cache_dir().join("index")
    }

    pub fn proofs_dir(&self) -> PathBuf {
        self.cache_dir().join("proofs")
    }

    pub fn credentials_path(&self) -> PathBuf {
        self.root.join("credentials.toml")
    }

    pub fn ensure_dirs(&self) -> Result<(), StorageError> {
        std::fs::create_dir_all(self.blobs_dir())?;
        std::fs::create_dir_all(self.src_dir())?;
        std::fs::create_dir_all(self.index_dir())?;
        std::fs::create_dir_all(self.proofs_dir())?;
        Ok(())
    }
}
