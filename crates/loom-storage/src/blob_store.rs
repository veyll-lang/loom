#![forbid(unsafe_code)]

use crate::error::StorageError;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Pluggable archive blob backend for `loom-server`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum BlobStoreConfig {
    Filesystem {
        root: PathBuf,
    },
    S3 {
        endpoint: String,
        bucket: String,
        prefix: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bearer_token: Option<String>,
    },
}

/// Content-addressed `.vylpkg` archive store (local filesystem or S3/GCS HTTP object storage).
#[derive(Debug, Clone)]
pub enum BlobStore {
    Filesystem {
        root: PathBuf,
    },
    S3 {
        endpoint: String,
        bucket: String,
        prefix: String,
        bearer_token: Option<String>,
    },
}

impl BlobStore {
    pub fn from_config(config: BlobStoreConfig) -> Result<Self, StorageError> {
        match config {
            BlobStoreConfig::Filesystem { root } => {
                std::fs::create_dir_all(&root)?;
                Ok(Self::Filesystem { root })
            }
            BlobStoreConfig::S3 {
                endpoint,
                bucket,
                prefix,
                bearer_token,
            } => Ok(Self::S3 {
                endpoint: endpoint.trim_end_matches('/').to_string(),
                bucket: bucket.trim_matches('/').to_string(),
                prefix: prefix.trim_matches('/').to_string(),
                bearer_token,
            }),
        }
    }

    fn key_for(&self, checksum: &str) -> String {
        let hex_part = checksum.strip_prefix("blake3:").unwrap_or(checksum);
        format!("{}.vylpkg", hex_part)
    }

    fn fs_path(root: &Path, key: &str) -> PathBuf {
        root.join(key)
    }

    fn s3_url(endpoint: &str, bucket: &str, prefix: &str, key: &str) -> String {
        if prefix.is_empty() {
            format!("{}/{}/{}", endpoint, bucket, key)
        } else {
            format!("{}/{}/{}/{}", endpoint, bucket, prefix, key)
        }
    }

    pub fn put(&self, checksum: &str, bytes: &[u8]) -> Result<(), StorageError> {
        let key = self.key_for(checksum);
        match self {
            Self::Filesystem { root } => {
                let path = Self::fs_path(root, &key);
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let tmp = path.with_extension("tmp");
                std::fs::write(&tmp, bytes)?;
                if path.exists() {
                    let _ = std::fs::remove_file(&path);
                }
                std::fs::rename(&tmp, &path)?;
                Ok(())
            }
            Self::S3 {
                endpoint,
                bucket,
                prefix,
                bearer_token,
            } => {
                let url = Self::s3_url(endpoint, bucket, prefix, &key);
                let mut req = ureq::put(&url).set("Content-Type", "application/octet-stream");
                if let Some(tok) = bearer_token {
                    req = req.set("Authorization", &format!("Bearer {}", tok));
                }
                req.send_bytes(bytes).map_err(|e| match e {
                    ureq::Error::Status(code, r) => StorageError::Registry {
                        status: code,
                        message: r.into_string().unwrap_or_default(),
                    },
                    other => StorageError::Http {
                        url,
                        message: other.to_string(),
                    },
                })?;
                Ok(())
            }
        }
    }

    pub fn get(&self, checksum: &str) -> Result<Vec<u8>, StorageError> {
        let key = self.key_for(checksum);
        match self {
            Self::Filesystem { root } => {
                let path = Self::fs_path(root, &key);
                if !path.exists() {
                    return Err(StorageError::NotFound(format!("blob {}", checksum)));
                }
                Ok(std::fs::read(path)?)
            }
            Self::S3 {
                endpoint,
                bucket,
                prefix,
                bearer_token,
            } => {
                let url = Self::s3_url(endpoint, bucket, prefix, &key);
                let mut req = ureq::get(&url);
                if let Some(tok) = bearer_token {
                    req = req.set("Authorization", &format!("Bearer {}", tok));
                }
                let resp = req.call().map_err(|e| match e {
                    ureq::Error::Status(404, _) => {
                        StorageError::NotFound(format!("blob {}", checksum))
                    }
                    ureq::Error::Status(code, r) => StorageError::Registry {
                        status: code,
                        message: r.into_string().unwrap_or_default(),
                    },
                    other => StorageError::Http {
                        url: url.clone(),
                        message: other.to_string(),
                    },
                })?;
                let mut out = Vec::new();
                std::io::Read::read_to_end(&mut resp.into_reader(), &mut out)?;
                Ok(out)
            }
        }
    }

    pub fn exists(&self, checksum: &str) -> bool {
        let key = self.key_for(checksum);
        match self {
            Self::Filesystem { root } => Self::fs_path(root, &key).is_file(),
            Self::S3 {
                endpoint,
                bucket,
                prefix,
                bearer_token,
            } => {
                let url = Self::s3_url(endpoint, bucket, prefix, &key);
                let mut req = ureq::head(&url);
                if let Some(tok) = bearer_token {
                    req = req.set("Authorization", &format!("Bearer {}", tok));
                }
                req.call().is_ok_and(|r| r.status() < 400)
            }
        }
    }
}
