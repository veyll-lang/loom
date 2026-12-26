#![forbid(unsafe_code)]

use crate::cache::LocalCache;
use crate::error::StorageError;
use loom_core::{sparse_index_prefix, Advisory, IndexEntry};
use loom_resolver::{PackageIndex, ResolveError};
use serde::{Deserialize, Serialize};
use std::io::Read;

/// Summary returned by `GET /api/v1/packages`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackageSummary {
    pub name: String,
    pub latest_version: String,
    pub description: String,
    pub exported_constraints: Vec<String>,
    pub yanked: bool,
    pub downloads: u64,
    pub checksum: String,
    #[serde(default)]
    pub proof_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchResponse {
    pub packages: Vec<PackageSummary>,
    pub total: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageDetailResponse {
    pub name: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    pub downloads: u64,
    pub versions: Vec<IndexEntry>,
}

/// HTTP + sparse index client for a Loom registry, backed by `LocalCache`.
#[derive(Debug, Clone)]
pub struct RegistryClient {
    registry_url: String,
    cache: LocalCache,
    offline: bool,
    token: Option<String>,
}

impl RegistryClient {
    pub fn new(
        registry_url: impl Into<String>,
        cache: LocalCache,
        offline: bool,
        token: Option<String>,
    ) -> Self {
        Self {
            registry_url: registry_url.into().trim_end_matches('/').to_string(),
            cache,
            offline,
            token,
        }
    }

    pub fn registry_url(&self) -> &str {
        &self.registry_url
    }

    pub fn cache(&self) -> &LocalCache {
        &self.cache
    }

    /// Fetch sparse index entries for `name`, using cache in offline mode.
    pub fn fetch_index(&self, name: &str) -> Result<Vec<IndexEntry>, StorageError> {
        if self.offline {
            return self
                .cache
                .get_index_entries(name)?
                .ok_or_else(|| StorageError::OfflineMiss(format!("index/{}", name)));
        }

        let prefix = sparse_index_prefix(name);
        let url = format!("{}/index/{}/{}", self.registry_url, prefix, name);
        let resp = ureq::get(&url).call();
        match resp {
            Ok(r) => {
                let text = r.into_string().map_err(|e| StorageError::Http {
                    url: url.clone(),
                    message: e.to_string(),
                })?;
                self.cache.put_index_ndjson(name, &text)?;
                let mut entries = Vec::new();
                for line in text.lines() {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        entries.push(serde_json::from_str::<IndexEntry>(trimmed)?);
                    }
                }
                Ok(entries)
            }
            Err(ureq::Error::Status(404, _)) => Ok(Vec::new()),
            Err(ureq::Error::Status(code, r)) => Err(StorageError::Registry {
                status: code,
                message: r.into_string().unwrap_or_default(),
            }),
            Err(e) => Err(StorageError::Http {
                url,
                message: e.to_string(),
            }),
        }
    }

    /// Download (or load from cache) a `.vylpkg` archive and verify its BLAKE3 checksum.
    pub fn download_archive(
        &self,
        name: &str,
        version: &str,
        expected_checksum: &str,
    ) -> Result<Vec<u8>, StorageError> {
        if let Some(cached) = self.cache.get_archive(expected_checksum)? {
            return Ok(cached);
        }
        if self.offline {
            return Err(StorageError::OfflineMiss(format!("{}@{}", name, version)));
        }

        let url = format!(
            "{}/api/v1/packages/{}/{}/download",
            self.registry_url, name, version
        );
        let resp = ureq::get(&url).call().map_err(|e| match e {
            ureq::Error::Status(code, r) => StorageError::Registry {
                status: code,
                message: r.into_string().unwrap_or_default(),
            },
            other => StorageError::Http {
                url: url.clone(),
                message: other.to_string(),
            },
        })?;

        let mut bytes = Vec::new();
        resp.into_reader().read_to_end(&mut bytes)?;
        self.cache.put_archive(&bytes, Some(expected_checksum))?;
        Ok(bytes)
    }

    pub fn publish_archive(
        &self,
        archive_bytes: &[u8],
        attestation_json: Option<&str>,
    ) -> Result<IndexEntry, StorageError> {
        let url = format!("{}/api/v1/packages/new", self.registry_url);
        let mut req = ureq::put(&url).set("Content-Type", "application/octet-stream");
        if let Some(tok) = &self.token {
            req = req.set("Authorization", &format!("Bearer {}", tok));
        }
        if let Some(att) = attestation_json {
            req = req.set("X-Loom-Attestation", att);
        }
        let resp = req.send_bytes(archive_bytes).map_err(|e| match e {
            ureq::Error::Status(409, r) => {
                let msg = r.into_string().unwrap_or_default();
                StorageError::Registry {
                    status: 409,
                    message: msg,
                }
            }
            ureq::Error::Status(401 | 403, r) => {
                StorageError::Unauthorized(r.into_string().unwrap_or_default())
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
        let text = resp.into_string().map_err(|e| StorageError::Http {
            url,
            message: e.to_string(),
        })?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn yank_version(
        &self,
        name: &str,
        version: &str,
        undo: bool,
        reason: Option<&str>,
    ) -> Result<IndexEntry, StorageError> {
        let url = format!(
            "{}/api/v1/packages/{}/{}/yank{}",
            self.registry_url,
            name,
            version,
            if undo { "?undo=true" } else { "" }
        );
        let mut req = ureq::delete(&url);
        if let Some(tok) = &self.token {
            req = req.set("Authorization", &format!("Bearer {}", tok));
        }
        let resp = if let Some(r) = reason {
            req.send_json(serde_json::json!({ "reason": r }))
        } else {
            req.call()
        }
        .map_err(|e| match e {
            ureq::Error::Status(401 | 403, r) => {
                StorageError::Unauthorized(r.into_string().unwrap_or_default())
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
        let text = resp.into_string().map_err(|e| StorageError::Http {
            url,
            message: e.to_string(),
        })?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn search(
        &self,
        query: &str,
        constraint: Option<&str>,
        limit: usize,
    ) -> Result<SearchResponse, StorageError> {
        let mut url = format!(
            "{}/api/v1/packages?q={}&limit={}",
            self.registry_url,
            url_encode(query),
            limit
        );
        if let Some(c) = constraint {
            url.push_str(&format!("&constraint={}", url_encode(c)));
        }
        let resp = ureq::get(&url).call().map_err(|e| match e {
            ureq::Error::Status(code, r) => StorageError::Registry {
                status: code,
                message: r.into_string().unwrap_or_default(),
            },
            other => StorageError::Http {
                url: url.clone(),
                message: other.to_string(),
            },
        })?;
        let text = resp.into_string().map_err(|e| StorageError::Http {
            url,
            message: e.to_string(),
        })?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn package_info(&self, name: &str) -> Result<PackageDetailResponse, StorageError> {
        let url = format!("{}/api/v1/packages/{}", self.registry_url, name);
        let resp = ureq::get(&url).call().map_err(|e| match e {
            ureq::Error::Status(404, _) => StorageError::NotFound(name.to_string()),
            ureq::Error::Status(code, r) => StorageError::Registry {
                status: code,
                message: r.into_string().unwrap_or_default(),
            },
            other => StorageError::Http {
                url: url.clone(),
                message: other.to_string(),
            },
        })?;
        let text = resp.into_string().map_err(|e| StorageError::Http {
            url,
            message: e.to_string(),
        })?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn fetch_advisories(&self) -> Result<Vec<Advisory>, StorageError> {
        let url = format!("{}/api/v1/advisories", self.registry_url);
        let resp = ureq::get(&url).call().map_err(|e| match e {
            ureq::Error::Status(code, r) => StorageError::Registry {
                status: code,
                message: r.into_string().unwrap_or_default(),
            },
            other => StorageError::Http {
                url: url.clone(),
                message: other.to_string(),
            },
        })?;
        let text = resp.into_string().map_err(|e| StorageError::Http {
            url,
            message: e.to_string(),
        })?;
        Ok(serde_json::from_str(&text)?)
    }
}

impl PackageIndex for RegistryClient {
    fn get_versions(&self, name: &str) -> Result<Vec<IndexEntry>, ResolveError> {
        self.fetch_index(name)
            .map_err(|e| ResolveError::IndexError {
                package: name.to_string(),
                message: e.to_string(),
            })
    }

    fn source_url(&self) -> &str {
        &self.registry_url
    }
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}
