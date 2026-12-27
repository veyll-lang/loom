#![forbid(unsafe_code)]

use crate::cache::LocalCache;
use crate::config::LoomConfig;
use crate::error::StorageError;
use loom_core::{sparse_index_rel_path, Advisory, IndexEntry, PackageClass};
use loom_resolver::{PackageIndex, ResolveError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read;

/// Summary returned by `GET /api/v1/packages`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackageSummary {
    pub name: String,
    pub latest_version: String,
    #[serde(default)]
    pub class: PackageClass,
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
    #[serde(default)]
    pub class: PackageClass,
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
    vendor_dir: Option<std::path::PathBuf>,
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
            vendor_dir: None,
        }
    }

    pub fn with_vendor_dir(mut self, vendor_dir: impl Into<std::path::PathBuf>) -> Self {
        self.vendor_dir = Some(vendor_dir.into());
        self
    }

    pub fn registry_url(&self) -> &str {
        &self.registry_url
    }

    pub fn cache(&self) -> &LocalCache {
        &self.cache
    }

    /// Fetch sparse index entries for `name`, using cache in offline mode.
    pub fn fetch_index(&self, name: &str) -> Result<Vec<IndexEntry>, StorageError> {
        self.fetch_index_delta(name).map(|(entries, _)| entries)
    }

    /// Fetch sparse index entries with `If-None-Match` `ETag` delta support.
    /// Returns `(entries, not_modified_304)`.
    pub fn fetch_index_delta(&self, name: &str) -> Result<(Vec<IndexEntry>, bool), StorageError> {
        if self.offline {
            let entries = self
                .cache
                .get_index_entries(name)?
                .ok_or_else(|| StorageError::OfflineMiss(format!("index/{}", name)))?;
            return Ok((entries, true));
        }

        let rel = sparse_index_rel_path(name);
        let url = format!("{}/index/{}", self.registry_url, rel);
        let mut req = ureq::get(&url);
        if let Some(etag) = self.cache.get_index_etag(name) {
            req = req.set("If-None-Match", &etag);
        }
        let resp = req.call();
        match resp {
            Ok(r) if r.status() == 304 => {
                if let Some(cached) = self.cache.get_index_entries(name)? {
                    return Ok((cached, true));
                }
                Ok((Vec::new(), true))
            }
            Ok(r) => {
                let etag_opt = r.header("ETag").map(str::to_string);
                let text = r.into_string().map_err(|e| StorageError::Http {
                    url: url.clone(),
                    message: e.to_string(),
                })?;
                self.cache.put_index_ndjson(name, &text)?;
                if let Some(et) = etag_opt {
                    let _ = self.cache.put_index_etag(name, &et);
                }
                let mut entries = Vec::new();
                for line in text.lines() {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        entries.push(serde_json::from_str::<IndexEntry>(trimmed)?);
                    }
                }
                Ok((entries, false))
            }
            Err(ureq::Error::Status(404, _)) => Ok((Vec::new(), false)),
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
        if let Some(vdir) = &self.vendor_dir {
            let candidate = vdir.join(format!("{}-{}.vylpkg", name, version));
            if candidate.is_file() {
                let bytes = std::fs::read(&candidate)?;
                self.cache.put_archive(&bytes, Some(expected_checksum))?;
                return Ok(bytes);
            }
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
        std::io::Read::take(
            resp.into_reader(),
            loom_core::MAX_UNPACKED_ARCHIVE_BYTES.saturating_add(1),
        )
        .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > loom_core::MAX_UNPACKED_ARCHIVE_BYTES {
            return Err(StorageError::PayloadTooLarge(format!(
                "downloaded archive '{}@{}' exceeds maximum size budget ({} bytes)",
                name,
                version,
                loom_core::MAX_UNPACKED_ARCHIVE_BYTES
            )));
        }
        self.cache.put_archive(&bytes, Some(expected_checksum))?;
        Ok(bytes)
    }

    pub fn publish_archive(
        &self,
        archive_bytes: &[u8],
        attestation_json: Option<&str>,
    ) -> Result<IndexEntry, StorageError> {
        self.publish_archive_with_multisig(archive_bytes, attestation_json, None)
    }

    pub fn publish_archive_with_multisig(
        &self,
        archive_bytes: &[u8],
        attestation_json: Option<&str>,
        multisig_json: Option<&str>,
    ) -> Result<IndexEntry, StorageError> {
        let checksum = format!(
            "blake3:{}",
            hex::encode(blake3::hash(archive_bytes).as_bytes())
        );
        let url = format!("{}/api/v1/packages/publish", self.registry_url);
        let mut req = ureq::put(&url)
            .set("Content-Type", "application/octet-stream")
            .set("X-Loom-Checksum", &checksum);
        if let Some(tok) = &self.token {
            req = req.set("Authorization", &format!("Bearer {}", tok));
        }
        if let Some(att) = attestation_json {
            req = req.set("X-Loom-Attestation", att);
        }
        if let Some(ms) = multisig_json {
            req = req.set("X-Loom-MultiSig", ms);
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

    pub fn preflight(
        &self,
        archive_bytes: &[u8],
        checksum: &str,
        class: PackageClass,
    ) -> Result<serde_json::Value, StorageError> {
        let url = format!("{}/api/v1/packages/preflight", self.registry_url);
        let mut req = ureq::post(&url)
            .set("Content-Type", "application/octet-stream")
            .set("X-Loom-Checksum", checksum)
            .set("X-Loom-Class", &class.to_string());
        if let Some(tok) = &self.token {
            req = req.set("Authorization", &format!("Bearer {}", tok));
        }
        let resp = req.send_bytes(archive_bytes).map_err(|e| match e {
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

    pub fn fetch_github_oidc_jwt(
        req_url: &str,
        req_tok: &str,
        audience: &str,
    ) -> Result<String, StorageError> {
        let aud_url = format!("{}&audience={}", req_url, url_encode(audience));
        let resp = ureq::get(&aud_url)
            .set("Authorization", &format!("Bearer {}", req_tok))
            .call()
            .map_err(|e| StorageError::Http {
                url: aud_url.clone(),
                message: e.to_string(),
            })?;
        let text = resp.into_string().map_err(|e| StorageError::Http {
            url: aud_url,
            message: e.to_string(),
        })?;
        let val: serde_json::Value = serde_json::from_str(&text)?;
        val["value"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| StorageError::InvalidInput("OIDC response missing 'value'".to_string()))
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
        class_filter: Option<PackageClass>,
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
        if let Some(cls) = class_filter {
            url.push_str(&format!("&class={}", cls));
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
        if self.offline {
            return Ok(self.cache.get_advisories()?.unwrap_or_default());
        }
        let url = format!("{}/api/v1/advisories", self.registry_url);
        let resp = ureq::get(&url).call().map_err(|e| map_ureq_err(&url, e))?;
        let text = resp.into_string().map_err(|e| StorageError::Http {
            url,
            message: e.to_string(),
        })?;
        let advs: Vec<Advisory> = serde_json::from_str(&text)?;
        let _ = self.cache.put_advisories(&advs);
        Ok(advs)
    }

    pub fn owner_list(&self, target: &str) -> Result<Vec<String>, StorageError> {
        let url = format!("{}/api/v1/owners/{}", self.registry_url, target);
        let resp = ureq::get(&url).call().map_err(|e| StorageError::Http {
            url: url.clone(),
            message: e.to_string(),
        })?;
        let text = resp.into_string().map_err(|e| StorageError::Http {
            url,
            message: e.to_string(),
        })?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn owner_add(&self, target: &str, owner: &str) -> Result<Vec<String>, StorageError> {
        let url = format!("{}/api/v1/owners/{}", self.registry_url, target);
        let mut req = ureq::put(&url);
        if let Some(tok) = &self.token {
            req = req.set("Authorization", &format!("Bearer {}", tok));
        }
        let resp = req
            .send_json(serde_json::json!({ "owner": owner }))
            .map_err(|e| StorageError::Http {
                url: url.clone(),
                message: e.to_string(),
            })?;
        let text = resp.into_string().map_err(|e| StorageError::Http {
            url,
            message: e.to_string(),
        })?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn owner_remove(&self, target: &str, owner: &str) -> Result<Vec<String>, StorageError> {
        let url = format!("{}/api/v1/owners/{}", self.registry_url, target);
        let mut req = ureq::delete(&url);
        if let Some(tok) = &self.token {
            req = req.set("Authorization", &format!("Bearer {}", tok));
        }
        let resp = req
            .send_json(serde_json::json!({ "owner": owner }))
            .map_err(|e| StorageError::Http {
                url: url.clone(),
                message: e.to_string(),
            })?;
        let text = resp.into_string().map_err(|e| StorageError::Http {
            url,
            message: e.to_string(),
        })?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn owner_transfer(
        &self,
        target: &str,
        from: &str,
        to: &str,
    ) -> Result<Vec<String>, StorageError> {
        let url = format!("{}/api/v1/owners/{}/transfer", self.registry_url, target);
        let mut req = ureq::post(&url);
        if let Some(tok) = &self.token {
            req = req.set("Authorization", &format!("Bearer {}", tok));
        }
        let resp = req
            .send_json(serde_json::json!({ "from": from, "to": to }))
            .map_err(|e| StorageError::Http {
                url: url.clone(),
                message: e.to_string(),
            })?;
        let text = resp.into_string().map_err(|e| StorageError::Http {
            url,
            message: e.to_string(),
        })?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn create_token(
        &self,
        name: &str,
        scopes: &[String],
        subject: Option<&str>,
        ttl_secs: Option<u64>,
    ) -> Result<crate::auth::CreatedToken, StorageError> {
        let url = format!("{}/api/v1/tokens", self.registry_url);
        let mut req = ureq::post(&url);
        if let Some(tok) = &self.token {
            req = req.set("Authorization", &format!("Bearer {}", tok));
        }
        let resp = req
            .send_json(serde_json::json!({
                "name": name,
                "scopes": scopes,
                "subject": subject,
                "ttl_secs": ttl_secs,
            }))
            .map_err(|e| map_ureq_err(&url, e))?;
        let text = resp.into_string().map_err(|e| StorageError::Http {
            url,
            message: e.to_string(),
        })?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn list_tokens(&self) -> Result<Vec<crate::auth::TokenInfo>, StorageError> {
        let url = format!("{}/api/v1/tokens", self.registry_url);
        let mut req = ureq::get(&url);
        if let Some(tok) = &self.token {
            req = req.set("Authorization", &format!("Bearer {}", tok));
        }
        let resp = req.call().map_err(|e| map_ureq_err(&url, e))?;
        let text = resp.into_string().map_err(|e| StorageError::Http {
            url,
            message: e.to_string(),
        })?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn revoke_token(&self, id: &str) -> Result<crate::auth::TokenInfo, StorageError> {
        let url = format!("{}/api/v1/tokens/{}", self.registry_url, id);
        let mut req = ureq::delete(&url);
        if let Some(tok) = &self.token {
            req = req.set("Authorization", &format!("Bearer {}", tok));
        }
        let resp = req.call().map_err(|e| map_ureq_err(&url, e))?;
        let text = resp.into_string().map_err(|e| StorageError::Http {
            url,
            message: e.to_string(),
        })?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn add_oidc_policy(
        &self,
        issuer: &str,
        subject_pattern: &str,
        audience: &str,
        scopes: &[String],
    ) -> Result<crate::auth::OidcTrustPolicy, StorageError> {
        let url = format!("{}/api/v1/oidc/policies", self.registry_url);
        let mut req = ureq::post(&url);
        if let Some(tok) = &self.token {
            req = req.set("Authorization", &format!("Bearer {}", tok));
        }
        let resp = req
            .send_json(serde_json::json!({
                "issuer": issuer,
                "subject_pattern": subject_pattern,
                "audience": audience,
                "scopes": scopes,
            }))
            .map_err(|e| map_ureq_err(&url, e))?;
        let text = resp.into_string().map_err(|e| StorageError::Http {
            url,
            message: e.to_string(),
        })?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn list_oidc_policies(&self) -> Result<Vec<crate::auth::OidcTrustPolicy>, StorageError> {
        let url = format!("{}/api/v1/oidc/policies", self.registry_url);
        let mut req = ureq::get(&url);
        if let Some(tok) = &self.token {
            req = req.set("Authorization", &format!("Bearer {}", tok));
        }
        let resp = req.call().map_err(|e| map_ureq_err(&url, e))?;
        let text = resp.into_string().map_err(|e| StorageError::Http {
            url,
            message: e.to_string(),
        })?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn remove_oidc_policy(&self, id: &str) -> Result<(), StorageError> {
        let url = format!("{}/api/v1/oidc/policies/{}", self.registry_url, id);
        let mut req = ureq::delete(&url);
        if let Some(tok) = &self.token {
            req = req.set("Authorization", &format!("Bearer {}", tok));
        }
        req.call().map_err(|e| map_ureq_err(&url, e))?;
        Ok(())
    }

    pub fn register_oidc_jwk(
        &self,
        kid: &str,
        alg: &str,
        public_key_b64: &str,
    ) -> Result<crate::auth::OidcJwk, StorageError> {
        let url = format!("{}/api/v1/oidc/jwks", self.registry_url);
        let mut req = ureq::post(&url);
        if let Some(tok) = &self.token {
            req = req.set("Authorization", &format!("Bearer {}", tok));
        }
        let resp = req
            .send_json(serde_json::json!({
                "kid": kid,
                "alg": alg,
                "public_key_b64": public_key_b64,
            }))
            .map_err(|e| map_ureq_err(&url, e))?;
        let text = resp.into_string().map_err(|e| StorageError::Http {
            url,
            message: e.to_string(),
        })?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn exchange_oidc_jwt(
        &self,
        jwt: &str,
        audience: Option<&str>,
        ttl_secs: Option<u64>,
    ) -> Result<crate::auth::OidcExchangeResponse, StorageError> {
        let url = format!("{}/api/v1/oidc/exchange", self.registry_url);
        let resp = ureq::post(&url)
            .send_json(serde_json::json!({
                "jwt": jwt,
                "audience": audience,
                "ttl_secs": ttl_secs,
            }))
            .map_err(|e| map_ureq_err(&url, e))?;
        let text = resp.into_string().map_err(|e| StorageError::Http {
            url,
            message: e.to_string(),
        })?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn list_audit_logs(
        &self,
        limit: usize,
    ) -> Result<Vec<crate::auth::AuditLogEntry>, StorageError> {
        let url = format!("{}/api/v1/audit-logs?limit={}", self.registry_url, limit);
        let mut req = ureq::get(&url);
        if let Some(tok) = &self.token {
            req = req.set("Authorization", &format!("Bearer {}", tok));
        }
        let resp = req.call().map_err(|e| map_ureq_err(&url, e))?;
        let text = resp.into_string().map_err(|e| StorageError::Http {
            url,
            message: e.to_string(),
        })?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn tlog_checkpoint(&self) -> Result<loom_core::TlogCheckpoint, StorageError> {
        let url = format!("{}/api/v1/tlog/checkpoint", self.registry_url);
        let resp = ureq::get(&url).call().map_err(|e| map_ureq_err(&url, e))?;
        let text = resp.into_string().map_err(|e| StorageError::Http {
            url,
            message: e.to_string(),
        })?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn tlog_entries(&self, limit: usize) -> Result<Vec<loom_core::TlogEntry>, StorageError> {
        let url = format!("{}/api/v1/tlog/entries?limit={}", self.registry_url, limit);
        let resp = ureq::get(&url).call().map_err(|e| map_ureq_err(&url, e))?;
        let text = resp.into_string().map_err(|e| StorageError::Http {
            url,
            message: e.to_string(),
        })?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn tlog_inclusion_proof(
        &self,
        index: u64,
    ) -> Result<loom_core::InclusionProof, StorageError> {
        let url = format!(
            "{}/api/v1/tlog/proof/inclusion/{}",
            self.registry_url, index
        );
        let resp = ureq::get(&url).call().map_err(|e| map_ureq_err(&url, e))?;
        let text = resp.into_string().map_err(|e| StorageError::Http {
            url,
            message: e.to_string(),
        })?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn tlog_consistency_proof(
        &self,
        first_size: u64,
        second_size: u64,
    ) -> Result<loom_core::ConsistencyProof, StorageError> {
        let url = format!(
            "{}/api/v1/tlog/proof/consistency?first={}&second={}",
            self.registry_url, first_size, second_size
        );
        let resp = ureq::get(&url).call().map_err(|e| map_ureq_err(&url, e))?;
        let text = resp.into_string().map_err(|e| StorageError::Http {
            url,
            message: e.to_string(),
        })?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn register_maintainer_key(
        &self,
        key_id: &str,
        owner: &str,
        pubkey_hex: &str,
    ) -> Result<loom_core::MaintainerKeyRecord, StorageError> {
        let url = format!("{}/api/v1/keys", self.registry_url);
        let mut req = ureq::post(&url);
        if let Some(tok) = &self.token {
            req = req.set("Authorization", &format!("Bearer {}", tok));
        }
        let resp = req
            .send_json(serde_json::json!({
                "key_id": key_id,
                "owner": owner,
                "pubkey_hex": pubkey_hex,
            }))
            .map_err(|e| map_ureq_err(&url, e))?;
        let text = resp.into_string().map_err(|e| StorageError::Http {
            url,
            message: e.to_string(),
        })?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn rotate_maintainer_key(
        &self,
        old_key_id: &str,
        new_key_id: &str,
        new_pubkey_hex: &str,
    ) -> Result<loom_core::MaintainerKeyRecord, StorageError> {
        let url = format!("{}/api/v1/keys/{}/rotate", self.registry_url, old_key_id);
        let mut req = ureq::post(&url);
        if let Some(tok) = &self.token {
            req = req.set("Authorization", &format!("Bearer {}", tok));
        }
        let resp = req
            .send_json(serde_json::json!({
                "new_key_id": new_key_id,
                "new_pubkey_hex": new_pubkey_hex,
            }))
            .map_err(|e| map_ureq_err(&url, e))?;
        let text = resp.into_string().map_err(|e| StorageError::Http {
            url,
            message: e.to_string(),
        })?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn revoke_maintainer_key(
        &self,
        key_id: &str,
    ) -> Result<loom_core::MaintainerKeyRecord, StorageError> {
        let url = format!("{}/api/v1/keys/{}", self.registry_url, key_id);
        let mut req = ureq::delete(&url);
        if let Some(tok) = &self.token {
            req = req.set("Authorization", &format!("Bearer {}", tok));
        }
        let resp = req.call().map_err(|e| map_ureq_err(&url, e))?;
        let text = resp.into_string().map_err(|e| StorageError::Http {
            url,
            message: e.to_string(),
        })?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn list_maintainer_keys(
        &self,
    ) -> Result<Vec<loom_core::MaintainerKeyRecord>, StorageError> {
        let url = format!("{}/api/v1/keys", self.registry_url);
        let resp = ureq::get(&url).call().map_err(|e| map_ureq_err(&url, e))?;
        let text = resp.into_string().map_err(|e| StorageError::Http {
            url,
            message: e.to_string(),
        })?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn set_multisig_threshold(
        &self,
        target: &str,
        threshold: usize,
    ) -> Result<(), StorageError> {
        let url = format!("{}/api/v1/policies/multisig/{}", self.registry_url, target);
        let mut req = ureq::put(&url);
        if let Some(tok) = &self.token {
            req = req.set("Authorization", &format!("Bearer {}", tok));
        }
        req.send_json(serde_json::json!({ "threshold": threshold }))
            .map_err(|e| map_ureq_err(&url, e))?;
        Ok(())
    }
}

fn map_ureq_err(url: &str, e: ureq::Error) -> StorageError {
    match e {
        ureq::Error::Status(code, r) => StorageError::Registry {
            status: code,
            message: r.into_string().unwrap_or_default(),
        },
        other => StorageError::Http {
            url: url.to_string(),
            message: other.to_string(),
        },
    }
}

/// Federated `PackageIndex` routing `[registries]` aliases and `source_replace` rules.
pub struct FederatedClient {
    primary_url: String,
    cache: LocalCache,
    offline: bool,
    token: Option<String>,
    config: LoomConfig,
    manifest_registries: BTreeMap<String, String>,
}

impl FederatedClient {
    pub fn new(
        primary_url: impl Into<String>,
        cache: LocalCache,
        offline: bool,
        token: Option<String>,
        config: LoomConfig,
        manifest_registries: BTreeMap<String, String>,
    ) -> Self {
        Self {
            primary_url: primary_url.into(),
            cache,
            offline,
            token,
            config,
            manifest_registries,
        }
    }
}

impl PackageIndex for FederatedClient {
    fn get_versions(&self, name: &str) -> Result<Vec<IndexEntry>, ResolveError> {
        self.get_versions_from(None, name)
    }

    fn source_url(&self) -> &str {
        &self.primary_url
    }

    fn get_versions_from(
        &self,
        registry: Option<&str>,
        name: &str,
    ) -> Result<Vec<IndexEntry>, ResolveError> {
        let url = self.resolve_source_url(registry);
        let client =
            RegistryClient::new(&url, self.cache.clone(), self.offline, self.token.clone());
        match client.fetch_index(name) {
            Ok(entries) if !entries.is_empty() => Ok(entries),
            Ok(entries) => {
                for fb in &self.config.fallback_registries {
                    let fb_url =
                        self.config
                            .resolve_registry_url(Some(fb), &self.manifest_registries, None);
                    let fb_client = RegistryClient::new(
                        &fb_url,
                        self.cache.clone(),
                        self.offline,
                        self.token.clone(),
                    );
                    if let Ok(fb_entries) = fb_client.fetch_index(name) {
                        if !fb_entries.is_empty() {
                            return Ok(fb_entries);
                        }
                    }
                }
                Ok(entries)
            }
            Err(e) => Err(ResolveError::IndexError {
                package: name.to_string(),
                message: e.to_string(),
            }),
        }
    }

    fn resolve_source_url(&self, registry: Option<&str>) -> String {
        self.config.resolve_registry_url(
            registry,
            &self.manifest_registries,
            Some(&self.primary_url),
        )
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
