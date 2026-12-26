#![forbid(unsafe_code)]

use crate::auth::{
    glob_match, scope_allows, verify_eddsa_jwt, AuditLogEntry, CreatedToken, OidcExchangeResponse,
    OidcJwk, OidcTrustPolicy, TokenInfo,
};
use crate::blob_store::{BlobStore, BlobStoreConfig};
use crate::client::{PackageDetailResponse, PackageSummary, SearchResponse};
use crate::error::StorageError;
use crate::migrations::{migrate_up, open_sqlite_wal};
use loom_core::{
    inspect_archive_with_limit, split_package_scope, utc_now_plus_secs_rfc3339, utc_now_rfc3339,
    utc_now_unix_secs, verify_attestation, Advisory, IndexDep, IndexEntry, PackageAttestation,
    MAX_UNPACKED_ARCHIVE_BYTES,
};
use rand_core::{OsRng, RngCore};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct LegacyPackageMetadataRecord {
    pub description: String,
    pub license: Option<String>,
    pub repository: Option<String>,
    pub keywords: Vec<String>,
    pub downloads: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct LegacyMetadataDb {
    pub packages: BTreeMap<String, LegacyPackageMetadataRecord>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct LegacyAdvisoriesDb {
    pub advisories: Vec<Advisory>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct LegacyTokensDb {
    pub token_hashes: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct LegacyOwnersDb {
    pub owners: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthStats {
    pub status: String,
    pub package_count: usize,
    pub version_count: usize,
    pub advisory_count: usize,
}

/// Configuration for `ServerStorage` (SQLite WAL + pluggable `BlobStore` + quotas + audit log).
#[derive(Debug, Clone)]
pub struct ServerStorageConfig {
    pub data_dir: PathBuf,
    pub blob_store: Option<BlobStoreConfig>,
    pub max_unpacked_bytes: u64,
    pub audit_log_path: Option<PathBuf>,
}

impl Default for ServerStorageConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("./loom-data"),
            blob_store: None,
            max_unpacked_bytes: MAX_UNPACKED_ARCHIVE_BYTES,
            audit_log_path: None,
        }
    }
}

/// Production SQLite WAL + pluggable `BlobStore` backend for `loom-server`.
pub struct ServerStorage {
    data_dir: PathBuf,
    conn: Mutex<Connection>,
    blobs: BlobStore,
    max_unpacked_bytes: u64,
    audit_log_path: Option<PathBuf>,
    audit_file_lock: Mutex<()>,
}

impl ServerStorage {
    pub fn open(data_dir: impl Into<PathBuf>) -> Result<Self, StorageError> {
        Self::open_with_config(ServerStorageConfig {
            data_dir: data_dir.into(),
            ..Default::default()
        })
    }

    pub fn open_with_config(config: ServerStorageConfig) -> Result<Self, StorageError> {
        let data_dir = config.data_dir;
        std::fs::create_dir_all(data_dir.join("blobs"))?;
        std::fs::create_dir_all(data_dir.join("index"))?;
        std::fs::create_dir_all(data_dir.join("meta"))?;

        let conn = open_sqlite_wal(&data_dir.join("loom.db"))?;
        migrate_up(&conn, None)?;
        import_legacy_if_empty(&conn, &data_dir)?;

        let blob_cfg = config
            .blob_store
            .unwrap_or_else(|| BlobStoreConfig::Filesystem {
                root: data_dir.join("blobs"),
            });
        let blobs = BlobStore::from_config(blob_cfg)?;

        Ok(Self {
            data_dir,
            conn: Mutex::new(conn),
            blobs,
            max_unpacked_bytes: config.max_unpacked_bytes,
            audit_log_path: config.audit_log_path,
            audit_file_lock: Mutex::new(()),
        })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn checkpoint_wal(&self) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }

    pub fn register_token(&self, token_id: &str, raw_token: &str) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        let hash = hex::encode(blake3::hash(raw_token.as_bytes()).as_bytes());
        let scopes = serde_json::to_string(&vec!["admin".to_string()])?;
        conn.execute(
            "INSERT INTO tokens (id, name, token_hash, scopes_json, subject, expires_at, revoked_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL, NULL, ?6)
             ON CONFLICT(id) DO UPDATE SET token_hash = excluded.token_hash, scopes_json = excluded.scopes_json, revoked_at = NULL",
            params![token_id, token_id, hash, scopes, token_id, utc_now_rfc3339()],
        )?;
        Ok(())
    }

    pub fn verify_token(&self, raw_token: &str) -> Result<bool, StorageError> {
        Ok(self.authenticate_token(raw_token).is_ok())
    }

    pub fn create_token(
        &self,
        name: &str,
        scopes: Vec<String>,
        subject: Option<&str>,
        ttl_secs: Option<u64>,
    ) -> Result<CreatedToken, StorageError> {
        if name.trim().is_empty() {
            return Err(StorageError::InvalidInput(
                "token name cannot be empty".to_string(),
            ));
        }
        let scopes = if scopes.is_empty() {
            vec!["publish:*".to_string()]
        } else {
            scopes
        };
        let mut id_bytes = [0u8; 8];
        let mut secret_bytes = [0u8; 24];
        OsRng.fill_bytes(&mut id_bytes);
        OsRng.fill_bytes(&mut secret_bytes);
        let id = format!("tok_{}", hex::encode(id_bytes));
        let raw_token = format!("loom_tok_{}", hex::encode(secret_bytes));
        let hash = hex::encode(blake3::hash(raw_token.as_bytes()).as_bytes());
        let created_at = utc_now_rfc3339();
        let expires_at = ttl_secs.map(utc_now_plus_secs_rfc3339);
        let subject_str = subject.unwrap_or(name).to_string();
        let scopes_json = serde_json::to_string(&scopes)?;

        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO tokens (id, name, token_hash, scopes_json, subject, expires_at, revoked_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7)",
            params![
                id,
                name,
                hash,
                scopes_json,
                subject_str,
                expires_at,
                created_at
            ],
        )?;

        Ok(CreatedToken {
            info: TokenInfo {
                id,
                name: name.to_string(),
                scopes,
                subject: subject_str,
                expires_at,
                revoked_at: None,
                created_at,
            },
            token: raw_token,
        })
    }

    pub fn list_tokens(&self) -> Result<Vec<TokenInfo>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, name, scopes_json, subject, expires_at, revoked_at, created_at
             FROM tokens ORDER BY created_at ASC, id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let scopes_json: String = row.get(2)?;
            let scopes: Vec<String> = serde_json::from_str(&scopes_json).unwrap_or_default();
            Ok(TokenInfo {
                id: row.get(0)?,
                name: row.get(1)?,
                scopes,
                subject: row.get(3)?,
                expires_at: row.get(4)?,
                revoked_at: row.get(5)?,
                created_at: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn revoke_token(&self, id: &str) -> Result<TokenInfo, StorageError> {
        let conn = self.conn.lock().unwrap();
        let now = utc_now_rfc3339();
        let updated = conn.execute(
            "UPDATE tokens SET revoked_at = COALESCE(revoked_at, ?1) WHERE id = ?2",
            params![now, id],
        )?;
        if updated == 0 {
            return Err(StorageError::NotFound(format!("token '{}'", id)));
        }
        let info = conn.query_row(
            "SELECT id, name, scopes_json, subject, expires_at, revoked_at, created_at
             FROM tokens WHERE id = ?1",
            params![id],
            |row| {
                let scopes_json: String = row.get(2)?;
                let scopes: Vec<String> = serde_json::from_str(&scopes_json).unwrap_or_default();
                Ok(TokenInfo {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    scopes,
                    subject: row.get(3)?,
                    expires_at: row.get(4)?,
                    revoked_at: row.get(5)?,
                    created_at: row.get(6)?,
                })
            },
        )?;
        Ok(info)
    }

    pub fn authenticate_token(&self, raw_token: &str) -> Result<TokenInfo, StorageError> {
        let hash = hex::encode(blake3::hash(raw_token.as_bytes()).as_bytes());
        let conn = self.conn.lock().unwrap();
        let found = conn
            .query_row(
                "SELECT id, name, scopes_json, subject, expires_at, revoked_at, created_at
                 FROM tokens WHERE token_hash = ?1",
                params![hash],
                |row| {
                    let scopes_json: String = row.get(2)?;
                    let scopes: Vec<String> =
                        serde_json::from_str(&scopes_json).unwrap_or_default();
                    Ok(TokenInfo {
                        id: row.get(0)?,
                        name: row.get(1)?,
                        scopes,
                        subject: row.get(3)?,
                        expires_at: row.get(4)?,
                        revoked_at: row.get(5)?,
                        created_at: row.get(6)?,
                    })
                },
            )
            .optional()?;
        let Some(info) = found else {
            return Err(StorageError::Unauthorized(
                "invalid bearer token".to_string(),
            ));
        };
        if info.revoked_at.is_some() {
            return Err(StorageError::Unauthorized(
                "bearer token has been revoked".to_string(),
            ));
        }
        if let Some(exp) = &info.expires_at {
            if exp.as_str() <= utc_now_rfc3339().as_str() {
                return Err(StorageError::Unauthorized(
                    "bearer token has expired".to_string(),
                ));
            }
        }
        Ok(info)
    }

    pub fn authorize_token(
        &self,
        raw_token: &str,
        required_action: &str,
        target: Option<&str>,
    ) -> Result<TokenInfo, StorageError> {
        let info = self.authenticate_token(raw_token)?;
        if !scope_allows(&info.scopes, required_action, target) {
            return Err(StorageError::Forbidden(format!(
                "token '{}' lacks required scope '{}:{}'",
                info.id,
                required_action,
                target.unwrap_or("*")
            )));
        }
        if let Some(tgt) = target {
            if !scope_allows(&info.scopes, "admin", None) {
                let owners = self.effective_owners_for_target(tgt)?;
                if !owners.is_empty()
                    && !owners.iter().any(|o| o == &info.subject || o == &info.name)
                {
                    return Err(StorageError::Forbidden(format!(
                        "subject '{}' is not an owner of '{}'",
                        info.subject, tgt
                    )));
                }
            }
        }
        Ok(info)
    }

    fn effective_owners_for_target(&self, target: &str) -> Result<Vec<String>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut set = BTreeSet::new();
        let mut collect = |t: &str| -> Result<(), StorageError> {
            let mut stmt =
                conn.prepare("SELECT owner FROM owners WHERE target = ?1 ORDER BY owner ASC")?;
            let rows = stmt.query_map(params![t], |r| r.get::<_, String>(0))?;
            for r in rows {
                set.insert(r?);
            }
            Ok(())
        };
        collect(target)?;
        if let (Some(scope), _) = split_package_scope(target) {
            collect(scope)?;
        }
        Ok(set.into_iter().collect())
    }

    pub fn active_token_count(&self) -> Result<usize, StorageError> {
        let conn = self.conn.lock().unwrap();
        let now = utc_now_rfc3339();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM tokens WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?1)",
            params![now],
            |r| r.get(0),
        )?;
        Ok(count as usize)
    }

    pub fn add_oidc_policy(
        &self,
        issuer: &str,
        subject_pattern: &str,
        audience: &str,
        scopes: Vec<String>,
    ) -> Result<OidcTrustPolicy, StorageError> {
        let mut id_bytes = [0u8; 6];
        OsRng.fill_bytes(&mut id_bytes);
        let id = format!("oidc_{}", hex::encode(id_bytes));
        let created_at = utc_now_rfc3339();
        let scopes_json = serde_json::to_string(&scopes)?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO oidc_policies (id, issuer, subject_pattern, audience, scopes_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![id, issuer, subject_pattern, audience, scopes_json, created_at],
        )?;
        Ok(OidcTrustPolicy {
            id,
            issuer: issuer.to_string(),
            subject_pattern: subject_pattern.to_string(),
            audience: audience.to_string(),
            scopes,
            created_at,
        })
    }

    pub fn list_oidc_policies(&self) -> Result<Vec<OidcTrustPolicy>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, issuer, subject_pattern, audience, scopes_json, created_at
             FROM oidc_policies ORDER BY created_at ASC, id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let scopes_json: String = row.get(4)?;
            let scopes: Vec<String> = serde_json::from_str(&scopes_json).unwrap_or_default();
            Ok(OidcTrustPolicy {
                id: row.get(0)?,
                issuer: row.get(1)?,
                subject_pattern: row.get(2)?,
                audience: row.get(3)?,
                scopes,
                created_at: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn remove_oidc_policy(&self, id: &str) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        let deleted = conn.execute("DELETE FROM oidc_policies WHERE id = ?1", params![id])?;
        if deleted == 0 {
            return Err(StorageError::NotFound(format!("oidc policy '{}'", id)));
        }
        Ok(())
    }

    pub fn register_oidc_jwk(
        &self,
        kid: &str,
        alg: &str,
        public_key_b64: &str,
    ) -> Result<OidcJwk, StorageError> {
        let created_at = utc_now_rfc3339();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO oidc_jwks (kid, alg, public_key_b64, created_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(kid) DO UPDATE SET alg = excluded.alg, public_key_b64 = excluded.public_key_b64",
            params![kid, alg, public_key_b64, created_at],
        )?;
        Ok(OidcJwk {
            kid: kid.to_string(),
            alg: alg.to_string(),
            public_key_b64: public_key_b64.to_string(),
            created_at,
        })
    }

    pub fn list_oidc_jwks(&self) -> Result<Vec<OidcJwk>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT kid, alg, public_key_b64, created_at FROM oidc_jwks ORDER BY kid ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(OidcJwk {
                kid: row.get(0)?,
                alg: row.get(1)?,
                public_key_b64: row.get(2)?,
                created_at: row.get(3)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn exchange_oidc_jwt(
        &self,
        jwt: &str,
        expected_audience: Option<&str>,
        ttl_secs: Option<u64>,
    ) -> Result<OidcExchangeResponse, StorageError> {
        let jwks = self.list_oidc_jwks()?;
        let claims = verify_eddsa_jwt(jwt, &jwks, utc_now_unix_secs())?;
        if let Some(aud) = expected_audience {
            if claims.aud != aud {
                return Err(StorageError::Unauthorized(format!(
                    "OIDC audience '{}' does not match '{}'",
                    claims.aud, aud
                )));
            }
        }
        let policies = self.list_oidc_policies()?;
        let matched = policies.into_iter().find(|p| {
            p.issuer == claims.iss
                && p.audience == claims.aud
                && glob_match(&p.subject_pattern, &claims.sub)
        });
        let Some(policy) = matched else {
            return Err(StorageError::Forbidden(format!(
                "no OIDC trust policy matches issuer '{}' and subject '{}'",
                claims.iss, claims.sub
            )));
        };

        let ttl = ttl_secs.unwrap_or(900).clamp(60, 3600);
        let created = self.create_token(
            &format!("oidc:{}", policy.id),
            policy.scopes.clone(),
            Some(&claims.sub),
            Some(ttl),
        )?;
        Ok(OidcExchangeResponse {
            token: created.token,
            token_id: created.info.id,
            expires_at: created.info.expires_at.unwrap_or_default(),
            scopes: policy.scopes,
            policy_id: policy.id,
            subject: claims.sub,
        })
    }

    pub fn append_audit_log(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        outcome: &str,
        detail: serde_json::Value,
    ) -> Result<AuditLogEntry, StorageError> {
        let timestamp = utc_now_rfc3339();
        let detail_json = serde_json::to_string(&detail)?;
        let id = {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO audit_logs (timestamp, actor, action, target, outcome, detail_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![timestamp, actor, action, target, outcome, detail_json],
            )?;
            conn.last_insert_rowid()
        };
        let entry = AuditLogEntry {
            id,
            timestamp,
            actor: actor.to_string(),
            action: action.to_string(),
            target: target.to_string(),
            outcome: outcome.to_string(),
            detail,
        };
        if let Some(path) = &self.audit_log_path {
            let _guard = self.audit_file_lock.lock().unwrap();
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)?;
            writeln!(file, "{}", serde_json::to_string(&entry)?)?;
        }
        Ok(entry)
    }

    pub fn list_audit_logs(&self, limit: usize) -> Result<Vec<AuditLogEntry>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, timestamp, actor, action, target, outcome, detail_json
             FROM audit_logs ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            let detail_json: String = row.get(6)?;
            let detail: serde_json::Value =
                serde_json::from_str(&detail_json).unwrap_or(serde_json::Value::Null);
            Ok(AuditLogEntry {
                id: row.get(0)?,
                timestamp: row.get(1)?,
                actor: row.get(2)?,
                action: row.get(3)?,
                target: row.get(4)?,
                outcome: row.get(5)?,
                detail,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list_owners(&self, target: &str) -> Result<Vec<String>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt =
            conn.prepare("SELECT owner FROM owners WHERE target = ?1 ORDER BY owner ASC")?;
        let rows = stmt.query_map(params![target], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn add_owner(&self, target: &str, owner: &str) -> Result<Vec<String>, StorageError> {
        {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "INSERT OR IGNORE INTO owners (target, owner, role) VALUES (?1, ?2, 'maintainer')",
                params![target, owner],
            )?;
        }
        self.list_owners(target)
    }

    pub fn remove_owner(&self, target: &str, owner: &str) -> Result<Vec<String>, StorageError> {
        {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "DELETE FROM owners WHERE target = ?1 AND owner = ?2",
                params![target, owner],
            )?;
        }
        self.list_owners(target)
    }

    pub fn transfer_owner(
        &self,
        target: &str,
        from: &str,
        to: &str,
    ) -> Result<Vec<String>, StorageError> {
        {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "DELETE FROM owners WHERE target = ?1 AND owner = ?2",
                params![target, from],
            )?;
            conn.execute(
                "INSERT OR IGNORE INTO owners (target, owner, role) VALUES (?1, ?2, 'maintainer')",
                params![target, to],
            )?;
        }
        self.list_owners(target)
    }

    /// Publish a `.vylpkg` archive to the registry. Versions are immutable once published.
    pub fn publish(
        &self,
        archive_bytes: &[u8],
        attestation: Option<PackageAttestation>,
    ) -> Result<IndexEntry, StorageError> {
        let inspection = inspect_archive_with_limit(archive_bytes, self.max_unpacked_bytes)?;
        let name = inspection.manifest.package.name.clone();
        let vers = inspection.manifest.package.version.clone();

        if let Some(att) = &attestation {
            verify_attestation(att)?;
            if att.package != name
                || att.version != vers
                || att.archive_checksum != inspection.checksum
            {
                return Err(StorageError::Core(loom_core::LoomError::AttestationFailed(
                    "attestation metadata does not match archive".to_string(),
                )));
            }
        }
        if let Some(bundle) = &inspection.proof_bundle {
            bundle.verify_integrity()?;
        }

        let deps: Vec<IndexDep> = inspection
            .manifest
            .dependencies
            .iter()
            .map(|(dname, dspec)| IndexDep {
                name: dname.clone(),
                req: dspec.version_req().to_string(),
                required_constraints: dspec.required_constraints().to_vec(),
                required_constraint_sigs: dspec
                    .required_constraint_sigs()
                    .cloned()
                    .unwrap_or_default(),
            })
            .collect();

        let contract_hashes: BTreeMap<String, String> = inspection
            .contract_signatures
            .iter()
            .map(|(k, sig)| (k.clone(), sig.contract_hash.clone()))
            .collect();
        let mut constraint_defs = inspection.manifest.constraints.clone();
        for (k, sig) in &inspection.contract_signatures {
            constraint_defs
                .entry(k.clone())
                .or_insert_with(|| sig.canonical_expr.clone());
        }

        let now = utc_now_rfc3339();
        let entry = IndexEntry {
            name: name.clone(),
            vers: vers.clone(),
            deps,
            cksum: inspection.checksum.clone(),
            exported_constraints: inspection.exported_constraints.into_iter().collect(),
            constraint_defs,
            contract_hashes,
            proof_receipt_hash: inspection.proof_bundle.map(|b| b.receipt_hash),
            yanked: false,
            yanked_reason: None,
            published_at: now.clone(),
            attestation,
        };
        let entry_json = serde_json::to_string(&entry)?;
        let keywords_json = serde_json::to_string(&inspection.manifest.package.keywords)?;

        {
            let conn = self.conn.lock().unwrap();
            let exists: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM versions WHERE package_name = ?1 AND version = ?2",
                    params![name, vers],
                    |r| r.get(0),
                )
                .optional()?;
            if exists.is_some() {
                return Err(StorageError::AlreadyPublished {
                    name,
                    version: vers,
                });
            }

            self.blobs.put(&inspection.checksum, archive_bytes)?;

            let next_seq: i64 = conn.query_row(
                "SELECT COALESCE(MAX(seq), 0) + 1 FROM versions WHERE package_name = ?1",
                params![name],
                |r| r.get(0),
            )?;

            conn.execute(
                "INSERT INTO packages (name, description, license, repository, keywords_json, downloads, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)
                 ON CONFLICT(name) DO UPDATE SET
                     description = excluded.description,
                     license = excluded.license,
                     repository = excluded.repository,
                     keywords_json = excluded.keywords_json,
                     updated_at = excluded.updated_at",
                params![
                    name,
                    inspection.manifest.package.description,
                    inspection.manifest.package.license,
                    inspection.manifest.package.repository,
                    keywords_json,
                    now
                ],
            )?;
            conn.execute(
                "INSERT INTO versions (package_name, version, seq, index_json, cksum, yanked, published_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
                params![name, vers, next_seq, entry_json, inspection.checksum, now],
            )?;
        }

        Ok(entry)
    }

    pub fn yank(
        &self,
        name: &str,
        version: &str,
        yanked: bool,
        reason: Option<String>,
    ) -> Result<IndexEntry, StorageError> {
        let conn = self.conn.lock().unwrap();
        let existing_json: Option<String> = conn
            .query_row(
                "SELECT index_json FROM versions WHERE package_name = ?1 AND version = ?2",
                params![name, version],
                |r| r.get(0),
            )
            .optional()?;
        let Some(raw) = existing_json else {
            return Err(StorageError::NotFound(format!("{}@{}", name, version)));
        };
        let mut entry: IndexEntry = serde_json::from_str(&raw)?;
        entry.yanked = yanked;
        entry.yanked_reason = if yanked { reason } else { None };
        let updated_json = serde_json::to_string(&entry)?;
        conn.execute(
            "UPDATE versions SET yanked = ?1, index_json = ?2 WHERE package_name = ?3 AND version = ?4",
            params![i64::from(yanked), updated_json, name, version],
        )?;
        Ok(entry)
    }

    pub fn get_index_ndjson(&self, name: &str) -> Result<Option<String>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT index_json FROM versions WHERE package_name = ?1 ORDER BY seq ASC")?;
        let rows = stmt.query_map(params![name], |r| r.get::<_, String>(0))?;
        let mut buf = String::new();
        let mut count = 0usize;
        for r in rows {
            buf.push_str(&r?);
            buf.push('\n');
            count += 1;
        }
        if count == 0 {
            return Ok(None);
        }
        Ok(Some(buf))
    }

    pub fn get_archive_bytes(&self, name: &str, version: &str) -> Result<Vec<u8>, StorageError> {
        let cksum = {
            let conn = self.conn.lock().unwrap();
            let cksum: Option<String> = conn
                .query_row(
                    "SELECT cksum FROM versions WHERE package_name = ?1 AND version = ?2",
                    params![name, version],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(c) = cksum else {
                return Err(StorageError::NotFound(format!("{}@{}", name, version)));
            };
            conn.execute(
                "UPDATE packages SET downloads = downloads + 1 WHERE name = ?1",
                params![name],
            )?;
            c
        };
        self.blobs.get(&cksum)
    }

    pub fn search(
        &self,
        query: &str,
        constraint: Option<&str>,
        limit: usize,
    ) -> Result<SearchResponse, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT p.name, p.description, p.keywords_json, p.downloads,
                    (SELECT v.index_json FROM versions v
                     WHERE v.package_name = p.name ORDER BY v.seq DESC LIMIT 1) AS latest_json
             FROM packages p ORDER BY p.name ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, Option<String>>(4)?,
            ))
        })?;

        let q_lower = query.to_ascii_lowercase();
        let mut results = Vec::new();
        for row in rows {
            let (name, description, keywords_json, downloads, latest_json) = row?;
            let Some(latest_raw) = latest_json else {
                continue;
            };
            let latest: IndexEntry = serde_json::from_str(&latest_raw)?;
            let keywords: Vec<String> = serde_json::from_str(&keywords_json).unwrap_or_default();

            if !q_lower.is_empty()
                && !name.to_ascii_lowercase().contains(&q_lower)
                && !description.to_ascii_lowercase().contains(&q_lower)
                && !keywords
                    .iter()
                    .any(|k| k.to_ascii_lowercase().contains(&q_lower))
            {
                continue;
            }
            if let Some(c) = constraint {
                if !latest
                    .exported_constraints
                    .iter()
                    .any(|ec| ec.eq_ignore_ascii_case(c))
                {
                    continue;
                }
            }
            results.push(PackageSummary {
                name,
                latest_version: latest.vers,
                description,
                exported_constraints: latest.exported_constraints,
                yanked: latest.yanked,
                downloads: downloads as u64,
                checksum: latest.cksum,
                proof_verified: latest.proof_receipt_hash.is_some(),
            });
        }

        let total = results.len();
        results.truncate(limit);
        Ok(SearchResponse {
            packages: results,
            total,
        })
    }

    pub fn get_package_detail(&self, name: &str) -> Result<PackageDetailResponse, StorageError> {
        let conn = self.conn.lock().unwrap();
        let pkg_row: Option<(String, Option<String>, Option<String>, i64)> = conn
            .query_row(
                "SELECT description, license, repository, downloads FROM packages WHERE name = ?1",
                params![name],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let mut stmt = conn
            .prepare("SELECT index_json FROM versions WHERE package_name = ?1 ORDER BY seq ASC")?;
        let rows = stmt.query_map(params![name], |r| r.get::<_, String>(0))?;
        let mut versions = Vec::new();
        for r in rows {
            versions.push(serde_json::from_str::<IndexEntry>(&r?)?);
        }
        if versions.is_empty() {
            return Err(StorageError::NotFound(name.to_string()));
        }
        let (description, license, repository, downloads) =
            pkg_row.unwrap_or_else(|| (String::new(), None, None, 0));
        Ok(PackageDetailResponse {
            name: name.to_string(),
            description,
            license,
            repository,
            downloads: downloads as u64,
            versions,
        })
    }

    pub fn list_advisories(&self) -> Result<Vec<Advisory>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt =
            conn.prepare("SELECT advisory_json FROM advisories ORDER BY published_at ASC, id ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str::<Advisory>(&r?)?);
        }
        Ok(out)
    }

    pub fn add_advisory(&self, adv: Advisory) -> Result<Advisory, StorageError> {
        if adv.id.trim().is_empty() || adv.package.trim().is_empty() {
            return Err(StorageError::InvalidInput(
                "advisory id and package must be non-empty".to_string(),
            ));
        }
        semver::VersionReq::parse(&adv.affected_versions).map_err(|e| {
            StorageError::InvalidInput(format!(
                "invalid advisory affected_versions '{}': {}",
                adv.affected_versions, e
            ))
        })?;
        let conn = self.conn.lock().unwrap();
        let json = serde_json::to_string(&adv)?;
        conn.execute(
            "INSERT INTO advisories (id, package, advisory_json, published_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET package = excluded.package, advisory_json = excluded.advisory_json, published_at = excluded.published_at",
            params![adv.id, adv.package, json, adv.published_at],
        )?;
        Ok(adv)
    }

    pub fn health_stats(&self) -> Result<HealthStats, StorageError> {
        let conn = self.conn.lock().unwrap();
        let package_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM packages", [], |r| r.get(0))?;
        let version_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM versions", [], |r| r.get(0))?;
        let advisory_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM advisories", [], |r| r.get(0))?;
        Ok(HealthStats {
            status: "ok".to_string(),
            package_count: package_count as usize,
            version_count: version_count as usize,
            advisory_count: advisory_count as usize,
        })
    }
}

fn import_legacy_if_empty(conn: &Connection, data_dir: &Path) -> Result<(), StorageError> {
    let pkg_count: i64 = conn.query_row("SELECT COUNT(*) FROM packages", [], |r| r.get(0))?;
    if pkg_count > 0 {
        return Ok(());
    }

    let meta_path = data_dir.join("meta/packages.json");
    if meta_path.exists() {
        let meta: LegacyMetadataDb = serde_json::from_str(&std::fs::read_to_string(&meta_path)?)?;
        let now = utc_now_rfc3339();
        for (name, rec) in meta.packages {
            let keywords_json = serde_json::to_string(&rec.keywords)?;
            conn.execute(
                "INSERT OR IGNORE INTO packages (name, description, license, repository, keywords_json, downloads, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    name,
                    rec.description,
                    rec.license,
                    rec.repository,
                    keywords_json,
                    rec.downloads as i64,
                    now
                ],
            )?;
            let idx_path = data_dir
                .join("index")
                .join(loom_core::sparse_index_rel_path(&name));
            if idx_path.exists() {
                let raw = std::fs::read_to_string(&idx_path)?;
                for (seq, line) in raw.lines().filter(|l| !l.trim().is_empty()).enumerate() {
                    let entry: IndexEntry = serde_json::from_str(line)?;
                    conn.execute(
                        "INSERT OR IGNORE INTO versions (package_name, version, seq, index_json, cksum, yanked, published_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                        params![
                            name,
                            entry.vers,
                            (seq + 1) as i64,
                            line.trim(),
                            entry.cksum,
                            i64::from(entry.yanked),
                            entry.published_at
                        ],
                    )?;
                }
            }
        }
    }

    let adv_path = data_dir.join("meta/advisories.json");
    if adv_path.exists() {
        let advs: LegacyAdvisoriesDb = serde_json::from_str(&std::fs::read_to_string(&adv_path)?)?;
        for adv in advs.advisories {
            conn.execute(
                "INSERT OR IGNORE INTO advisories (id, package, advisory_json, published_at) VALUES (?1, ?2, ?3, ?4)",
                params![adv.id, adv.package, serde_json::to_string(&adv)?, adv.published_at],
            )?;
        }
    }

    let owners_path = data_dir.join("meta/owners.json");
    if owners_path.exists() {
        let owners: LegacyOwnersDb = serde_json::from_str(&std::fs::read_to_string(&owners_path)?)?;
        for (target, list) in owners.owners {
            for owner in list {
                conn.execute(
                    "INSERT OR IGNORE INTO owners (target, owner, role) VALUES (?1, ?2, 'maintainer')",
                    params![target, owner],
                )?;
            }
        }
    }

    let tokens_path = data_dir.join("meta/tokens.json");
    if tokens_path.exists() {
        let tokens: LegacyTokensDb = serde_json::from_str(&std::fs::read_to_string(&tokens_path)?)?;
        let scopes = serde_json::to_string(&vec!["admin".to_string()])?;
        let now = utc_now_rfc3339();
        for (id, hash) in tokens.token_hashes {
            conn.execute(
                "INSERT OR IGNORE INTO tokens (id, name, token_hash, scopes_json, subject, expires_at, revoked_at, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL, NULL, ?6)",
                params![id, id, hash, scopes, id, now],
            )?;
        }
    }

    Ok(())
}
