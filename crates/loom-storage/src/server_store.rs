#![forbid(unsafe_code)]

use crate::auth::{
    build_totp_uri, constant_time_eq, decrypt_secret, encrypt_secret, format_totp_manual_key,
    generate_procedural_handle, generate_random_token, generate_salted_recovery_codes,
    generate_totp_secret, glob_match, hash_password, render_totp_qr_svg, scope_allows,
    verify_oidc_jwt, verify_password, verify_salted_recovery_code, verify_totp_code, AuditLogEntry,
    CreatedToken, GitHubPackageListing, OAuthIdentity, OAuthStateRecord, OidcExchangeResponse,
    OidcJwk, OidcTrustPolicy, SessionMeta, TokenInfo, UserAccount, UserAuditEvent, UserSessionInfo,
    UserSigningKey,
};
use crate::blob_store::{BlobStore, BlobStoreConfig};
use crate::client::{PackageDetailResponse, PackageSummary, SearchResponse};
use crate::error::StorageError;
use crate::migrations::{migrate_up, open_sqlite_wal};
use loom_core::{
    build_consistency_proof, build_inclusion_proof, check_knot_purity, compute_leaf_hash,
    extract_archive_text_files, format_unix_rfc3339, inspect_archive_with_limit, merkle_root,
    split_package_scope, utc_now_plus_secs_rfc3339, utc_now_rfc3339, utc_now_unix_secs,
    verify_advisory_signature, verify_attestation, verify_multisig_attestation, Advisory,
    ConsistencyProof, InclusionProof, IndexDep, IndexEntry, MaintainerKeyRecord,
    MultiSigAttestation, PackageAttestation, PackageClass, TlogCheckpoint, TlogEntry,
    TlogEventKind, MAX_UNPACKED_ARCHIVE_BYTES,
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
    #[serde(default)]
    pub monthly_downloads: u64,
    #[serde(default)]
    pub total_downloads: u64,
    #[serde(default)]
    pub verified_count: usize,
    #[serde(default)]
    pub knot_count: usize,
    #[serde(default)]
    pub strand_count: usize,
    #[serde(default)]
    pub weave_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClassStats {
    pub total: usize,
    pub by_class: BTreeMap<PackageClass, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReverseDepRecord {
    pub package: String,
    pub version: String,
    pub req: String,
    pub required_constraints: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GraphNode {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub class: PackageClass,
    pub depth: usize,
    pub yanked: bool,
    pub diamond: bool,
    pub exported_constraints: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
    pub req: String,
    pub required_constraints: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackageGraphResponse {
    pub root: String,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileDiffLine {
    pub kind: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileDiffEntry {
    pub path: String,
    pub lines: Vec<FileDiffLine>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionDiffResponse {
    pub package: String,
    pub from_version: String,
    pub to_version: String,
    pub compat: loom_core::CompatReport,
    pub file_diffs: Vec<FileDiffEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DocModule {
    pub path: String,
    pub declarations: Vec<String>,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackageDocsResponse {
    pub package: String,
    pub version: String,
    pub readme: Option<String>,
    pub constraint_defs: BTreeMap<String, String>,
    pub modules: Vec<DocModule>,
    #[serde(default)]
    pub license: Option<String>,
    #[serde(default)]
    pub license_files: BTreeMap<String, String>,
    #[serde(default)]
    pub changelog: Option<String>,
    #[serde(default)]
    pub dependencies: Vec<IndexDep>,
    #[serde(default)]
    pub repository: Option<String>,
    #[serde(default)]
    pub html: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConstraintIndexEntry {
    pub constraint: String,
    pub expression: String,
    pub package: String,
    pub version: String,
    pub proof_verified: bool,
}

/// Configuration for `ServerStorage` (SQLite WAL + pluggable `BlobStore` + quotas + audit log).
#[derive(Debug, Clone)]
pub struct ServerStorageConfig {
    pub data_dir: PathBuf,
    pub blob_store: Option<BlobStoreConfig>,
    pub max_unpacked_bytes: u64,
    pub audit_log_path: Option<PathBuf>,
    pub strict_knot_purity: bool,
    pub strict_class_immutability: bool,
    pub encryption_key: Option<[u8; 32]>,
}

impl Default for ServerStorageConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("./loom-data"),
            blob_store: None,
            max_unpacked_bytes: MAX_UNPACKED_ARCHIVE_BYTES,
            audit_log_path: None,
            strict_knot_purity: false,
            strict_class_immutability: false,
            encryption_key: None,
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
    strict_knot_purity: bool,
    strict_class_immutability: bool,
    aead_key: [u8; 32],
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
        let aead_key = match config.encryption_key {
            Some(k) => k,
            None => load_or_create_aead_key(&data_dir)?,
        };

        Ok(Self {
            data_dir,
            conn: Mutex::new(conn),
            blobs,
            max_unpacked_bytes: config.max_unpacked_bytes,
            audit_log_path: config.audit_log_path,
            audit_file_lock: Mutex::new(()),
            strict_knot_purity: config.strict_knot_purity,
            strict_class_immutability: config.strict_class_immutability,
            aead_key,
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
        let mut prefix_bytes = [0u8; 4];
        let mut secret_bytes = [0u8; 20];
        OsRng.fill_bytes(&mut id_bytes);
        OsRng.fill_bytes(&mut prefix_bytes);
        OsRng.fill_bytes(&mut secret_bytes);
        let id = format!("tok_{}", hex::encode(id_bytes));
        let prefix = format!("loom_{}", hex::encode(prefix_bytes));
        let raw_token = format!("{}_{}", prefix, hex::encode(secret_bytes));
        let hash = hex::encode(blake3::hash(raw_token.as_bytes()).as_bytes());
        let created_at = utc_now_rfc3339();
        let expires_at = ttl_secs.map(utc_now_plus_secs_rfc3339);
        let subject_str = subject.unwrap_or(name).to_string();
        let scopes_json = serde_json::to_string(&scopes)?;

        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO tokens (id, name, prefix, token_hash, scopes_json, subject, expires_at, last_used_at, revoked_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, NULL, ?8)",
            params![
                id,
                name,
                prefix,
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
                prefix,
                scopes,
                subject: subject_str,
                expires_at,
                last_used_at: None,
                revoked_at: None,
                created_at,
            },
            token: raw_token,
        })
    }

    pub fn list_tokens(&self) -> Result<Vec<TokenInfo>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, name, prefix, scopes_json, subject, expires_at, last_used_at, revoked_at, created_at
             FROM tokens ORDER BY created_at ASC, id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let scopes_json: String = row.get(3)?;
            let scopes: Vec<String> = serde_json::from_str(&scopes_json).unwrap_or_default();
            Ok(TokenInfo {
                id: row.get(0)?,
                name: row.get(1)?,
                prefix: row.get(2)?,
                scopes,
                subject: row.get(4)?,
                expires_at: row.get(5)?,
                last_used_at: row.get(6)?,
                revoked_at: row.get(7)?,
                created_at: row.get(8)?,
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
            "SELECT id, name, prefix, scopes_json, subject, expires_at, last_used_at, revoked_at, created_at
             FROM tokens WHERE id = ?1",
            params![id],
            |row| {
                let scopes_json: String = row.get(3)?;
                let scopes: Vec<String> = serde_json::from_str(&scopes_json).unwrap_or_default();
                Ok(TokenInfo {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    prefix: row.get(2)?,
                    scopes,
                    subject: row.get(4)?,
                    expires_at: row.get(5)?,
                    last_used_at: row.get(6)?,
                    revoked_at: row.get(7)?,
                    created_at: row.get(8)?,
                })
            },
        )?;
        Ok(info)
    }

    pub fn authenticate_token(&self, raw_token: &str) -> Result<TokenInfo, StorageError> {
        let hash = hex::encode(blake3::hash(raw_token.as_bytes()).as_bytes());
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, name, prefix, token_hash, scopes_json, subject, expires_at, last_used_at, revoked_at, created_at
             FROM tokens",
        )?;
        let rows = stmt.query_map([], |row| {
            let row_hash: String = row.get(3)?;
            let scopes_json: String = row.get(4)?;
            let scopes: Vec<String> = serde_json::from_str(&scopes_json).unwrap_or_default();
            Ok((
                row_hash,
                TokenInfo {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    prefix: row.get(2)?,
                    scopes,
                    subject: row.get(5)?,
                    expires_at: row.get(6)?,
                    last_used_at: row.get(7)?,
                    revoked_at: row.get(8)?,
                    created_at: row.get(9)?,
                },
            ))
        })?;
        let mut matched: Option<TokenInfo> = None;
        for r in rows {
            let (row_hash, info) = r?;
            if constant_time_eq(row_hash.as_bytes(), hash.as_bytes()) {
                matched = Some(info);
            }
        }
        let Some(mut info) = matched else {
            return Err(StorageError::Unauthorized(
                "invalid bearer token".to_string(),
            ));
        };
        if info.revoked_at.is_some() {
            return Err(StorageError::Unauthorized(
                "bearer token has been revoked".to_string(),
            ));
        }
        let now = utc_now_rfc3339();
        if let Some(exp) = &info.expires_at {
            if exp.as_str() <= now.as_str() {
                return Err(StorageError::Unauthorized(
                    "bearer token has expired".to_string(),
                ));
            }
        }
        let _ = conn.execute(
            "UPDATE tokens SET last_used_at = ?1 WHERE id = ?2",
            params![&now, &info.id],
        );
        info.last_used_at = Some(now);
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
        self.add_oidc_policy_for_owner("", issuer, subject_pattern, audience, scopes)
    }

    pub fn add_oidc_policy_for_owner(
        &self,
        owner_handle: &str,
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
            "INSERT INTO oidc_policies (id, issuer, subject_pattern, audience, scopes_json, created_at, owner_handle)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![id, issuer, subject_pattern, audience, scopes_json, created_at, owner_handle],
        )?;
        Ok(OidcTrustPolicy {
            id,
            issuer: issuer.to_string(),
            subject_pattern: subject_pattern.to_string(),
            audience: audience.to_string(),
            scopes,
            created_at,
            owner_handle: owner_handle.to_string(),
        })
    }

    pub fn list_oidc_policies(&self) -> Result<Vec<OidcTrustPolicy>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, issuer, subject_pattern, audience, scopes_json, created_at, owner_handle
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
                owner_handle: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list_oidc_policies_for_user(
        &self,
        owner_handle: &str,
    ) -> Result<Vec<OidcTrustPolicy>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, issuer, subject_pattern, audience, scopes_json, created_at, owner_handle
             FROM oidc_policies WHERE owner_handle = ?1 ORDER BY created_at ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![owner_handle], |row| {
            let scopes_json: String = row.get(4)?;
            let scopes: Vec<String> = serde_json::from_str(&scopes_json).unwrap_or_default();
            Ok(OidcTrustPolicy {
                id: row.get(0)?,
                issuer: row.get(1)?,
                subject_pattern: row.get(2)?,
                audience: row.get(3)?,
                scopes,
                created_at: row.get(5)?,
                owner_handle: row.get(6)?,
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

    pub fn remove_oidc_policy_for_user(
        &self,
        owner_handle: &str,
        id: &str,
    ) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        let deleted = conn.execute(
            "DELETE FROM oidc_policies WHERE id = ?1 AND owner_handle = ?2",
            params![id, owner_handle],
        )?;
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
        let claims = verify_oidc_jwt(jwt, &jwks, utc_now_unix_secs())?;
        let claim_aud = claims.aud.trim_end_matches('/');
        if let Some(aud) = expected_audience {
            let exp_aud = aud.trim_end_matches('/');
            if claim_aud != exp_aud {
                return Err(StorageError::Unauthorized(format!(
                    "OIDC audience '{}' does not match '{}'",
                    claims.aud, aud
                )));
            }
        }
        let policies = self.list_oidc_policies()?;
        let matched = policies.into_iter().find(|p| {
            let pol_aud = p.audience.trim_end_matches('/');
            let aud_ok = pol_aud == "*"
                || pol_aud == claim_aud
                || (expected_audience.is_none()
                    && claim_aud == "https://veyll-lang.github.io/loom");
            p.issuer == claims.iss && aud_ok && glob_match(&p.subject_pattern, &claims.sub)
        });
        let Some(policy) = matched else {
            return Err(StorageError::Forbidden(format!(
                "no OIDC trust policy matches issuer '{}' and subject '{}'",
                claims.iss, claims.sub
            )));
        };

        let ttl = ttl_secs.unwrap_or(900).clamp(60, 3600);
        let (tok_name, tok_subject) = if policy.owner_handle.is_empty() {
            (format!("oidc:{}", policy.id), claims.sub.clone())
        } else {
            (
                format!("oidc:{}:{}", policy.id, claims.sub),
                policy.owner_handle.clone(),
            )
        };
        let created = self.create_token(
            &tok_name,
            policy.scopes.clone(),
            Some(&tok_subject),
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
        self.publish_with_multisig(archive_bytes, attestation, None)
    }

    /// Publish a `.vylpkg` archive with optional `M-of-N` multi-signature attestation.
    pub fn publish_with_multisig(
        &self,
        archive_bytes: &[u8],
        attestation: Option<PackageAttestation>,
        multisig: Option<MultiSigAttestation>,
    ) -> Result<IndexEntry, StorageError> {
        let inspection = inspect_archive_with_limit(archive_bytes, self.max_unpacked_bytes)?;
        let name = inspection.manifest.package.name.clone();
        let vers = inspection.manifest.package.version.clone();

        let keys = self.list_maintainer_keys()?;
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
            if let Some(rec) = keys.iter().find(|k| k.pubkey_hex == att.signer_pubkey) {
                if let Some(revoked_at) = &rec.revoked_at {
                    if att.timestamp_utc.as_str() >= revoked_at.as_str() {
                        return Err(StorageError::Core(loom_core::LoomError::AttestationFailed(
                            format!("signer key '{}' was revoked at {}", rec.key_id, revoked_at),
                        )));
                    }
                }
            }
        }
        let threshold = self.get_multisig_threshold(&name)?;
        if let Some(ms) = &multisig {
            if ms.package != name
                || ms.version != vers
                || ms.archive_checksum != inspection.checksum
            {
                return Err(StorageError::Core(loom_core::LoomError::AttestationFailed(
                    "multisig metadata does not match archive".to_string(),
                )));
            }
            verify_multisig_attestation(ms, &keys)?;
            if ms.threshold < threshold {
                return Err(StorageError::Forbidden(format!(
                    "package '{}' requires {}-of-N multisig threshold",
                    name, threshold
                )));
            }
        } else if threshold > 1 {
            return Err(StorageError::Forbidden(format!(
                "package '{}' requires {}-of-N multisig attestation",
                name, threshold
            )));
        }
        if let Some(bundle) = &inspection.proof_bundle {
            bundle.verify_integrity()?;
        }
        let pkg_class = if inspection.manifest.package.class == PackageClass::Weave {
            inspection.inferred_class
        } else {
            inspection.manifest.package.class
        };
        if self.strict_knot_purity && pkg_class == PackageClass::Knot {
            let text_files = extract_archive_text_files(archive_bytes)?;
            let src_vec: Vec<(String, String)> = text_files.into_iter().collect();
            let purity_issues = check_knot_purity(&src_vec);
            if !purity_issues.is_empty() {
                return Err(StorageError::InvalidInput(format!(
                    "knot purity violation: {}",
                    purity_issues.join("; ")
                )));
            }
        }
        if self.strict_class_immutability {
            let prev_raw: Option<String> = {
                let conn = self.conn.lock().unwrap();
                conn.query_row(
                    "SELECT index_json FROM versions WHERE package_name = ?1 ORDER BY seq DESC LIMIT 1",
                    params![name],
                    |r| r.get(0),
                )
                .optional()?
            };
            if let Some(raw) = prev_raw {
                if let Ok(prev_entry) = serde_json::from_str::<IndexEntry>(&raw) {
                    if prev_entry.class != pkg_class {
                        let new_major = semver::Version::parse(&vers).map(|v| v.major).unwrap_or(0);
                        let old_major = semver::Version::parse(&prev_entry.vers)
                            .map(|v| v.major)
                            .unwrap_or(0);
                        if new_major <= old_major {
                            return Err(StorageError::ClassChangeConflict {
                                name: name.clone(),
                                version: vers.clone(),
                                previous_class: prev_entry.class.to_string(),
                                new_class: pkg_class.to_string(),
                            });
                        }
                    }
                }
            }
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
        let signer_pk = attestation.as_ref().map(|a| a.signer_pubkey.clone());
        let mut entry = IndexEntry {
            name: name.clone(),
            vers: vers.clone(),
            class: pkg_class,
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
            tlog_index: None,
            multisig,
        };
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

            let tlog_entry = append_tlog_unlocked(
                &conn,
                TlogEventKind::Publish,
                &format!("{}@{}", name, vers),
                &inspection.checksum,
                signer_pk.as_deref(),
            )?;
            entry.tlog_index = Some(tlog_entry.index);
            let entry_json = serde_json::to_string(&entry)?;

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
        let kind = if yanked {
            TlogEventKind::Yank
        } else {
            TlogEventKind::Unyank
        };
        let _ = append_tlog_unlocked(
            &conn,
            kind,
            &format!("{}@{}", name, version),
            &entry.cksum,
            None,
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

    pub fn record_download(&self, name: &str, version: &str) -> Result<(), StorageError> {
        let now = utc_now_rfc3339();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE packages SET downloads = downloads + 1 WHERE name = ?1",
            params![name],
        )?;
        conn.execute(
            "INSERT INTO download_events (package_name, version, downloaded_at) VALUES (?1, ?2, ?3)",
            params![name, version, now],
        )?;
        Ok(())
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
            c
        };
        self.blobs.get(&cksum)
    }

    pub fn search(
        &self,
        query: &str,
        constraint: Option<&str>,
        class_filter: Option<PackageClass>,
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
                let c_low = c.to_ascii_lowercase();
                let matches_name = latest
                    .exported_constraints
                    .iter()
                    .any(|ec| ec.to_ascii_lowercase().contains(&c_low));
                let matches_def = latest.constraint_defs.iter().any(|(k, v)| {
                    k.to_ascii_lowercase().contains(&c_low)
                        || v.to_ascii_lowercase().contains(&c_low)
                });
                if !matches_name && !matches_def {
                    continue;
                }
            }
            if let Some(cf) = class_filter {
                if latest.class != cf {
                    continue;
                }
            }
            results.push(PackageSummary {
                name,
                latest_version: latest.vers,
                class: latest.class,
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
        let pkg_class = versions
            .last()
            .map(|v| v.class)
            .unwrap_or(PackageClass::Weave);
        Ok(PackageDetailResponse {
            name: name.to_string(),
            class: pkg_class,
            description,
            license,
            repository,
            downloads: downloads as u64,
            versions,
        })
    }

    pub fn class_stats(&self) -> Result<ClassStats, StorageError> {
        let mut by_class = BTreeMap::new();
        by_class.insert(PackageClass::Knot, 0usize);
        by_class.insert(PackageClass::Strand, 0usize);
        by_class.insert(PackageClass::Weave, 0usize);

        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT (SELECT v.index_json FROM versions v WHERE v.package_name = p.name ORDER BY v.seq DESC LIMIT 1) FROM packages p",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, Option<String>>(0))?;
        let mut total = 0usize;
        for row in rows {
            if let Some(raw) = row? {
                if let Ok(entry) = serde_json::from_str::<IndexEntry>(&raw) {
                    total += 1;
                    *by_class.entry(entry.class).or_insert(0) += 1;
                }
            }
        }
        Ok(ClassStats { total, by_class })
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
        if adv.signer_pubkey.is_some() || adv.signature_hex.is_some() {
            verify_advisory_signature(&adv)?;
        }
        let conn = self.conn.lock().unwrap();
        let json = serde_json::to_string(&adv)?;
        let payload_hash = format!(
            "blake3:{}",
            hex::encode(blake3::hash(json.as_bytes()).as_bytes())
        );
        conn.execute(
            "INSERT INTO advisories (id, package, advisory_json, published_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET package = excluded.package, advisory_json = excluded.advisory_json, published_at = excluded.published_at",
            params![adv.id, adv.package, json, adv.published_at],
        )?;
        let _ = append_tlog_unlocked(
            &conn,
            TlogEventKind::Advisory,
            &format!("{}:{}", adv.id, adv.package),
            &payload_hash,
            adv.signer_pubkey.as_deref(),
        )?;
        Ok(adv)
    }

    pub fn tlog_checkpoint(&self) -> Result<TlogCheckpoint, StorageError> {
        let conn = self.conn.lock().unwrap();
        let leaves = read_tlog_leaf_hashes_unlocked(&conn)?;
        let root_hash = merkle_root(&leaves)?;
        Ok(TlogCheckpoint {
            tree_size: leaves.len() as u64,
            root_hash,
            timestamp_utc: utc_now_rfc3339(),
        })
    }

    pub fn tlog_list(&self, limit: usize) -> Result<Vec<TlogEntry>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt =
            conn.prepare("SELECT entry_json FROM tlog_entries ORDER BY idx DESC LIMIT ?1")?;
        let rows = stmt.query_map(params![limit as i64], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str::<TlogEntry>(&r?)?);
        }
        Ok(out)
    }

    pub fn tlog_inclusion_proof(&self, index: u64) -> Result<InclusionProof, StorageError> {
        let conn = self.conn.lock().unwrap();
        let leaves = read_tlog_leaf_hashes_unlocked(&conn)?;
        Ok(build_inclusion_proof(&leaves, index)?)
    }

    pub fn tlog_consistency_proof(
        &self,
        first_size: u64,
        second_size: u64,
    ) -> Result<ConsistencyProof, StorageError> {
        let conn = self.conn.lock().unwrap();
        let leaves = read_tlog_leaf_hashes_unlocked(&conn)?;
        if second_size as usize > leaves.len() {
            return Err(StorageError::InvalidInput(format!(
                "requested second_size {} exceeds tree_size {}",
                second_size,
                leaves.len()
            )));
        }
        Ok(build_consistency_proof(
            &leaves[..second_size as usize],
            first_size,
        )?)
    }

    pub fn register_maintainer_key(
        &self,
        key_id: &str,
        owner: &str,
        pubkey_hex: &str,
    ) -> Result<MaintainerKeyRecord, StorageError> {
        let raw = hex::decode(pubkey_hex.trim())
            .map_err(|e| StorageError::InvalidInput(format!("invalid pubkey hex: {}", e)))?;
        if raw.len() != 32 {
            return Err(StorageError::InvalidInput(
                "Ed25519 pubkey_hex must be 32 bytes (64 hex chars)".to_string(),
            ));
        }
        let created_at = utc_now_rfc3339();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO maintainer_keys (key_id, owner, pubkey_hex, created_at, revoked_at, replaced_by)
             VALUES (?1, ?2, ?3, ?4, NULL, NULL)",
            params![key_id, owner, pubkey_hex, created_at],
        )?;
        Ok(MaintainerKeyRecord {
            key_id: key_id.to_string(),
            owner: owner.to_string(),
            pubkey_hex: pubkey_hex.to_string(),
            created_at,
            revoked_at: None,
            replaced_by: None,
        })
    }

    pub fn rotate_maintainer_key(
        &self,
        old_key_id: &str,
        new_key_id: &str,
        new_pubkey_hex: &str,
    ) -> Result<MaintainerKeyRecord, StorageError> {
        let raw = hex::decode(new_pubkey_hex.trim())
            .map_err(|e| StorageError::InvalidInput(format!("invalid pubkey hex: {}", e)))?;
        if raw.len() != 32 {
            return Err(StorageError::InvalidInput(
                "Ed25519 pubkey_hex must be 32 bytes (64 hex chars)".to_string(),
            ));
        }
        let now = utc_now_rfc3339();
        let conn = self.conn.lock().unwrap();
        let owner: Option<String> = conn
            .query_row(
                "SELECT owner FROM maintainer_keys WHERE key_id = ?1",
                params![old_key_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(owner) = owner else {
            return Err(StorageError::NotFound(format!("key '{}'", old_key_id)));
        };
        conn.execute(
            "UPDATE maintainer_keys SET revoked_at = COALESCE(revoked_at, ?1), replaced_by = ?2 WHERE key_id = ?3",
            params![now, new_key_id, old_key_id],
        )?;
        conn.execute(
            "INSERT INTO maintainer_keys (key_id, owner, pubkey_hex, created_at, revoked_at, replaced_by)
             VALUES (?1, ?2, ?3, ?4, NULL, NULL)",
            params![new_key_id, owner, new_pubkey_hex, now],
        )?;
        let payload_hash = format!(
            "blake3:{}",
            hex::encode(blake3::hash(new_pubkey_hex.as_bytes()).as_bytes())
        );
        let _ = append_tlog_unlocked(
            &conn,
            TlogEventKind::KeyRotate,
            &format!("{}->{}", old_key_id, new_key_id),
            &payload_hash,
            Some(new_pubkey_hex),
        )?;
        Ok(MaintainerKeyRecord {
            key_id: new_key_id.to_string(),
            owner,
            pubkey_hex: new_pubkey_hex.to_string(),
            created_at: now,
            revoked_at: None,
            replaced_by: None,
        })
    }

    pub fn revoke_maintainer_key(&self, key_id: &str) -> Result<MaintainerKeyRecord, StorageError> {
        let now = utc_now_rfc3339();
        let conn = self.conn.lock().unwrap();
        let updated = conn.execute(
            "UPDATE maintainer_keys SET revoked_at = COALESCE(revoked_at, ?1) WHERE key_id = ?2",
            params![now, key_id],
        )?;
        if updated == 0 {
            return Err(StorageError::NotFound(format!("key '{}'", key_id)));
        }
        let rec = conn.query_row(
            "SELECT key_id, owner, pubkey_hex, created_at, revoked_at, replaced_by
             FROM maintainer_keys WHERE key_id = ?1",
            params![key_id],
            |r| {
                Ok(MaintainerKeyRecord {
                    key_id: r.get(0)?,
                    owner: r.get(1)?,
                    pubkey_hex: r.get(2)?,
                    created_at: r.get(3)?,
                    revoked_at: r.get(4)?,
                    replaced_by: r.get(5)?,
                })
            },
        )?;
        let payload_hash = format!(
            "blake3:{}",
            hex::encode(blake3::hash(rec.pubkey_hex.as_bytes()).as_bytes())
        );
        let _ = append_tlog_unlocked(
            &conn,
            TlogEventKind::KeyRevoke,
            key_id,
            &payload_hash,
            Some(&rec.pubkey_hex),
        )?;
        Ok(rec)
    }

    pub fn list_maintainer_keys(&self) -> Result<Vec<MaintainerKeyRecord>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT key_id, owner, pubkey_hex, created_at, revoked_at, replaced_by
             FROM maintainer_keys ORDER BY created_at ASC, key_id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(MaintainerKeyRecord {
                key_id: r.get(0)?,
                owner: r.get(1)?,
                pubkey_hex: r.get(2)?,
                created_at: r.get(3)?,
                revoked_at: r.get(4)?,
                replaced_by: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn set_multisig_threshold(
        &self,
        target: &str,
        threshold: usize,
    ) -> Result<(), StorageError> {
        if threshold == 0 {
            return Err(StorageError::InvalidInput(
                "multisig threshold must be >= 1".to_string(),
            ));
        }
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO multisig_policies (target, threshold, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(target) DO UPDATE SET threshold = excluded.threshold, updated_at = excluded.updated_at",
            params![target, threshold as i64, utc_now_rfc3339()],
        )?;
        Ok(())
    }

    pub fn get_multisig_threshold(&self, target: &str) -> Result<usize, StorageError> {
        let conn = self.conn.lock().unwrap();
        let t: Option<i64> = conn
            .query_row(
                "SELECT threshold FROM multisig_policies WHERE target = ?1",
                params![target],
                |r| r.get(0),
            )
            .optional()?;
        Ok(t.unwrap_or(1).max(1) as usize)
    }

    pub fn health_stats(&self) -> Result<HealthStats, StorageError> {
        let conn = self.conn.lock().unwrap();
        let package_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM packages", [], |r| r.get(0))?;
        let version_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM versions", [], |r| r.get(0))?;
        let advisory_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM advisories", [], |r| r.get(0))?;
        let total_downloads: i64 = conn.query_row(
            "SELECT COALESCE(SUM(downloads), 0) FROM packages",
            [],
            |r| r.get(0),
        )?;
        let cutoff = format_unix_rfc3339(utc_now_unix_secs().saturating_sub(30 * 86_400));
        let monthly_events: i64 = conn.query_row(
            "SELECT COUNT(*) FROM download_events WHERE downloaded_at >= ?1",
            params![cutoff],
            |r| r.get(0),
        )?;
        let monthly_downloads = if monthly_events > 0 || total_downloads <= 0 {
            monthly_events as u64
        } else {
            total_downloads as u64
        };

        let mut verified_count = 0usize;
        let mut knot_count = 0usize;
        let mut strand_count = 0usize;
        let mut weave_count = 0usize;
        let mut stmt = conn.prepare(
            "SELECT (SELECT v.index_json FROM versions v
                     WHERE v.package_name = p.name ORDER BY v.seq DESC LIMIT 1) AS latest_json
             FROM packages p",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, Option<String>>(0))?;
        for row in rows {
            let Some(raw) = row? else {
                continue;
            };
            if let Ok(entry) = serde_json::from_str::<IndexEntry>(&raw) {
                if !entry.yanked && entry.proof_receipt_hash.is_some() {
                    verified_count += 1;
                }
                match entry.class {
                    PackageClass::Knot => knot_count += 1,
                    PackageClass::Strand => strand_count += 1,
                    PackageClass::Weave => weave_count += 1,
                }
            }
        }

        Ok(HealthStats {
            status: "ok".to_string(),
            package_count: package_count as usize,
            version_count: version_count as usize,
            advisory_count: advisory_count as usize,
            monthly_downloads,
            total_downloads: total_downloads.max(0) as u64,
            verified_count,
            knot_count,
            strand_count,
            weave_count,
        })
    }

    pub fn list_constraints(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ConstraintIndexEntry>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT p.name,
                    (SELECT v.index_json FROM versions v
                     WHERE v.package_name = p.name ORDER BY v.seq DESC LIMIT 1) AS latest_json
             FROM packages p ORDER BY p.name ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
        })?;

        let q_low = query.to_ascii_lowercase();
        let mut out = Vec::new();
        for r in rows {
            let (pkg_name, latest_opt) = r?;
            let Some(latest_raw) = latest_opt else {
                continue;
            };
            let latest: IndexEntry = serde_json::from_str(&latest_raw)?;
            let mut seen = BTreeSet::new();
            for c in &latest.exported_constraints {
                seen.insert(c.clone());
            }
            for c in latest.constraint_defs.keys() {
                seen.insert(c.clone());
            }
            for c_name in seen {
                let expr = latest
                    .constraint_defs
                    .get(&c_name)
                    .cloned()
                    .unwrap_or_default();
                if !q_low.is_empty()
                    && !c_name.to_ascii_lowercase().contains(&q_low)
                    && !expr.to_ascii_lowercase().contains(&q_low)
                    && !pkg_name.to_ascii_lowercase().contains(&q_low)
                {
                    continue;
                }
                out.push(ConstraintIndexEntry {
                    constraint: c_name,
                    expression: expr,
                    package: pkg_name.clone(),
                    version: latest.vers.clone(),
                    proof_verified: latest.proof_receipt_hash.is_some(),
                });
            }
        }
        out.sort_by(|a, b| {
            a.constraint
                .cmp(&b.constraint)
                .then_with(|| a.package.cmp(&b.package))
        });
        out.truncate(limit);
        Ok(out)
    }

    pub fn reverse_dependencies(&self, name: &str) -> Result<Vec<ReverseDepRecord>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT p.name,
                    (SELECT v.index_json FROM versions v
                     WHERE v.package_name = p.name ORDER BY v.seq DESC LIMIT 1) AS latest_json
             FROM packages p ORDER BY p.name ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (pkg_name, latest_opt) = r?;
            if pkg_name == name {
                continue;
            }
            let Some(latest_raw) = latest_opt else {
                continue;
            };
            let latest: IndexEntry = serde_json::from_str(&latest_raw)?;
            for dep in &latest.deps {
                if dep.name == name {
                    out.push(ReverseDepRecord {
                        package: pkg_name.clone(),
                        version: latest.vers.clone(),
                        req: dep.req.clone(),
                        required_constraints: dep.required_constraints.clone(),
                    });
                }
            }
        }
        Ok(out)
    }

    pub fn dependency_graph(
        &self,
        name: &str,
        version: &str,
    ) -> Result<PackageGraphResponse, StorageError> {
        let detail = self.get_package_detail(name)?;
        let root_entry = detail
            .versions
            .iter()
            .find(|v| v.vers == version)
            .cloned()
            .ok_or_else(|| StorageError::NotFound(format!("{}@{}", name, version)))?;

        let root_id = format!("{}@{}", root_entry.name, root_entry.vers);
        let mut nodes_map: BTreeMap<String, GraphNode> = BTreeMap::new();
        let mut edges: Vec<GraphEdge> = Vec::new();
        let mut name_versions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut parents_by_pkg: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut queue: std::collections::VecDeque<(IndexEntry, usize)> =
            std::collections::VecDeque::new();

        nodes_map.insert(
            root_id.clone(),
            GraphNode {
                id: root_id.clone(),
                name: root_entry.name.clone(),
                version: root_entry.vers.clone(),
                class: root_entry.class,
                depth: 0,
                yanked: root_entry.yanked,
                diamond: false,
                exported_constraints: root_entry.exported_constraints.clone(),
            },
        );
        name_versions
            .entry(root_entry.name.clone())
            .or_default()
            .insert(root_entry.vers.clone());
        queue.push_back((root_entry, 0));

        while let Some((curr, depth)) = queue.pop_front() {
            if depth >= 16 || nodes_map.len() >= 1_500 {
                continue;
            }
            let from_id = format!("{}@{}", curr.name, curr.vers);
            for dep in &curr.deps {
                parents_by_pkg
                    .entry(dep.name.clone())
                    .or_default()
                    .insert(from_id.clone());
                let Ok(dep_detail) = self.get_package_detail(&dep.name) else {
                    continue;
                };
                let req = semver::VersionReq::parse(&dep.req).ok();
                let chosen = dep_detail
                    .versions
                    .iter()
                    .rev()
                    .find(|v| {
                        !v.yanked
                            && req.as_ref().is_none_or(|r| {
                                semver::Version::parse(&v.vers).is_ok_and(|pv| r.matches(&pv))
                            })
                    })
                    .or_else(|| dep_detail.versions.last())
                    .cloned();
                let Some(target) = chosen else {
                    continue;
                };
                let to_id = format!("{}@{}", target.name, target.vers);
                edges.push(GraphEdge {
                    from: from_id.clone(),
                    to: to_id.clone(),
                    req: dep.req.clone(),
                    required_constraints: dep.required_constraints.clone(),
                });
                name_versions
                    .entry(target.name.clone())
                    .or_default()
                    .insert(target.vers.clone());
                if !nodes_map.contains_key(&to_id) {
                    nodes_map.insert(
                        to_id.clone(),
                        GraphNode {
                            id: to_id,
                            name: target.name.clone(),
                            version: target.vers.clone(),
                            class: target.class,
                            depth: depth + 1,
                            yanked: target.yanked,
                            diamond: false,
                            exported_constraints: target.exported_constraints.clone(),
                        },
                    );
                    queue.push_back((target, depth + 1));
                }
            }
        }

        for node in nodes_map.values_mut() {
            let multi_ver = name_versions.get(&node.name).is_some_and(|vs| vs.len() > 1);
            let multi_parent = parents_by_pkg
                .get(&node.name)
                .is_some_and(|ps| ps.len() > 1);
            node.diamond = multi_ver || multi_parent;
        }

        Ok(PackageGraphResponse {
            root: root_id,
            nodes: nodes_map.into_values().collect(),
            edges,
        })
    }

    pub fn diff_versions(
        &self,
        name: &str,
        from_ver: &str,
        to_ver: &str,
    ) -> Result<VersionDiffResponse, StorageError> {
        let detail = self.get_package_detail(name)?;
        let old_entry = detail
            .versions
            .iter()
            .find(|v| v.vers == from_ver)
            .ok_or_else(|| StorageError::NotFound(format!("{}@{}", name, from_ver)))?;
        let new_entry = detail
            .versions
            .iter()
            .find(|v| v.vers == to_ver)
            .ok_or_else(|| StorageError::NotFound(format!("{}@{}", name, to_ver)))?;

        if from_ver == to_ver {
            let sigs = parse_sigs_from_entry(old_entry);
            return Ok(VersionDiffResponse {
                package: name.to_string(),
                from_version: from_ver.to_string(),
                to_version: to_ver.to_string(),
                compat: loom_core::compare_contracts(&sigs, &sigs),
                file_diffs: Vec::new(),
            });
        }

        let old_bytes = self.blobs.get(&old_entry.cksum)?;
        let new_bytes = self.blobs.get(&new_entry.cksum)?;
        let old_files = loom_core::extract_archive_text_files(&old_bytes)?;
        let new_files = loom_core::extract_archive_text_files(&new_bytes)?;

        let old_sigs = parse_sigs_from_entry(old_entry);
        let new_sigs = parse_sigs_from_entry(new_entry);
        let compat = loom_core::compare_contracts(&old_sigs, &new_sigs);

        let mut all_paths = BTreeSet::new();
        for p in old_files.keys() {
            all_paths.insert(p.clone());
        }
        for p in new_files.keys() {
            all_paths.insert(p.clone());
        }

        let mut file_diffs = Vec::new();
        for p in all_paths {
            let old_txt = old_files.get(&p).map(String::as_str).unwrap_or("");
            let new_txt = new_files.get(&p).map(String::as_str).unwrap_or("");
            if old_txt == new_txt {
                continue;
            }
            file_diffs.push(FileDiffEntry {
                path: p,
                lines: compute_line_diff(old_txt, new_txt),
            });
        }

        Ok(VersionDiffResponse {
            package: name.to_string(),
            from_version: from_ver.to_string(),
            to_version: to_ver.to_string(),
            compat,
            file_diffs,
        })
    }

    pub fn build_package_docs_from_files(
        name: &str,
        version: &str,
        detail: &PackageDetailResponse,
        entry: &IndexEntry,
        files: BTreeMap<String, String>,
    ) -> PackageDocsResponse {
        let is_license_name = |path: &str| {
            let base = path
                .trim_start_matches("./")
                .rsplit('/')
                .next()
                .unwrap_or(path)
                .to_ascii_uppercase();
            matches!(
                base.as_str(),
                "LICENSE"
                    | "LICENSE.MD"
                    | "LICENSE.TXT"
                    | "LICENSE-MIT"
                    | "LICENSE-APACHE"
                    | "COPYING"
            )
        };

        let readme = files
            .iter()
            .find(|(k, _)| {
                let b = k.trim_start_matches("./").rsplit('/').next().unwrap_or(k);
                b.eq_ignore_ascii_case("README.md") || b.eq_ignore_ascii_case("README")
            })
            .map(|(_, v)| v.clone());

        let changelog = files
            .iter()
            .find(|(k, _)| {
                let b = k.trim_start_matches("./").rsplit('/').next().unwrap_or(k);
                b.eq_ignore_ascii_case("CHANGELOG.md")
                    || b.eq_ignore_ascii_case("CHANGELOG")
                    || b.eq_ignore_ascii_case("CHANGES.md")
            })
            .map(|(_, v)| v.clone());

        let html = files
            .iter()
            .find(|(k, _)| {
                let c = k.trim_start_matches("./");
                c.eq_ignore_ascii_case("META/docs.html")
                    || c.eq_ignore_ascii_case("docs/index.html")
                    || c.eq_ignore_ascii_case("doc/index.html")
                    || c.eq_ignore_ascii_case("index.html")
            })
            .map(|(_, v)| v.clone());

        let mut license_files = BTreeMap::new();
        let mut modules = Vec::new();
        for (path, src) in files {
            let clean = path.trim_start_matches("./").to_string();
            if is_license_name(&clean) {
                license_files.insert(clean.clone(), src.clone());
            }
            if !clean.ends_with(".vyl") && !clean.ends_with(".vylspec") {
                continue;
            }
            let declarations: Vec<String> = src
                .lines()
                .map(str::trim)
                .filter(|l| {
                    l.starts_with("state ")
                        || l.starts_with("constraint ")
                        || l.starts_with("invariant ")
                        || l.starts_with("fn ")
                        || l.starts_with("pub fn ")
                        || l.starts_with("type ")
                        || l.starts_with("struct ")
                        || l.starts_with("enum ")
                })
                .map(str::to_string)
                .collect();
            modules.push(DocModule {
                path: clean,
                declarations,
                source: src,
            });
        }

        PackageDocsResponse {
            package: name.to_string(),
            version: version.to_string(),
            readme,
            constraint_defs: entry.constraint_defs.clone(),
            modules,
            license: detail.license.clone(),
            license_files,
            changelog,
            dependencies: entry.deps.clone(),
            repository: detail.repository.clone(),
            html,
        }
    }

    pub fn package_docs(
        &self,
        name: &str,
        version: &str,
    ) -> Result<PackageDocsResponse, StorageError> {
        let detail = self.get_package_detail(name)?;
        let entry = detail
            .versions
            .iter()
            .find(|v| v.vers == version)
            .ok_or_else(|| StorageError::NotFound(format!("{}@{}", name, version)))?;
        let bytes = self.blobs.get(&entry.cksum)?;
        let files = loom_core::extract_archive_text_files(&bytes)?;
        Ok(Self::build_package_docs_from_files(
            name, version, &detail, entry, files,
        ))
    }

    pub fn register_user(
        &self,
        handle: &str,
        email: &str,
        name: &str,
        password: &str,
    ) -> Result<UserAccount, StorageError> {
        let h = normalize_user_handle(handle)?;
        let em = email.trim().to_ascii_lowercase();
        if !em.contains('@') || !em.contains('.') || em.len() < 5 {
            return Err(StorageError::InvalidInput(
                "a valid email address is required".to_string(),
            ));
        }
        if password.len() < 8 {
            return Err(StorageError::InvalidInput(
                "password must be at least 8 characters".to_string(),
            ));
        }
        let display_name = if name.trim().is_empty() {
            h.clone()
        } else {
            name.trim().to_string()
        };
        let pw_hash = hash_password(password);
        let created_at = utc_now_rfc3339();
        let conn = self.conn.lock().unwrap();
        let exists_handle: Option<String> = conn
            .query_row(
                "SELECT handle FROM users WHERE handle = ?1",
                params![&h],
                |r| r.get(0),
            )
            .optional()?;
        if exists_handle.is_some() {
            return Err(StorageError::InvalidInput(format!(
                "handle '{}' is already taken",
                h
            )));
        }
        let exists_email: Option<String> = conn
            .query_row(
                "SELECT handle FROM users WHERE email = ?1",
                params![&em],
                |r| r.get(0),
            )
            .optional()?;
        if exists_email.is_some() {
            return Err(StorageError::InvalidInput(
                "an account with this email already exists".to_string(),
            ));
        }
        conn.execute(
            "INSERT INTO users (handle, email, name, password_hash, provider, verified, bio, website, company, location, avatar_url, locale, google_sync_enabled, totp_enabled, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, 'password', 0, '', '', '', '', '', '', 0, 0, ?5, ?5)",
            params![&h, &em, &display_name, &pw_hash, &created_at],
        )?;
        Ok(UserAccount {
            handle: h,
            email: em,
            name: display_name,
            provider: "password".to_string(),
            verified: false,
            bio: String::new(),
            website: String::new(),
            company: String::new(),
            location: String::new(),
            avatar_url: String::new(),
            locale: String::new(),
            totp_enabled: false,
            has_password: true,
            google_sync_enabled: false,
            google_last_synced_at: None,
            created_at: created_at.clone(),
            updated_at: created_at,
        })
    }

    pub fn authenticate_user_password(
        &self,
        identifier: &str,
        password: &str,
    ) -> Result<UserAccount, StorageError> {
        let id_clean = identifier.trim().to_ascii_lowercase();
        if id_clean.is_empty() || password.is_empty() {
            return Err(StorageError::Unauthorized(
                "email/handle and password are required".to_string(),
            ));
        }
        let now = utc_now_rfc3339();
        let conn = self.conn.lock().unwrap();
        let row: Option<(UserAccount, Option<String>, i64, Option<String>)> = conn
            .query_row(
                "SELECT handle, email, name, password_hash, provider, verified, bio, website, company, location, avatar_url, locale, totp_enabled, google_sync_enabled, google_last_synced_at, created_at, updated_at, failed_login_attempts, locked_until
                 FROM users WHERE email = ?1 OR handle = ?1",
                params![&id_clean],
                |r| {
                    let pw: Option<String> = r.get(3)?;
                    let has_password = pw.is_some();
                    Ok((
                        UserAccount {
                            handle: r.get(0)?,
                            email: r.get(1)?,
                            name: r.get(2)?,
                            provider: r.get(4)?,
                            verified: r.get::<_, i64>(5)? != 0,
                            bio: r.get(6)?,
                            website: r.get(7)?,
                            company: r.get(8)?,
                            location: r.get(9)?,
                            avatar_url: r.get(10)?,
                            locale: r.get(11)?,
                            totp_enabled: r.get::<_, i64>(12)? != 0,
                            has_password,
                            google_sync_enabled: r.get::<_, i64>(13)? != 0,
                            google_last_synced_at: r.get(14)?,
                            created_at: r.get(15)?,
                            updated_at: r.get(16)?,
                        },
                        pw,
                        r.get(17)?,
                        r.get(18)?,
                    ))
                },
            )
            .optional()?;
        let Some((account, pw_hash, failed_attempts, locked_until)) = row else {
            return Err(StorageError::Unauthorized(
                "invalid handle/email or password".to_string(),
            ));
        };
        if let Some(until) = locked_until {
            if until > now {
                return Err(StorageError::Unauthorized(
                    "account temporarily locked due to repeated failed sign-in attempts; try again later".to_string(),
                ));
            }
        }
        let Some(stored) = pw_hash else {
            return Err(StorageError::Unauthorized(
                "this account uses Google Sign-In; use Sign in with Google".to_string(),
            ));
        };
        if !verify_password(password, &stored) {
            let next_attempts = failed_attempts + 1;
            let next_lock: Option<String> = if next_attempts >= 5 {
                Some(utc_now_plus_secs_rfc3339(900))
            } else {
                None
            };
            let _ = conn.execute(
                "UPDATE users SET failed_login_attempts = ?1, locked_until = ?2 WHERE handle = ?3",
                params![next_attempts, next_lock, &account.handle],
            );
            return Err(StorageError::Unauthorized(
                "invalid handle/email or password".to_string(),
            ));
        }
        let _ = conn.execute(
            "UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE handle = ?1",
            params![&account.handle],
        );
        Ok(account)
    }

    pub fn upsert_google_user(
        &self,
        email: &str,
        name: Option<&str>,
    ) -> Result<UserAccount, StorageError> {
        self.upsert_oauth_user_and_identity(
            "google",
            email.trim(),
            "",
            email,
            true,
            name.unwrap_or(""),
            "",
            "",
            "",
            None,
            None,
        )
    }

    pub fn create_user_session(
        &self,
        handle: &str,
        ttl_secs: u64,
    ) -> Result<(String, UserAccount), StorageError> {
        self.create_user_session_with_agent(handle, ttl_secs, "")
    }

    pub fn create_user_session_with_agent(
        &self,
        handle: &str,
        ttl_secs: u64,
        user_agent: &str,
    ) -> Result<(String, UserAccount), StorageError> {
        let (tok, acct, _) =
            self.create_user_session_full(handle, ttl_secs, user_agent, "", false)?;
        Ok((tok, acct))
    }

    pub fn create_user_session_full(
        &self,
        handle: &str,
        ttl_secs: u64,
        user_agent: &str,
        ip_hint: &str,
        sudo_verified: bool,
    ) -> Result<(String, UserAccount, SessionMeta), StorageError> {
        let raw_token = generate_random_token("loom_sess_", 24);
        let token_hash = blake3::hash(raw_token.as_bytes()).to_hex().to_string();
        let sess_id = generate_random_token("sess_", 8);
        let csrf_token = generate_random_token("csrf_", 16);
        let created_at = utc_now_rfc3339();
        let expires_at = utc_now_plus_secs_rfc3339(ttl_secs);
        let sudo_at = if sudo_verified {
            Some(created_at.clone())
        } else {
            None
        };
        let ua: String = user_agent.trim().chars().take(160).collect();
        let ip: String = ip_hint.trim().chars().take(64).collect();
        let conn = self.conn.lock().unwrap();
        let account = query_user_by_handle_unlocked(&conn, handle)?
            .ok_or_else(|| StorageError::NotFound(format!("user '{}' not found", handle)))?;
        conn.execute(
            "INSERT INTO user_sessions (token_hash, id, user_handle, created_at, expires_at, user_agent, ip_hint, last_seen_at, sudo_verified_at, csrf_token)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                token_hash,
                &sess_id,
                &account.handle,
                &created_at,
                expires_at,
                ua,
                ip,
                &created_at,
                &sudo_at,
                &csrf_token
            ],
        )?;
        Ok((
            raw_token,
            account,
            SessionMeta {
                session_id: sess_id,
                csrf_token,
                sudo_verified_at: sudo_at,
            },
        ))
    }

    pub fn authenticate_user_session(&self, raw_token: &str) -> Result<UserAccount, StorageError> {
        let (acct, _) = self.authenticate_user_session_detail(raw_token)?;
        Ok(acct)
    }

    pub fn authenticate_user_session_detail(
        &self,
        raw_token: &str,
    ) -> Result<(UserAccount, SessionMeta), StorageError> {
        let tok = raw_token.trim();
        if tok.is_empty() {
            return Err(StorageError::Unauthorized(
                "missing session token".to_string(),
            ));
        }
        let token_hash = blake3::hash(tok.as_bytes()).to_hex().to_string();
        let now = utc_now_rfc3339();
        let conn = self.conn.lock().unwrap();
        let row: Option<(UserAccount, String, SessionMeta)> = conn
            .query_row(
                "SELECT u.handle, u.email, u.name, u.password_hash, u.provider, u.verified, u.bio, u.website, u.company, u.location, u.avatar_url, u.locale, u.totp_enabled, u.google_sync_enabled, u.google_last_synced_at, u.created_at, u.updated_at, s.expires_at, s.id, s.csrf_token, s.sudo_verified_at
                 FROM user_sessions s
                 JOIN users u ON u.handle = s.user_handle
                 WHERE s.token_hash = ?1",
                params![&token_hash],
                |r| {
                    let pw: Option<String> = r.get(3)?;
                    let sid: String = r.get(18)?;
                    Ok((
                        UserAccount {
                            handle: r.get(0)?,
                            email: r.get(1)?,
                            name: r.get(2)?,
                            provider: r.get(4)?,
                            verified: r.get::<_, i64>(5)? != 0,
                            bio: r.get(6)?,
                            website: r.get(7)?,
                            company: r.get(8)?,
                            location: r.get(9)?,
                            avatar_url: r.get(10)?,
                            locale: r.get(11)?,
                            totp_enabled: r.get::<_, i64>(12)? != 0,
                            has_password: pw.is_some(),
                            google_sync_enabled: r.get::<_, i64>(13)? != 0,
                            google_last_synced_at: r.get(14)?,
                            created_at: r.get(15)?,
                            updated_at: r.get(16)?,
                        },
                        r.get(17)?,
                        SessionMeta {
                            session_id: if sid.is_empty() {
                                token_hash.chars().take(12).collect()
                            } else {
                                sid
                            },
                            csrf_token: r.get(19)?,
                            sudo_verified_at: r.get(20)?,
                        },
                    ))
                },
            )
            .optional()?;
        let Some((account, expires_at, meta)) = row else {
            return Err(StorageError::Unauthorized(
                "invalid or expired session".to_string(),
            ));
        };
        if expires_at <= now {
            let _ = conn.execute(
                "DELETE FROM user_sessions WHERE token_hash = ?1",
                params![token_hash],
            );
            return Err(StorageError::Unauthorized("session expired".to_string()));
        }
        let _ = conn.execute(
            "UPDATE user_sessions SET last_seen_at = ?1 WHERE token_hash = ?2",
            params![now, token_hash],
        );
        Ok((account, meta))
    }

    pub fn authenticate_api_token_user(
        &self,
        raw_token: &str,
    ) -> Result<(UserAccount, SessionMeta, TokenInfo), StorageError> {
        let info = self.authenticate_token(raw_token)?;
        let conn = self.conn.lock().unwrap();
        let account: Option<UserAccount> = conn
            .query_row(
                "SELECT handle, email, name, password_hash, provider, verified, bio, website, company, location, avatar_url, locale, totp_enabled, google_sync_enabled, google_last_synced_at, created_at, updated_at
                 FROM users
                 WHERE handle = ?1",
                params![&info.subject],
                |r| {
                    let pw: Option<String> = r.get(3)?;
                    Ok(UserAccount {
                        handle: r.get(0)?,
                        email: r.get(1)?,
                        name: r.get(2)?,
                        provider: r.get(4)?,
                        verified: r.get::<_, i64>(5)? != 0,
                        bio: r.get(6)?,
                        website: r.get(7)?,
                        company: r.get(8)?,
                        location: r.get(9)?,
                        avatar_url: r.get(10)?,
                        locale: r.get(11)?,
                        totp_enabled: r.get::<_, i64>(12)? != 0,
                        has_password: pw.is_some(),
                        google_sync_enabled: r.get::<_, i64>(13)? != 0,
                        google_last_synced_at: r.get(14)?,
                        created_at: r.get(15)?,
                        updated_at: r.get(16)?,
                    })
                },
            )
            .optional()?;
        let Some(acct) = account else {
            return Err(StorageError::Unauthorized(
                "token owner account not found".to_string(),
            ));
        };
        let meta = SessionMeta {
            session_id: format!("token:{}", info.id),
            csrf_token: String::new(),
            sudo_verified_at: Some(utc_now_rfc3339()),
        };
        Ok((acct, meta, info))
    }

    pub fn mark_session_sudo_verified(&self, raw_token: &str) -> Result<String, StorageError> {
        let token_hash = blake3::hash(raw_token.trim().as_bytes())
            .to_hex()
            .to_string();
        let now = utc_now_rfc3339();
        let conn = self.conn.lock().unwrap();
        let updated = conn.execute(
            "UPDATE user_sessions SET sudo_verified_at = ?1 WHERE token_hash = ?2",
            params![&now, &token_hash],
        )?;
        if updated == 0 {
            return Err(StorageError::Unauthorized("session not found".to_string()));
        }
        Ok(now)
    }

    pub fn revoke_user_session_by_id(
        &self,
        handle: &str,
        session_id: &str,
    ) -> Result<bool, StorageError> {
        let conn = self.conn.lock().unwrap();
        let deleted = conn.execute(
            "DELETE FROM user_sessions WHERE user_handle = ?1 AND (id = ?2 OR substr(token_hash, 1, 12) = ?2)",
            params![handle, session_id],
        )?;
        Ok(deleted > 0)
    }

    pub fn revoke_user_session(&self, raw_token: &str) -> Result<(), StorageError> {
        let token_hash = blake3::hash(raw_token.trim().as_bytes())
            .to_hex()
            .to_string();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM user_sessions WHERE token_hash = ?1",
            params![token_hash],
        )?;
        Ok(())
    }

    pub fn list_user_sessions(
        &self,
        handle: &str,
        current_raw_token: Option<&str>,
    ) -> Result<Vec<UserSessionInfo>, StorageError> {
        let cur_hash = current_raw_token
            .map(|t| blake3::hash(t.trim().as_bytes()).to_hex().to_string())
            .unwrap_or_default();
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT token_hash, id, created_at, expires_at, last_seen_at, user_agent, ip_hint, sudo_verified_at
             FROM user_sessions WHERE user_handle = ?1 ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map(params![handle], |r| {
            let hash: String = r.get(0)?;
            let sid: String = r.get(1)?;
            Ok(UserSessionInfo {
                id: if sid.is_empty() {
                    hash.chars().take(12).collect()
                } else {
                    sid
                },
                created_at: r.get(2)?,
                expires_at: r.get(3)?,
                last_seen_at: r.get(4)?,
                user_agent: r.get(5)?,
                ip_hint: r.get(6)?,
                sudo_verified_at: r.get(7)?,
                current: !cur_hash.is_empty() && hash == cur_hash,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn revoke_other_user_sessions(
        &self,
        handle: &str,
        keep_raw_token: &str,
    ) -> Result<usize, StorageError> {
        let keep_hash = blake3::hash(keep_raw_token.trim().as_bytes())
            .to_hex()
            .to_string();
        let conn = self.conn.lock().unwrap();
        let deleted = conn.execute(
            "DELETE FROM user_sessions WHERE user_handle = ?1 AND token_hash != ?2",
            params![handle, keep_hash],
        )?;
        Ok(deleted)
    }

    pub fn update_user_profile(
        &self,
        current_handle: &str,
        new_handle: &str,
        name: &str,
        bio: &str,
        website: &str,
    ) -> Result<UserAccount, StorageError> {
        let current = self.get_user_by_handle(current_handle)?.ok_or_else(|| {
            StorageError::NotFound(format!("user '{}' not found", current_handle))
        })?;
        self.update_user_profile_full(
            current_handle,
            new_handle,
            name,
            bio,
            website,
            &current.company,
            &current.location,
            current.google_sync_enabled,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_user_profile_full(
        &self,
        current_handle: &str,
        new_handle: &str,
        name: &str,
        bio: &str,
        website: &str,
        company: &str,
        location: &str,
        google_sync_enabled: bool,
    ) -> Result<UserAccount, StorageError> {
        let target_handle = normalize_user_handle(new_handle)?;
        let clean_name = name.trim();
        if clean_name.is_empty() || clean_name.len() > 80 {
            return Err(StorageError::InvalidInput(
                "display name must be 1-80 characters".to_string(),
            ));
        }
        let clean_bio = bio.trim();
        if clean_bio.len() > 280 {
            return Err(StorageError::InvalidInput(
                "bio must be 280 characters or fewer".to_string(),
            ));
        }
        let clean_company: String = company.trim().chars().take(80).collect();
        let clean_location: String = location.trim().chars().take(80).collect();
        let raw_web = website.trim();
        let clean_web = if raw_web.is_empty() {
            String::new()
        } else if raw_web.starts_with("https://") || raw_web.starts_with("http://") {
            raw_web.to_string()
        } else if raw_web.contains("://") || raw_web.to_ascii_lowercase().starts_with("javascript:")
        {
            return Err(StorageError::InvalidInput(
                "website URL must use https:// or http://".to_string(),
            ));
        } else {
            format!("https://{}", raw_web)
        };
        let now = utc_now_rfc3339();

        let mut conn = self.conn.lock().unwrap();
        if target_handle != current_handle {
            let taken: Option<String> = conn
                .query_row(
                    "SELECT handle FROM users WHERE handle = ?1",
                    params![&target_handle],
                    |r| r.get(0),
                )
                .optional()?;
            if taken.is_some() {
                return Err(StorageError::InvalidInput(format!(
                    "handle '{}' is already taken",
                    target_handle
                )));
            }
            conn.execute_batch("PRAGMA foreign_keys=OFF;")?;
            let res: Result<(), StorageError> = (|| {
                let tx = conn.transaction()?;
                tx.execute(
                    "UPDATE users SET handle = ?1, name = ?2, bio = ?3, website = ?4, company = ?5, location = ?6, google_sync_enabled = ?7, updated_at = ?8 WHERE handle = ?9",
                    params![
                        &target_handle,
                        clean_name,
                        clean_bio,
                        clean_web,
                        clean_company,
                        clean_location,
                        i64::from(google_sync_enabled),
                        &now,
                        current_handle
                    ],
                )?;
                for sql in [
                    "UPDATE owners SET owner = ?1 WHERE owner = ?2",
                    "UPDATE user_sessions SET user_handle = ?1 WHERE user_handle = ?2",
                    "UPDATE two_factor_challenges SET user_handle = ?1 WHERE user_handle = ?2",
                    "UPDATE tokens SET subject = ?1 WHERE subject = ?2",
                    "UPDATE oauth_identities SET user_handle = ?1 WHERE user_handle = ?2",
                    "UPDATE totp_recovery_codes SET user_handle = ?1 WHERE user_handle = ?2",
                    "UPDATE ssh_ed25519_keys SET user_handle = ?1 WHERE user_handle = ?2",
                    "UPDATE audit_events SET user_handle = ?1 WHERE user_handle = ?2",
                ] {
                    tx.execute(sql, params![&target_handle, current_handle])?;
                }
                tx.commit()?;
                Ok(())
            })();
            let _ = conn.execute_batch("PRAGMA foreign_keys=ON;");
            res?;
        } else {
            conn.execute(
                "UPDATE users SET name = ?1, bio = ?2, website = ?3, company = ?4, location = ?5, google_sync_enabled = ?6, updated_at = ?7 WHERE handle = ?8",
                params![
                    clean_name,
                    clean_bio,
                    clean_web,
                    clean_company,
                    clean_location,
                    i64::from(google_sync_enabled),
                    &now,
                    current_handle
                ],
            )?;
        }
        query_user_by_handle_unlocked(&conn, &target_handle)?
            .ok_or_else(|| StorageError::NotFound(format!("user '{}' not found", target_handle)))
    }

    pub fn change_user_password(
        &self,
        handle: &str,
        current_password: Option<&str>,
        new_password: &str,
        keep_session_token: Option<&str>,
    ) -> Result<(), StorageError> {
        if new_password.len() < 8 {
            return Err(StorageError::InvalidInput(
                "new password must be at least 8 characters".to_string(),
            ));
        }
        let conn = self.conn.lock().unwrap();
        let existing_hash: Option<String> = conn
            .query_row(
                "SELECT password_hash FROM users WHERE handle = ?1",
                params![handle],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        if let Some(ref stored) = existing_hash {
            let cur = current_password.unwrap_or("");
            if !verify_password(cur, stored) {
                return Err(StorageError::Unauthorized(
                    "current password is incorrect".to_string(),
                ));
            }
        }
        let next_hash = hash_password(new_password);
        conn.execute(
            "UPDATE users SET password_hash = ?1, failed_login_attempts = 0, locked_until = NULL WHERE handle = ?2",
            params![next_hash, handle],
        )?;
        if let Some(keep) = keep_session_token {
            let keep_hash = blake3::hash(keep.trim().as_bytes()).to_hex().to_string();
            conn.execute(
                "DELETE FROM user_sessions WHERE user_handle = ?1 AND token_hash != ?2",
                params![handle, keep_hash],
            )?;
        }
        Ok(())
    }

    pub fn begin_totp_setup(&self, handle: &str) -> Result<(String, String), StorageError> {
        let (secret, _manual, uri, _qr) = self.begin_totp_setup_full(handle)?;
        Ok((secret, uri))
    }

    pub fn begin_totp_setup_full(
        &self,
        handle: &str,
    ) -> Result<(String, String, String, String), StorageError> {
        let secret = generate_totp_secret();
        let manual = format_totp_manual_key(&secret);
        let uri = build_totp_uri(handle, &secret);
        let qr_svg = render_totp_qr_svg(&uri)?;
        let enc = encrypt_secret(&self.aead_key, &secret)?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE users SET totp_secret = NULL, totp_secret_enc = ?1, totp_enabled = 0 WHERE handle = ?2",
            params![&enc, handle],
        )?;
        Ok((secret, manual, uri, qr_svg))
    }

    pub fn enable_totp(&self, handle: &str, code: &str) -> Result<Vec<String>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let row: Option<(Option<String>, Option<String>)> = conn
            .query_row(
                "SELECT totp_secret_enc, totp_secret FROM users WHERE handle = ?1",
                params![handle],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let sec = match row {
            Some((Some(enc), _)) => decrypt_secret(&self.aead_key, &enc)?,
            Some((None, Some(plain))) => plain,
            _ => {
                return Err(StorageError::InvalidInput(
                    "Two-Step Verification setup has not been started".to_string(),
                ));
            }
        };
        if !verify_totp_code(&sec, code, utc_now_unix_secs()) {
            return Err(StorageError::Unauthorized(
                "That 6-digit code didn't match. Check your authenticator app and try again."
                    .to_string(),
            ));
        }
        let (plain_codes, hashed_codes) = generate_salted_recovery_codes(10);
        conn.execute(
            "DELETE FROM totp_recovery_codes WHERE user_handle = ?1",
            params![handle],
        )?;
        for h in &hashed_codes {
            let cid = generate_random_token("rc_", 8);
            conn.execute(
                "INSERT INTO totp_recovery_codes (id, user_handle, code_hash, used_at) VALUES (?1, ?2, ?3, NULL)",
                params![cid, handle, h],
            )?;
        }
        conn.execute(
            "UPDATE users SET totp_enabled = 1, recovery_codes_json = '[]' WHERE handle = ?1",
            params![handle],
        )?;
        Ok(plain_codes)
    }

    pub fn regenerate_recovery_codes(&self, handle: &str) -> Result<Vec<String>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let enabled: bool = conn
            .query_row(
                "SELECT totp_enabled FROM users WHERE handle = ?1",
                params![handle],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .unwrap_or(0)
            != 0;
        if !enabled {
            return Err(StorageError::InvalidInput(
                "Turn on Two-Step Verification before generating backup codes.".to_string(),
            ));
        }
        let (plain_codes, hashed_codes) = generate_salted_recovery_codes(10);
        conn.execute(
            "DELETE FROM totp_recovery_codes WHERE user_handle = ?1",
            params![handle],
        )?;
        for h in &hashed_codes {
            let cid = generate_random_token("rc_", 8);
            conn.execute(
                "INSERT INTO totp_recovery_codes (id, user_handle, code_hash, used_at) VALUES (?1, ?2, ?3, NULL)",
                params![cid, handle, h],
            )?;
        }
        Ok(plain_codes)
    }

    pub fn disable_totp(&self, handle: &str, code: &str) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        if !verify_user_2fa_unlocked(&conn, &self.aead_key, handle, code)? {
            return Err(StorageError::Unauthorized(
                "That verification or backup code didn't match.".to_string(),
            ));
        }
        conn.execute(
            "DELETE FROM totp_recovery_codes WHERE user_handle = ?1",
            params![handle],
        )?;
        conn.execute(
            "UPDATE users SET totp_secret = NULL, totp_secret_enc = NULL, totp_enabled = 0, recovery_codes_json = '[]' WHERE handle = ?1",
            params![handle],
        )?;
        Ok(())
    }

    pub fn verify_user_2fa_code(&self, handle: &str, code: &str) -> Result<bool, StorageError> {
        let conn = self.conn.lock().unwrap();
        verify_user_2fa_unlocked(&conn, &self.aead_key, handle, code)
    }

    pub fn create_2fa_challenge(&self, handle: &str) -> Result<String, StorageError> {
        let mut rand_bytes = [0u8; 24];
        OsRng.fill_bytes(&mut rand_bytes);
        let raw = format!("loom_2fa_{}", hex::encode(rand_bytes));
        let hash = blake3::hash(raw.as_bytes()).to_hex().to_string();
        let expires_at = utc_now_plus_secs_rfc3339(300);
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO two_factor_challenges (challenge_hash, user_handle, expires_at) VALUES (?1, ?2, ?3)",
            params![hash, handle, expires_at],
        )?;
        Ok(raw)
    }

    pub fn verify_2fa_challenge(
        &self,
        challenge_token: &str,
        code: &str,
    ) -> Result<UserAccount, StorageError> {
        let hash = blake3::hash(challenge_token.trim().as_bytes())
            .to_hex()
            .to_string();
        let now = utc_now_rfc3339();
        let conn = self.conn.lock().unwrap();
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT user_handle, expires_at FROM two_factor_challenges WHERE challenge_hash = ?1",
                params![&hash],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((handle, expires_at)) = row else {
            return Err(StorageError::Unauthorized(
                "2FA challenge expired or invalid".to_string(),
            ));
        };
        if expires_at <= now {
            let _ = conn.execute(
                "DELETE FROM two_factor_challenges WHERE challenge_hash = ?1",
                params![&hash],
            );
            return Err(StorageError::Unauthorized(
                "2FA challenge expired; please sign in again".to_string(),
            ));
        }
        if !verify_user_2fa_unlocked(&conn, &self.aead_key, &handle, code)? {
            return Err(StorageError::Unauthorized(
                "invalid authenticator or recovery code".to_string(),
            ));
        }
        let _ = conn.execute(
            "DELETE FROM two_factor_challenges WHERE challenge_hash = ?1",
            params![&hash],
        );
        query_user_by_handle_unlocked(&conn, &handle)?
            .ok_or_else(|| StorageError::NotFound(format!("user '{}' not found", handle)))
    }

    pub fn get_user_by_handle(&self, handle: &str) -> Result<Option<UserAccount>, StorageError> {
        let h = handle.trim().trim_start_matches('@').to_ascii_lowercase();
        let conn = self.conn.lock().unwrap();
        query_user_by_handle_unlocked(&conn, &h)
    }

    pub fn packages_owned_by(&self, handle: &str) -> Result<Vec<PackageSummary>, StorageError> {
        let owned_targets: BTreeSet<String> = {
            let conn = self.conn.lock().unwrap();
            let mut stmt = conn.prepare("SELECT target FROM owners WHERE owner = ?1")?;
            let rows = stmt.query_map(params![handle], |r| r.get::<_, String>(0))?;
            let mut set = BTreeSet::new();
            for r in rows {
                set.insert(r?);
            }
            set
        };
        if owned_targets.is_empty() {
            return Ok(Vec::new());
        }
        let all = self.search("", None, None, 500)?;
        Ok(all
            .packages
            .into_iter()
            .filter(|p| owned_targets.contains(&p.name))
            .collect())
    }

    pub fn scopes_owned_by(&self, handle: &str) -> Result<Vec<String>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt =
            conn.prepare("SELECT target FROM owners WHERE owner = ?1 ORDER BY target ASC")?;
        let rows = stmt.query_map(params![handle], |r| r.get::<_, String>(0))?;
        let mut scopes = BTreeSet::new();
        for r in rows {
            let t = r?;
            if t.starts_with('@') {
                if let Some((scope, _)) = t.split_once('/') {
                    scopes.insert(scope.to_string());
                } else {
                    scopes.insert(t);
                }
            }
        }
        Ok(scopes.into_iter().collect())
    }

    pub fn create_oauth_state(
        &self,
        provider: &str,
        pkce_verifier: &str,
        nonce: &str,
        link_user_handle: Option<&str>,
        include_drive_scope: bool,
        return_to: &str,
    ) -> Result<String, StorageError> {
        let raw_state = generate_random_token("st_", 24);
        let state_hash = blake3::hash(raw_state.as_bytes()).to_hex().to_string();
        let expires_at = utc_now_plus_secs_rfc3339(600);
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO oauth_states (state_hash, provider, pkce_verifier, nonce, link_user_handle, include_drive_scope, return_to, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                state_hash,
                provider,
                pkce_verifier,
                nonce,
                link_user_handle,
                i64::from(include_drive_scope),
                return_to,
                expires_at
            ],
        )?;
        Ok(raw_state)
    }

    pub fn consume_oauth_state(
        &self,
        raw_state: &str,
        expected_provider: &str,
    ) -> Result<OAuthStateRecord, StorageError> {
        let state_hash = blake3::hash(raw_state.trim().as_bytes())
            .to_hex()
            .to_string();
        let now = utc_now_rfc3339();
        let conn = self.conn.lock().unwrap();
        let row: Option<(OAuthStateRecord, String)> = conn
            .query_row(
                "SELECT provider, pkce_verifier, nonce, link_user_handle, include_drive_scope, return_to, expires_at
                 FROM oauth_states WHERE state_hash = ?1",
                params![&state_hash],
                |r| {
                    Ok((
                        OAuthStateRecord {
                            provider: r.get(0)?,
                            pkce_verifier: r.get(1)?,
                            nonce: r.get(2)?,
                            link_user_handle: r.get(3)?,
                            include_drive_scope: r.get::<_, i64>(4)? != 0,
                            return_to: r.get(5)?,
                        },
                        r.get(6)?,
                    ))
                },
            )
            .optional()?;
        let _ = conn.execute(
            "DELETE FROM oauth_states WHERE state_hash = ?1",
            params![&state_hash],
        );
        let Some((rec, expires_at)) = row else {
            return Err(StorageError::Unauthorized(
                "Sign-in session expired or invalid. Please try again.".to_string(),
            ));
        };
        if rec.provider != expected_provider {
            return Err(StorageError::Unauthorized(
                "Sign-in provider mismatch.".to_string(),
            ));
        }
        if expires_at <= now {
            return Err(StorageError::Unauthorized(
                "Sign-in session expired. Please try again.".to_string(),
            ));
        }
        Ok(rec)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_oauth_user_and_identity(
        &self,
        provider: &str,
        provider_user_id: &str,
        provider_username: &str,
        email: &str,
        email_verified: bool,
        display_name: &str,
        avatar_url: &str,
        bio: &str,
        locale: &str,
        access_token_opt: Option<&str>,
        link_to_handle_opt: Option<&str>,
    ) -> Result<UserAccount, StorageError> {
        let em = email.trim().to_ascii_lowercase();
        let pid = provider_user_id.trim();
        if pid.is_empty() {
            return Err(StorageError::InvalidInput(
                "missing provider user id".to_string(),
            ));
        }
        let now = utc_now_rfc3339();
        let access_enc = match access_token_opt.map(str::trim).filter(|s| !s.is_empty()) {
            Some(tok) => Some(encrypt_secret(&self.aead_key, tok)?),
            None => None,
        };

        let conn = self.conn.lock().unwrap();
        let existing_owner: Option<String> = conn
            .query_row(
                "SELECT user_handle FROM oauth_identities WHERE provider = ?1 AND provider_user_id = ?2",
                params![provider, pid],
                |r| r.get(0),
            )
            .optional()?;

        let target_handle = if let Some(link_handle) = link_to_handle_opt {
            if let Some(ref owner) = existing_owner {
                if owner != link_handle {
                    return Err(StorageError::InvalidInput(format!(
                        "This {} account is already connected to another Loom profile.",
                        provider
                    )));
                }
            }
            link_handle.to_string()
        } else if let Some(owner) = existing_owner {
            owner
        } else if !em.is_empty() && email_verified {
            let by_email: Option<String> = conn
                .query_row(
                    "SELECT handle FROM users WHERE email = ?1",
                    params![&em],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(h) = by_email {
                h
            } else {
                create_oauth_user_unlocked(
                    &conn,
                    provider,
                    provider_username,
                    &em,
                    email_verified,
                    display_name,
                    avatar_url,
                    bio,
                    locale,
                    &now,
                )?
            }
        } else {
            create_oauth_user_unlocked(
                &conn,
                provider,
                provider_username,
                &em,
                email_verified,
                display_name,
                avatar_url,
                bio,
                locale,
                &now,
            )?
        };

        // Update user metadata if empty or verified
        if !avatar_url.trim().is_empty() {
            let _ = conn.execute(
                "UPDATE users SET avatar_url = CASE WHEN avatar_url = '' THEN ?1 ELSE avatar_url END, updated_at = ?2 WHERE handle = ?3",
                params![avatar_url.trim(), &now, &target_handle],
            );
        }
        if !locale.trim().is_empty() {
            let _ = conn.execute(
                "UPDATE users SET locale = ?1, updated_at = ?2 WHERE handle = ?3",
                params![locale.trim(), &now, &target_handle],
            );
        }
        if email_verified && !em.is_empty() {
            let _ = conn.execute(
                "UPDATE users SET verified = 1, updated_at = ?1 WHERE handle = ?2",
                params![&now, &target_handle],
            );
        }

        let ident_id = generate_random_token("oid_", 8);
        conn.execute(
            "INSERT INTO oauth_identities (id, user_handle, provider, provider_user_id, provider_username, email, avatar_url, access_token_enc, linked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(user_handle, provider) DO UPDATE SET
                 provider_user_id = excluded.provider_user_id,
                 provider_username = excluded.provider_username,
                 email = excluded.email,
                 avatar_url = excluded.avatar_url,
                 access_token_enc = COALESCE(excluded.access_token_enc, oauth_identities.access_token_enc),
                 linked_at = excluded.linked_at",
            params![
                ident_id,
                &target_handle,
                provider,
                pid,
                provider_username.trim(),
                &em,
                avatar_url.trim(),
                access_enc,
                &now
            ],
        )?;

        query_user_by_handle_unlocked(&conn, &target_handle)?
            .ok_or_else(|| StorageError::NotFound(format!("user '{}' not found", target_handle)))
    }

    pub fn list_oauth_identities(&self, handle: &str) -> Result<Vec<OAuthIdentity>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, user_handle, provider, provider_user_id, provider_username, email, avatar_url, linked_at
             FROM oauth_identities WHERE user_handle = ?1 ORDER BY provider ASC",
        )?;
        let rows = stmt.query_map(params![handle], |r| {
            Ok(OAuthIdentity {
                id: r.get(0)?,
                user_handle: r.get(1)?,
                provider: r.get(2)?,
                provider_user_id: r.get(3)?,
                provider_username: r.get(4)?,
                email: r.get(5)?,
                avatar_url: r.get(6)?,
                linked_at: r.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_google_access_token(&self, handle: &str) -> Result<Option<String>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let enc_opt: Option<String> = conn
            .query_row(
                "SELECT access_token_enc FROM oauth_identities WHERE user_handle = ?1 AND provider = 'google'",
                params![handle],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        match enc_opt {
            Some(enc) => Ok(Some(decrypt_secret(&self.aead_key, &enc)?)),
            None => Ok(None),
        }
    }

    pub fn unlink_oauth_identity(&self, handle: &str, provider: &str) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        let has_pw: bool = conn
            .query_row(
                "SELECT password_hash IS NOT NULL FROM users WHERE handle = ?1",
                params![handle],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .unwrap_or(0)
            != 0;
        let ident_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM oauth_identities WHERE user_handle = ?1",
            params![handle],
            |r| r.get(0),
        )?;
        let exists_target: i64 = conn.query_row(
            "SELECT COUNT(*) FROM oauth_identities WHERE user_handle = ?1 AND provider = ?2",
            params![handle, provider],
            |r| r.get(0),
        )?;
        if exists_target == 0 {
            return Err(StorageError::NotFound(format!(
                "No connected {} account found.",
                provider
            )));
        }
        let remaining = (ident_count - 1) + i64::from(has_pw);
        if remaining <= 0 {
            return Err(StorageError::InvalidInput(
                "You cannot disconnect your only sign-in method. Connect another account or set a password first.".to_string(),
            ));
        }
        conn.execute(
            "DELETE FROM oauth_identities WHERE user_handle = ?1 AND provider = ?2",
            params![handle, provider],
        )?;
        Ok(())
    }

    pub fn mark_google_synced(&self, handle: &str) -> Result<String, StorageError> {
        let now = utc_now_rfc3339();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE users SET google_sync_enabled = 1, google_last_synced_at = ?1, updated_at = ?1 WHERE handle = ?2",
            params![&now, handle],
        )?;
        Ok(now)
    }

    pub fn add_user_signing_key(
        &self,
        handle: &str,
        label: &str,
        public_key: &str,
    ) -> Result<UserSigningKey, StorageError> {
        let clean_label = label.trim();
        if clean_label.is_empty() || clean_label.len() > 80 {
            return Err(StorageError::InvalidInput(
                "Key label must be 1-80 characters.".to_string(),
            ));
        }
        let raw_bytes = parse_ed25519_public_key_bytes(public_key)?;
        let pub_hex = hex::encode(raw_bytes);
        let fingerprint = format!(
            "blake3:{}",
            hex::encode(blake3::hash(&raw_bytes).as_bytes())
        );
        let id = generate_random_token("key_", 8);
        let created_at = utc_now_rfc3339();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO ssh_ed25519_keys (id, user_handle, label, public_key, fingerprint, created_at, revoked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
            params![&id, handle, clean_label, &pub_hex, &fingerprint, &created_at],
        )?;
        let _ = conn.execute(
            "INSERT OR IGNORE INTO maintainer_keys (key_id, owner, pubkey_hex, created_at, revoked_at, replaced_by)
             VALUES (?1, ?2, ?3, ?4, NULL, NULL)",
            params![&id, handle, &pub_hex, &created_at],
        );
        Ok(UserSigningKey {
            id,
            user_handle: handle.to_string(),
            label: clean_label.to_string(),
            public_key: pub_hex,
            fingerprint,
            created_at,
            revoked_at: None,
        })
    }

    pub fn list_user_signing_keys(
        &self,
        handle: &str,
    ) -> Result<Vec<UserSigningKey>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, user_handle, label, public_key, fingerprint, created_at, revoked_at
             FROM ssh_ed25519_keys WHERE user_handle = ?1 AND revoked_at IS NULL ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map(params![handle], |r| {
            Ok(UserSigningKey {
                id: r.get(0)?,
                user_handle: r.get(1)?,
                label: r.get(2)?,
                public_key: r.get(3)?,
                fingerprint: r.get(4)?,
                created_at: r.get(5)?,
                revoked_at: r.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn revoke_user_signing_key(&self, handle: &str, key_id: &str) -> Result<(), StorageError> {
        let now = utc_now_rfc3339();
        let conn = self.conn.lock().unwrap();
        let updated = conn.execute(
            "UPDATE ssh_ed25519_keys SET revoked_at = ?1 WHERE id = ?2 AND user_handle = ?3 AND revoked_at IS NULL",
            params![&now, key_id, handle],
        )?;
        if updated == 0 {
            return Err(StorageError::NotFound(format!("signing key '{}'", key_id)));
        }
        let _ = conn.execute(
            "UPDATE maintainer_keys SET revoked_at = COALESCE(revoked_at, ?1) WHERE key_id = ?2 AND owner = ?3",
            params![&now, key_id, handle],
        );
        Ok(())
    }

    pub fn append_user_audit_event(
        &self,
        handle: &str,
        event_type: &str,
        summary: &str,
    ) -> Result<UserAuditEvent, StorageError> {
        let created_at = utc_now_rfc3339();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO audit_events (user_handle, event_type, summary, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![handle, event_type, summary, &created_at],
        )?;
        let id = conn.last_insert_rowid();
        Ok(UserAuditEvent {
            id,
            user_handle: handle.to_string(),
            event_type: event_type.to_string(),
            summary: summary.to_string(),
            created_at,
        })
    }

    pub fn list_user_audit_events(
        &self,
        handle: &str,
        limit: usize,
    ) -> Result<Vec<UserAuditEvent>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, user_handle, event_type, summary, created_at
             FROM audit_events WHERE user_handle = ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![handle, limit as i64], |r| {
            Ok(UserAuditEvent {
                id: r.get(0)?,
                user_handle: r.get(1)?,
                event_type: r.get(2)?,
                summary: r.get(3)?,
                created_at: r.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn delete_user_account(&self, handle: &str) -> Result<(), StorageError> {
        let now = utc_now_rfc3339();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE tokens SET revoked_at = COALESCE(revoked_at, ?1) WHERE subject = ?2",
            params![&now, handle],
        )?;
        tx.execute(
            "UPDATE maintainer_keys SET revoked_at = COALESCE(revoked_at, ?1) WHERE owner = ?2",
            params![&now, handle],
        )?;
        tx.execute("DELETE FROM owners WHERE owner = ?1", params![handle])?;
        tx.execute(
            "DELETE FROM audit_events WHERE user_handle = ?1",
            params![handle],
        )?;
        let deleted = tx.execute("DELETE FROM users WHERE handle = ?1", params![handle])?;
        if deleted == 0 {
            return Err(StorageError::NotFound(format!("user '{}'", handle)));
        }
        tx.commit()?;
        Ok(())
    }

    pub fn check_github_package_available(
        &self,
        user_handle: &str,
        package_name: &str,
        version: &str,
    ) -> Result<(), StorageError> {
        let conn = self.conn.lock().unwrap();
        let ver_exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM versions WHERE package_name = ?1 AND version = ?2",
                params![package_name, version],
                |r| r.get(0),
            )
            .optional()?;
        if ver_exists.is_some() {
            return Err(StorageError::AlreadyPublished {
                name: package_name.to_string(),
                version: version.to_string(),
            });
        }
        let mut stmt = conn.prepare("SELECT owner FROM owners WHERE target = ?1")?;
        let owners: Vec<String> = stmt
            .query_map(params![package_name], |r| r.get(0))?
            .filter_map(Result::ok)
            .collect();
        if !owners.is_empty() && !owners.iter().any(|o| o == user_handle) {
            return Err(StorageError::Forbidden(format!(
                "Package name '{}' is already maintained by another developer.",
                package_name
            )));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_github_package_listing(
        &self,
        user_handle: &str,
        package_name: &str,
        version: &str,
        pkg_class: PackageClass,
        description: &str,
        license: Option<&str>,
        repo_url: &str,
        release_tag: &str,
        commit_sha: &str,
        download_url: &str,
        blake3_hash: &str,
        status: &str,
        pr_url: Option<&str>,
        exported_constraints: Vec<String>,
        constraint_defs: BTreeMap<String, String>,
        proof_receipt_hash: Option<String>,
        deps: Vec<IndexDep>,
    ) -> Result<GitHubPackageListing, StorageError> {
        self.check_github_package_available(user_handle, package_name, version)?;

        let id = generate_random_token("ghp_", 8);
        let now = utc_now_rfc3339();
        let class_str = pkg_class.to_string();

        let mut entry = IndexEntry {
            name: package_name.to_string(),
            vers: version.to_string(),
            class: pkg_class,
            deps,
            cksum: blake3_hash.to_string(),
            exported_constraints,
            constraint_defs,
            contract_hashes: BTreeMap::new(),
            proof_receipt_hash,
            yanked: false,
            yanked_reason: None,
            published_at: now.clone(),
            attestation: None,
            tlog_index: None,
            multisig: None,
        };

        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;

        let tlog_entry = append_tlog_unlocked(
            &tx,
            TlogEventKind::Publish,
            &format!("{}@{}", package_name, version),
            blake3_hash,
            None,
        )?;
        entry.tlog_index = Some(tlog_entry.index);
        let entry_json = serde_json::to_string(&entry)?;

        let next_seq: i64 = tx.query_row(
            "SELECT COALESCE(MAX(seq), 0) + 1 FROM versions WHERE package_name = ?1",
            params![package_name],
            |r| r.get(0),
        )?;

        tx.execute(
            "INSERT INTO packages (name, description, license, repository, keywords_json, downloads, updated_at)
             VALUES (?1, ?2, ?3, ?4, '[]', 0, ?5)
             ON CONFLICT(name) DO UPDATE SET
                 description = excluded.description,
                 license = excluded.license,
                 repository = excluded.repository,
                 updated_at = excluded.updated_at",
            params![package_name, description, license, repo_url, &now],
        )?;
        tx.execute(
            "INSERT INTO versions (package_name, version, seq, index_json, cksum, yanked, published_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
            params![package_name, version, next_seq, entry_json, blake3_hash, &now],
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO owners (target, owner, role) VALUES (?1, ?2, 'maintainer')",
            params![package_name, user_handle],
        )?;
        tx.execute(
            "INSERT INTO github_package_listings (id, user_handle, package_name, version, class, description, license, repo_url, release_tag, commit_sha, download_url, blake3_hash, status, pr_url, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                &id,
                user_handle,
                package_name,
                version,
                &class_str,
                description,
                license,
                repo_url,
                release_tag,
                commit_sha,
                download_url,
                blake3_hash,
                status,
                pr_url,
                &now
            ],
        )?;
        tx.commit()?;

        Ok(GitHubPackageListing {
            id,
            user_handle: user_handle.to_string(),
            package_name: package_name.to_string(),
            version: version.to_string(),
            class: class_str,
            description: description.to_string(),
            license: license.map(str::to_string),
            repo_url: repo_url.to_string(),
            release_tag: release_tag.to_string(),
            commit_sha: commit_sha.to_string(),
            download_url: download_url.to_string(),
            blake3_hash: blake3_hash.to_string(),
            status: status.to_string(),
            pr_url: pr_url.map(str::to_string),
            created_at: now,
        })
    }

    pub fn list_github_package_listings_for_user(
        &self,
        user_handle: &str,
    ) -> Result<Vec<GitHubPackageListing>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, user_handle, package_name, version, class, description, license, repo_url, release_tag, commit_sha, download_url, blake3_hash, status, pr_url, created_at
             FROM github_package_listings WHERE user_handle = ?1 ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map(params![user_handle], |r| {
            Ok(GitHubPackageListing {
                id: r.get(0)?,
                user_handle: r.get(1)?,
                package_name: r.get(2)?,
                version: r.get(3)?,
                class: r.get(4)?,
                description: r.get(5)?,
                license: r.get(6)?,
                repo_url: r.get(7)?,
                release_tag: r.get(8)?,
                commit_sha: r.get(9)?,
                download_url: r.get(10)?,
                blake3_hash: r.get(11)?,
                status: r.get(12)?,
                pr_url: r.get(13)?,
                created_at: r.get(14)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_latest_github_listing_for_package(
        &self,
        package_name: &str,
    ) -> Result<Option<GitHubPackageListing>, StorageError> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, user_handle, package_name, version, class, description, license, repo_url, release_tag, commit_sha, download_url, blake3_hash, status, pr_url, created_at
             FROM github_package_listings WHERE package_name = ?1 ORDER BY created_at DESC LIMIT 1",
            params![package_name],
            |r| {
                Ok(GitHubPackageListing {
                    id: r.get(0)?,
                    user_handle: r.get(1)?,
                    package_name: r.get(2)?,
                    version: r.get(3)?,
                    class: r.get(4)?,
                    description: r.get(5)?,
                    license: r.get(6)?,
                    repo_url: r.get(7)?,
                    release_tag: r.get(8)?,
                    commit_sha: r.get(9)?,
                    download_url: r.get(10)?,
                    blake3_hash: r.get(11)?,
                    status: r.get(12)?,
                    pr_url: r.get(13)?,
                    created_at: r.get(14)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn list_unverified_github_listings(
        &self,
    ) -> Result<Vec<GitHubPackageListing>, StorageError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT g.id, g.user_handle, g.package_name, g.version, g.class, g.description, g.license, g.repo_url, g.release_tag, g.commit_sha, g.download_url, g.blake3_hash, g.status, g.pr_url, g.created_at, v.index_json
             FROM github_package_listings g
             JOIN versions v ON v.package_name = g.package_name AND v.version = g.version
             ORDER BY g.created_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                GitHubPackageListing {
                    id: r.get(0)?,
                    user_handle: r.get(1)?,
                    package_name: r.get(2)?,
                    version: r.get(3)?,
                    class: r.get(4)?,
                    description: r.get(5)?,
                    license: r.get(6)?,
                    repo_url: r.get(7)?,
                    release_tag: r.get(8)?,
                    commit_sha: r.get(9)?,
                    download_url: r.get(10)?,
                    blake3_hash: r.get(11)?,
                    status: r.get(12)?,
                    pr_url: r.get(13)?,
                    created_at: r.get(14)?,
                },
                r.get::<_, String>(15)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (listing, idx_raw) = row?;
            if let Ok(entry) = serde_json::from_str::<IndexEntry>(&idx_raw) {
                if entry.proof_receipt_hash.is_none() {
                    out.push(listing);
                }
            }
        }
        Ok(out)
    }

    pub fn update_version_proof_receipt_hash(
        &self,
        name: &str,
        version: &str,
        proof_receipt_hash: &str,
    ) -> Result<bool, StorageError> {
        let conn = self.conn.lock().unwrap();
        let raw_opt: Option<String> = conn
            .query_row(
                "SELECT index_json FROM versions WHERE package_name = ?1 AND version = ?2",
                params![name, version],
                |r| r.get(0),
            )
            .optional()?;
        let Some(raw) = raw_opt else {
            return Ok(false);
        };
        let mut entry: IndexEntry = serde_json::from_str(&raw)?;
        entry.proof_receipt_hash = Some(proof_receipt_hash.to_string());
        let updated_json = serde_json::to_string(&entry)?;
        conn.execute(
            "UPDATE versions SET index_json = ?1 WHERE package_name = ?2 AND version = ?3",
            params![updated_json, name, version],
        )?;
        Ok(true)
    }
}

pub fn is_sudo_fresh(sudo_verified_at: Option<&str>, window_secs: u64) -> bool {
    let Some(ts) = sudo_verified_at.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let Some(verified_secs) = parse_rfc3339_unix_secs(ts) else {
        return false;
    };
    let now = utc_now_unix_secs();
    now.saturating_sub(verified_secs) <= window_secs
}

fn parse_rfc3339_unix_secs(s: &str) -> Option<u64> {
    let date_time = s.strip_suffix('Z')?;
    let (date, time) = date_time.split_once('T')?;
    let mut dp = date.split('-');
    let year: i64 = dp.next()?.parse().ok()?;
    let month: u32 = dp.next()?.parse().ok()?;
    let day: u32 = dp.next()?.parse().ok()?;
    let mut tp = time.split(':');
    let hour: u64 = tp.next()?.parse().ok()?;
    let min: u64 = tp.next()?.parse().ok()?;
    let sec_str = tp.next()?.split('.').next()?;
    let sec: u64 = sec_str.parse().ok()?;
    // Howard Hinnant civil_from_days inverse
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as i64;
    let doy = ((153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + day as i64 - 1) as u64;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + (doe as i64) - 719468;
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86_400 + hour * 3600 + min * 60 + sec)
}

fn parse_ed25519_public_key_bytes(raw: &str) -> Result<[u8; 32], StorageError> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("ssh-ed25519 ") {
        let b64 = rest.split_whitespace().next().unwrap_or("");
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        let decoded = STANDARD
            .decode(b64)
            .map_err(|e| StorageError::InvalidInput(format!("invalid ssh-ed25519 key: {}", e)))?;
        // OpenSSH wire format: 4-byte len + "ssh-ed25519" + 4-byte len + 32-byte pubkey
        if decoded.len() >= 32 {
            let tail = &decoded[decoded.len() - 32..];
            let arr: [u8; 32] = tail.try_into().map_err(|_| {
                StorageError::InvalidInput("invalid Ed25519 public key length".to_string())
            })?;
            return Ok(arr);
        }
    }
    let bytes = hex::decode(trimmed).map_err(|_| {
        StorageError::InvalidInput(
            "Public key must be 64 hex characters or an ssh-ed25519 key.".to_string(),
        )
    })?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        StorageError::InvalidInput("Ed25519 public key must be 32 bytes.".to_string())
    })?;
    Ok(arr)
}

fn load_or_create_aead_key(data_dir: &Path) -> Result<[u8; 32], StorageError> {
    let key_path = data_dir.join(".loom-aead.key");
    if key_path.is_file() {
        let raw = std::fs::read_to_string(&key_path)?;
        if let Ok(bytes) = hex::decode(raw.trim()) {
            if let Ok(arr) = <[u8; 32]>::try_from(bytes) {
                return Ok(arr);
            }
        }
    }
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    let _ = std::fs::write(&key_path, hex::encode(key));
    Ok(key)
}

#[allow(clippy::too_many_arguments)]
fn create_oauth_user_unlocked(
    conn: &Connection,
    provider: &str,
    provider_username: &str,
    email: &str,
    email_verified: bool,
    display_name: &str,
    avatar_url: &str,
    bio: &str,
    locale: &str,
    now: &str,
) -> Result<String, StorageError> {
    let seed = format!(
        "{}:{}:{}:{}:{}",
        generate_random_token("", 16),
        provider,
        provider_username,
        email,
        now
    );
    let mut attempt = 0u32;
    let mut handle = generate_procedural_handle(seed.as_bytes(), attempt);
    while conn
        .query_row(
            "SELECT 1 FROM users WHERE handle = ?1",
            params![&handle],
            |r| r.get::<_, i64>(0),
        )
        .optional()?
        .is_some()
    {
        attempt += 1;
        handle = generate_procedural_handle(seed.as_bytes(), attempt);
    }
    let clean_name = if display_name.trim().is_empty() {
        handle.clone()
    } else {
        display_name.trim().chars().take(80).collect()
    };
    let clean_bio: String = bio.trim().chars().take(280).collect();
    let effective_email = if email.is_empty() {
        format!("{}+{}@users.noreply.veyll.dev", handle, provider)
    } else {
        email.to_string()
    };
    conn.execute(
        "INSERT INTO users (handle, email, name, password_hash, provider, verified, bio, website, company, location, avatar_url, locale, google_sync_enabled, totp_enabled, created_at, updated_at)
         VALUES (?1, ?2, ?3, NULL, ?4, ?5, ?6, '', '', '', ?7, ?8, 0, 0, ?9, ?9)",
        params![
            &handle,
            &effective_email,
            &clean_name,
            provider,
            i64::from(email_verified),
            clean_bio,
            avatar_url.trim(),
            locale.trim(),
            now
        ],
    )?;
    Ok(handle)
}

fn normalize_user_handle(handle: &str) -> Result<String, StorageError> {
    let h = handle.trim().trim_start_matches('@').to_ascii_lowercase();
    if h.len() < 3
        || h.len() > 32
        || !h
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
        || h.starts_with('-')
        || h.ends_with('-')
    {
        return Err(StorageError::InvalidInput(
            "handle must be 3-32 chars using a-z, 0-9, '-', or '_'".to_string(),
        ));
    }
    Ok(h)
}

fn query_user_by_handle_unlocked(
    conn: &Connection,
    handle: &str,
) -> Result<Option<UserAccount>, StorageError> {
    let row = conn
        .query_row(
            "SELECT handle, email, name, password_hash, provider, verified, bio, website, company, location, avatar_url, locale, totp_enabled, google_sync_enabled, google_last_synced_at, created_at, updated_at
             FROM users WHERE handle = ?1",
            params![handle],
            |r| {
                let pw: Option<String> = r.get(3)?;
                Ok(UserAccount {
                    handle: r.get(0)?,
                    email: r.get(1)?,
                    name: r.get(2)?,
                    provider: r.get(4)?,
                    verified: r.get::<_, i64>(5)? != 0,
                    bio: r.get(6)?,
                    website: r.get(7)?,
                    company: r.get(8)?,
                    location: r.get(9)?,
                    avatar_url: r.get(10)?,
                    locale: r.get(11)?,
                    totp_enabled: r.get::<_, i64>(12)? != 0,
                    has_password: pw.is_some(),
                    google_sync_enabled: r.get::<_, i64>(13)? != 0,
                    google_last_synced_at: r.get(14)?,
                    created_at: r.get(15)?,
                    updated_at: r.get(16)?,
                })
            },
        )
        .optional()?;
    Ok(row)
}

fn verify_user_2fa_unlocked(
    conn: &Connection,
    aead_key: &[u8; 32],
    handle: &str,
    code: &str,
) -> Result<bool, StorageError> {
    let row: Option<(Option<String>, Option<String>, String)> = conn
        .query_row(
            "SELECT totp_secret_enc, totp_secret, recovery_codes_json FROM users WHERE handle = ?1",
            params![handle],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((enc_opt, secret_opt, codes_json)) = row else {
        return Ok(false);
    };
    let secret = if let Some(enc) = enc_opt {
        decrypt_secret(aead_key, &enc).ok()
    } else {
        secret_opt
    };
    if let Some(sec) = secret {
        if verify_totp_code(&sec, code, utc_now_unix_secs()) {
            return Ok(true);
        }
    }

    let mut stmt = conn.prepare(
        "SELECT id, code_hash FROM totp_recovery_codes WHERE user_handle = ?1 AND used_at IS NULL",
    )?;
    let rows = stmt.query_map(params![handle], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    let mut matched_id: Option<String> = None;
    for r in rows {
        let (id, hash) = r?;
        if verify_salted_recovery_code(code, &hash) {
            matched_id = Some(id);
            break;
        }
    }
    drop(stmt);
    if let Some(cid) = matched_id {
        let now = utc_now_rfc3339();
        conn.execute(
            "UPDATE totp_recovery_codes SET used_at = ?1 WHERE id = ?2",
            params![now, cid],
        )?;
        return Ok(true);
    }

    // Legacy JSON fallback
    let clean = code.trim().to_ascii_uppercase();
    let digest = blake3::hash(clean.as_bytes()).to_hex().to_string();
    let mut hashes: Vec<String> = serde_json::from_str(&codes_json).unwrap_or_default();
    if let Some(pos) = hashes
        .iter()
        .position(|h| constant_time_eq(h.as_bytes(), digest.as_bytes()))
    {
        hashes.remove(pos);
        let updated = serde_json::to_string(&hashes)?;
        conn.execute(
            "UPDATE users SET recovery_codes_json = ?1 WHERE handle = ?2",
            params![updated, handle],
        )?;
        return Ok(true);
    }
    Ok(false)
}

fn parse_sigs_from_entry(entry: &IndexEntry) -> BTreeMap<String, loom_core::ConstraintSignature> {
    let mut map = BTreeMap::new();
    for (k, expr) in &entry.constraint_defs {
        if let Ok(sig) = loom_core::parse_constraint_signature(k, expr) {
            map.insert(k.clone(), sig);
        }
    }
    map
}

fn compute_line_diff(old_txt: &str, new_txt: &str) -> Vec<FileDiffLine> {
    let a: Vec<&str> = old_txt.lines().collect();
    let b: Vec<&str> = new_txt.lines().collect();
    let (n, m) = (a.len(), b.len());
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if a[i] == b[j] {
                1 + dp[i + 1][j + 1]
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if a[i] == b[j] {
            out.push(FileDiffLine {
                kind: "context".to_string(),
                text: a[i].to_string(),
            });
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            out.push(FileDiffLine {
                kind: "remove".to_string(),
                text: a[i].to_string(),
            });
            i += 1;
        } else {
            out.push(FileDiffLine {
                kind: "add".to_string(),
                text: b[j].to_string(),
            });
            j += 1;
        }
    }
    while i < n {
        out.push(FileDiffLine {
            kind: "remove".to_string(),
            text: a[i].to_string(),
        });
        i += 1;
    }
    while j < m {
        out.push(FileDiffLine {
            kind: "add".to_string(),
            text: b[j].to_string(),
        });
        j += 1;
    }
    out
}

fn append_tlog_unlocked(
    conn: &Connection,
    event: TlogEventKind,
    subject: &str,
    payload_hash: &str,
    signer_pubkey: Option<&str>,
) -> Result<TlogEntry, StorageError> {
    let idx: i64 = conn.query_row(
        "SELECT COALESCE(MAX(idx) + 1, 0) FROM tlog_entries",
        [],
        |r| r.get(0),
    )?;
    let index = idx as u64;
    let timestamp_utc = utc_now_rfc3339();
    let leaf_hash = compute_leaf_hash(
        index,
        &timestamp_utc,
        event,
        subject,
        payload_hash,
        signer_pubkey,
    );
    let entry = TlogEntry {
        index,
        timestamp_utc: timestamp_utc.clone(),
        event,
        subject: subject.to_string(),
        payload_hash: payload_hash.to_string(),
        signer_pubkey: signer_pubkey.map(str::to_string),
        leaf_hash: leaf_hash.clone(),
    };
    let entry_json = serde_json::to_string(&entry)?;
    conn.execute(
        "INSERT INTO tlog_entries (idx, timestamp_utc, event_kind, subject, payload_hash, signer_pubkey, leaf_hash, entry_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            idx,
            timestamp_utc,
            event.to_string(),
            subject,
            payload_hash,
            signer_pubkey,
            leaf_hash,
            entry_json
        ],
    )?;
    Ok(entry)
}

fn read_tlog_leaf_hashes_unlocked(conn: &Connection) -> Result<Vec<String>, StorageError> {
    let mut stmt = conn.prepare("SELECT leaf_hash FROM tlog_entries ORDER BY idx ASC")?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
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

#[cfg(test)]
mod oidc_and_stats_tests {
    use super::*;
    use crate::auth::sign_rs256_jwt;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use rsa::traits::PublicKeyParts;

    #[test]
    fn test_owner_oidc_exchange_downloads_and_verified_counts() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ServerStorage::open(tmp.path()).unwrap();

        let acct = store
            .register_user(
                "xylium117",
                "xylium117@users.noreply.veyll.dev",
                "Xylium",
                "strongpass123",
            )
            .unwrap();
        assert_eq!(acct.handle, "xylium117");

        let mut rng = OsRng;
        let priv_key = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let pub_key = priv_key.to_public_key();
        let pub_json = serde_json::json!({
            "n": URL_SAFE_NO_PAD.encode(pub_key.n().to_bytes_be()),
            "e": URL_SAFE_NO_PAD.encode(pub_key.e().to_bytes_be()),
        })
        .to_string();
        store.register_oidc_jwk("k1", "RS256", &pub_json).unwrap();

        let pol = store
            .add_oidc_policy_for_owner(
                "xylium117",
                "https://token.actions.githubusercontent.com",
                "repo:xylium117/packages:*",
                "https://veyll-lang.github.io/loom",
                vec!["publish".to_string(), "read".to_string()],
            )
            .unwrap();
        assert_eq!(
            store
                .list_oidc_policies_for_user("xylium117")
                .unwrap()
                .len(),
            1
        );

        let jwt = sign_rs256_jwt(
            &priv_key,
            "k1",
            &serde_json::json!({
                "iss": "https://token.actions.githubusercontent.com",
                "sub": "repo:xylium117/packages:ref:refs/tags/v1.0.0",
                "aud": "https://veyll-lang.github.io/loom",
                "exp": utc_now_unix_secs() + 600,
            }),
        );
        let exch = store
            .exchange_oidc_jwt(&jwt, Some("https://veyll-lang.github.io/loom"), Some(300))
            .unwrap();
        assert_eq!(exch.policy_id, pol.id);

        let (tok_acct, _, tok_info) = store.authenticate_api_token_user(&exch.token).unwrap();
        assert_eq!(tok_acct.handle, "xylium117");
        assert!(tok_info.name.starts_with("oidc:"));

        // GitHub-backed verified vs unverified package + monthly downloads
        store
            .create_github_package_listing(
                "xylium117",
                "@veyll/double-entry",
                "1.0.0",
                PackageClass::Knot,
                "Double-entry laws",
                Some("MIT"),
                "https://github.com/xylium117/packages",
                "v1.0.0",
                "abc1234",
                "https://example.invalid/double-entry-1.0.0.vylpkg",
                &format!("blake3:{}", "a".repeat(64)),
                "listed",
                None,
                vec!["Balanced".to_string()],
                BTreeMap::new(),
                Some(format!("blake3:{}", "b".repeat(64))),
                Vec::new(),
            )
            .unwrap();
        store
            .create_github_package_listing(
                "xylium117",
                "@veyll/unproven-mod",
                "1.0.0",
                PackageClass::Strand,
                "No proof bundle",
                Some("MIT"),
                "https://github.com/xylium117/packages",
                "v1.0.0",
                "abc1234",
                "https://example.invalid/unproven-mod-1.0.0.vylpkg",
                &format!("blake3:{}", "c".repeat(64)),
                "listed",
                None,
                vec![],
                BTreeMap::new(),
                None,
                Vec::new(),
            )
            .unwrap();

        store
            .record_download("@veyll/double-entry", "1.0.0")
            .unwrap();
        store
            .record_download("@veyll/double-entry", "1.0.0")
            .unwrap();

        let stats = store.health_stats().unwrap();
        assert_eq!(stats.package_count, 2);
        assert_eq!(stats.verified_count, 1);
        assert_eq!(stats.knot_count, 1);
        assert_eq!(stats.strand_count, 1);
        assert_eq!(stats.monthly_downloads, 2);
        assert_eq!(stats.total_downloads, 2);
    }

    #[test]
    fn test_build_package_docs_from_files() {
        let mut files = BTreeMap::new();
        files.insert("README.md".to_string(), "# Demo Pkg\nDocs here".to_string());
        files.insert("CHANGELOG.md".to_string(), "## 1.0.0\nInitial".to_string());
        files.insert("LICENSE-MIT".to_string(), "MIT License".to_string());
        files.insert("LICENSE-APACHE".to_string(), "Apache 2.0".to_string());
        files.insert(
            "src/lib.vyl".to_string(),
            "constraint Balanced { total == 0 }\npub fn check() -> bool { true }\n".to_string(),
        );

        let entry = IndexEntry {
            name: "@veyll/demo".to_string(),
            vers: "1.0.0".to_string(),
            class: PackageClass::Knot,
            deps: vec![IndexDep {
                name: "@veyll/base".to_string(),
                req: "^1.0.0".to_string(),
                required_constraints: vec!["NonNeg".to_string()],
                required_constraint_sigs: BTreeMap::new(),
            }],
            cksum: format!("blake3:{}", "a".repeat(64)),
            exported_constraints: vec!["Balanced".to_string()],
            constraint_defs: BTreeMap::new(),
            contract_hashes: BTreeMap::new(),
            proof_receipt_hash: None,
            yanked: false,
            yanked_reason: None,
            published_at: "2026-01-01T00:00:00Z".to_string(),
            attestation: None,
            tlog_index: None,
            multisig: None,
        };
        let detail = PackageDetailResponse {
            name: "@veyll/demo".to_string(),
            class: PackageClass::Knot,
            description: "Demo".to_string(),
            license: Some("MIT OR Apache-2.0".to_string()),
            repository: Some("https://github.com/veyll-lang/packages".to_string()),
            downloads: 5,
            versions: vec![entry.clone()],
        };

        let docs = ServerStorage::build_package_docs_from_files(
            "@veyll/demo",
            "1.0.0",
            &detail,
            &entry,
            files,
        );
        assert!(docs.readme.as_deref().unwrap().contains("Demo Pkg"));
        assert!(docs.changelog.as_deref().unwrap().contains("Initial"));
        assert_eq!(docs.license.as_deref(), Some("MIT OR Apache-2.0"));
        assert_eq!(docs.license_files.len(), 2);
        assert_eq!(docs.dependencies.len(), 1);
        assert_eq!(docs.dependencies[0].name, "@veyll/base");
        assert_eq!(docs.modules.len(), 1);
        assert_eq!(docs.modules[0].declarations.len(), 2);
    }
}
