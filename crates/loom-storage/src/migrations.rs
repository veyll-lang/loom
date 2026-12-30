#![forbid(unsafe_code)]

use crate::error::StorageError;
use loom_core::utc_now_rfc3339;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

/// Target SQL dialect for schema generation and migrations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SqlDialect {
    Sqlite,
    Postgres,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MigrationRecord {
    pub version: i64,
    pub name: String,
    pub applied: bool,
    pub applied_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MigrationReport {
    pub current_version: i64,
    pub latest_version: i64,
    pub applied_now: Vec<i64>,
    pub rolled_back: Vec<i64>,
    pub migrations: Vec<MigrationRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupReport {
    pub source: String,
    pub dest: String,
    pub checksum: String,
    pub bytes: u64,
}

struct MigrationDef {
    version: i64,
    name: &'static str,
    sqlite_up: &'static str,
    sqlite_down: &'static str,
    postgres_up: &'static str,
}

const MIGRATIONS: &[MigrationDef] = &[
    MigrationDef {
        version: 1,
        name: "core_registry_schema",
        sqlite_up: r#"
CREATE TABLE IF NOT EXISTS packages (
    name TEXT PRIMARY KEY NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    license TEXT,
    repository TEXT,
    keywords_json TEXT NOT NULL DEFAULT '[]',
    downloads INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS versions (
    package_name TEXT NOT NULL,
    version TEXT NOT NULL,
    seq INTEGER NOT NULL,
    index_json TEXT NOT NULL,
    cksum TEXT NOT NULL,
    yanked INTEGER NOT NULL DEFAULT 0,
    published_at TEXT NOT NULL,
    PRIMARY KEY (package_name, version),
    FOREIGN KEY (package_name) REFERENCES packages(name) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_versions_pkg_seq ON versions(package_name, seq);
CREATE TABLE IF NOT EXISTS advisories (
    id TEXT PRIMARY KEY NOT NULL,
    package TEXT NOT NULL,
    advisory_json TEXT NOT NULL,
    published_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS owners (
    target TEXT NOT NULL,
    owner TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'maintainer',
    PRIMARY KEY (target, owner)
);
"#,
        sqlite_down: r#"
DROP TABLE IF EXISTS owners;
DROP TABLE IF EXISTS advisories;
DROP TABLE IF EXISTS versions;
DROP TABLE IF EXISTS packages;
"#,
        postgres_up: r#"
CREATE TABLE IF NOT EXISTS packages (
    name TEXT PRIMARY KEY,
    description TEXT NOT NULL DEFAULT '',
    license TEXT,
    repository TEXT,
    keywords_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    downloads BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS versions (
    package_name TEXT NOT NULL REFERENCES packages(name) ON DELETE CASCADE,
    version TEXT NOT NULL,
    seq BIGINT NOT NULL,
    index_json JSONB NOT NULL,
    cksum TEXT NOT NULL,
    yanked BOOLEAN NOT NULL DEFAULT FALSE,
    published_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (package_name, version)
);
CREATE INDEX IF NOT EXISTS idx_versions_pkg_seq ON versions(package_name, seq);
CREATE TABLE IF NOT EXISTS advisories (
    id TEXT PRIMARY KEY,
    package TEXT NOT NULL,
    advisory_json JSONB NOT NULL,
    published_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS owners (
    target TEXT NOT NULL,
    owner TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'maintainer',
    PRIMARY KEY (target, owner)
);
"#,
    },
    MigrationDef {
        version: 2,
        name: "rbac_tokens_and_roles",
        sqlite_up: r#"
CREATE TABLE IF NOT EXISTS tokens (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    scopes_json TEXT NOT NULL,
    subject TEXT NOT NULL DEFAULT 'token',
    expires_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tokens_hash ON tokens(token_hash);
"#,
        sqlite_down: r#"
DROP INDEX IF EXISTS idx_tokens_hash;
DROP TABLE IF EXISTS tokens;
"#,
        postgres_up: r#"
CREATE TABLE IF NOT EXISTS tokens (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    scopes_json JSONB NOT NULL,
    subject TEXT NOT NULL DEFAULT 'token',
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tokens_hash ON tokens(token_hash);
"#,
    },
    MigrationDef {
        version: 3,
        name: "oidc_policies_and_audit_logs",
        sqlite_up: r#"
CREATE TABLE IF NOT EXISTS oidc_policies (
    id TEXT PRIMARY KEY NOT NULL,
    issuer TEXT NOT NULL,
    subject_pattern TEXT NOT NULL,
    audience TEXT NOT NULL,
    scopes_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS oidc_jwks (
    kid TEXT PRIMARY KEY NOT NULL,
    alg TEXT NOT NULL,
    public_key_b64 TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    outcome TEXT NOT NULL,
    detail_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs(id DESC);
"#,
        sqlite_down: r#"
DROP INDEX IF EXISTS idx_audit_logs_ts;
DROP TABLE IF EXISTS audit_logs;
DROP TABLE IF EXISTS oidc_jwks;
DROP TABLE IF EXISTS oidc_policies;
"#,
        postgres_up: r#"
CREATE TABLE IF NOT EXISTS oidc_policies (
    id TEXT PRIMARY KEY,
    issuer TEXT NOT NULL,
    subject_pattern TEXT NOT NULL,
    audience TEXT NOT NULL,
    scopes_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS oidc_jwks (
    kid TEXT PRIMARY KEY,
    alg TEXT NOT NULL,
    public_key_b64 TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGSERIAL PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    outcome TEXT NOT NULL,
    detail_json JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs(id DESC);
"#,
    },
    MigrationDef {
        version: 4,
        name: "transparency_log_and_keys",
        sqlite_up: r#"
CREATE TABLE IF NOT EXISTS tlog_entries (
    idx INTEGER PRIMARY KEY NOT NULL,
    timestamp_utc TEXT NOT NULL,
    event_kind TEXT NOT NULL,
    subject TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    signer_pubkey TEXT,
    leaf_hash TEXT NOT NULL,
    entry_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS maintainer_keys (
    key_id TEXT PRIMARY KEY NOT NULL,
    owner TEXT NOT NULL,
    pubkey_hex TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    revoked_at TEXT,
    replaced_by TEXT
);
CREATE TABLE IF NOT EXISTS multisig_policies (
    target TEXT PRIMARY KEY NOT NULL,
    threshold INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);
"#,
        sqlite_down: r#"
DROP TABLE IF EXISTS multisig_policies;
DROP TABLE IF EXISTS maintainer_keys;
DROP TABLE IF EXISTS tlog_entries;
"#,
        postgres_up: r#"
CREATE TABLE IF NOT EXISTS tlog_entries (
    idx BIGINT PRIMARY KEY,
    timestamp_utc TIMESTAMPTZ NOT NULL,
    event_kind TEXT NOT NULL,
    subject TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    signer_pubkey TEXT,
    leaf_hash TEXT NOT NULL,
    entry_json JSONB NOT NULL
);
CREATE TABLE IF NOT EXISTS maintainer_keys (
    key_id TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    pubkey_hex TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    replaced_by TEXT
);
CREATE TABLE IF NOT EXISTS multisig_policies (
    target TEXT PRIMARY KEY,
    threshold INTEGER NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL
);
"#,
    },
    MigrationDef {
        version: 5,
        name: "user_accounts_and_sessions",
        sqlite_up: r#"
CREATE TABLE IF NOT EXISTS users (
    handle TEXT PRIMARY KEY NOT NULL,
    email TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    password_hash TEXT,
    provider TEXT NOT NULL DEFAULT 'password',
    verified INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS user_sessions (
    token_hash TEXT PRIMARY KEY NOT NULL,
    user_handle TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    FOREIGN KEY (user_handle) REFERENCES users(handle) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_user_sessions_handle ON user_sessions(user_handle);
"#,
        sqlite_down: r#"
DROP TABLE IF EXISTS user_sessions;
DROP TABLE IF EXISTS users;
"#,
        postgres_up: r#"
CREATE TABLE IF NOT EXISTS users (
    handle TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    password_hash TEXT,
    provider TEXT NOT NULL DEFAULT 'password',
    verified BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS user_sessions (
    token_hash TEXT PRIMARY KEY,
    user_handle TEXT NOT NULL REFERENCES users(handle) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_user_sessions_handle ON user_sessions(user_handle);
"#,
    },
    MigrationDef {
        version: 6,
        name: "account_profile_and_security",
        sqlite_up: r#"
ALTER TABLE users ADD COLUMN bio TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN website TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN totp_secret TEXT;
ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN recovery_codes_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE users ADD COLUMN failed_login_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN locked_until TEXT;
ALTER TABLE user_sessions ADD COLUMN user_agent TEXT NOT NULL DEFAULT '';
ALTER TABLE user_sessions ADD COLUMN last_seen_at TEXT NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS two_factor_challenges (
    challenge_hash TEXT PRIMARY KEY NOT NULL,
    user_handle TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    FOREIGN KEY (user_handle) REFERENCES users(handle) ON DELETE CASCADE
);
"#,
        sqlite_down: r#"
DROP TABLE IF EXISTS two_factor_challenges;
ALTER TABLE user_sessions DROP COLUMN last_seen_at;
ALTER TABLE user_sessions DROP COLUMN user_agent;
ALTER TABLE users DROP COLUMN locked_until;
ALTER TABLE users DROP COLUMN failed_login_attempts;
ALTER TABLE users DROP COLUMN recovery_codes_json;
ALTER TABLE users DROP COLUMN totp_enabled;
ALTER TABLE users DROP COLUMN totp_secret;
ALTER TABLE users DROP COLUMN website;
ALTER TABLE users DROP COLUMN bio;
"#,
        postgres_up: r#"
ALTER TABLE users ADD COLUMN IF NOT EXISTS bio TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN IF NOT EXISTS website TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_secret TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_enabled BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS recovery_codes_json JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE users ADD COLUMN IF NOT EXISTS failed_login_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN IF NOT EXISTS locked_until TIMESTAMPTZ;
ALTER TABLE user_sessions ADD COLUMN IF NOT EXISTS user_agent TEXT NOT NULL DEFAULT '';
ALTER TABLE user_sessions ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW();
CREATE TABLE IF NOT EXISTS two_factor_challenges (
    challenge_hash TEXT PRIMARY KEY,
    user_handle TEXT NOT NULL REFERENCES users(handle) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL
);
"#,
    },
    MigrationDef {
        version: 7,
        name: "public_auth_oauth_2fa_profiles",
        sqlite_up: r#"
ALTER TABLE users ADD COLUMN company TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN location TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN avatar_url TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN locale TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN google_sync_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN google_last_synced_at TEXT;
ALTER TABLE users ADD COLUMN updated_at TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN totp_secret_enc TEXT;
ALTER TABLE user_sessions ADD COLUMN id TEXT NOT NULL DEFAULT '';
ALTER TABLE user_sessions ADD COLUMN ip_hint TEXT NOT NULL DEFAULT '';
ALTER TABLE user_sessions ADD COLUMN sudo_verified_at TEXT;
ALTER TABLE user_sessions ADD COLUMN csrf_token TEXT NOT NULL DEFAULT '';
ALTER TABLE tokens ADD COLUMN prefix TEXT NOT NULL DEFAULT '';
ALTER TABLE tokens ADD COLUMN last_used_at TEXT;
CREATE TABLE IF NOT EXISTS oauth_identities (
    id TEXT PRIMARY KEY NOT NULL,
    user_handle TEXT NOT NULL,
    provider TEXT NOT NULL,
    provider_user_id TEXT NOT NULL,
    provider_username TEXT NOT NULL DEFAULT '',
    email TEXT NOT NULL DEFAULT '',
    avatar_url TEXT NOT NULL DEFAULT '',
    access_token_enc TEXT,
    linked_at TEXT NOT NULL,
    FOREIGN KEY (user_handle) REFERENCES users(handle) ON DELETE CASCADE,
    UNIQUE(provider, provider_user_id),
    UNIQUE(user_handle, provider)
);
CREATE INDEX IF NOT EXISTS idx_oauth_identities_user ON oauth_identities(user_handle);
CREATE TABLE IF NOT EXISTS oauth_states (
    state_hash TEXT PRIMARY KEY NOT NULL,
    provider TEXT NOT NULL,
    pkce_verifier TEXT NOT NULL,
    nonce TEXT NOT NULL DEFAULT '',
    link_user_handle TEXT,
    include_drive_scope INTEGER NOT NULL DEFAULT 0,
    return_to TEXT NOT NULL DEFAULT '/',
    expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS totp_recovery_codes (
    id TEXT PRIMARY KEY NOT NULL,
    user_handle TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    used_at TEXT,
    FOREIGN KEY (user_handle) REFERENCES users(handle) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_totp_recovery_user ON totp_recovery_codes(user_handle);
CREATE TABLE IF NOT EXISTS ssh_ed25519_keys (
    id TEXT PRIMARY KEY NOT NULL,
    user_handle TEXT NOT NULL,
    label TEXT NOT NULL,
    public_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    created_at TEXT NOT NULL,
    revoked_at TEXT,
    FOREIGN KEY (user_handle) REFERENCES users(handle) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_ssh_keys_user ON ssh_ed25519_keys(user_handle);
CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_handle TEXT NOT NULL,
    event_type TEXT NOT NULL,
    summary TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_events_user ON audit_events(user_handle, id DESC);
"#,
        sqlite_down: r#"
DROP INDEX IF EXISTS idx_audit_events_user;
DROP TABLE IF EXISTS audit_events;
DROP INDEX IF EXISTS idx_ssh_keys_user;
DROP TABLE IF EXISTS ssh_ed25519_keys;
DROP INDEX IF EXISTS idx_totp_recovery_user;
DROP TABLE IF EXISTS totp_recovery_codes;
DROP TABLE IF EXISTS oauth_states;
DROP INDEX IF EXISTS idx_oauth_identities_user;
DROP TABLE IF EXISTS oauth_identities;
ALTER TABLE tokens DROP COLUMN last_used_at;
ALTER TABLE tokens DROP COLUMN prefix;
ALTER TABLE user_sessions DROP COLUMN csrf_token;
ALTER TABLE user_sessions DROP COLUMN sudo_verified_at;
ALTER TABLE user_sessions DROP COLUMN ip_hint;
ALTER TABLE user_sessions DROP COLUMN id;
ALTER TABLE users DROP COLUMN totp_secret_enc;
ALTER TABLE users DROP COLUMN updated_at;
ALTER TABLE users DROP COLUMN google_last_synced_at;
ALTER TABLE users DROP COLUMN google_sync_enabled;
ALTER TABLE users DROP COLUMN locale;
ALTER TABLE users DROP COLUMN avatar_url;
ALTER TABLE users DROP COLUMN location;
ALTER TABLE users DROP COLUMN company;
"#,
        postgres_up: r#"
ALTER TABLE users ADD COLUMN IF NOT EXISTS company TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN IF NOT EXISTS location TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_url TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN IF NOT EXISTS locale TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN IF NOT EXISTS google_sync_enabled BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS google_last_synced_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_secret_enc TEXT;
ALTER TABLE user_sessions ADD COLUMN IF NOT EXISTS id TEXT NOT NULL DEFAULT '';
ALTER TABLE user_sessions ADD COLUMN IF NOT EXISTS ip_hint TEXT NOT NULL DEFAULT '';
ALTER TABLE user_sessions ADD COLUMN IF NOT EXISTS sudo_verified_at TIMESTAMPTZ;
ALTER TABLE user_sessions ADD COLUMN IF NOT EXISTS csrf_token TEXT NOT NULL DEFAULT '';
ALTER TABLE tokens ADD COLUMN IF NOT EXISTS prefix TEXT NOT NULL DEFAULT '';
ALTER TABLE tokens ADD COLUMN IF NOT EXISTS last_used_at TIMESTAMPTZ;
CREATE TABLE IF NOT EXISTS oauth_identities (
    id TEXT PRIMARY KEY,
    user_handle TEXT NOT NULL REFERENCES users(handle) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    provider_user_id TEXT NOT NULL,
    provider_username TEXT NOT NULL DEFAULT '',
    email TEXT NOT NULL DEFAULT '',
    avatar_url TEXT NOT NULL DEFAULT '',
    access_token_enc TEXT,
    linked_at TIMESTAMPTZ NOT NULL,
    UNIQUE(provider, provider_user_id),
    UNIQUE(user_handle, provider)
);
CREATE INDEX IF NOT EXISTS idx_oauth_identities_user ON oauth_identities(user_handle);
CREATE TABLE IF NOT EXISTS oauth_states (
    state_hash TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    pkce_verifier TEXT NOT NULL,
    nonce TEXT NOT NULL DEFAULT '',
    link_user_handle TEXT,
    include_drive_scope BOOLEAN NOT NULL DEFAULT FALSE,
    return_to TEXT NOT NULL DEFAULT '/',
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS totp_recovery_codes (
    id TEXT PRIMARY KEY,
    user_handle TEXT NOT NULL REFERENCES users(handle) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    used_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_totp_recovery_user ON totp_recovery_codes(user_handle);
CREATE TABLE IF NOT EXISTS ssh_ed25519_keys (
    id TEXT PRIMARY KEY,
    user_handle TEXT NOT NULL REFERENCES users(handle) ON DELETE CASCADE,
    label TEXT NOT NULL,
    public_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_ssh_keys_user ON ssh_ed25519_keys(user_handle);
CREATE TABLE IF NOT EXISTS audit_events (
    id BIGSERIAL PRIMARY KEY,
    user_handle TEXT NOT NULL,
    event_type TEXT NOT NULL,
    summary TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_events_user ON audit_events(user_handle, id DESC);
"#,
    },
    MigrationDef {
        version: 8,
        name: "github_package_listings",
        sqlite_up: r#"
CREATE TABLE IF NOT EXISTS github_package_listings (
    id TEXT PRIMARY KEY NOT NULL,
    user_handle TEXT NOT NULL,
    package_name TEXT NOT NULL,
    version TEXT NOT NULL,
    class TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    license TEXT,
    repo_url TEXT NOT NULL,
    release_tag TEXT NOT NULL,
    commit_sha TEXT NOT NULL DEFAULT '',
    download_url TEXT NOT NULL,
    blake3_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'listed',
    pr_url TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(package_name, version)
);
CREATE INDEX IF NOT EXISTS idx_gh_listings_user ON github_package_listings(user_handle);
CREATE INDEX IF NOT EXISTS idx_gh_listings_pkg ON github_package_listings(package_name);
"#,
        sqlite_down: r#"
DROP INDEX IF EXISTS idx_gh_listings_pkg;
DROP INDEX IF EXISTS idx_gh_listings_user;
DROP TABLE IF EXISTS github_package_listings;
"#,
        postgres_up: r#"
CREATE TABLE IF NOT EXISTS github_package_listings (
    id TEXT PRIMARY KEY,
    user_handle TEXT NOT NULL,
    package_name TEXT NOT NULL,
    version TEXT NOT NULL,
    class TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    license TEXT,
    repo_url TEXT NOT NULL,
    release_tag TEXT NOT NULL,
    commit_sha TEXT NOT NULL DEFAULT '',
    download_url TEXT NOT NULL,
    blake3_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'listed',
    pr_url TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    UNIQUE(package_name, version)
);
CREATE INDEX IF NOT EXISTS idx_gh_listings_user ON github_package_listings(user_handle);
CREATE INDEX IF NOT EXISTS idx_gh_listings_pkg ON github_package_listings(package_name);
"#,
    },
    MigrationDef {
        version: 9,
        name: "oidc_owner_and_download_events",
        sqlite_up: r#"
ALTER TABLE oidc_policies ADD COLUMN owner_handle TEXT NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS download_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    package_name TEXT NOT NULL,
    version TEXT NOT NULL,
    downloaded_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_download_events_ts ON download_events(downloaded_at);
CREATE INDEX IF NOT EXISTS idx_download_events_pkg ON download_events(package_name, downloaded_at);
"#,
        sqlite_down: r#"
DROP INDEX IF EXISTS idx_download_events_pkg;
DROP INDEX IF EXISTS idx_download_events_ts;
DROP TABLE IF EXISTS download_events;
ALTER TABLE oidc_policies DROP COLUMN owner_handle;
"#,
        postgres_up: r#"
ALTER TABLE oidc_policies ADD COLUMN IF NOT EXISTS owner_handle TEXT NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS download_events (
    id BIGSERIAL PRIMARY KEY,
    package_name TEXT NOT NULL,
    version TEXT NOT NULL,
    downloaded_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_download_events_ts ON download_events(downloaded_at);
CREATE INDEX IF NOT EXISTS idx_download_events_pkg ON download_events(package_name, downloaded_at);
"#,
    },
];

pub fn latest_migration_version() -> i64 {
    MIGRATIONS.last().map(|m| m.version).unwrap_or(0)
}

/// Open a SQLite database configured with WAL mode, normal sync, and foreign keys enabled.
pub fn open_sqlite_wal(db_path: &Path) -> Result<Connection, StorageError> {
    if let Some(parent) = db_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let conn = Connection::open(db_path)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=NORMAL;
         PRAGMA foreign_keys=ON;
         CREATE TABLE IF NOT EXISTS _loom_migrations (
             version INTEGER PRIMARY KEY NOT NULL,
             name TEXT NOT NULL,
             applied_at TEXT NOT NULL
         );",
    )?;
    Ok(conn)
}

fn applied_versions(conn: &Connection) -> Result<Vec<(i64, String)>, StorageError> {
    let mut stmt =
        conn.prepare("SELECT version, applied_at FROM _loom_migrations ORDER BY version ASC")?;
    let rows = stmt.query_map([], |row| {
        Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

/// Query current migration status without modifying the database.
pub fn migration_status(conn: &Connection) -> Result<MigrationReport, StorageError> {
    let applied = applied_versions(conn)?;
    let mut current = 0i64;
    let mut records = Vec::new();
    for def in MIGRATIONS {
        let found = applied.iter().find(|(v, _)| *v == def.version);
        if found.is_some() && def.version > current {
            current = def.version;
        }
        records.push(MigrationRecord {
            version: def.version,
            name: def.name.to_string(),
            applied: found.is_some(),
            applied_at: found.map(|(_, ts)| ts.clone()),
        });
    }
    Ok(MigrationReport {
        current_version: current,
        latest_version: latest_migration_version(),
        applied_now: Vec::new(),
        rolled_back: Vec::new(),
        migrations: records,
    })
}

/// Apply all pending migrations up to `target` (or latest when `None`). Idempotent.
pub fn migrate_up(conn: &Connection, target: Option<i64>) -> Result<MigrationReport, StorageError> {
    let max_ver = target.unwrap_or_else(latest_migration_version);
    let already: BTreeSet<i64> = applied_versions(conn)?
        .into_iter()
        .map(|(v, _)| v)
        .collect();

    let mut applied_now = Vec::new();
    for def in MIGRATIONS {
        if def.version > max_ver || already.contains(&def.version) {
            continue;
        }
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res = (|| -> Result<(), StorageError> {
            conn.execute_batch(def.sqlite_up)?;
            conn.execute(
                "INSERT INTO _loom_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
                rusqlite::params![def.version, def.name, utc_now_rfc3339()],
            )?;
            Ok(())
        })();
        match res {
            Ok(()) => {
                conn.execute_batch("COMMIT;")?;
                applied_now.push(def.version);
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(e);
            }
        }
    }

    let mut report = migration_status(conn)?;
    report.applied_now = applied_now;
    Ok(report)
}

/// Roll back the most recent `steps` applied migrations.
pub fn migrate_down(conn: &Connection, steps: usize) -> Result<MigrationReport, StorageError> {
    if steps == 0 {
        return migration_status(conn);
    }
    let mut applied: Vec<i64> = applied_versions(conn)?
        .into_iter()
        .map(|(v, _)| v)
        .collect();
    applied.sort_unstable();
    applied.reverse();

    let mut rolled_back = Vec::new();
    for ver in applied.into_iter().take(steps) {
        let Some(def) = MIGRATIONS.iter().find(|m| m.version == ver) else {
            continue;
        };
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res = (|| -> Result<(), StorageError> {
            conn.execute_batch(def.sqlite_down)?;
            conn.execute(
                "DELETE FROM _loom_migrations WHERE version = ?1",
                rusqlite::params![def.version],
            )?;
            Ok(())
        })();
        match res {
            Ok(()) => {
                conn.execute_batch("COMMIT;")?;
                rolled_back.push(def.version);
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(e);
            }
        }
    }

    let mut report = migration_status(conn)?;
    report.rolled_back = rolled_back;
    Ok(report)
}

/// Create a consistent SQLite backup file using `VACUUM INTO`.
pub fn backup_sqlite(data_dir: &Path, out_file: &Path) -> Result<BackupReport, StorageError> {
    let db_path = data_dir.join("loom.db");
    if !db_path.exists() {
        return Err(StorageError::NotFound(db_path.display().to_string()));
    }
    if let Some(parent) = out_file.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if out_file.exists() {
        std::fs::remove_file(out_file)?;
    }
    let conn = open_sqlite_wal(&db_path)?;
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    let escaped = out_file.display().to_string().replace('\'', "''");
    conn.execute_batch(&format!("VACUUM INTO '{}';", escaped))?;
    drop(conn);

    let bytes = std::fs::read(out_file)?;
    let checksum = format!("blake3:{}", hex::encode(blake3::hash(&bytes).as_bytes()));
    Ok(BackupReport {
        source: db_path.display().to_string(),
        dest: out_file.display().to_string(),
        checksum,
        bytes: bytes.len() as u64,
    })
}

/// Restore `loom.db` from a backup SQLite file after verifying `PRAGMA integrity_check`.
pub fn restore_sqlite(data_dir: &Path, from_file: &Path) -> Result<BackupReport, StorageError> {
    if !from_file.exists() {
        return Err(StorageError::NotFound(from_file.display().to_string()));
    }
    let check_conn = Connection::open(from_file)?;
    let integrity: String = check_conn.query_row("PRAGMA integrity_check;", [], |r| r.get(0))?;
    if integrity != "ok" {
        return Err(StorageError::InvalidInput(format!(
            "backup failed SQLite integrity_check: {}",
            integrity
        )));
    }
    drop(check_conn);

    std::fs::create_dir_all(data_dir)?;
    let db_path = data_dir.join("loom.db");
    for suffix in ["loom.db-wal", "loom.db-shm"] {
        let aux = data_dir.join(suffix);
        if aux.exists() {
            let _ = std::fs::remove_file(aux);
        }
    }
    let bytes = std::fs::read(from_file)?;
    std::fs::write(&db_path, &bytes)?;
    let checksum = format!("blake3:{}", hex::encode(blake3::hash(&bytes).as_bytes()));
    Ok(BackupReport {
        source: from_file.display().to_string(),
        dest: db_path.display().to_string(),
        checksum,
        bytes: bytes.len() as u64,
    })
}

/// Render the full schema DDL for the requested SQL dialect (`sqlite` or `postgres`).
pub fn render_schema_sql(dialect: SqlDialect) -> String {
    let mut out = String::new();
    for def in MIGRATIONS {
        out.push_str(&format!("-- Migration v{}: {}\n", def.version, def.name));
        let sql = match dialect {
            SqlDialect::Sqlite => def.sqlite_up,
            SqlDialect::Postgres => def.postgres_up,
        };
        out.push_str(sql.trim());
        out.push_str("\n\n");
    }
    out
}
