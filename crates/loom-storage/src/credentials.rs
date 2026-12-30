#![forbid(unsafe_code)]

use crate::error::StorageError;
use crate::home::LoomHome;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Stored registry authentication credentials (`~/.loom/credentials.toml`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CredentialsFile {
    #[serde(default)]
    pub registries: BTreeMap<String, RegistryCredential>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegistryCredential {
    /// Scoped API access token (saved via `loom token save`)
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub token: String,
    /// Persistent browser sign-in session token (saved via `loom login`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_token: Option<String>,
    /// Signed-in account handle (saved via `loom login`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
}

fn normalize_registry(url: &str) -> String {
    url.trim().trim_end_matches('/').to_string()
}

fn write_credentials_file(home: &LoomHome, creds: &CredentialsFile) -> Result<(), StorageError> {
    home.ensure_dirs()?;
    let body = toml::to_string_pretty(creds)?.replace("\r\n", "\n");
    let path = home.credentials_path();
    std::fs::write(&path, body)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }

    Ok(())
}

pub fn load_credentials(home: &LoomHome) -> Result<CredentialsFile, StorageError> {
    let path = home.credentials_path();
    if !path.exists() {
        return Ok(CredentialsFile::default());
    }
    let raw = std::fs::read_to_string(&path)?;
    Ok(toml::from_str(&raw)?)
}

pub fn load_registry_credential(
    home: &LoomHome,
    registry_url: &str,
) -> Option<RegistryCredential> {
    let creds = load_credentials(home).ok()?;
    creds
        .registries
        .get(&normalize_registry(registry_url))
        .cloned()
}

/// Save a scoped API access token while preserving any existing login session.
pub fn save_token(home: &LoomHome, registry_url: &str, token: &str) -> Result<(), StorageError> {
    let mut creds = load_credentials(home)?;
    let key = normalize_registry(registry_url);
    let entry = creds.registries.entry(key).or_default();
    entry.token = token.trim().to_string();
    write_credentials_file(home, &creds)
}

/// Save a persistent browser login session while preserving any existing API access token.
pub fn save_login_session(
    home: &LoomHome,
    registry_url: &str,
    session_token: &str,
    handle: Option<&str>,
) -> Result<(), StorageError> {
    let mut creds = load_credentials(home)?;
    let key = normalize_registry(registry_url);
    let entry = creds.registries.entry(key).or_default();
    entry.session_token = Some(session_token.trim().to_string());
    if let Some(h) = handle.map(str::trim).filter(|s| !s.is_empty()) {
        entry.handle = Some(h.to_string());
    }
    write_credentials_file(home, &creds)
}

pub fn remove_token(home: &LoomHome, registry_url: &str) -> Result<bool, StorageError> {
    let mut creds = load_credentials(home)?;
    let removed = creds
        .registries
        .remove(&normalize_registry(registry_url))
        .is_some();
    if removed {
        write_credentials_file(home, &creds)?;
    }
    Ok(removed)
}

/// Resolve a scoped API access token from `LOOM_TOKEN` env var first, then `~/.loom/credentials.toml`.
pub fn resolve_access_token(home: &LoomHome, registry_url: &str) -> Option<String> {
    if let Ok(env_tok) = std::env::var("LOOM_TOKEN") {
        let t = env_tok.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    let cred = load_registry_credential(home, registry_url)?;
    let t = cred.token.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

/// Resolve the persistent browser sign-in session token from `~/.loom/credentials.toml`.
pub fn resolve_session_token(home: &LoomHome, registry_url: &str) -> Option<String> {
    let cred = load_registry_credential(home, registry_url)?;
    cred.session_token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
}

/// Resolve an auth token from `LOOM_TOKEN` env var, then saved access token, then saved login session.
pub fn resolve_token(home: &LoomHome, registry_url: &str) -> Option<String> {
    resolve_access_token(home, registry_url).or_else(|| resolve_session_token(home, registry_url))
}
