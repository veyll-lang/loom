#![forbid(unsafe_code)]

use crate::error::StorageError;
use crate::home::LoomHome;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Stored registry authentication tokens (`~/.loom/credentials.toml`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CredentialsFile {
    #[serde(default)]
    pub registries: BTreeMap<String, RegistryCredential>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegistryCredential {
    pub token: String,
}

fn normalize_registry(url: &str) -> String {
    url.trim().trim_end_matches('/').to_string()
}

pub fn load_credentials(home: &LoomHome) -> Result<CredentialsFile, StorageError> {
    let path = home.credentials_path();
    if !path.exists() {
        return Ok(CredentialsFile::default());
    }
    let raw = std::fs::read_to_string(&path)?;
    Ok(toml::from_str(&raw)?)
}

pub fn save_token(home: &LoomHome, registry_url: &str, token: &str) -> Result<(), StorageError> {
    home.ensure_dirs()?;
    let mut creds = load_credentials(home)?;
    creds.registries.insert(
        normalize_registry(registry_url),
        RegistryCredential {
            token: token.trim().to_string(),
        },
    );
    let body = toml::to_string_pretty(&creds)?.replace("\r\n", "\n");
    let path = home.credentials_path();
    std::fs::write(&path, body)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }

    Ok(())
}

pub fn remove_token(home: &LoomHome, registry_url: &str) -> Result<bool, StorageError> {
    let mut creds = load_credentials(home)?;
    let removed = creds
        .registries
        .remove(&normalize_registry(registry_url))
        .is_some();
    if removed {
        let body = toml::to_string_pretty(&creds)?.replace("\r\n", "\n");
        std::fs::write(home.credentials_path(), body)?;
    }
    Ok(removed)
}

/// Resolve an auth token from `LOOM_TOKEN` env var first, then `~/.loom/credentials.toml`.
pub fn resolve_token(home: &LoomHome, registry_url: &str) -> Option<String> {
    if let Ok(env_tok) = std::env::var("LOOM_TOKEN") {
        let t = env_tok.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    let creds = load_credentials(home).ok()?;
    creds
        .registries
        .get(&normalize_registry(registry_url))
        .map(|c| c.token.clone())
}
