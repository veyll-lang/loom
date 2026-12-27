#![forbid(unsafe_code)]

use loom_core::LoomError;
use thiserror::Error;

/// Errors returned by `loom-storage`.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error(transparent)]
    Core(#[from] LoomError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("TOML parse error: {0}")]
    TomlDe(#[from] toml::de::Error),

    #[error("TOML serialize error: {0}")]
    TomlSer(#[from] toml::ser::Error),

    #[error("HTTP request to '{url}' failed: {message}")]
    Http { url: String, message: String },

    #[error("Registry error ({status}): {message}")]
    Registry { status: u16, message: String },

    #[error("Offline mode enabled and '{0}' is not present in local cache")]
    OfflineMiss(String),

    #[error("Package '{name}@{version}' already exists on registry (versions are immutable)")]
    AlreadyPublished { name: String, version: String },

    #[error("Class change conflict for '{name}': cannot change class from '{previous_class}' to '{new_class}' in '{version}' without a SemVer major version bump")]
    ClassChangeConflict {
        name: String,
        version: String,
        previous_class: String,
        new_class: String,
    },

    #[error("Package '{0}' not found")]
    NotFound(String),

    #[error("Unauthorized: {0}")]
    Unauthorized(String),

    #[error("Forbidden: {0}")]
    Forbidden(String),

    #[error("Payload too large: {0}")]
    PayloadTooLarge(String),

    #[error("Invalid input: {0}")]
    InvalidInput(String),

    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
}
