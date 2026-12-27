#![forbid(unsafe_code)]

use thiserror::Error;

/// Errors returned by `loom-core` operations.
#[derive(Debug, Error)]
pub enum LoomError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("TOML parse error in '{path}': {source}")]
    TomlParse {
        path: String,
        #[source]
        source: toml::de::Error,
    },

    #[error("TOML serialization error: {0}")]
    TomlSerialize(#[from] toml::ser::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Invalid SemVer '{version}': {source}")]
    InvalidSemver {
        version: String,
        #[source]
        source: semver::Error,
    },

    #[error("Invalid package name '{0}': must start with ASCII alphanumeric and contain only [a-z0-9_-]")]
    InvalidPackageName(String),

    #[error("Invalid package class '{0}': valid classes are knot, strand, weave")]
    InvalidPackageClass(String),

    #[error("Manifest not found at '{0}'")]
    ManifestNotFound(String),

    #[error("Lockfile not found at '{0}' (run `loom lock` first)")]
    LockfileNotFound(String),

    #[error("Checksum mismatch for '{target}': expected {expected}, got {actual}")]
    ChecksumMismatch {
        target: String,
        expected: String,
        actual: String,
    },

    #[error("Unsafe path in archive: '{0}'")]
    UnsafeArchivePath(String),

    #[error("Invalid .vylpkg archive: {0}")]
    InvalidArchive(String),

    #[error("Attestation verification failed: {0}")]
    AttestationFailed(String),

    #[error("Invalid workspace configuration: {0}")]
    InvalidWorkspace(String),

    #[error("Invalid temporal constraint contract: {0}")]
    InvalidContract(String),

    #[error("Proof verification failed: {0}")]
    ProofVerificationFailed(String),
}
