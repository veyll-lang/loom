#![forbid(unsafe_code)]

use loom_core::LoomError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

/// Errors returned by `loom-resolver`.
#[derive(Debug, Error)]
pub enum ResolveError {
    #[error(transparent)]
    Core(#[from] LoomError),

    #[error("✕ {0}")]
    Conflict(Box<ConflictReport>),

    #[error("Registry index error for '{package}': {message}")]
    IndexError { package: String, message: String },
}

impl From<ConflictReport> for ResolveError {
    fn from(report: ConflictReport) -> Self {
        Self::Conflict(Box::new(report))
    }
}

/// Structured conflict explanation with WCAG 2.1 AA geometric marker (`✕`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct ConflictReport {
    pub cause: ConflictCause,
    pub package: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ConflictCause {
    PackageNotFound,
    NoMatchingVersion {
        required_by: String,
        version_req: String,
        available: Vec<String>,
    },
    MissingConstraints {
        required_by: String,
        version: String,
        missing: BTreeSet<String>,
        exported: BTreeSet<String>,
    },
    DiamondConflict {
        requirements: Vec<String>,
    },
    CycleDetected {
        chain: Vec<String>,
    },
    AllVersionsYanked {
        required_by: String,
        version_req: String,
    },
    PathDependencyError {
        path: String,
        detail: String,
    },
    InvalidVersionReq {
        required_by: String,
        req: String,
    },
}

/// Non-fatal warnings emitted during dependency resolution (`▲`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ResolutionWarning {
    YankedPackage {
        package: String,
        version: String,
        reason: Option<String>,
    },
    DiamondResolved {
        package: String,
        chosen_version: String,
        requirers: Vec<String>,
    },
}

impl std::fmt::Display for ResolutionWarning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ResolutionWarning::YankedPackage {
                package,
                version,
                reason,
            } => {
                if let Some(r) = reason {
                    write!(f, "▲ {}@{} is yanked ({})", package, version, r)
                } else {
                    write!(f, "▲ {}@{} is yanked", package, version)
                }
            }
            ResolutionWarning::DiamondResolved {
                package,
                chosen_version,
                requirers,
            } => write!(
                f,
                "▲ Diamond dependency on '{}' resolved to {} (required by {})",
                package,
                chosen_version,
                requirers.join(", ")
            ),
        }
    }
}
