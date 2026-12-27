#![forbid(unsafe_code)]

use loom_core::{LoomError, PackageClass};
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

    #[error("✕ {message}")]
    ClassLayeringViolation {
        parent: String,
        parent_class: PackageClass,
        dependency: String,
        dependency_class: PackageClass,
        message: String,
    },
}

impl From<ConflictReport> for ResolveError {
    fn from(report: ConflictReport) -> Self {
        Self::Conflict(Box::new(report))
    }
}

/// One step in a minimal PubGrub-style conflict derivation chain.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DerivationStep {
    pub parent: String,
    pub dependency: String,
    pub version_req: String,
    #[serde(default)]
    pub required_constraints: Vec<String>,
    pub note: String,
}

/// Structured conflict explanation with WCAG 2.1 AA geometric marker (`✕`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConflictReport {
    pub cause: ConflictCause,
    pub package: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub derivation_chain: Vec<DerivationStep>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

impl std::fmt::Display for ConflictReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)?;
        for step in &self.derivation_chain {
            let cons = if step.required_constraints.is_empty() {
                String::new()
            } else {
                format!(" [{}]", step.required_constraints.join(", "))
            };
            write!(
                f,
                "\n  because {} depends on {} ({}{}): {}",
                step.parent, step.dependency, step.version_req, cons, step.note
            )?;
        }
        if let Some(hint) = &self.remediation {
            write!(f, "\n  hint: {}", hint)?;
        }
        Ok(())
    }
}

impl std::error::Error for ConflictReport {}

impl ConflictReport {
    /// Concise single-line summary of the conflict with `✕` marker.
    pub fn summary_line(&self) -> String {
        format!("✕ {} ({})", self.package, self.message)
    }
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
    IncompatibleContract {
        required_by: String,
        version: String,
        constraint: String,
        reason: String,
    },
    DiamondConflict {
        requirements: Vec<String>,
    },
    CrossRegistryDiamond {
        registries: Vec<String>,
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
    PatchedDependency {
        package: String,
        source: String,
    },
    ClassLayering {
        parent: String,
        parent_class: PackageClass,
        dependency: String,
        dependency_class: PackageClass,
        message: String,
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
            ResolutionWarning::PatchedDependency { package, source } => write!(
                f,
                "▲ Dependency '{}' overridden by [patch] ({})",
                package, source
            ),
            ResolutionWarning::ClassLayering { message, .. } => write!(f, "▲ {}", message),
        }
    }
}

/// Deterministic Levenshtein edit distance for `"did you mean ...?"` remediation hints.
pub fn levenshtein(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0usize; b_chars.len() + 1];

    for (i, &ca) in a_chars.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b_chars.iter().enumerate() {
            let cost = if ca == cb { 0 } else { 1 };
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b_chars.len()]
}

/// Find the closest candidate string within a reasonable edit distance.
pub fn closest_match<'a>(
    needle: &str,
    candidates: impl Iterator<Item = &'a str>,
) -> Option<&'a str> {
    let max_dist = (needle.len() / 2).clamp(2, 4);
    let mut best: Option<(usize, &'a str)> = None;
    for cand in candidates {
        let d = levenshtein(needle, cand);
        if d <= max_dist && best.is_none_or(|(bd, bstr)| (d, cand) < (bd, bstr)) {
            best = Some((d, cand));
        }
    }
    best.map(|(_, s)| s)
}
