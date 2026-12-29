#![forbid(unsafe_code)]

use crate::attestation::{MultiSigAttestation, PackageAttestation};
use crate::manifest::PackageClass;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_REGISTRY_URL: &str = "https://loom-ahzk.onrender.com";

/// Dependency entry stored inside the sparse registry index.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IndexDep {
    pub name: String,
    pub req: String,
    #[serde(default)]
    pub required_constraints: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub required_constraint_sigs: BTreeMap<String, String>,
}

/// One NDJSON line in `/index/<prefix>/<name>` representing a single published version.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IndexEntry {
    pub name: String,
    pub vers: String,
    #[serde(default)]
    pub class: PackageClass,
    #[serde(default)]
    pub deps: Vec<IndexDep>,
    pub cksum: String,
    #[serde(default)]
    pub exported_constraints: Vec<String>,
    #[serde(default)]
    pub constraint_defs: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub contract_hashes: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_receipt_hash: Option<String>,
    #[serde(default)]
    pub yanked: bool,
    #[serde(default)]
    pub yanked_reason: Option<String>,
    pub published_at: String,
    #[serde(default)]
    pub attestation: Option<PackageAttestation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tlog_index: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multisig: Option<MultiSigAttestation>,
}

/// Structured registry search query parameters.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SearchQuery {
    #[serde(default)]
    pub q: String,
    #[serde(default)]
    pub constraint: Option<String>,
    #[serde(default)]
    pub class: Option<PackageClass>,
    pub limit: usize,
}

/// Compute the Cargo-style sparse index prefix for a package name (supporting `@org/pkg`).
pub fn sparse_index_prefix(name: &str) -> String {
    let (scope, pkg) = crate::manifest::split_package_scope(name);
    let lower = pkg.to_ascii_lowercase();
    let base = match lower.len() {
        0 => "0".to_string(),
        1 => "1".to_string(),
        2 => "2".to_string(),
        3 => format!("3/{}", &lower[..1]),
        _ => format!("{}/{}", &lower[..2], &lower[2..4]),
    };
    match scope {
        Some(org) => format!("{}/{}", org.to_ascii_lowercase(), base),
        None => base,
    }
}

/// Compute the full sparse index relative path for `name` (e.g. `le/dg/ledger-core` or `@org/le/dg/pkg`).
pub fn sparse_index_rel_path(name: &str) -> String {
    let (_, pkg) = crate::manifest::split_package_scope(name);
    format!("{}/{}", sparse_index_prefix(name), pkg.to_ascii_lowercase())
}

/// Severity level for security / temporal-soundness advisories.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum AdvisorySeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl std::fmt::Display for AdvisorySeverity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AdvisorySeverity::Low => write!(f, "low"),
            AdvisorySeverity::Medium => write!(f, "medium"),
            AdvisorySeverity::High => write!(f, "high"),
            AdvisorySeverity::Critical => write!(f, "critical"),
        }
    }
}

/// Security or soundness advisory published on a Loom registry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Advisory {
    pub id: String,
    pub package: String,
    pub affected_versions: String,
    pub severity: AdvisorySeverity,
    pub title: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patched_versions: Option<String>,
    pub published_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_hex: Option<String>,
}

/// Current Unix epoch seconds.
pub fn utc_now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Format a Unix epoch timestamp in seconds as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_unix_rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    // Howard Hinnant civil_from_days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, m, d, hour, min, sec
    )
}

/// Pure-std RFC 3339 UTC timestamp formatter (e.g. `2026-12-26T12:30:00Z`).
pub fn utc_now_rfc3339() -> String {
    format_unix_rfc3339(utc_now_unix_secs())
}

/// RFC 3339 UTC timestamp `secs` seconds in the future.
pub fn utc_now_plus_secs_rfc3339(secs: u64) -> String {
    format_unix_rfc3339(utc_now_unix_secs().saturating_add(secs))
}
