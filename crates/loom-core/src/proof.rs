#![forbid(unsafe_code)]

use crate::error::LoomError;
use crate::index::utc_now_rfc3339;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Verification status of a proof-carrying `.vylpkg` archive (`META/proofs.json`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ProofStatus {
    Verified,
    Partial,
    Unproven,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConstraintProofRecord {
    pub contract_hash: String,
    pub status: ProofStatus,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceProofSummary {
    pub trace_root_hash: String,
    pub verified_timelines: usize,
    pub pruned_timelines: usize,
}

/// Proof receipt embedded at `META/proofs.json` inside proof-carrying `.vylpkg` archives
/// and cached under `~/.loom/cache/proofs/` keyed by `contract_bundle_hash`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProofBundle {
    pub schema_version: u32,
    pub package: String,
    pub version: String,
    pub contract_bundle_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub veyl_version: Option<String>,
    pub status: ProofStatus,
    pub checked_files: BTreeMap<String, String>,
    pub constraints: BTreeMap<String, ConstraintProofRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_summary: Option<TraceProofSummary>,
    pub receipt_hash: String,
    pub generated_at: String,
}

impl ProofBundle {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        package: impl Into<String>,
        version: impl Into<String>,
        contract_bundle_hash: impl Into<String>,
        veyl_version: Option<String>,
        status: ProofStatus,
        checked_files: BTreeMap<String, String>,
        constraints: BTreeMap<String, ConstraintProofRecord>,
        trace_summary: Option<TraceProofSummary>,
    ) -> Self {
        let mut bundle = Self {
            schema_version: 1,
            package: package.into(),
            version: version.into(),
            contract_bundle_hash: contract_bundle_hash.into(),
            veyl_version,
            status,
            checked_files,
            constraints,
            trace_summary,
            receipt_hash: String::new(),
            generated_at: utc_now_rfc3339(),
        };
        bundle.receipt_hash = bundle.compute_receipt_hash();
        bundle
    }

    pub fn compute_receipt_hash(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.schema_version.to_le_bytes());
        hasher.update(self.package.as_bytes());
        hasher.update(b"|");
        hasher.update(self.version.as_bytes());
        hasher.update(b"|");
        hasher.update(self.contract_bundle_hash.as_bytes());
        hasher.update(b"|");
        hasher.update(format!("{:?}", self.status).as_bytes());
        for (path, digest) in &self.checked_files {
            hasher.update(path.as_bytes());
            hasher.update(digest.as_bytes());
        }
        for (name, rec) in &self.constraints {
            hasher.update(name.as_bytes());
            hasher.update(rec.contract_hash.as_bytes());
            hasher.update(format!("{:?}", rec.status).as_bytes());
        }
        format!("blake3:{}", hex::encode(hasher.finalize().as_bytes()))
    }

    pub fn verify_integrity(&self) -> Result<(), LoomError> {
        if self.schema_version != 1 {
            return Err(LoomError::ProofVerificationFailed(format!(
                "unsupported proof bundle schema_version {}",
                self.schema_version
            )));
        }
        let expected = self.compute_receipt_hash();
        if self.receipt_hash != expected {
            return Err(LoomError::ProofVerificationFailed(format!(
                "proof receipt hash mismatch for {}@{}: expected {}, got {}",
                self.package, self.version, expected, self.receipt_hash
            )));
        }
        Ok(())
    }
}
