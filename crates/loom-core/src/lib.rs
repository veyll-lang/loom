#![forbid(unsafe_code)]
//! Core types and deterministic primitives for **Loom** (`veyll-lang/loom`).
//!
//! Provides exact `veyl.toml` and `veyl.lock` parity with `veylc::manifest`,
//! canonical `.vylpkg` zstd-compressed tar archives, BLAKE3 content-addressed
//! verification, Ed25519 provenance attestations, and sparse index schemas.

pub mod attestation;
pub mod contracts;
pub mod error;
pub mod index;
pub mod manifest;
pub mod pkg;
pub mod proof;
pub mod sbom;
pub mod tlog;
pub mod workspace;

pub use attestation::{
    sign_advisory, sign_attestation, verify_advisory_signature, verify_attestation,
    verify_multisig_attestation, MaintainerKeyRecord, MultiSigAttestation, PackageAttestation,
    SigningKeyPair,
};
pub use contracts::{
    compare_contracts, compute_contract_bundle_hash, extract_constraint_blocks,
    parse_constraint_signature, signatures_compatible, validate_vyl_constraint_syntax, CompatItem,
    CompatLevel, CompatReport, ConstraintSignature, ContractPolarity, QuantifierKind, SemverBump,
};
pub use error::LoomError;
pub use index::{
    format_unix_rfc3339, sparse_index_prefix, sparse_index_rel_path, utc_now_plus_secs_rfc3339,
    utc_now_rfc3339, utc_now_unix_secs, Advisory, AdvisorySeverity, IndexDep, IndexEntry,
    SearchQuery, DEFAULT_REGISTRY_URL,
};
pub use manifest::{
    check_knot_purity, collect_exported_constraints, compute_package_checksum,
    detect_lockfile_conflicts, extract_conflict_hints, infer_package_class,
    infer_package_class_from_dir, load_lockfile, load_manifest, normalize_manifest,
    normalize_rel_path, scan_vyl_constraints, split_package_scope, validate_package_class_rules,
    validate_package_name, validate_scope_or_package, write_lockfile, write_manifest,
    DependencySpec, DetailedDependency, LockedPackage, PackageClass, PackageMeta, VeylLockfile,
    VeylManifest,
};
pub use pkg::{
    extract_archive_text_files, inspect_archive, inspect_archive_with_limit, pack_package,
    pack_package_with_proofs, unpack_package, unpack_package_streaming, verify_archive_checksum,
    ArchiveInspection, PackedArchive, UnpackReport, MAX_ARCHIVE_FILES, MAX_DECOMPRESSION_RATIO,
    MAX_UNPACKED_ARCHIVE_BYTES,
};
pub use proof::{ConstraintProofRecord, ProofBundle, ProofStatus, TraceProofSummary};
pub use sbom::{
    generate_cyclonedx_1_5, generate_cyclonedx_1_5_with_timestamp, generate_spdx_2_3,
    generate_spdx_2_3_with_timestamp, SbomFormat,
};
pub use tlog::{
    build_consistency_proof, build_inclusion_proof, compute_leaf_hash, merkle_root,
    verify_consistency_proof, verify_inclusion_proof, ConsistencyProof, InclusionProof,
    TlogCheckpoint, TlogEntry, TlogEventKind,
};
pub use workspace::{load_workspace, Workspace, WorkspaceConfig, WorkspaceMember};
