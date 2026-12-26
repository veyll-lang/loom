#![forbid(unsafe_code)]
//! Core types and deterministic primitives for **Loom** (`veyll-lang/loom`).
//!
//! Provides exact `veyl.toml` and `veyl.lock` parity with `veylc::manifest`,
//! canonical `.vylpkg` zstd-compressed tar archives, BLAKE3 content-addressed
//! verification, Ed25519 provenance attestations, and sparse index schemas.

pub mod attestation;
pub mod error;
pub mod index;
pub mod manifest;
pub mod pkg;
pub mod workspace;

pub use attestation::{sign_attestation, verify_attestation, PackageAttestation, SigningKeyPair};
pub use error::LoomError;
pub use index::{
    sparse_index_prefix, utc_now_rfc3339, Advisory, AdvisorySeverity, IndexDep, IndexEntry,
    DEFAULT_REGISTRY_URL,
};
pub use manifest::{
    collect_exported_constraints, compute_package_checksum, detect_lockfile_conflicts,
    extract_conflict_hints, load_lockfile, load_manifest, normalize_manifest, normalize_rel_path,
    scan_vyl_constraints, validate_package_name, write_lockfile, write_manifest, DependencySpec,
    DetailedDependency, LockedPackage, PackageMeta, VeylLockfile, VeylManifest,
};
pub use pkg::{
    inspect_archive, pack_package, unpack_package, verify_archive_checksum, ArchiveInspection,
    PackedArchive, UnpackReport, MAX_ARCHIVE_FILES, MAX_UNPACKED_ARCHIVE_BYTES,
};
pub use workspace::{load_workspace, Workspace, WorkspaceConfig, WorkspaceMember};
