#![forbid(unsafe_code)]
//! Deterministic SemVer + temporal constraint dependency solver for **Loom**.

pub mod diff;
pub mod error;
pub mod index;
pub mod solver;
pub mod why;

pub use diff::{diff_lockfiles, LockDiff, PackageChange};
pub use error::{
    closest_match, levenshtein, ConflictCause, ConflictReport, DerivationStep, ResolutionWarning,
    ResolveError,
};
pub use index::{InMemoryIndex, MemoizedPackageIndex, PackageIndex};
pub use solver::{
    collect_active_patches, evaluate_class_layering, resolve_project, resolve_workspace,
    ClassLayeringCheck, ConstraintCheckResult, ResolveOptions, ResolveResult,
};
pub use why::{explain_why_constraint, explain_why_package, WhyConstraintReport, WhyPackageReport};
