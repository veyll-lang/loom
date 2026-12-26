#![forbid(unsafe_code)]
//! Deterministic SemVer + temporal constraint dependency solver for **Loom**.

pub mod diff;
pub mod error;
pub mod index;
pub mod solver;

pub use diff::{diff_lockfiles, LockDiff, PackageChange};
pub use error::{ConflictCause, ConflictReport, ResolutionWarning, ResolveError};
pub use index::{InMemoryIndex, PackageIndex};
pub use solver::{resolve_project, ConstraintCheckResult, ResolveOptions, ResolveResult};
