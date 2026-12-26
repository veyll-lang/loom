#![forbid(unsafe_code)]

use loom_core::VeylLockfile;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Structured diff between an old and new `veyl.lock`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LockDiff {
    pub changes: Vec<PackageChange>,
}

impl LockDiff {
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    /// Concise single-line summary of added, removed, and updated packages plus constraint deltas.
    pub fn summary_line(&self) -> String {
        if self.changes.is_empty() {
            return "● 0 lockfile changes".to_string();
        }
        let mut added = 0usize;
        let mut removed = 0usize;
        let mut updated = 0usize;
        let mut added_c = 0usize;
        let mut removed_c = 0usize;
        for ch in &self.changes {
            match ch {
                PackageChange::Added {
                    exported_constraints,
                    ..
                } => {
                    added += 1;
                    added_c += exported_constraints.len();
                }
                PackageChange::Removed { .. } => removed += 1,
                PackageChange::Updated {
                    added_constraints,
                    removed_constraints,
                    ..
                } => {
                    updated += 1;
                    added_c += added_constraints.len();
                    removed_c += removed_constraints.len();
                }
            }
        }
        format!(
            "● {} added, {} updated, {} removed (+{} / -{} constraints)",
            added, updated, removed, added_c, removed_c
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PackageChange {
    Added {
        name: String,
        version: String,
        exported_constraints: Vec<String>,
    },
    Removed {
        name: String,
        version: String,
    },
    Updated {
        name: String,
        old_version: String,
        new_version: String,
        added_constraints: Vec<String>,
        removed_constraints: Vec<String>,
    },
}

/// Compute a deterministic diff between `old` and `new` lockfiles.
pub fn diff_lockfiles(old: Option<&VeylLockfile>, new: &VeylLockfile) -> LockDiff {
    let mut changes = Vec::new();
    let Some(old_lock) = old else {
        for (name, pkg) in &new.packages {
            changes.push(PackageChange::Added {
                name: name.clone(),
                version: pkg.version.clone(),
                exported_constraints: pkg.exported_constraints.clone(),
            });
        }
        return LockDiff { changes };
    };

    let all_names: BTreeSet<&String> = old_lock
        .packages
        .keys()
        .chain(new.packages.keys())
        .collect();

    for name in all_names {
        match (old_lock.packages.get(name), new.packages.get(name)) {
            (None, Some(n)) => changes.push(PackageChange::Added {
                name: name.clone(),
                version: n.version.clone(),
                exported_constraints: n.exported_constraints.clone(),
            }),
            (Some(o), None) => changes.push(PackageChange::Removed {
                name: name.clone(),
                version: o.version.clone(),
            }),
            (Some(o), Some(n)) if o.version != n.version || o.checksum != n.checksum => {
                let o_set: BTreeSet<&String> = o.exported_constraints.iter().collect();
                let n_set: BTreeSet<&String> = n.exported_constraints.iter().collect();
                let added_constraints = n_set.difference(&o_set).map(|s| (*s).clone()).collect();
                let removed_constraints = o_set.difference(&n_set).map(|s| (*s).clone()).collect();
                changes.push(PackageChange::Updated {
                    name: name.clone(),
                    old_version: o.version.clone(),
                    new_version: n.version.clone(),
                    added_constraints,
                    removed_constraints,
                });
            }
            _ => {}
        }
    }

    LockDiff { changes }
}
