#![forbid(unsafe_code)]

use crate::error::ResolveError;
use loom_core::{load_manifest, load_workspace, VeylLockfile};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Report explaining why a package is present in `veyl.lock` and all paths leading to it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WhyPackageReport {
    pub target: String,
    pub resolved_version: Option<String>,
    pub source: Option<String>,
    pub exported_constraints: Vec<String>,
    pub paths: Vec<Vec<String>>,
}

/// Report explaining which packages export or require a given temporal constraint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WhyConstraintReport {
    pub constraint: String,
    pub exporters: Vec<String>,
    pub requirers: Vec<(String, String)>,
}

/// Explain why `target` is in `veyl.lock` by finding all deterministic paths from root/members.
pub fn explain_why_package(lock: &VeylLockfile, target: &str) -> WhyPackageReport {
    let Some(locked) = lock.packages.get(target) else {
        return WhyPackageReport {
            target: target.to_string(),
            resolved_version: None,
            source: None,
            exported_constraints: Vec::new(),
            paths: Vec::new(),
        };
    };

    let mut referenced: BTreeSet<&str> = BTreeSet::new();
    for pkg in lock.packages.values() {
        for dep in &pkg.dependencies {
            referenced.insert(dep.as_str());
        }
    }

    // Roots are workspace/top-level packages not referenced by any other package in lock,
    // or all packages if cyclic/single-level.
    let mut roots: Vec<&str> = lock
        .packages
        .keys()
        .map(String::as_str)
        .filter(|k| !referenced.contains(*k))
        .collect();
    if roots.is_empty() {
        roots = lock.packages.keys().map(String::as_str).collect();
    }

    let mut paths: Vec<Vec<String>> = Vec::new();
    for root in roots {
        let mut stack = vec![lock.root_package.clone()];
        let mut visited = BTreeSet::new();
        dfs_paths(root, target, lock, &mut visited, &mut stack, &mut paths);
    }

    paths.sort();
    paths.dedup();

    WhyPackageReport {
        target: target.to_string(),
        resolved_version: Some(locked.version.clone()),
        source: Some(locked.source.clone()),
        exported_constraints: locked.exported_constraints.clone(),
        paths,
    }
}

fn dfs_paths(
    current: &str,
    target: &str,
    lock: &VeylLockfile,
    visited: &mut BTreeSet<String>,
    stack: &mut Vec<String>,
    out: &mut Vec<Vec<String>>,
) {
    let Some(pkg) = lock.packages.get(current) else {
        return;
    };
    let label = format!("{}@{}", pkg.name, pkg.version);
    stack.push(label);

    if current == target {
        out.push(stack.clone());
        stack.pop();
        return;
    }

    if visited.insert(current.to_string()) {
        for dep in &pkg.dependencies {
            dfs_paths(dep, target, lock, visited, stack, out);
        }
        visited.remove(current);
    }

    stack.pop();
}

/// Explain which locked packages export `constraint` and which manifest/workspace edges require it.
pub fn explain_why_constraint(
    project_dir: &Path,
    lock: &VeylLockfile,
    constraint: &str,
) -> Result<WhyConstraintReport, ResolveError> {
    let mut exporters = Vec::new();
    for pkg in lock.packages.values() {
        if pkg.exported_constraints.iter().any(|c| c == constraint) {
            exporters.push(format!("{}@{}", pkg.name, pkg.version));
        }
    }

    let mut requirers: BTreeMap<(String, String), ()> = BTreeMap::new();
    if let Some(ws) = load_workspace(project_dir)? {
        for member in ws.members.values() {
            let m_label = format!("{}@{}", member.name, member.version);
            for (dep_name, dep_spec) in &member.manifest.dependencies {
                if dep_spec
                    .required_constraints()
                    .iter()
                    .any(|c| c == constraint)
                {
                    requirers.insert((m_label.clone(), dep_name.clone()), ());
                }
            }
        }
    } else if let Ok(manifest) = load_manifest(project_dir) {
        let r_label = format!("{}@{}", manifest.package.name, manifest.package.version);
        for (dep_name, dep_spec) in &manifest.dependencies {
            if dep_spec
                .required_constraints()
                .iter()
                .any(|c| c == constraint)
            {
                requirers.insert((r_label.clone(), dep_name.clone()), ());
            }
        }
    }

    // Also surface any locked package whose dependency exports `constraint`
    // (skipping edges already recorded as direct constraint requirements).
    for pkg in lock.packages.values() {
        let parent_lbl = format!("{}@{}", pkg.name, pkg.version);
        for dep in &pkg.dependencies {
            if requirers.contains_key(&(parent_lbl.clone(), dep.clone())) {
                continue;
            }
            if let Some(dep_pkg) = lock.packages.get(dep) {
                if dep_pkg.exported_constraints.iter().any(|c| c == constraint) {
                    requirers
                        .entry((parent_lbl.clone(), format!("{} (transitive)", dep)))
                        .or_insert(());
                }
            }
        }
    }

    Ok(WhyConstraintReport {
        constraint: constraint.to_string(),
        exporters,
        requirers: requirers.into_keys().collect(),
    })
}
