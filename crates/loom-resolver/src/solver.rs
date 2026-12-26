#![forbid(unsafe_code)]

use crate::error::{ConflictCause, ConflictReport, ResolutionWarning, ResolveError};
use crate::index::PackageIndex;
use loom_core::{
    collect_exported_constraints, compute_package_checksum, load_manifest, DependencySpec,
    IndexEntry, LockedPackage, VeylLockfile,
};
use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Configuration for dependency resolution.
#[derive(Debug, Clone)]
pub struct ResolveOptions {
    pub existing_lock: Option<VeylLockfile>,
    pub upgrade_targets: Option<BTreeSet<String>>,
    pub allow_yanked_from_lock: bool,
}

impl Default for ResolveOptions {
    fn default() -> Self {
        Self {
            existing_lock: None,
            upgrade_targets: None,
            allow_yanked_from_lock: true,
        }
    }
}

/// Per-edge temporal constraint verification result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConstraintCheckResult {
    pub parent: String,
    pub dependency: String,
    pub resolved_version: String,
    pub required_constraints: Vec<String>,
    pub exported_constraints: Vec<String>,
    pub satisfied: bool,
}

/// Result of resolving a Veyll project's dependencies.
#[derive(Debug, Clone)]
pub struct ResolveResult {
    pub lockfile: VeylLockfile,
    pub warnings: Vec<ResolutionWarning>,
    pub constraint_checks: Vec<ConstraintCheckResult>,
}

#[derive(Debug, Clone)]
struct Requirement {
    required_by: String,
    version_req_str: String,
    version_req: VersionReq,
    required_constraints: BTreeSet<String>,
}

#[derive(Debug, Clone)]
struct ChosenRegistryPkg {
    entry: IndexEntry,
    parsed_version: Version,
    source: String,
    requirers: Vec<String>,
}

/// Resolve `veyl.toml` in `project_dir` against `index`, enforcing both SemVer ranges
/// and temporal `required_constraints ⊆ exported_constraints`.
pub fn resolve_project(
    project_dir: &Path,
    index: &dyn PackageIndex,
    options: &ResolveOptions,
) -> Result<ResolveResult, ResolveError> {
    let root_manifest = load_manifest(project_dir)?;
    let canon_root =
        std::fs::canonicalize(project_dir).unwrap_or_else(|_| project_dir.to_path_buf());
    let root_checksum = compute_package_checksum(&canon_root)?;
    let root_label = format!(
        "{}@{}",
        root_manifest.package.name, root_manifest.package.version
    );

    let mut path_packages: BTreeMap<String, LockedPackage> = BTreeMap::new();
    let mut visiting_paths: BTreeSet<PathBuf> = BTreeSet::new();
    let mut visited_paths: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut registry_roots: Vec<(String, Requirement)> = Vec::new();
    let mut constraint_checks: Vec<ConstraintCheckResult> = Vec::new();

    visiting_paths.insert(canon_root.clone());

    for (dep_name, dep_spec) in &root_manifest.dependencies {
        if dep_spec.path().is_some() {
            resolve_path_dep(
                dep_name,
                dep_spec,
                &root_label,
                &canon_root,
                &mut visiting_paths,
                &mut visited_paths,
                &mut path_packages,
                &mut registry_roots,
                &mut constraint_checks,
            )?;
        } else {
            let req = parse_req(&root_label, dep_name, dep_spec)?;
            registry_roots.push((dep_name.clone(), req));
        }
    }

    // Solve registry dependency graph deterministically with backtracking.
    let mut chosen: BTreeMap<String, ChosenRegistryPkg> = BTreeMap::new();
    let mut active_reqs: BTreeMap<String, Vec<Requirement>> = BTreeMap::new();
    for (pkg, req) in &registry_roots {
        active_reqs
            .entry(pkg.clone())
            .or_default()
            .push(req.clone());
    }

    let mut last_conflict: Option<ConflictReport> = None;
    let solved = solve_backtrack(
        &active_reqs,
        &mut chosen,
        index,
        options,
        &mut last_conflict,
    )?;

    if !solved {
        return Err(ResolveError::from(last_conflict.unwrap_or_else(|| {
            ConflictReport {
                cause: ConflictCause::DiamondConflict {
                    requirements: Vec::new(),
                },
                package: root_manifest.package.name.clone(),
                message: "Unable to satisfy all version and temporal constraint requirements"
                    .to_string(),
            }
        })));
    }

    // Cycle detection across chosen registry packages
    detect_registry_cycles(&chosen)?;

    let mut packages = path_packages;
    let mut warnings = Vec::new();

    for (name, pkg) in &chosen {
        if pkg.entry.yanked {
            warnings.push(ResolutionWarning::YankedPackage {
                package: name.clone(),
                version: pkg.entry.vers.clone(),
                reason: pkg.entry.yanked_reason.clone(),
            });
        }
        if pkg.requirers.len() > 1 {
            warnings.push(ResolutionWarning::DiamondResolved {
                package: name.clone(),
                chosen_version: pkg.entry.vers.clone(),
                requirers: pkg.requirers.clone(),
            });
        }

        let mut deps: Vec<String> = pkg.entry.deps.iter().map(|d| d.name.clone()).collect();
        deps.sort();
        deps.dedup();

        let mut exported: Vec<String> = pkg.entry.exported_constraints.clone();
        exported.sort();
        exported.dedup();

        packages.insert(
            name.clone(),
            LockedPackage {
                name: name.clone(),
                version: pkg.entry.vers.clone(),
                source: pkg.source.clone(),
                checksum: pkg.entry.cksum.clone(),
                exported_constraints: exported.clone(),
                dependencies: deps,
            },
        );

        // Record constraint checks for every edge targeting `name`
        if let Some(reqs) = active_reqs.get(name) {
            for r in reqs {
                constraint_checks.push(ConstraintCheckResult {
                    parent: r.required_by.clone(),
                    dependency: name.clone(),
                    resolved_version: pkg.entry.vers.clone(),
                    required_constraints: r.required_constraints.iter().cloned().collect(),
                    exported_constraints: exported.clone(),
                    satisfied: true,
                });
            }
        }
    }

    // Also include transitive constraint checks for registry->registry edges
    for (parent_name, pkg) in &chosen {
        let parent_label = format!("{}@{}", parent_name, pkg.entry.vers);
        for d in &pkg.entry.deps {
            if let Some(target) = chosen.get(&d.name) {
                let mut exported = target.entry.exported_constraints.clone();
                exported.sort();
                constraint_checks.push(ConstraintCheckResult {
                    parent: parent_label.clone(),
                    dependency: d.name.clone(),
                    resolved_version: target.entry.vers.clone(),
                    required_constraints: d.required_constraints.clone(),
                    exported_constraints: exported,
                    satisfied: true,
                });
            }
        }
    }

    Ok(ResolveResult {
        lockfile: VeylLockfile {
            version: 1,
            root_package: root_label,
            root_checksum,
            packages,
        },
        warnings,
        constraint_checks,
    })
}

#[allow(clippy::too_many_arguments)]
fn resolve_path_dep(
    dep_name: &str,
    spec: &DependencySpec,
    parent_label: &str,
    parent_dir: &Path,
    visiting: &mut BTreeSet<PathBuf>,
    visited: &mut BTreeMap<PathBuf, String>,
    packages: &mut BTreeMap<String, LockedPackage>,
    registry_roots: &mut Vec<(String, Requirement)>,
    constraint_checks: &mut Vec<ConstraintCheckResult>,
) -> Result<(), ResolveError> {
    let rel_path = spec.path().expect("path dependency must have path");
    let dep_dir = parent_dir.join(rel_path);
    let canon_dep = std::fs::canonicalize(&dep_dir).map_err(|e| {
        ResolveError::from(ConflictReport {
            cause: ConflictCause::PathDependencyError {
                path: dep_dir.display().to_string(),
                detail: e.to_string(),
            },
            package: dep_name.to_string(),
            message: format!(
                "Dependency '{}' path '{}' not found: {}",
                dep_name,
                dep_dir.display(),
                e
            ),
        })
    })?;

    if visiting.contains(&canon_dep) {
        return Err(ResolveError::from(ConflictReport {
            cause: ConflictCause::CycleDetected {
                chain: vec![parent_label.to_string(), dep_name.to_string()],
            },
            package: dep_name.to_string(),
            message: format!(
                "Dependency cycle detected involving '{}' ({})",
                dep_name,
                canon_dep.display()
            ),
        }));
    }

    if visited.contains_key(&canon_dep) {
        return Ok(());
    }

    visiting.insert(canon_dep.clone());
    let dep_manifest = load_manifest(&canon_dep)?;
    let checksum = compute_package_checksum(&canon_dep)?;
    let exported = collect_exported_constraints(&canon_dep, &dep_manifest);
    let exported_vec: Vec<String> = exported.iter().cloned().collect();

    // Check SemVer compatibility if a non-default version req was specified
    if let Ok(req) = VersionReq::parse(spec.version_req()) {
        if let Ok(ver) = Version::parse(&dep_manifest.package.version) {
            if !req.matches(&ver) {
                return Err(ResolveError::from(ConflictReport {
                    cause: ConflictCause::NoMatchingVersion {
                        required_by: parent_label.to_string(),
                        version_req: spec.version_req().to_string(),
                        available: vec![dep_manifest.package.version.clone()],
                    },
                    package: dep_name.to_string(),
                    message: format!(
                        "Path dependency '{}' at '{}' has version {} which does not satisfy '{}'",
                        dep_name,
                        rel_path,
                        dep_manifest.package.version,
                        spec.version_req()
                    ),
                }));
            }
        }
    }

    let req_constraints: BTreeSet<String> = spec.required_constraints().iter().cloned().collect();
    let missing: BTreeSet<String> = req_constraints.difference(&exported).cloned().collect();
    if !missing.is_empty() {
        return Err(ResolveError::from(ConflictReport {
            cause: ConflictCause::MissingConstraints {
                required_by: parent_label.to_string(),
                version: dep_manifest.package.version.clone(),
                missing: missing.clone(),
                exported: exported.clone(),
            },
            package: dep_name.to_string(),
            message: format!(
                "Constraint compatibility error: '{}' requires constraint(s) [{}] which are not exported by '{}' (exports: [{}])",
                parent_label,
                missing.iter().cloned().collect::<Vec<_>>().join(", "),
                dep_manifest.package.name,
                exported_vec.join(", ")
            ),
        }));
    }

    constraint_checks.push(ConstraintCheckResult {
        parent: parent_label.to_string(),
        dependency: dep_name.to_string(),
        resolved_version: dep_manifest.package.version.clone(),
        required_constraints: req_constraints.iter().cloned().collect(),
        exported_constraints: exported_vec.clone(),
        satisfied: true,
    });

    let dep_label = format!(
        "{}@{}",
        dep_manifest.package.name, dep_manifest.package.version
    );
    let mut sub_deps: Vec<String> = dep_manifest.dependencies.keys().cloned().collect();
    sub_deps.sort();

    for (sub_name, sub_spec) in &dep_manifest.dependencies {
        if sub_spec.path().is_some() {
            resolve_path_dep(
                sub_name,
                sub_spec,
                &dep_label,
                &canon_dep,
                visiting,
                visited,
                packages,
                registry_roots,
                constraint_checks,
            )?;
        } else {
            let req = parse_req(&dep_label, sub_name, sub_spec)?;
            registry_roots.push((sub_name.clone(), req));
        }
    }

    visiting.remove(&canon_dep);
    visited.insert(canon_dep, dep_name.to_string());

    packages.insert(
        dep_name.to_string(),
        LockedPackage {
            name: dep_manifest.package.name,
            version: dep_manifest.package.version,
            source: format!("path+{}", rel_path),
            checksum,
            exported_constraints: exported_vec,
            dependencies: sub_deps,
        },
    );
    Ok(())
}

fn parse_req(
    required_by: &str,
    dep_name: &str,
    spec: &DependencySpec,
) -> Result<Requirement, ResolveError> {
    let req_str = spec.version_req();
    let version_req = VersionReq::parse(req_str).map_err(|_| {
        ResolveError::from(ConflictReport {
            cause: ConflictCause::InvalidVersionReq {
                required_by: required_by.to_string(),
                req: req_str.to_string(),
            },
            package: dep_name.to_string(),
            message: format!(
                "Invalid SemVer requirement '{}' for '{}' in '{}'",
                req_str, dep_name, required_by
            ),
        })
    })?;
    Ok(Requirement {
        required_by: required_by.to_string(),
        version_req_str: req_str.to_string(),
        version_req,
        required_constraints: spec.required_constraints().iter().cloned().collect(),
    })
}

fn solve_backtrack(
    active_reqs: &BTreeMap<String, Vec<Requirement>>,
    chosen: &mut BTreeMap<String, ChosenRegistryPkg>,
    index: &dyn PackageIndex,
    options: &ResolveOptions,
    last_conflict: &mut Option<ConflictReport>,
) -> Result<bool, ResolveError> {
    // 1. Check if any already-chosen package is violated by a newly added requirement (diamond check)
    for (pkg_name, reqs) in active_reqs {
        if let Some(existing) = chosen.get(pkg_name) {
            let exported: BTreeSet<String> = existing
                .entry
                .exported_constraints
                .iter()
                .cloned()
                .collect();
            for r in reqs {
                if !r.version_req.matches(&existing.parsed_version) {
                    *last_conflict = Some(ConflictReport {
                        cause: ConflictCause::DiamondConflict {
                            requirements: reqs
                                .iter()
                                .map(|x| format!("{} requires {}", x.required_by, x.version_req_str))
                                .collect(),
                        },
                        package: pkg_name.clone(),
                        message: format!(
                            "Diamond version conflict on '{}': {}@{} does not satisfy {} (required by {})",
                            pkg_name,
                            pkg_name,
                            existing.entry.vers,
                            r.version_req_str,
                            r.required_by
                        ),
                    });
                    return Ok(false);
                }
                let missing: BTreeSet<String> = r
                    .required_constraints
                    .difference(&exported)
                    .cloned()
                    .collect();
                if !missing.is_empty() {
                    *last_conflict = Some(ConflictReport {
                        cause: ConflictCause::MissingConstraints {
                            required_by: r.required_by.clone(),
                            version: existing.entry.vers.clone(),
                            missing: missing.clone(),
                            exported: exported.clone(),
                        },
                        package: pkg_name.clone(),
                        message: format!(
                            "Constraint compatibility error: '{}' requires [{}] from '{}@{}', which only exports [{}]",
                            r.required_by,
                            missing.iter().cloned().collect::<Vec<_>>().join(", "),
                            pkg_name,
                            existing.entry.vers,
                            exported.iter().cloned().collect::<Vec<_>>().join(", ")
                        ),
                    });
                    return Ok(false);
                }
            }
        }
    }

    // 2. Find the next unresolved package in deterministic lexicographical order
    let next_pkg = active_reqs
        .keys()
        .find(|name| !chosen.contains_key(*name))
        .cloned();

    let Some(pkg_name) = next_pkg else {
        return Ok(true);
    };

    let reqs = &active_reqs[&pkg_name];
    let entries = index.get_versions(&pkg_name)?;
    if entries.is_empty() {
        *last_conflict = Some(ConflictReport {
            cause: ConflictCause::PackageNotFound,
            package: pkg_name.clone(),
            message: format!(
                "Package '{}' not found in registry '{}'",
                pkg_name,
                index.source_url()
            ),
        });
        return Ok(false);
    }

    let locked_ver = options
        .existing_lock
        .as_ref()
        .and_then(|l| l.packages.get(&pkg_name))
        .filter(|_| {
            options
                .upgrade_targets
                .as_ref()
                .is_none_or(|t| !t.is_empty() && !t.contains(&pkg_name))
        })
        .map(|p| p.version.clone());

    let mut candidates: Vec<(bool, Version, IndexEntry)> = Vec::new();
    let mut saw_semver_match = false;
    let mut saw_non_yanked_match = false;
    let mut last_missing_err: Option<ConflictReport> = None;

    for entry in entries {
        let Ok(parsed) = Version::parse(&entry.vers) else {
            continue;
        };
        let is_locked = locked_ver.as_deref() == Some(entry.vers.as_str());
        let semver_ok = reqs.iter().all(|r| r.version_req.matches(&parsed));
        if !semver_ok {
            continue;
        }
        saw_semver_match = true;

        if entry.yanked && !(is_locked && options.allow_yanked_from_lock) {
            continue;
        }
        saw_non_yanked_match = true;

        let exported: BTreeSet<String> = entry.exported_constraints.iter().cloned().collect();
        let mut missing_all = BTreeSet::new();
        let mut missing_by = String::new();
        for r in reqs {
            let diff: BTreeSet<String> = r
                .required_constraints
                .difference(&exported)
                .cloned()
                .collect();
            if !diff.is_empty() {
                missing_all.extend(diff);
                if missing_by.is_empty() {
                    missing_by = r.required_by.clone();
                }
            }
        }
        if !missing_all.is_empty() {
            last_missing_err = Some(ConflictReport {
                cause: ConflictCause::MissingConstraints {
                    required_by: missing_by.clone(),
                    version: entry.vers.clone(),
                    missing: missing_all.clone(),
                    exported: exported.clone(),
                },
                package: pkg_name.clone(),
                message: format!(
                    "Constraint compatibility error: '{}' requires constraint(s) [{}] which are not exported by '{}@{}' (exports: [{}])",
                    missing_by,
                    missing_all.iter().cloned().collect::<Vec<_>>().join(", "),
                    pkg_name,
                    entry.vers,
                    exported.iter().cloned().collect::<Vec<_>>().join(", ")
                ),
            });
            continue;
        }

        candidates.push((is_locked, parsed, entry));
    }

    if candidates.is_empty() {
        if let Some(err) = last_missing_err {
            *last_conflict = Some(err);
        } else if saw_semver_match && !saw_non_yanked_match {
            *last_conflict = Some(ConflictReport {
                cause: ConflictCause::AllVersionsYanked {
                    required_by: reqs[0].required_by.clone(),
                    version_req: reqs[0].version_req_str.clone(),
                },
                package: pkg_name.clone(),
                message: format!(
                    "All versions of '{}' matching '{}' are yanked",
                    pkg_name, reqs[0].version_req_str
                ),
            });
        } else {
            let avail: Vec<String> = index
                .get_versions(&pkg_name)?
                .into_iter()
                .map(|e| e.vers)
                .collect();
            *last_conflict = Some(ConflictReport {
                cause: ConflictCause::NoMatchingVersion {
                    required_by: reqs[0].required_by.clone(),
                    version_req: reqs
                        .iter()
                        .map(|r| r.version_req_str.clone())
                        .collect::<Vec<_>>()
                        .join(" && "),
                    available: avail.clone(),
                },
                package: pkg_name.clone(),
                message: format!(
                    "No version of '{}' satisfies [{}] (available: [{}])",
                    pkg_name,
                    reqs.iter()
                        .map(|r| format!("{} ({})", r.version_req_str, r.required_by))
                        .collect::<Vec<_>>()
                        .join(", "),
                    avail.join(", ")
                ),
            });
        }
        return Ok(false);
    }

    // Sort: locked version first, then highest SemVer descending
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

    let requirers: Vec<String> = reqs.iter().map(|r| r.required_by.clone()).collect();

    for (_is_locked, parsed_version, entry) in candidates {
        let mut next_reqs = active_reqs.clone();
        let parent_label = format!("{}@{}", pkg_name, entry.vers);
        let mut parse_ok = true;
        for dep in &entry.deps {
            match VersionReq::parse(&dep.req) {
                Ok(vreq) => {
                    next_reqs
                        .entry(dep.name.clone())
                        .or_default()
                        .push(Requirement {
                            required_by: parent_label.clone(),
                            version_req_str: dep.req.clone(),
                            version_req: vreq,
                            required_constraints: dep
                                .required_constraints
                                .iter()
                                .cloned()
                                .collect(),
                        });
                }
                Err(_) => {
                    *last_conflict = Some(ConflictReport {
                        cause: ConflictCause::InvalidVersionReq {
                            required_by: parent_label.clone(),
                            req: dep.req.clone(),
                        },
                        package: dep.name.clone(),
                        message: format!(
                            "Invalid SemVer requirement '{}' for '{}' in '{}'",
                            dep.req, dep.name, parent_label
                        ),
                    });
                    parse_ok = false;
                    break;
                }
            }
        }
        if !parse_ok {
            continue;
        }

        chosen.insert(
            pkg_name.clone(),
            ChosenRegistryPkg {
                entry,
                parsed_version,
                source: format!("registry+{}", index.source_url()),
                requirers: requirers.clone(),
            },
        );

        if solve_backtrack(&next_reqs, chosen, index, options, last_conflict)? {
            return Ok(true);
        }

        chosen.remove(&pkg_name);
    }

    Ok(false)
}

fn detect_registry_cycles(
    chosen: &BTreeMap<String, ChosenRegistryPkg>,
) -> Result<(), ResolveError> {
    let mut state: BTreeMap<&str, u8> = BTreeMap::new(); // 0 = unvisited, 1 = visiting, 2 = done
    let mut stack: Vec<String> = Vec::new();

    for name in chosen.keys() {
        if state.get(name.as_str()).copied().unwrap_or(0) == 0 {
            dfs_cycle(name, chosen, &mut state, &mut stack)?;
        }
    }
    Ok(())
}

fn dfs_cycle<'a>(
    node: &'a str,
    chosen: &'a BTreeMap<String, ChosenRegistryPkg>,
    state: &mut BTreeMap<&'a str, u8>,
    stack: &mut Vec<String>,
) -> Result<(), ResolveError> {
    state.insert(node, 1);
    stack.push(node.to_string());

    if let Some(pkg) = chosen.get(node) {
        for dep in &pkg.entry.deps {
            let st = state.get(dep.name.as_str()).copied().unwrap_or(0);
            if st == 1 {
                let mut chain = stack.clone();
                chain.push(dep.name.clone());
                return Err(ResolveError::from(ConflictReport {
                    cause: ConflictCause::CycleDetected {
                        chain: chain.clone(),
                    },
                    package: dep.name.clone(),
                    message: format!("Dependency cycle detected: {}", chain.join(" -> ")),
                }));
            } else if st == 0 {
                dfs_cycle(&dep.name, chosen, state, stack)?;
            }
        }
    }

    stack.pop();
    state.insert(node, 2);
    Ok(())
}
