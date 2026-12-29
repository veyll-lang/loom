#![forbid(unsafe_code)]

use crate::error::{
    closest_match, ConflictCause, ConflictReport, DerivationStep, ResolutionWarning, ResolveError,
};
use crate::index::PackageIndex;
use loom_core::{
    collect_exported_constraints, compute_package_checksum, load_manifest, normalize_rel_path,
    parse_constraint_signature, signatures_compatible, validate_vyl_constraint_syntax,
    DependencySpec, IndexEntry, LockedPackage, PackageClass, VeylLockfile, Workspace,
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
    pub patches: BTreeMap<String, DependencySpec>,
    pub patch_base_dir: Option<PathBuf>,
    pub strict_classes: bool,
}

impl Default for ResolveOptions {
    fn default() -> Self {
        Self {
            existing_lock: None,
            upgrade_targets: None,
            allow_yanked_from_lock: true,
            patches: BTreeMap::new(),
            patch_base_dir: None,
            strict_classes: false,
        }
    }
}

/// Outcome of evaluating the 4-class Loom layering policy for a dependency edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassLayeringCheck {
    Allowed,
    Warning,
    Violation,
}

/// Evaluate whether `parent_class` may depend on `dep_class`:
/// - `knot` -> `knot` only (violation otherwise)
/// - `strand` -> `knot`, `strand` (violation otherwise)
/// - `weave` -> all 3 classes allowed
pub fn evaluate_class_layering(
    parent_class: PackageClass,
    dep_class: PackageClass,
) -> ClassLayeringCheck {
    match (parent_class, dep_class) {
        (PackageClass::Knot, PackageClass::Knot) => ClassLayeringCheck::Allowed,
        (PackageClass::Knot, _) => ClassLayeringCheck::Violation,
        (PackageClass::Strand, PackageClass::Knot | PackageClass::Strand) => {
            ClassLayeringCheck::Allowed
        }
        (PackageClass::Strand, _) => ClassLayeringCheck::Violation,
        (PackageClass::Weave, _) => ClassLayeringCheck::Allowed,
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

/// Result of resolving a Veyll project's or workspace's dependencies.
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
    required_constraint_sigs: BTreeMap<String, String>,
    registry: Option<String>,
}

#[derive(Debug, Clone)]
struct ChosenRegistryPkg {
    entry: IndexEntry,
    parsed_version: Version,
    source: String,
    requirers: Vec<String>,
}

/// Flatten `[patch.<registry>]` tables for the active `registry_url` (or `"default"`/`"registry"`).
pub fn collect_active_patches(
    patch_tables: &BTreeMap<String, BTreeMap<String, DependencySpec>>,
    registry_url: &str,
) -> BTreeMap<String, DependencySpec> {
    let mut out = BTreeMap::new();
    let norm_reg = registry_url.trim_end_matches('/');
    for (table_key, entries) in patch_tables {
        let tk = table_key.trim_end_matches('/');
        if tk == "default"
            || tk == "registry"
            || tk == "crates-io"
            || tk == norm_reg
            || tk == "https://loom-ahzk.onrender.com"
        {
            for (pkg, spec) in entries {
                out.insert(pkg.clone(), spec.clone());
            }
        }
    }
    out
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

    let mut effective_patches = collect_active_patches(&root_manifest.patch, index.source_url());
    for (k, v) in &options.patches {
        effective_patches.insert(k.clone(), v.clone());
    }
    let patch_base = options
        .patch_base_dir
        .clone()
        .unwrap_or_else(|| canon_root.clone());

    let mut path_packages: BTreeMap<String, LockedPackage> = BTreeMap::new();
    let mut visiting_paths: BTreeSet<(PathBuf, String)> = BTreeSet::new();
    let mut visited_paths: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut registry_roots: Vec<(String, Requirement)> = Vec::new();
    let mut constraint_checks: Vec<ConstraintCheckResult> = Vec::new();
    let mut warnings: Vec<ResolutionWarning> = Vec::new();
    let mut patched_recorded: BTreeSet<String> = BTreeSet::new();

    visiting_paths.insert((canon_root.clone(), root_label.clone()));

    for (dep_name, dep_spec) in &root_manifest.dependencies {
        if let Some(patch_spec) = effective_patches.get(dep_name) {
            if let Some(rel_path) = patch_spec.path() {
                if patched_recorded.insert(dep_name.clone()) {
                    warnings.push(ResolutionWarning::PatchedDependency {
                        package: dep_name.clone(),
                        source: format!("path+{}", rel_path),
                    });
                }
                resolve_path_dep(
                    dep_name,
                    patch_spec,
                    Some(dep_spec.required_constraints()),
                    true,
                    &root_label,
                    &patch_base,
                    &canon_root,
                    &effective_patches,
                    &patch_base,
                    &mut visiting_paths,
                    &mut visited_paths,
                    &mut path_packages,
                    &mut registry_roots,
                    &mut constraint_checks,
                    &mut warnings,
                    &mut patched_recorded,
                )?;
                continue;
            }
        }

        if dep_spec.path().is_some() {
            resolve_path_dep(
                dep_name,
                dep_spec,
                None,
                false,
                &root_label,
                &canon_root,
                &canon_root,
                &effective_patches,
                &patch_base,
                &mut visiting_paths,
                &mut visited_paths,
                &mut path_packages,
                &mut registry_roots,
                &mut constraint_checks,
                &mut warnings,
                &mut patched_recorded,
            )?;
        } else {
            let effective_spec = effective_patches.get(dep_name).unwrap_or(dep_spec);
            if effective_patches.contains_key(dep_name) && patched_recorded.insert(dep_name.clone())
            {
                warnings.push(ResolutionWarning::PatchedDependency {
                    package: dep_name.clone(),
                    source: effective_spec.version_req().to_string(),
                });
            }
            let req = parse_req(&root_label, dep_name, effective_spec)?;
            registry_roots.push((dep_name.clone(), req));
        }
    }

    let (chosen, active_reqs) = solve_registry_graph(
        &root_manifest.package.name,
        &registry_roots,
        &effective_patches,
        &patch_base,
        &canon_root,
        index,
        options,
        &mut path_packages,
        &mut visiting_paths,
        &mut visited_paths,
        &mut constraint_checks,
        &mut warnings,
        &mut patched_recorded,
    )?;

    let root_direct_deps: Vec<String> = root_manifest.dependencies.keys().cloned().collect();
    finalize_lockfile(
        root_label,
        root_checksum,
        Some((root_manifest.package.class, root_direct_deps)),
        path_packages,
        chosen,
        active_reqs,
        constraint_checks,
        warnings,
        options.strict_classes,
    )
}

/// Resolve all members of a multi-package `Workspace` into one unified deterministic `VeylLockfile`.
pub fn resolve_workspace(
    ws: &Workspace,
    index: &dyn PackageIndex,
    options: &ResolveOptions,
) -> Result<ResolveResult, ResolveError> {
    let root_checksum = ws.compute_root_checksum()?;
    let root_label = if let Some(rp) = &ws.root_package {
        format!("{}@{}", rp.package.name, rp.package.version)
    } else {
        let dir_name = ws
            .root_dir
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "workspace".to_string());
        format!("workspace:{}", dir_name)
    };

    let mut effective_patches = collect_active_patches(&ws.patch, index.source_url());
    for (k, v) in &options.patches {
        effective_patches.insert(k.clone(), v.clone());
    }
    let patch_base = options
        .patch_base_dir
        .clone()
        .unwrap_or_else(|| ws.root_dir.clone());

    let mut packages: BTreeMap<String, LockedPackage> = BTreeMap::new();
    let mut visiting_paths: BTreeSet<(PathBuf, String)> = BTreeSet::new();
    let mut visited_paths: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut registry_roots: Vec<(String, Requirement)> = Vec::new();
    let mut constraint_checks: Vec<ConstraintCheckResult> = Vec::new();
    let mut warnings: Vec<ResolutionWarning> = Vec::new();
    let mut patched_recorded: BTreeSet<String> = BTreeSet::new();

    // First register every workspace member as a locked package and collect its dependencies.
    for (m_name, member) in &ws.members {
        let m_label = format!("{}@{}", member.name, member.version);
        let cksum = compute_package_checksum(&member.abs_path)?;
        let exported = collect_exported_constraints(&member.abs_path, &member.manifest);
        let mut deps: Vec<String> = member.manifest.dependencies.keys().cloned().collect();
        deps.sort();
        visited_paths.insert(member.abs_path.clone(), m_name.clone());

        packages.insert(
            m_name.clone(),
            LockedPackage {
                name: member.name.clone(),
                version: member.version.clone(),
                source: format!("workspace+{}", member.rel_path),
                checksum: cksum,
                class: member.manifest.package.class,
                exported_constraints: exported.into_iter().collect(),
                dependencies: deps,
            },
        );

        visiting_paths.insert((member.abs_path.clone(), m_label.clone()));

        for (dep_name, dep_spec) in &member.manifest.dependencies {
            if let Some(target_member) = ws.members.get(dep_name) {
                // Intra-workspace member edge: validate SemVer & required_constraints
                let target_exported =
                    collect_exported_constraints(&target_member.abs_path, &target_member.manifest);
                let target_exported_vec: Vec<String> = target_exported.iter().cloned().collect();
                if let Ok(req) = VersionReq::parse(dep_spec.version_req()) {
                    if let Ok(ver) = Version::parse(&target_member.version) {
                        if !req.matches(&ver) {
                            return Err(ConflictReport {
                                cause: ConflictCause::NoMatchingVersion {
                                    required_by: m_label.clone(),
                                    version_req: dep_spec.version_req().to_string(),
                                    available: vec![target_member.version.clone()],
                                },
                                package: dep_name.clone(),
                                message: format!(
                                    "Workspace member '{}' has version {} which does not satisfy '{}' required by '{}'",
                                    dep_name, target_member.version, dep_spec.version_req(), m_label
                                ),
                                derivation_chain: vec![DerivationStep {
                                    parent: m_label,
                                    dependency: dep_name.clone(),
                                    version_req: dep_spec.version_req().to_string(),
                                    required_constraints: dep_spec.required_constraints().to_vec(),
                                    note: format!("workspace member is pinned at {}", target_member.version),
                                }],
                                remediation: Some(format!(
                                    "Align version requirement in '{}/veyl.toml' with '{}@{}'",
                                    member.rel_path, dep_name, target_member.version
                                )),
                            }
                            .into());
                        }
                    }
                }
                let req_c: BTreeSet<String> =
                    dep_spec.required_constraints().iter().cloned().collect();
                let missing: BTreeSet<String> =
                    req_c.difference(&target_exported).cloned().collect();
                if !missing.is_empty() {
                    let hint = build_constraint_remediation(
                        &missing,
                        &target_exported,
                        dep_name,
                        &target_member.version,
                        &[],
                    );
                    return Err(ConflictReport {
                        cause: ConflictCause::MissingConstraints {
                            required_by: m_label.clone(),
                            version: target_member.version.clone(),
                            missing: missing.clone(),
                            exported: target_exported.clone(),
                        },
                        package: dep_name.clone(),
                        message: format!(
                            "Constraint compatibility error: '{}' requires constraint(s) [{}] which are not exported by workspace member '{}' (exports: [{}])",
                            m_label,
                            missing.iter().cloned().collect::<Vec<_>>().join(", "),
                            dep_name,
                            target_exported_vec.join(", ")
                        ),
                        derivation_chain: vec![DerivationStep {
                            parent: m_label,
                            dependency: dep_name.clone(),
                            version_req: dep_spec.version_req().to_string(),
                            required_constraints: dep_spec.required_constraints().to_vec(),
                            note: format!("exports [{}]", target_exported_vec.join(", ")),
                        }],
                        remediation: hint,
                    }
                    .into());
                }
                if let Some(req_sigs) = dep_spec.required_constraint_sigs() {
                    check_dir_semantic_sigs(
                        &m_label,
                        dep_name,
                        &target_member.version,
                        dep_spec.version_req(),
                        req_sigs,
                        &target_member.abs_path,
                    )?;
                }
                constraint_checks.push(ConstraintCheckResult {
                    parent: m_label.clone(),
                    dependency: dep_name.clone(),
                    resolved_version: target_member.version.clone(),
                    required_constraints: req_c.into_iter().collect(),
                    exported_constraints: target_exported_vec,
                    satisfied: true,
                });
                continue;
            }

            if let Some(patch_spec) = effective_patches.get(dep_name) {
                if let Some(rel_path) = patch_spec.path() {
                    if patched_recorded.insert(dep_name.clone()) {
                        warnings.push(ResolutionWarning::PatchedDependency {
                            package: dep_name.clone(),
                            source: format!("path+{}", rel_path),
                        });
                    }
                    resolve_path_dep(
                        dep_name,
                        patch_spec,
                        Some(dep_spec.required_constraints()),
                        true,
                        &m_label,
                        &patch_base,
                        &ws.root_dir,
                        &effective_patches,
                        &patch_base,
                        &mut visiting_paths,
                        &mut visited_paths,
                        &mut packages,
                        &mut registry_roots,
                        &mut constraint_checks,
                        &mut warnings,
                        &mut patched_recorded,
                    )?;
                    continue;
                }
            }

            if dep_spec.path().is_some() {
                resolve_path_dep(
                    dep_name,
                    dep_spec,
                    None,
                    false,
                    &m_label,
                    &member.abs_path,
                    &ws.root_dir,
                    &effective_patches,
                    &patch_base,
                    &mut visiting_paths,
                    &mut visited_paths,
                    &mut packages,
                    &mut registry_roots,
                    &mut constraint_checks,
                    &mut warnings,
                    &mut patched_recorded,
                )?;
            } else {
                let effective_spec = effective_patches.get(dep_name).unwrap_or(dep_spec);
                if effective_patches.contains_key(dep_name)
                    && patched_recorded.insert(dep_name.clone())
                {
                    warnings.push(ResolutionWarning::PatchedDependency {
                        package: dep_name.clone(),
                        source: effective_spec.version_req().to_string(),
                    });
                }
                let req = parse_req(&m_label, dep_name, effective_spec)?;
                registry_roots.push((dep_name.clone(), req));
            }
        }

        visiting_paths.remove(&(member.abs_path.clone(), m_label));
    }

    let (chosen, active_reqs) = solve_registry_graph(
        &root_label,
        &registry_roots,
        &effective_patches,
        &patch_base,
        &ws.root_dir,
        index,
        options,
        &mut packages,
        &mut visiting_paths,
        &mut visited_paths,
        &mut constraint_checks,
        &mut warnings,
        &mut patched_recorded,
    )?;

    finalize_lockfile(
        root_label,
        root_checksum,
        None,
        packages,
        chosen,
        active_reqs,
        constraint_checks,
        warnings,
        options.strict_classes,
    )
}

type SolvedRegistryGraph = (
    BTreeMap<String, ChosenRegistryPkg>,
    BTreeMap<String, Vec<Requirement>>,
);

#[allow(clippy::too_many_arguments)]
fn solve_registry_graph(
    root_name: &str,
    registry_roots: &[(String, Requirement)],
    effective_patches: &BTreeMap<String, DependencySpec>,
    patch_base: &Path,
    canon_root: &Path,
    index: &dyn PackageIndex,
    options: &ResolveOptions,
    path_packages: &mut BTreeMap<String, LockedPackage>,
    visiting_paths: &mut BTreeSet<(PathBuf, String)>,
    visited_paths: &mut BTreeMap<PathBuf, String>,
    constraint_checks: &mut Vec<ConstraintCheckResult>,
    warnings: &mut Vec<ResolutionWarning>,
    patched_recorded: &mut BTreeSet<String>,
) -> Result<SolvedRegistryGraph, ResolveError> {
    let mut chosen: BTreeMap<String, ChosenRegistryPkg> = BTreeMap::new();
    let mut active_reqs: BTreeMap<String, Vec<Requirement>> = BTreeMap::new();
    for (pkg, req) in registry_roots {
        active_reqs
            .entry(pkg.clone())
            .or_default()
            .push(req.clone());
    }

    // Apply any transitive `[patch]` path overrides before registry backtracking.
    let mut queue: Vec<String> = active_reqs.keys().cloned().collect();
    let mut handled_patched = BTreeSet::new();
    while let Some(pkg_name) = queue.pop() {
        if !handled_patched.insert(pkg_name.clone()) {
            continue;
        }
        if let Some(patch_spec) = effective_patches.get(&pkg_name) {
            if let Some(rel_path) = patch_spec.path() {
                if patched_recorded.insert(pkg_name.clone()) {
                    warnings.push(ResolutionWarning::PatchedDependency {
                        package: pkg_name.clone(),
                        source: format!("path+{}", rel_path),
                    });
                }
                let combined_req: Vec<String> = active_reqs
                    .get(&pkg_name)
                    .map(|rs| {
                        rs.iter()
                            .flat_map(|r| r.required_constraints.iter().cloned())
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .collect()
                    })
                    .unwrap_or_default();
                let parent_lbl = active_reqs
                    .get(&pkg_name)
                    .and_then(|rs| rs.first())
                    .map(|r| r.required_by.as_str())
                    .unwrap_or(root_name);
                let mut extra_reg = Vec::new();
                resolve_path_dep(
                    &pkg_name,
                    patch_spec,
                    Some(&combined_req),
                    true,
                    parent_lbl,
                    patch_base,
                    canon_root,
                    effective_patches,
                    patch_base,
                    visiting_paths,
                    visited_paths,
                    path_packages,
                    &mut extra_reg,
                    constraint_checks,
                    warnings,
                    patched_recorded,
                )?;
                active_reqs.remove(&pkg_name);
                for (en, er) in extra_reg {
                    active_reqs.entry(en.clone()).or_default().push(er);
                    queue.push(en);
                }
            }
        }
    }

    let mut last_conflict: Option<ConflictReport> = None;
    let solved = solve_backtrack(
        &active_reqs,
        &mut chosen,
        index,
        options,
        effective_patches,
        &mut last_conflict,
    )?;

    if !solved {
        return Err(ResolveError::from(last_conflict.unwrap_or_else(|| {
            ConflictReport {
                cause: ConflictCause::DiamondConflict {
                    requirements: Vec::new(),
                },
                package: root_name.to_string(),
                message: "Unable to satisfy all version and temporal constraint requirements"
                    .to_string(),
                derivation_chain: Vec::new(),
                remediation: None,
            }
        })));
    }

    detect_registry_cycles(&chosen)?;
    Ok((chosen, active_reqs))
}

#[allow(clippy::too_many_arguments)]
fn finalize_lockfile(
    root_label: String,
    root_checksum: String,
    root_info: Option<(PackageClass, Vec<String>)>,
    mut packages: BTreeMap<String, LockedPackage>,
    chosen: BTreeMap<String, ChosenRegistryPkg>,
    active_reqs: BTreeMap<String, Vec<Requirement>>,
    mut constraint_checks: Vec<ConstraintCheckResult>,
    mut warnings: Vec<ResolutionWarning>,
    strict_classes: bool,
) -> Result<ResolveResult, ResolveError> {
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
                class: pkg.entry.class,
                exported_constraints: exported.clone(),
                dependencies: deps,
            },
        );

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

    // Enforce / warn on 4-class layering rules across all resolved edges.
    let mut check_edge = |parent_label: &str,
                          parent_class: PackageClass,
                          dep_name: &str,
                          dep_pkg: &LockedPackage|
     -> Result<(), ResolveError> {
        let dep_label = format!("{}@{}", dep_pkg.name, dep_pkg.version);
        match evaluate_class_layering(parent_class, dep_pkg.class) {
            ClassLayeringCheck::Allowed => {}
            ClassLayeringCheck::Warning => {
                warnings.push(ResolutionWarning::ClassLayering {
                    parent: parent_label.to_string(),
                    parent_class,
                    dependency: dep_label.clone(),
                    dependency_class: dep_pkg.class,
                    message: format!(
                        "{} {} depends on heavy {} {} (consider splitting into knot/strand)",
                        parent_class, parent_label, dep_pkg.class, dep_label
                    ),
                });
            }
            ClassLayeringCheck::Violation => {
                let message = format!(
                    "{} {} cannot depend on {} {}",
                    parent_class, parent_label, dep_pkg.class, dep_label
                );
                if strict_classes {
                    return Err(ResolveError::ClassLayeringViolation {
                        parent: parent_label.to_string(),
                        parent_class,
                        dependency: dep_name.to_string(),
                        dependency_class: dep_pkg.class,
                        message,
                    });
                }
                warnings.push(ResolutionWarning::ClassLayering {
                    parent: parent_label.to_string(),
                    parent_class,
                    dependency: dep_label,
                    dependency_class: dep_pkg.class,
                    message,
                });
            }
        }
        Ok(())
    };

    if let Some((root_class, root_deps)) = &root_info {
        for dep_name in root_deps {
            if let Some(dep_pkg) = packages.get(dep_name) {
                check_edge(&root_label, *root_class, dep_name, dep_pkg)?;
            }
        }
    }
    for pkg in packages.values() {
        let parent_label = format!("{}@{}", pkg.name, pkg.version);
        for dep_name in &pkg.dependencies {
            if let Some(dep_pkg) = packages.get(dep_name) {
                check_edge(&parent_label, pkg.class, dep_name, dep_pkg)?;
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
    extra_required_constraints: Option<&[String]>,
    is_patch: bool,
    parent_label: &str,
    parent_dir: &Path,
    canon_root: &Path,
    effective_patches: &BTreeMap<String, DependencySpec>,
    patch_base: &Path,
    visiting: &mut BTreeSet<(PathBuf, String)>,
    visited: &mut BTreeMap<PathBuf, String>,
    packages: &mut BTreeMap<String, LockedPackage>,
    registry_roots: &mut Vec<(String, Requirement)>,
    constraint_checks: &mut Vec<ConstraintCheckResult>,
    warnings: &mut Vec<ResolutionWarning>,
    patched_recorded: &mut BTreeSet<String>,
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
            derivation_chain: vec![DerivationStep {
                parent: parent_label.to_string(),
                dependency: dep_name.to_string(),
                version_req: spec.version_req().to_string(),
                required_constraints: spec.required_constraints().to_vec(),
                note: format!("path '{}' could not be canonicalized", rel_path),
            }],
            remediation: Some(format!(
                "Check that '{}/veyl.toml' exists relative to '{}'",
                rel_path, parent_label
            )),
        })
    })?;

    if let Some((_, existing_lbl)) = visiting.iter().find(|(p, _)| p == &canon_dep) {
        let mut chain: Vec<String> = visiting.iter().map(|(_, l)| l.clone()).collect();
        chain.push(existing_lbl.clone());
        return Err(ResolveError::from(ConflictReport {
            cause: ConflictCause::CycleDetected {
                chain: chain.clone(),
            },
            package: dep_name.to_string(),
            message: format!("Dependency cycle detected: {}", chain.join(" -> ")),
            derivation_chain: Vec::new(),
            remediation: Some("Break the circular dependency between these packages".to_string()),
        }));
    }

    if visited.contains_key(&canon_dep) {
        return Ok(());
    }

    let dep_manifest = load_manifest(&canon_dep)?;
    let dep_label = format!(
        "{}@{}",
        dep_manifest.package.name, dep_manifest.package.version
    );
    visiting.insert((canon_dep.clone(), dep_label.clone()));

    let checksum = compute_package_checksum(&canon_dep)?;
    let exported = collect_exported_constraints(&canon_dep, &dep_manifest);
    let exported_vec: Vec<String> = exported.iter().cloned().collect();

    if !is_patch {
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
                            dep_name, rel_path, dep_manifest.package.version, spec.version_req()
                        ),
                        derivation_chain: vec![DerivationStep {
                            parent: parent_label.to_string(),
                            dependency: dep_name.to_string(),
                            version_req: spec.version_req().to_string(),
                            required_constraints: spec.required_constraints().to_vec(),
                            note: format!("local path provides {}", dep_manifest.package.version),
                        }],
                        remediation: None,
                    }));
                }
            }
        }
    }

    let mut req_constraints: BTreeSet<String> =
        spec.required_constraints().iter().cloned().collect();
    if let Some(extra) = extra_required_constraints {
        req_constraints.extend(extra.iter().cloned());
    }
    let missing: BTreeSet<String> = req_constraints.difference(&exported).cloned().collect();
    if !missing.is_empty() {
        let hint = build_constraint_remediation(
            &missing,
            &exported,
            dep_name,
            &dep_manifest.package.version,
            &[],
        );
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
            derivation_chain: vec![DerivationStep {
                parent: parent_label.to_string(),
                dependency: dep_name.to_string(),
                version_req: spec.version_req().to_string(),
                required_constraints: req_constraints.iter().cloned().collect(),
                note: format!("{} exports [{}]", dep_label, exported_vec.join(", ")),
            }],
            remediation: hint,
        }));
    }

    if let Some(req_sigs) = spec.required_constraint_sigs() {
        check_dir_semantic_sigs(
            parent_label,
            dep_name,
            &dep_manifest.package.version,
            spec.version_req(),
            req_sigs,
            &canon_dep,
        )?;
    }

    constraint_checks.push(ConstraintCheckResult {
        parent: parent_label.to_string(),
        dependency: dep_name.to_string(),
        resolved_version: dep_manifest.package.version.clone(),
        required_constraints: req_constraints.iter().cloned().collect(),
        exported_constraints: exported_vec.clone(),
        satisfied: true,
    });

    let mut sub_deps: Vec<String> = dep_manifest.dependencies.keys().cloned().collect();
    sub_deps.sort();

    for (sub_name, sub_spec) in &dep_manifest.dependencies {
        if let Some(patch_spec) = effective_patches.get(sub_name) {
            if let Some(p_rel) = patch_spec.path() {
                if patched_recorded.insert(sub_name.clone()) {
                    warnings.push(ResolutionWarning::PatchedDependency {
                        package: sub_name.clone(),
                        source: format!("path+{}", p_rel),
                    });
                }
                resolve_path_dep(
                    sub_name,
                    patch_spec,
                    Some(sub_spec.required_constraints()),
                    true,
                    &dep_label,
                    patch_base,
                    canon_root,
                    effective_patches,
                    patch_base,
                    visiting,
                    visited,
                    packages,
                    registry_roots,
                    constraint_checks,
                    warnings,
                    patched_recorded,
                )?;
                continue;
            }
        }
        if sub_spec.path().is_some() {
            resolve_path_dep(
                sub_name,
                sub_spec,
                None,
                false,
                &dep_label,
                &canon_dep,
                canon_root,
                effective_patches,
                patch_base,
                visiting,
                visited,
                packages,
                registry_roots,
                constraint_checks,
                warnings,
                patched_recorded,
            )?;
        } else {
            let eff = effective_patches.get(sub_name).unwrap_or(sub_spec);
            let req = parse_req(&dep_label, sub_name, eff)?;
            registry_roots.push((sub_name.clone(), req));
        }
    }

    visiting.remove(&(canon_dep.clone(), dep_label));
    visited.insert(canon_dep.clone(), dep_name.to_string());

    let norm_path = normalize_rel_path(canon_root, &canon_dep);
    let source = if is_patch {
        format!("patch+path+{}", norm_path)
    } else {
        format!("path+{}", norm_path)
    };

    packages.insert(
        dep_name.to_string(),
        LockedPackage {
            name: dep_manifest.package.name,
            version: dep_manifest.package.version,
            source,
            checksum,
            class: dep_manifest.package.class,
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
            derivation_chain: Vec::new(),
            remediation: Some("Use a valid SemVer requirement such as '^1.0.0'".to_string()),
        })
    })?;
    Ok(Requirement {
        required_by: required_by.to_string(),
        version_req_str: req_str.to_string(),
        version_req,
        required_constraints: spec.required_constraints().iter().cloned().collect(),
        required_constraint_sigs: spec.required_constraint_sigs().cloned().unwrap_or_default(),
        registry: spec.registry().map(str::to_string),
    })
}

fn solve_backtrack(
    active_reqs: &BTreeMap<String, Vec<Requirement>>,
    chosen: &mut BTreeMap<String, ChosenRegistryPkg>,
    index: &dyn PackageIndex,
    options: &ResolveOptions,
    effective_patches: &BTreeMap<String, DependencySpec>,
    last_conflict: &mut Option<ConflictReport>,
) -> Result<bool, ResolveError> {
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
                    let chain: Vec<DerivationStep> = reqs
                        .iter()
                        .map(|x| DerivationStep {
                            parent: x.required_by.clone(),
                            dependency: pkg_name.clone(),
                            version_req: x.version_req_str.clone(),
                            required_constraints: x.required_constraints.iter().cloned().collect(),
                            note: format!("requires SemVer '{}'", x.version_req_str),
                        })
                        .collect();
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
                        derivation_chain: chain,
                        remediation: Some(format!(
                            "Align version requirements for '{}' or add a [patch] override in veyl.toml",
                            pkg_name
                        )),
                    });
                    return Ok(false);
                }
                let missing: BTreeSet<String> = r
                    .required_constraints
                    .difference(&exported)
                    .cloned()
                    .collect();
                if !missing.is_empty() {
                    let all_entries = index.get_versions(pkg_name).unwrap_or_default();
                    let hint = build_constraint_remediation(
                        &missing,
                        &exported,
                        pkg_name,
                        &existing.entry.vers,
                        &all_entries,
                    );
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
                        derivation_chain: vec![DerivationStep {
                            parent: r.required_by.clone(),
                            dependency: pkg_name.clone(),
                            version_req: r.version_req_str.clone(),
                            required_constraints: r.required_constraints.iter().cloned().collect(),
                            note: format!(
                                "{}@{} only exports [{}]",
                                pkg_name,
                                existing.entry.vers,
                                exported.iter().cloned().collect::<Vec<_>>().join(", ")
                            ),
                        }],
                        remediation: hint,
                    });
                    return Ok(false);
                }
            }
        }
    }

    let next_pkg = active_reqs
        .keys()
        .find(|name| !chosen.contains_key(*name))
        .cloned();

    let Some(pkg_name) = next_pkg else {
        return Ok(true);
    };

    let reqs = &active_reqs[&pkg_name];

    // Cross-registry diamond isolation: all requirements for `pkg_name` must resolve to one registry.
    let mut distinct_urls: BTreeSet<String> = BTreeSet::new();
    let mut first_reg_alias: Option<String> = None;
    for r in reqs {
        if first_reg_alias.is_none() {
            first_reg_alias = r.registry.clone();
        }
        distinct_urls.insert(index.resolve_source_url(r.registry.as_deref()));
    }
    if distinct_urls.len() > 1 {
        let regs: Vec<String> = distinct_urls.into_iter().collect();
        *last_conflict = Some(ConflictReport {
            cause: ConflictCause::CrossRegistryDiamond {
                registries: regs.clone(),
            },
            package: pkg_name.clone(),
            message: format!(
                "Cross-registry diamond conflict on '{}': required from multiple registries [{}]",
                pkg_name,
                regs.join(", ")
            ),
            derivation_chain: reqs
                .iter()
                .map(|r| DerivationStep {
                    parent: r.required_by.clone(),
                    dependency: pkg_name.clone(),
                    version_req: r.version_req_str.clone(),
                    required_constraints: r.required_constraints.iter().cloned().collect(),
                    note: format!(
                        "resolved from registry {}",
                        index.resolve_source_url(r.registry.as_deref())
                    ),
                })
                .collect(),
            remediation: Some(format!(
                "Consolidate '{}' onto a single registry or add a [patch] override",
                pkg_name
            )),
        });
        return Ok(false);
    }
    let resolved_reg_url = distinct_urls
        .into_iter()
        .next()
        .unwrap_or_else(|| index.source_url().to_string());

    let entries = index.get_versions_from(first_reg_alias.as_deref(), &pkg_name)?;
    if entries.is_empty() {
        *last_conflict = Some(ConflictReport {
            cause: ConflictCause::PackageNotFound,
            package: pkg_name.clone(),
            message: format!(
                "Package '{}' not found in registry '{}'",
                pkg_name,
                index.source_url()
            ),
            derivation_chain: reqs
                .iter()
                .map(|r| DerivationStep {
                    parent: r.required_by.clone(),
                    dependency: pkg_name.clone(),
                    version_req: r.version_req_str.clone(),
                    required_constraints: r.required_constraints.iter().cloned().collect(),
                    note: "not present in registry index".to_string(),
                })
                .collect(),
            remediation: Some(format!(
                "Verify the package name or publish '{}' to '{}'",
                pkg_name,
                index.source_url()
            )),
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

    for entry in &entries {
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
            let hint = build_constraint_remediation(
                &missing_all,
                &exported,
                &pkg_name,
                &entry.vers,
                &entries,
            );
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
                derivation_chain: reqs
                    .iter()
                    .map(|r| DerivationStep {
                        parent: r.required_by.clone(),
                        dependency: pkg_name.clone(),
                        version_req: r.version_req_str.clone(),
                        required_constraints: r.required_constraints.iter().cloned().collect(),
                        note: format!(
                            "candidate {}@{} exports [{}]",
                            pkg_name,
                            entry.vers,
                            exported.iter().cloned().collect::<Vec<_>>().join(", ")
                        ),
                    })
                    .collect(),
                remediation: hint,
            });
            continue;
        }

        if let Some(incompat) = check_semantic_sigs(reqs, &pkg_name, entry) {
            last_missing_err = Some(incompat);
            continue;
        }

        candidates.push((is_locked, parsed, entry.clone()));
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
                derivation_chain: Vec::new(),
                remediation: Some(format!(
                    "Widen the version requirement for '{}' to a non-yanked release",
                    pkg_name
                )),
            });
        } else {
            let avail: Vec<String> = entries.iter().map(|e| e.vers.clone()).collect();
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
                derivation_chain: reqs
                    .iter()
                    .map(|r| DerivationStep {
                        parent: r.required_by.clone(),
                        dependency: pkg_name.clone(),
                        version_req: r.version_req_str.clone(),
                        required_constraints: r.required_constraints.iter().cloned().collect(),
                        note: format!("available versions: [{}]", avail.join(", ")),
                    })
                    .collect(),
                remediation: avail.last().map(|latest| {
                    format!("Try updating '{}' requirement to '^{}'", pkg_name, latest)
                }),
            });
        }
        return Ok(false);
    }

    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

    let requirers: Vec<String> = reqs.iter().map(|r| r.required_by.clone()).collect();

    for (_is_locked, parsed_version, entry) in candidates {
        let mut next_reqs = active_reqs.clone();
        let parent_label = format!("{}@{}", pkg_name, entry.vers);
        let mut parse_ok = true;
        for dep in &entry.deps {
            let req_str = effective_patches
                .get(&dep.name)
                .map(|p| p.version_req())
                .unwrap_or(&dep.req);
            match VersionReq::parse(req_str) {
                Ok(vreq) => {
                    next_reqs
                        .entry(dep.name.clone())
                        .or_default()
                        .push(Requirement {
                            required_by: parent_label.clone(),
                            version_req_str: req_str.to_string(),
                            version_req: vreq,
                            required_constraints: dep
                                .required_constraints
                                .iter()
                                .cloned()
                                .collect(),
                            required_constraint_sigs: dep.required_constraint_sigs.clone(),
                            registry: first_reg_alias.clone(),
                        });
                }
                Err(_) => {
                    *last_conflict = Some(ConflictReport {
                        cause: ConflictCause::InvalidVersionReq {
                            required_by: parent_label.clone(),
                            req: req_str.to_string(),
                        },
                        package: dep.name.clone(),
                        message: format!(
                            "Invalid SemVer requirement '{}' for '{}' in '{}'",
                            req_str, dep.name, parent_label
                        ),
                        derivation_chain: Vec::new(),
                        remediation: None,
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
                source: format!("registry+{}", resolved_reg_url),
                requirers: requirers.clone(),
            },
        );

        if solve_backtrack(
            &next_reqs,
            chosen,
            index,
            options,
            effective_patches,
            last_conflict,
        )? {
            return Ok(true);
        }

        chosen.remove(&pkg_name);
    }

    Ok(false)
}

fn build_constraint_remediation(
    missing: &BTreeSet<String>,
    exported: &BTreeSet<String>,
    pkg_name: &str,
    _current_ver: &str,
    all_entries: &[IndexEntry],
) -> Option<String> {
    // 1. Check if a typo matches an exported constraint via Levenshtein
    if let Some(first_missing) = missing.iter().next() {
        if let Some(similar) = closest_match(first_missing, exported.iter().map(String::as_str)) {
            return Some(format!(
                "Did you mean '{}' instead of '{}'?",
                similar, first_missing
            ));
        }
    }
    // 2. Check if another non-yanked version in the registry exports all missing constraints
    for entry in all_entries.iter().rev() {
        if entry.yanked {
            continue;
        }
        let e_set: BTreeSet<&str> = entry
            .exported_constraints
            .iter()
            .map(String::as_str)
            .collect();
        if missing.iter().all(|m| e_set.contains(m.as_str())) {
            return Some(format!(
                "Upgrade '{}' requirement to '>={}' which exports [{}]",
                pkg_name,
                entry.vers,
                missing.iter().cloned().collect::<Vec<_>>().join(", ")
            ));
        }
    }
    None
}

fn detect_registry_cycles(
    chosen: &BTreeMap<String, ChosenRegistryPkg>,
) -> Result<(), ResolveError> {
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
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
    let Some(pkg) = chosen.get(node) else {
        return Ok(());
    };
    state.insert(node, 1);
    stack.push(format!("{}@{}", node, pkg.entry.vers));

    for dep in &pkg.entry.deps {
        let st = state.get(dep.name.as_str()).copied().unwrap_or(0);
        if st == 1 {
            let mut chain = stack.clone();
            if let Some(dep_pkg) = chosen.get(&dep.name) {
                chain.push(format!("{}@{}", dep.name, dep_pkg.entry.vers));
            } else {
                chain.push(dep.name.clone());
            }
            return Err(ResolveError::from(ConflictReport {
                cause: ConflictCause::CycleDetected {
                    chain: chain.clone(),
                },
                package: dep.name.clone(),
                message: format!("Dependency cycle detected: {}", chain.join(" -> ")),
                derivation_chain: Vec::new(),
                remediation: Some(
                    "Remove the circular dependency between these packages".to_string(),
                ),
            }));
        } else if st == 0 {
            dfs_cycle(&dep.name, chosen, state, stack)?;
        }
    }

    stack.pop();
    state.insert(node, 2);
    Ok(())
}

fn check_dir_semantic_sigs(
    required_by: &str,
    dep_name: &str,
    dep_ver: &str,
    req_str: &str,
    req_sigs: &BTreeMap<String, String>,
    dep_dir: &Path,
) -> Result<(), ResolveError> {
    let exported_sigs = validate_vyl_constraint_syntax(dep_dir)?;
    for (c_name, req_expr) in req_sigs {
        let Ok(req_sig) = parse_constraint_signature(c_name, req_expr) else {
            continue;
        };
        let Some(exp_sig) = exported_sigs.get(c_name) else {
            return Err(ConflictReport {
                cause: ConflictCause::IncompatibleContract {
                    required_by: required_by.to_string(),
                    version: dep_ver.to_string(),
                    constraint: c_name.clone(),
                    reason: "constraint not exported by local path dependency".to_string(),
                },
                package: dep_name.to_string(),
                message: format!(
                    "Semantic contract error: '{}@{}' does not export '{}'",
                    dep_name, dep_ver, c_name
                ),
                derivation_chain: Vec::new(),
                remediation: None,
            }
            .into());
        };
        if let Err(reason) = signatures_compatible(&req_sig, exp_sig) {
            return Err(ConflictReport {
                cause: ConflictCause::IncompatibleContract {
                    required_by: required_by.to_string(),
                    version: dep_ver.to_string(),
                    constraint: c_name.clone(),
                    reason: reason.clone(),
                },
                package: dep_name.to_string(),
                message: format!(
                    "Semantic contract conflict for '{}@{}': {}",
                    dep_name, dep_ver, reason
                ),
                derivation_chain: vec![DerivationStep {
                    parent: required_by.to_string(),
                    dependency: dep_name.to_string(),
                    version_req: req_str.to_string(),
                    required_constraints: vec![format!("{}: {}", c_name, req_expr)],
                    note: format!("local path exports {}: {}", c_name, exp_sig.canonical_expr),
                }],
                remediation: Some(format!(
                    "Update '{}' in '{}' to satisfy '{}'",
                    c_name, dep_name, req_expr
                )),
            }
            .into());
        }
    }
    Ok(())
}

fn check_semantic_sigs(
    reqs: &[Requirement],
    pkg_name: &str,
    entry: &IndexEntry,
) -> Option<ConflictReport> {
    for r in reqs {
        for (c_name, req_expr) in &r.required_constraint_sigs {
            let Ok(req_sig) = parse_constraint_signature(c_name, req_expr) else {
                continue;
            };
            let Some(exp_expr) = entry.constraint_defs.get(c_name) else {
                return Some(ConflictReport {
                    cause: ConflictCause::IncompatibleContract {
                        required_by: r.required_by.clone(),
                        version: entry.vers.clone(),
                        constraint: c_name.clone(),
                        reason: "missing semantic constraint definition in index".to_string(),
                    },
                    package: pkg_name.to_string(),
                    message: format!(
                        "Semantic contract error: '{}@{}' does not publish a definition for '{}'",
                        pkg_name, entry.vers, c_name
                    ),
                    derivation_chain: Vec::new(),
                    remediation: None,
                });
            };
            let Ok(exp_sig) = parse_constraint_signature(c_name, exp_expr) else {
                continue;
            };
            if let Err(reason) = signatures_compatible(&req_sig, &exp_sig) {
                return Some(ConflictReport {
                    cause: ConflictCause::IncompatibleContract {
                        required_by: r.required_by.clone(),
                        version: entry.vers.clone(),
                        constraint: c_name.clone(),
                        reason: reason.clone(),
                    },
                    package: pkg_name.to_string(),
                    message: format!(
                        "Semantic contract conflict for '{}@{}': {}",
                        pkg_name, entry.vers, reason
                    ),
                    derivation_chain: vec![DerivationStep {
                        parent: r.required_by.clone(),
                        dependency: pkg_name.to_string(),
                        version_req: r.version_req_str.clone(),
                        required_constraints: vec![format!("{}: {}", c_name, req_expr)],
                        note: format!("candidate exports {}: {}", c_name, exp_expr),
                    }],
                    remediation: Some(format!(
                        "Pin a version of '{}' whose '{}' definition satisfies '{}'",
                        pkg_name, c_name, req_expr
                    )),
                });
            }
        }
    }
    None
}
