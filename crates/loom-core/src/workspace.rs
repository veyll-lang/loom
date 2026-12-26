#![forbid(unsafe_code)]

use crate::error::LoomError;
use crate::manifest::{
    compute_package_checksum, load_manifest, normalize_rel_path, validate_package_name,
    DependencySpec, DetailedDependency, PackageMeta, VeylManifest,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// `[workspace]` configuration table in a root `veyl.toml`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct WorkspaceConfig {
    #[serde(default)]
    pub members: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub dependencies: BTreeMap<String, DependencySpec>,
    #[serde(default)]
    pub constraints: BTreeMap<String, String>,
    #[serde(default)]
    pub registries: BTreeMap<String, String>,
}

/// Raw root `veyl.toml` supporting either a standalone `[package]`, a virtual `[workspace]`,
/// or a root `[package]` combined with `[workspace]`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct RawRootManifest {
    #[serde(default)]
    pub package: Option<PackageMeta>,
    #[serde(default)]
    pub workspace: Option<WorkspaceConfig>,
    #[serde(default)]
    pub dependencies: BTreeMap<String, DependencySpec>,
    #[serde(default)]
    pub constraints: BTreeMap<String, String>,
    #[serde(default)]
    pub patch: BTreeMap<String, BTreeMap<String, DependencySpec>>,
}

/// A resolved workspace member with `[workspace.dependencies]` / `[workspace.constraints]` inherited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceMember {
    pub name: String,
    pub version: String,
    pub rel_path: String,
    pub abs_path: PathBuf,
    pub manifest: VeylManifest,
}

/// Loaded multi-package Veyll/Loom workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workspace {
    pub root_dir: PathBuf,
    pub root_package: Option<VeylManifest>,
    pub config: WorkspaceConfig,
    pub members: BTreeMap<String, WorkspaceMember>,
    pub patch: BTreeMap<String, BTreeMap<String, DependencySpec>>,
}

/// Load a workspace from `root_dir/veyl.toml`. Returns `Ok(None)` if `veyl.toml` has no `[workspace]`.
pub fn load_workspace(root_dir: &Path) -> Result<Option<Workspace>, LoomError> {
    let manifest_path = root_dir.join("veyl.toml");
    if !manifest_path.exists() {
        return Err(LoomError::ManifestNotFound(
            manifest_path.display().to_string(),
        ));
    }
    let raw_str = std::fs::read_to_string(&manifest_path)?;
    let raw: RawRootManifest = toml::from_str(&raw_str).map_err(|source| LoomError::TomlParse {
        path: manifest_path.display().to_string(),
        source,
    })?;

    let Some(config) = raw.workspace else {
        return Ok(None);
    };

    let canon_root = std::fs::canonicalize(root_dir).unwrap_or_else(|_| root_dir.to_path_buf());

    // Build exclusion set
    let mut excluded_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    for ex in &config.exclude {
        let ex_dirs = expand_member_pattern(&canon_root, ex)?;
        excluded_dirs.extend(ex_dirs);
    }

    // Expand member patterns deterministically
    let mut candidate_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    for pat in &config.members {
        for dir in expand_member_pattern(&canon_root, pat)? {
            if !excluded_dirs.contains(&dir) {
                candidate_dirs.insert(dir);
            }
        }
    }

    // If root also has [package], include it unless excluded
    let root_package = if let Some(pkg) = raw.package {
        validate_package_name(&pkg.name)?;
        semver::Version::parse(&pkg.version).map_err(|source| LoomError::InvalidSemver {
            version: pkg.version.clone(),
            source,
        })?;
        let mut root_manifest = VeylManifest {
            package: pkg,
            dependencies: raw.dependencies,
            constraints: raw.constraints,
            patch: raw.patch.clone(),
            registries: config.registries.clone(),
        };
        apply_workspace_inheritance(&mut root_manifest, &config, &canon_root, &canon_root)?;
        if !excluded_dirs.contains(&canon_root) {
            candidate_dirs.insert(canon_root.clone());
        }
        Some(root_manifest)
    } else {
        None
    };

    if candidate_dirs.is_empty() {
        return Err(LoomError::InvalidWorkspace(
            "workspace has no matching member packages".to_string(),
        ));
    }

    let mut members = BTreeMap::new();
    for dir in candidate_dirs {
        let mut member_manifest = load_manifest(&dir)?;
        apply_workspace_inheritance(&mut member_manifest, &config, &canon_root, &dir)?;
        let rel_path = normalize_rel_path(&canon_root, &dir);
        let name = member_manifest.package.name.clone();
        if members.contains_key(&name) {
            return Err(LoomError::InvalidWorkspace(format!(
                "duplicate workspace member package name '{}'",
                name
            )));
        }
        members.insert(
            name.clone(),
            WorkspaceMember {
                name,
                version: member_manifest.package.version.clone(),
                rel_path,
                abs_path: dir,
                manifest: member_manifest,
            },
        );
    }

    Ok(Some(Workspace {
        root_dir: canon_root,
        root_package,
        config,
        members,
        patch: raw.patch,
    }))
}

fn expand_member_pattern(root: &Path, pattern: &str) -> Result<Vec<PathBuf>, LoomError> {
    let norm = pattern.trim().replace('\\', "/");
    let norm = norm.trim_end_matches('/');
    if let Some(prefix) = norm.strip_suffix("/*") {
        let base = if prefix.is_empty() {
            root.to_path_buf()
        } else {
            root.join(prefix)
        };
        if !base.exists() {
            return Ok(Vec::new());
        }
        let mut found = Vec::new();
        for entry in std::fs::read_dir(&base)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() && path.join("veyl.toml").exists() {
                found.push(std::fs::canonicalize(&path).unwrap_or(path));
            }
        }
        found.sort();
        Ok(found)
    } else if norm == "*" {
        expand_member_pattern(root, "/*")
    } else {
        let target = root.join(norm);
        if target.join("veyl.toml").exists() {
            Ok(vec![std::fs::canonicalize(&target).unwrap_or(target)])
        } else {
            Err(LoomError::InvalidWorkspace(format!(
                "workspace member '{}' does not contain veyl.toml",
                pattern
            )))
        }
    }
}

fn apply_workspace_inheritance(
    manifest: &mut VeylManifest,
    config: &WorkspaceConfig,
    ws_root: &Path,
    member_dir: &Path,
) -> Result<(), LoomError> {
    for (c_name, c_expr) in &config.constraints {
        manifest
            .constraints
            .entry(c_name.clone())
            .or_insert_with(|| c_expr.clone());
    }
    for (r_name, r_url) in &config.registries {
        manifest
            .registries
            .entry(r_name.clone())
            .or_insert_with(|| r_url.clone());
    }

    let dep_names: Vec<String> = manifest.dependencies.keys().cloned().collect();
    for dep_name in dep_names {
        let is_ws = matches!(
            manifest.dependencies.get(&dep_name),
            Some(DependencySpec::Detailed(d)) if d.workspace
        );
        if !is_ws {
            continue;
        }
        let Some(ws_spec) = config.dependencies.get(&dep_name) else {
            return Err(LoomError::InvalidWorkspace(format!(
                "member '{}' references dependency '{}.workspace = true', which is not defined in [workspace.dependencies]",
                manifest.package.name, dep_name
            )));
        };

        let member_reqs = manifest.dependencies[&dep_name]
            .required_constraints()
            .to_vec();
        let mut combined_reqs: BTreeSet<String> =
            ws_spec.required_constraints().iter().cloned().collect();
        combined_reqs.extend(member_reqs);

        let adjusted_path = ws_spec.path().map(|p| {
            let target = ws_root.join(p);
            let canon_target = std::fs::canonicalize(&target).unwrap_or(target);
            normalize_rel_path(member_dir, &canon_target)
        });

        let resolved = DependencySpec::Detailed(DetailedDependency {
            version: ws_spec.version_req().to_string(),
            path: adjusted_path,
            required_constraints: combined_reqs.into_iter().collect(),
            required_constraint_sigs: ws_spec
                .required_constraint_sigs()
                .cloned()
                .unwrap_or_default(),
            registry: ws_spec.registry().map(str::to_string),
            workspace: false,
        });
        manifest.dependencies.insert(dep_name, resolved);
    }
    Ok(())
}

impl Workspace {
    /// Deterministic topological order of workspace members (leaves first) via Kahn's algorithm.
    pub fn topological_member_order(&self) -> Result<Vec<&WorkspaceMember>, LoomError> {
        let mut in_degree: BTreeMap<&str, usize> = BTreeMap::new();
        let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

        for name in self.members.keys() {
            in_degree.insert(name.as_str(), 0);
            dependents.insert(name.as_str(), Vec::new());
        }

        for (name, member) in &self.members {
            for dep_name in member.manifest.dependencies.keys() {
                if self.members.contains_key(dep_name) && dep_name != name {
                    *in_degree.get_mut(name.as_str()).unwrap() += 1;
                    dependents
                        .get_mut(dep_name.as_str())
                        .unwrap()
                        .push(name.as_str());
                }
            }
        }

        let mut ready: BTreeSet<&str> = in_degree
            .iter()
            .filter_map(|(&k, &deg)| if deg == 0 { Some(k) } else { None })
            .collect();
        let mut order = Vec::with_capacity(self.members.len());

        while let Some(&next) = ready.iter().next() {
            ready.remove(next);
            order.push(&self.members[next]);
            for &dep_of in &dependents[next] {
                let deg = in_degree.get_mut(dep_of).unwrap();
                *deg -= 1;
                if *deg == 0 {
                    ready.insert(dep_of);
                }
            }
        }

        if order.len() != self.members.len() {
            return Err(LoomError::InvalidWorkspace(
                "cycle detected among workspace member dependencies".to_string(),
            ));
        }

        Ok(order)
    }

    /// Deterministic BLAKE3 checksum covering the root `veyl.toml` and all workspace members.
    pub fn compute_root_checksum(&self) -> Result<String, LoomError> {
        let mut hasher = blake3::Hasher::new();
        let root_toml = std::fs::read(self.root_dir.join("veyl.toml"))?;
        hasher.update(&(root_toml.len() as u64).to_le_bytes());
        hasher.update(&root_toml);

        for (name, member) in &self.members {
            let cksum = compute_package_checksum(&member.abs_path)?;
            hasher.update(&(name.len() as u64).to_le_bytes());
            hasher.update(name.as_bytes());
            hasher.update(cksum.as_bytes());
        }
        Ok(format!("0x{}", hex::encode(hasher.finalize().as_bytes())))
    }
}
