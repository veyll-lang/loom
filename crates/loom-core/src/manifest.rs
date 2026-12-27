#![forbid(unsafe_code)]

use crate::error::LoomError;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use walkdir::WalkDir;

/// Parsed `veyl.toml` project manifest — 100% parity with `veylc::manifest::VeylManifest`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VeylManifest {
    pub package: PackageMeta,
    #[serde(default)]
    pub dependencies: BTreeMap<String, DependencySpec>,
    #[serde(default)]
    pub constraints: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub patch: BTreeMap<String, BTreeMap<String, DependencySpec>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub registries: BTreeMap<String, String>,
}

/// Canonical 3-class Veyll Loom package taxonomy (`knot`, `strand`, `weave`).
/// Legacy `spool` manifests/lockfiles deserialize as `weave`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum PackageClass {
    Knot,
    Strand,
    #[default]
    #[serde(alias = "spool")]
    Weave,
}

impl std::fmt::Display for PackageClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PackageClass::Knot => write!(f, "knot"),
            PackageClass::Strand => write!(f, "strand"),
            PackageClass::Weave => write!(f, "weave"),
        }
    }
}

impl std::str::FromStr for PackageClass {
    type Err = LoomError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "knot" => Ok(PackageClass::Knot),
            "strand" => Ok(PackageClass::Strand),
            "weave" | "spool" => Ok(PackageClass::Weave),
            _ => Err(LoomError::InvalidPackageClass(s.to_string())),
        }
    }
}

/// Package metadata section `[package]`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackageMeta {
    pub name: String,
    pub version: String,
    #[serde(default = "default_edition")]
    pub edition: String,
    #[serde(default)]
    pub class: PackageClass,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authors: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keywords: Vec<String>,
}

fn default_edition() -> String {
    "2026".to_string()
}

/// Dependency specification in `[dependencies]`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum DependencySpec {
    Version(String),
    Detailed(DetailedDependency),
}

impl DependencySpec {
    pub fn version_req(&self) -> &str {
        match self {
            DependencySpec::Version(v) => v.as_str(),
            DependencySpec::Detailed(d) => d.version.as_str(),
        }
    }

    pub fn path(&self) -> Option<&str> {
        match self {
            DependencySpec::Version(_) => None,
            DependencySpec::Detailed(d) => d.path.as_deref(),
        }
    }

    pub fn required_constraints(&self) -> &[String] {
        match self {
            DependencySpec::Version(_) => &[],
            DependencySpec::Detailed(d) => &d.required_constraints,
        }
    }

    pub fn registry(&self) -> Option<&str> {
        match self {
            DependencySpec::Version(_) => None,
            DependencySpec::Detailed(d) => d.registry.as_deref(),
        }
    }

    pub fn required_constraint_sigs(&self) -> Option<&BTreeMap<String, String>> {
        match self {
            DependencySpec::Version(_) => None,
            DependencySpec::Detailed(d) if !d.required_constraint_sigs.is_empty() => {
                Some(&d.required_constraint_sigs)
            }
            DependencySpec::Detailed(_) => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DetailedDependency {
    #[serde(default = "default_version_req")]
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_constraints: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub required_constraint_sigs: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub workspace: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn default_version_req() -> String {
    "0.1.0".to_string()
}

/// Deterministic `veyl.lock` lockfile format — 100% parity with `veylc::manifest::VeylLockfile`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VeylLockfile {
    pub version: u32,
    pub root_package: String,
    pub root_checksum: String,
    pub packages: BTreeMap<String, LockedPackage>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LockedPackage {
    pub name: String,
    pub version: String,
    pub source: String,
    pub checksum: String,
    #[serde(default)]
    pub class: PackageClass,
    #[serde(default)]
    pub exported_constraints: Vec<String>,
    #[serde(default)]
    pub dependencies: Vec<String>,
}

/// Split a package name into `(Some("@org"), "pkg")` for scoped names or `(None, "pkg")`.
pub fn split_package_scope(name: &str) -> (Option<&str>, &str) {
    if let Some(rest) = name.strip_prefix('@') {
        if let Some((org, pkg)) = rest.split_once('/') {
            return (Some(&name[..1 + org.len()]), pkg);
        }
    }
    (None, name)
}

fn is_valid_ident(s: &str, max_len: usize) -> bool {
    if s.is_empty() || s.len() > max_len {
        return false;
    }
    let mut chars = s.chars();
    let first = chars.next().unwrap();
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return false;
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

/// Validate a Veyll/Loom package name (unscoped `pkg` or scoped `@org/pkg`).
pub fn validate_package_name(name: &str) -> Result<(), LoomError> {
    if name.starts_with('@') {
        let Some((scope, pkg)) = name.split_once('/') else {
            return Err(LoomError::InvalidPackageName(name.to_string()));
        };
        let org = &scope[1..];
        if !is_valid_ident(org, 32) || !is_valid_ident(pkg, 64) {
            return Err(LoomError::InvalidPackageName(name.to_string()));
        }
        return Ok(());
    }
    if !is_valid_ident(name, 64) {
        return Err(LoomError::InvalidPackageName(name.to_string()));
    }
    Ok(())
}

/// Validate either a bare `@org` namespace or a package name (`pkg` / `@org/pkg`).
pub fn validate_scope_or_package(target: &str) -> Result<(), LoomError> {
    if let Some(org) = target.strip_prefix('@') {
        if !org.contains('/') {
            if !is_valid_ident(org, 32) {
                return Err(LoomError::InvalidPackageName(target.to_string()));
            }
            return Ok(());
        }
    }
    validate_package_name(target)
}

/// Load and parse `veyl.toml` from `project_dir`.
pub fn load_manifest(project_dir: &Path) -> Result<VeylManifest, LoomError> {
    let manifest_path = project_dir.join("veyl.toml");
    if !manifest_path.exists() {
        return Err(LoomError::ManifestNotFound(
            manifest_path.display().to_string(),
        ));
    }
    let raw = std::fs::read_to_string(&manifest_path)?;
    let manifest: VeylManifest = toml::from_str(&raw).map_err(|source| LoomError::TomlParse {
        path: manifest_path.display().to_string(),
        source,
    })?;
    validate_package_name(&manifest.package.name)?;
    semver::Version::parse(&manifest.package.version).map_err(|source| {
        LoomError::InvalidSemver {
            version: manifest.package.version.clone(),
            source,
        }
    })?;
    Ok(manifest)
}

/// Write `veyl.toml` deterministically with LF line endings.
pub fn write_manifest(project_dir: &Path, manifest: &VeylManifest) -> Result<(), LoomError> {
    let manifest_path = project_dir.join("veyl.toml");
    let body = toml::to_string_pretty(manifest)?.replace("\r\n", "\n");
    std::fs::write(manifest_path, body)?;
    Ok(())
}

/// Deterministically normalize optional metadata lists (`authors`, `keywords`) and
/// per-dependency `required_constraints` in `manifest`.
pub fn normalize_manifest(manifest: &mut VeylManifest) {
    manifest.package.authors.sort();
    manifest.package.authors.dedup();
    manifest.package.keywords.sort();
    manifest.package.keywords.dedup();
    for spec in manifest.dependencies.values_mut() {
        if let DependencySpec::Detailed(det) = spec {
            det.required_constraints.sort();
            det.required_constraints.dedup();
        }
    }
}

/// Load and parse `veyl.lock` from `project_dir`.
pub fn load_lockfile(project_dir: &Path) -> Result<VeylLockfile, LoomError> {
    let lock_path = project_dir.join("veyl.lock");
    if !lock_path.exists() {
        return Err(LoomError::LockfileNotFound(lock_path.display().to_string()));
    }
    let raw = std::fs::read_to_string(&lock_path)?;
    toml::from_str(&raw).map_err(|source| LoomError::TomlParse {
        path: lock_path.display().to_string(),
        source,
    })
}

/// Write a `VeylLockfile` to `lock_path` in deterministic TOML format (LF endings).
pub fn write_lockfile(lock_path: &Path, lock: &VeylLockfile) -> Result<(), LoomError> {
    let header = "# This file is automatically @generated by loom lock.\n# Deterministic BLAKE3 lockfile — do not edit by hand.\n\n";
    let body = toml::to_string_pretty(lock)?.replace("\r\n", "\n");
    std::fs::write(lock_path, format!("{}{}", header, body))?;
    Ok(())
}

/// Compute the deterministic package checksum matching `veylc::manifest::compute_package_checksum`.
///
/// Collects `veyl.toml`, `*.vyl`, `*.vylspec`, `*.vyltest`, sorted by `/` relative path,
/// hashing `(rel.len() as u64).to_le_bytes() || rel || (bytes.len() as u64).to_le_bytes() || bytes`
/// with BLAKE3 and returning `"0x<64-hex>"`.
pub fn compute_package_checksum(dir: &Path) -> Result<String, LoomError> {
    let mut files = BTreeSet::new();
    for entry in WalkDir::new(dir)
        .into_iter()
        .filter_entry(|e| !is_ignored_dir(e))
        .filter_map(|e| e.ok())
    {
        let p = entry.path();
        if p.is_file() {
            let is_vyl = p
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| matches!(e, "vyl" | "vylspec" | "vyltest"));
            let is_manifest = p.file_name().and_then(|n| n.to_str()) == Some("veyl.toml");
            if is_vyl || is_manifest {
                if let Ok(rel) = p.strip_prefix(dir) {
                    files.insert(rel.to_string_lossy().replace('\\', "/"));
                }
            }
        }
    }

    let mut hasher = blake3::Hasher::new();
    for rel in files {
        let full = dir.join(&rel);
        let bytes = std::fs::read(&full)?;
        hasher.update(&(rel.len() as u64).to_le_bytes());
        hasher.update(rel.as_bytes());
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(&bytes);
    }
    Ok(format!("0x{}", hex::encode(hasher.finalize().as_bytes())))
}

pub(crate) fn is_ignored_dir(entry: &walkdir::DirEntry) -> bool {
    if !entry.file_type().is_dir() || entry.depth() == 0 {
        return false;
    }
    matches!(
        entry.file_name().to_str(),
        Some(".git" | "target" | ".veyll-cache" | ".loom" | "vendor" | "loom-data")
    )
}

/// Scan `.vyl` files under `dir` for `constraint <Ident>` / `invariant <Ident>` declarations.
pub fn scan_vyl_constraints(dir: &Path) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for entry in WalkDir::new(dir)
        .into_iter()
        .filter_entry(|e| !is_ignored_dir(e))
        .filter_map(|e| e.ok())
    {
        let p = entry.path();
        if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("vyl") {
            if let Ok(src) = std::fs::read_to_string(p) {
                extract_constraints_from_source(&src, &mut names);
            }
        }
    }
    names
}

/// Extract `constraint <Ident>` and `invariant <Ident>` names from Veyll source text,
/// skipping line comments (`//`), block comments (`/* ... */`), and string literals (`"..."`).
pub fn extract_constraints_from_source(src: &str, out: &mut BTreeSet<String>) {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut tokens: Vec<&str> = Vec::new();

    while i < len {
        let b = bytes[i];
        // Line comment
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(len);
            continue;
        }
        // String literal
        if b == b'"' {
            i += 1;
            while i < len {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(len);
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Identifier
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if let Ok(tok) = std::str::from_utf8(&bytes[start..i]) {
                tokens.push(tok);
            }
            continue;
        }
        i += 1;
    }

    for pair in tokens.windows(2) {
        if matches!(pair[0], "constraint" | "invariant") {
            let name = pair[1];
            if name
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            {
                out.insert(name.to_string());
            }
        }
    }
}

/// Collect all exported constraints for a package: union of `[constraints]` keys in `veyl.toml`
/// and `constraint` / `invariant` declarations in `.vyl` sources.
pub fn collect_exported_constraints(dir: &Path, manifest: &VeylManifest) -> BTreeSet<String> {
    let mut exported = scan_vyl_constraints(dir);
    for key in manifest.constraints.keys() {
        exported.insert(key.clone());
    }
    exported
}

/// Compute a canonical forward-slash relative path from `from` directory to `to` path,
/// stripping Windows `\\?\` UNC prefixes and normalizing separators for cross-platform `veyl.lock`.
pub fn normalize_rel_path(from: &Path, to: &Path) -> String {
    let from_norm = strip_verbatim_prefix(from);
    let to_norm = strip_verbatim_prefix(to);
    let from_comps: Vec<std::path::Component<'_>> = from_norm.components().collect();
    let to_comps: Vec<std::path::Component<'_>> = to_norm.components().collect();

    let mut common = 0usize;
    while common < from_comps.len()
        && common < to_comps.len()
        && from_comps[common] == to_comps[common]
    {
        common += 1;
    }

    let mut parts: Vec<String> = Vec::new();
    for c in &from_comps[common..] {
        if matches!(c, std::path::Component::Normal(_)) {
            parts.push("..".to_string());
        }
    }
    for c in &to_comps[common..] {
        if let std::path::Component::Normal(s) = c {
            parts.push(s.to_string_lossy().to_string());
        }
    }
    if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

fn strip_verbatim_prefix(p: &Path) -> std::path::PathBuf {
    let s = p.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        std::path::PathBuf::from(stripped)
    } else {
        p.to_path_buf()
    }
}

/// Return `true` if `raw` contains Git merge conflict markers (`<<<<<<<`, `=======`, `>>>>>>>`).
pub fn detect_lockfile_conflicts(raw: &str) -> bool {
    raw.lines().any(|line| {
        line.starts_with("<<<<<<<") || line.starts_with("=======") || line.starts_with(">>>>>>>")
    })
}

/// Extract non-conflicting `[packages.<name>]` version pins from a conflicted or partially
/// corrupted `veyl.lock` string so `loom lock --repair` can preserve compatible pins.
pub fn extract_conflict_hints(raw: &str) -> BTreeMap<String, String> {
    let mut hints = BTreeMap::new();
    let mut in_conflict = false;
    let mut current_pkg: Option<String> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("<<<<<<<") {
            in_conflict = true;
            current_pkg = None;
            continue;
        }
        if trimmed.starts_with(">>>>>>>") {
            in_conflict = false;
            current_pkg = None;
            continue;
        }
        if in_conflict || trimmed.starts_with("=======") {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("[packages.") {
            if let Some(name) = rest.strip_suffix(']') {
                current_pkg = Some(name.trim_matches('"').to_string());
                continue;
            }
        } else if trimmed.starts_with('[') {
            current_pkg = None;
            continue;
        }
        if let Some(pkg) = &current_pkg {
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim() == "version" {
                    let ver = v.trim().trim_matches('"').to_string();
                    if semver::Version::parse(&ver).is_ok() {
                        hints.insert(pkg.clone(), ver);
                    }
                }
            }
        }
    }
    hints
}

/// Check `.vyl` sources of a `knot` package for mutable transitions or side-effectful bindings.
pub fn check_knot_purity(sources: &[(String, String)]) -> Vec<String> {
    let mut warnings = Vec::new();
    for (rel_path, content) in sources {
        if !rel_path.ends_with(".vyl") && !rel_path.ends_with(".vylspec") {
            continue;
        }
        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            if trimmed.contains("~>") {
                warnings.push(format!(
                    "{}:{}: knot package contains temporal state transition '~>' (knots must be pure constraint/invariant packs)",
                    rel_path,
                    idx + 1
                ));
            }
            if trimmed.contains("mut ") || trimmed.starts_with("mut ") {
                warnings.push(format!(
                    "{}:{}: knot package contains mutable binding 'mut ' (knots must be pure)",
                    rel_path,
                    idx + 1
                ));
            }
            if trimmed.contains("io::")
                || trimmed.starts_with("effect ")
                || trimmed.contains(" effect ")
            {
                warnings.push(format!(
                    "{}:{}: knot package contains side-effectful binding ('io::' / 'effect')",
                    rel_path,
                    idx + 1
                ));
            }
        }
    }
    warnings
}

/// Validate class-specific rules for a package directory on disk.
pub fn validate_package_class_rules(
    project_dir: &Path,
    manifest: &VeylManifest,
) -> Result<Vec<String>, LoomError> {
    if manifest.package.class != PackageClass::Knot {
        return Ok(Vec::new());
    }
    let mut sources = Vec::new();
    for entry in WalkDir::new(project_dir)
        .into_iter()
        .filter_entry(|e| {
            !e.file_type().is_dir()
                || !e
                    .file_name()
                    .to_str()
                    .is_some_and(|n| n == ".git" || n == "target" || n == ".veyll-cache")
        })
        .filter_map(Result::ok)
    {
        if entry.file_type().is_file() {
            let path = entry.path();
            if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                if matches!(ext, "vyl" | "vylspec") {
                    let rel = path
                        .strip_prefix(project_dir)
                        .unwrap_or(path)
                        .to_string_lossy()
                        .replace('\\', "/");
                    let content = std::fs::read_to_string(path)?;
                    sources.push((rel, content));
                }
            }
        }
    }
    sources.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(check_knot_purity(&sources))
}

/// Automatically infer the canonical 3-class taxonomy (`knot`, `strand`, `weave`)
/// from a package's `veyl.toml` manifest and `.vyl`/`.vylspec` sources.
/// Returns `(inferred_class, human_readable_reason)`.
pub fn infer_package_class(
    manifest: &VeylManifest,
    sources: &[(String, String)],
) -> (PackageClass, String) {
    let mut has_constraint_decl = !manifest.constraints.is_empty();
    let mut has_state_timeline = false;
    let mut has_transition_or_branch = false;
    let mut has_fn = false;
    let mut has_fn_main = false;

    for (rel_path, content) in sources {
        if !rel_path.ends_with(".vyl") && !rel_path.ends_with(".vylspec") {
            continue;
        }
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") || trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with("constraint ") || trimmed.starts_with("invariant ") {
                has_constraint_decl = true;
            }
            if trimmed.starts_with("state ") {
                has_state_timeline = true;
            }
            if trimmed.contains("~>") || trimmed.starts_with("branch ") {
                has_transition_or_branch = true;
            }
            if trimmed.starts_with("fn ") {
                has_fn = true;
            }
            if trimmed.starts_with("fn main(") || trimmed.starts_with("fn main (") {
                has_fn_main = true;
            }
        }
    }

    let purity_issues = check_knot_purity(sources);
    let has_deps = !manifest.dependencies.is_empty();

    // 1. Knot: pure constraint/invariant pack with zero mutable state, functions, or side effects
    if has_constraint_decl
        && !has_state_timeline
        && !has_fn
        && purity_issues.is_empty()
        && !has_deps
    {
        return (
            PackageClass::Knot,
            "Pure constraint/invariant pack (exports constraints with zero state timelines or side effects)".to_string(),
        );
    }

    // 2. Strand: temporal state primitives / tick-indexed transitions without composite app/multi-dep kernel
    if (has_state_timeline || has_transition_or_branch)
        && !has_fn_main
        && manifest.dependencies.len() <= 1
    {
        return (
            PackageClass::Strand,
            "Temporal state & reversible transition primitive (defines state timelines or ~> transitions)".to_string(),
        );
    }

    // 3. Weave: composite domain modules, math kernels, crypto, solvers, and tooling
    (
        PackageClass::Weave,
        "Composite verified domain module, math kernel, solver, or tooling package".to_string(),
    )
}

/// Convenience helper to infer a package's class directly from its directory on disk.
pub fn infer_package_class_from_dir(
    project_dir: &Path,
    manifest: &VeylManifest,
) -> Result<(PackageClass, String), LoomError> {
    let mut sources = Vec::new();
    for entry in WalkDir::new(project_dir)
        .into_iter()
        .filter_entry(|e| {
            !e.file_type().is_dir()
                || !e
                    .file_name()
                    .to_str()
                    .is_some_and(|n| n == ".git" || n == "target" || n == ".veyll-cache")
        })
        .filter_map(Result::ok)
    {
        if entry.file_type().is_file() {
            let path = entry.path();
            if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                if matches!(ext, "vyl" | "vylspec") {
                    let rel = path
                        .strip_prefix(project_dir)
                        .unwrap_or(path)
                        .to_string_lossy()
                        .replace('\\', "/");
                    let content = std::fs::read_to_string(path)?;
                    sources.push((rel, content));
                }
            }
        }
    }
    sources.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(infer_package_class(manifest, &sources))
}
