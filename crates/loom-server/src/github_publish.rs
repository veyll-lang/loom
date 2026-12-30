//! GitHub-backed public registry package preview, submission, and abuse reporting.
//!
//! In public registry mode (`AuthMode::Public`), packages are stored in GitHub
//! repositories/releases rather than on `loom-server` disk or S3.
//! Supports single-package repos, monorepo subdirectories (`subdir`),
//! `/tree/<ref>/<subdir>` URLs, and root `[workspace]` discovery + batch import.

use crate::auth_routes::{
    authenticate_cookie_or_bearer, extract_session_or_bearer, read_body_string, require_sudo,
};
use crate::{json_error, json_ok, storage_err_response, RequestContext};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use loom_core::{PackageClass, VeylManifest, WorkspaceConfig};
use loom_storage::glob_match;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use tiny_http::{Method, Request, Response};

#[derive(Deserialize)]
struct GitHubPkgBody {
    repo_url: String,
    #[serde(default)]
    release_tag: String,
    #[serde(default, alias = "path")]
    subdir: Option<String>,
    #[serde(default)]
    members: Option<Vec<String>>,
    #[serde(default)]
    import_all: Option<bool>,
}

#[derive(Deserialize)]
struct ReportPackageBody {
    package_name: String,
    reason: String,
}

#[derive(Debug, Deserialize)]
struct RawRootToml {
    #[serde(default)]
    package: Option<toml::Value>,
    #[serde(default)]
    workspace: Option<WorkspaceConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedGitHubRepo {
    owner: String,
    repo: String,
    ref_from_url: Option<String>,
    subdir_from_url: Option<String>,
}

struct VerifiedGitHubRelease {
    owner: String,
    repo_url: String,
    subdir: Option<String>,
    release_tag: String,
    commit_sha: String,
    download_url: String,
    blake3_hash: String,
    package_name: String,
    version: String,
    pkg_class: PackageClass,
    description: String,
    license: Option<String>,
    constraint_defs: BTreeMap<String, String>,
    exported_constraints: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
struct WorkspaceMemberPreview {
    subdir: String,
    package_name: String,
    version: String,
    class: PackageClass,
    description: String,
    #[serde(skip_serializing)]
    deps: Vec<String>,
}

fn normalize_subdir(raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let replaced = s.trim().replace('\\', "/");
    let trimmed = replaced.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().any(|c| c.is_control() || c == '\0') {
        return Err("Subdirectory path contains invalid characters.".to_string());
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == ".." || seg == "." {
            return Err("Subdirectory path cannot contain '..' or '.' segments.".to_string());
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Ok(None);
    }
    Ok(Some(parts.join("/")))
}

fn parse_github_repo_input(raw: &str) -> Result<ParsedGitHubRepo, String> {
    let trimmed = raw
        .trim()
        .split('?')
        .next()
        .unwrap_or("")
        .split('#')
        .next()
        .unwrap_or("")
        .trim_end_matches('/');

    let path = if let Some(rest) = trimmed.strip_prefix("https://github.com/") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("http://github.com/") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("https://www.github.com/") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("http://www.github.com/") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("github.com/") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("www.github.com/") {
        rest
    } else {
        trimmed
    };

    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() < 2 {
        return Err(
            "Enter a GitHub repository like owner/repo, github.com/owner/repo, or https://github.com/owner/repo/tree/<tag>/<subdir>.".to_string(),
        );
    }

    let owner = segs[0].to_string();
    let repo = segs[1].trim_end_matches(".git").to_string();

    let valid_part = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    if !valid_part(&owner) || !valid_part(&repo) {
        return Err("Invalid GitHub repository owner or name.".to_string());
    }

    let (ref_from_url, subdir_from_url) = if segs.len() == 2 {
        (None, None)
    } else if segs.len() >= 4 && segs[2] == "tree" {
        let r = segs[3].trim();
        let ref_opt = if r.is_empty() {
            None
        } else {
            Some(r.to_string())
        };
        let sub_raw = if segs.len() > 4 {
            Some(segs[4..].join("/"))
        } else {
            None
        };
        let sub_opt = normalize_subdir(sub_raw.as_deref())?;
        (ref_opt, sub_opt)
    } else {
        return Err(
            "Enter a GitHub repository like owner/repo, github.com/owner/repo, or https://github.com/owner/repo/tree/<tag>/<subdir>.".to_string(),
        );
    };

    Ok(ParsedGitHubRepo {
        owner,
        repo,
        ref_from_url,
        subdir_from_url,
    })
}

fn class_rank(cls: PackageClass) -> u8 {
    match cls {
        PackageClass::Knot => 0,
        PackageClass::Strand => 1,
        PackageClass::Weave => 2,
    }
}

/// Topologically sort workspace members respecting both intra-workspace dependencies
/// and `knot -> strand -> weave` class layering order.
fn sort_workspace_members_knot_strand_weave(
    members: Vec<WorkspaceMemberPreview>,
) -> Result<Vec<WorkspaceMemberPreview>, String> {
    let by_name: BTreeMap<String, WorkspaceMemberPreview> = members
        .into_iter()
        .map(|m| (m.package_name.clone(), m))
        .collect();

    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for name in by_name.keys() {
        in_degree.insert(name.clone(), 0);
        dependents.insert(name.clone(), Vec::new());
    }

    for (name, m) in &by_name {
        for dep in &m.deps {
            if by_name.contains_key(dep) && dep != name {
                *in_degree.get_mut(name).unwrap() += 1;
                dependents.get_mut(dep).unwrap().push(name.clone());
            }
        }
    }

    // Min-heap ordered deterministically by (class_rank, package_name).
    let mut ready: BTreeSet<(u8, String)> = BTreeSet::new();
    for (name, &deg) in &in_degree {
        if deg == 0 {
            let rank = class_rank(by_name[name].class);
            ready.insert((rank, name.clone()));
        }
    }

    let mut ordered = Vec::with_capacity(by_name.len());
    while let Some((_rank, next)) = ready.pop_first() {
        ordered.push(by_name[&next].clone());
        for dep_of in &dependents[&next] {
            let deg = in_degree.get_mut(dep_of).unwrap();
            *deg -= 1;
            if *deg == 0 {
                let rank = class_rank(by_name[dep_of].class);
                ready.insert((rank, dep_of.clone()));
            }
        }
    }

    if ordered.len() != by_name.len() {
        return Err("Cycle detected among workspace member dependencies.".to_string());
    }
    Ok(ordered)
}

fn build_api_get(ctx: &RequestContext<'_>, url: &str) -> ureq::http::Response<ureq::Body> {
    let mut req = ureq::get(url)
        .header("User-Agent", "veyl-loom-registry")
        .header("Accept", "application/vnd.github+json")
        .config()
        .http_status_as_error(false)
        .build();
    if let Some(tok) = ctx.registry_github_token {
        req = ureq::get(url)
            .header("User-Agent", "veyl-loom-registry")
            .header("Accept", "application/vnd.github+json")
            .header("Authorization", &format!("Bearer {}", tok))
            .config()
            .http_status_as_error(false)
            .build();
    }
    req.call().unwrap_or_else(|_| {
        ureq::http::Response::builder()
            .status(502)
            .body(ureq::Body::builder().data(""))
            .unwrap()
    })
}

fn check_repo_public_and_accessible(
    ctx: &RequestContext<'_>,
    api_base: &str,
    owner: &str,
    repo: &str,
) -> Result<(), (u16, String)> {
    let repo_api = format!("{}/repos/{}/{}", api_base, owner, repo);
    let mut repo_req = ureq::get(&repo_api)
        .header("User-Agent", "veyl-loom-registry")
        .header("Accept", "application/vnd.github+json")
        .config()
        .http_status_as_error(false)
        .build();
    if let Some(tok) = ctx.registry_github_token {
        repo_req = ureq::get(&repo_api)
            .header("User-Agent", "veyl-loom-registry")
            .header("Accept", "application/vnd.github+json")
            .header("Authorization", &format!("Bearer {}", tok))
            .config()
            .http_status_as_error(false)
            .build();
    }
    let repo_resp = repo_req.call().map_err(|e| {
        (
            400,
            format!(
                "Could not reach GitHub repository '{}/{}' ({}). Make sure it is public.",
                owner, repo, e
            ),
        )
    })?;
    let repo_status = repo_resp.status().as_u16();
    if repo_status == 404 {
        return Err((
            400,
            format!(
                "Could not find GitHub repository '{}/{}'. Make sure it exists and is public.",
                owner, repo
            ),
        ));
    }
    if (200..300).contains(&repo_status) {
        let repo_json: serde_json::Value = repo_resp
            .into_body()
            .read_json()
            .map_err(|e| (502, format!("Invalid GitHub repository response: {}", e)))?;
        if repo_json["private"].as_bool() == Some(true) {
            return Err((
                403,
                "Only public GitHub repositories can be listed on the public registry.".to_string(),
            ));
        }
        return Ok(());
    }
    if repo_status == 403 && api_base == "https://api.github.com" {
        let web_url = format!("https://github.com/{}/{}", owner, repo);
        let web_resp = ureq::get(&web_url)
            .header("User-Agent", "veyl-loom-registry")
            .config()
            .http_status_as_error(false)
            .build()
            .call()
            .map_err(|e| {
                (
                    400,
                    format!(
                        "Could not reach GitHub repository '{}/{}' ({}). Make sure it is public.",
                        owner, repo, e
                    ),
                )
            })?;
        if web_resp.status().as_u16() == 404 {
            return Err((
                400,
                format!(
                    "Could not find GitHub repository '{}/{}'. Make sure it exists and is public.",
                    owner, repo
                ),
            ));
        }
        if !(200..400).contains(&web_resp.status().as_u16()) {
            return Err((
                400,
                format!(
                    "Could not reach GitHub repository '{}/{}' (HTTP {}). Make sure it is public.",
                    owner,
                    repo,
                    web_resp.status().as_u16()
                ),
            ));
        }
        return Ok(());
    }
    Err((
        400,
        format!(
            "Could not reach GitHub repository '{}/{}' (HTTP {}). Make sure it is public.",
            owner, repo, repo_status
        ),
    ))
}

fn fetch_raw_text(
    raw_base: &str,
    owner: &str,
    repo: &str,
    tag: &str,
    rel_path: &str,
) -> Result<String, u16> {
    let clean = rel_path.trim_start_matches('/');
    let url = format!("{}/{}/{}/{}/{}", raw_base, owner, repo, tag, clean);
    let resp = ureq::get(&url)
        .header("User-Agent", "veyl-loom-registry")
        .config()
        .http_status_as_error(false)
        .build()
        .call()
        .map_err(|_| 502u16)?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(status);
    }
    resp.into_body().read_to_string().map_err(|_| 502u16)
}

fn fetch_raw_bytes(
    raw_base: &str,
    owner: &str,
    repo: &str,
    tag: &str,
    rel_path: &str,
) -> Option<Vec<u8>> {
    let clean = rel_path.trim_start_matches('/');
    let url = format!("{}/{}/{}/{}/{}", raw_base, owner, repo, tag, clean);
    let resp = ureq::get(&url)
        .header("User-Agent", "veyl-loom-registry")
        .config()
        .http_status_as_error(false)
        .build()
        .call()
        .ok()?;
    if !(200..300).contains(&resp.status().as_u16()) {
        return None;
    }
    resp.into_body().read_to_vec().ok()
}

fn join_subdir_path(subdir: Option<&str>, file: &str) -> String {
    match subdir {
        Some(s) if !s.is_empty() => format!("{}/{}", s.trim_matches('/'), file),
        _ => file.to_string(),
    }
}

fn resolve_commit_and_release(
    ctx: &RequestContext<'_>,
    api_base: &str,
    owner: &str,
    repo: &str,
    tag: &str,
    slug: &str,
    version: &str,
) -> (String, String) {
    let commit_api = format!("{}/repos/{}/{}/commits/{}", api_base, owner, repo, tag);
    let commit_resp = build_api_get(ctx, &commit_api);
    let commit_sha = if (200..300).contains(&commit_resp.status().as_u16()) {
        commit_resp
            .into_body()
            .read_json::<serde_json::Value>()
            .ok()
            .and_then(|j| j["sha"].as_str().map(str::to_string))
            .unwrap_or_default()
    } else {
        String::new()
    };

    let rel_api = format!(
        "{}/repos/{}/{}/releases/tags/{}",
        api_base, owner, repo, tag
    );
    let mut download_url = format!(
        "https://github.com/{}/{}/archive/refs/tags/{}.tar.gz",
        owner, repo, tag
    );
    let rel_resp = build_api_get(ctx, &rel_api);
    if (200..300).contains(&rel_resp.status().as_u16()) {
        if let Ok(rel_json) = rel_resp.into_body().read_json::<serde_json::Value>() {
            if let Some(assets) = rel_json["assets"].as_array() {
                let expected_name = format!("{}-{}.vylpkg", slug, version);
                let found = assets
                    .iter()
                    .find(|a| a["name"].as_str() == Some(expected_name.as_str()))
                    .or_else(|| {
                        assets.iter().find(|a| {
                            a["name"]
                                .as_str()
                                .is_some_and(|n| n.ends_with(".vylpkg") || n.ends_with(".tar.zst"))
                        })
                    });
                if let Some(vyl_asset) = found {
                    if let Some(u) = vyl_asset["browser_download_url"].as_str() {
                        download_url = u.to_string();
                    }
                }
            }
        }
    }
    (commit_sha, download_url)
}

#[allow(clippy::too_many_arguments)]
fn verify_single_manifest_at(
    ctx: &RequestContext<'_>,
    api_base: &str,
    raw_base: &str,
    owner: &str,
    repo: &str,
    tag: &str,
    subdir: Option<String>,
    toml_str: &str,
) -> Result<VerifiedGitHubRelease, (u16, String)> {
    let manifest: VeylManifest =
        toml::from_str(toml_str).map_err(|e| (400, format!("Invalid veyl.toml: {}", e)))?;

    let repo_url = format!("https://github.com/{}/{}", owner, repo);
    let slug = manifest
        .package
        .name
        .rsplit('/')
        .next()
        .unwrap_or(&manifest.package.name);
    let (commit_sha, mut download_url) = resolve_commit_and_release(
        ctx,
        api_base,
        owner,
        repo,
        tag,
        slug,
        &manifest.package.version,
    );

    // Prefer <subdir>/<slug>-<version>.vylpkg when present in repo tree
    let pkg_rel = join_subdir_path(
        subdir.as_deref(),
        &format!("{}-{}.vylpkg", slug, manifest.package.version),
    );
    let archive_bytes = if let Some(raw_pkg) = fetch_raw_bytes(raw_base, owner, repo, tag, &pkg_rel)
    {
        download_url = format!("{}/{}/{}/{}/{}", raw_base, owner, repo, tag, pkg_rel);
        raw_pkg
    } else if let Ok(dl_r) = ureq::get(&download_url)
        .header("User-Agent", "veyl-loom-registry")
        .config()
        .http_status_as_error(false)
        .build()
        .call()
    {
        if (200..300).contains(&dl_r.status().as_u16()) {
            dl_r.into_body().read_to_vec().unwrap_or_default()
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    let hash_source = if archive_bytes.is_empty() {
        toml_str.as_bytes()
    } else {
        archive_bytes.as_slice()
    };
    let blake3_hash = format!(
        "blake3:{}",
        hex::encode(blake3::hash(hash_source).as_bytes())
    );
    let exported_constraints: Vec<String> = manifest.constraints.keys().cloned().collect();

    Ok(VerifiedGitHubRelease {
        owner: owner.to_string(),
        repo_url,
        subdir,
        release_tag: tag.to_string(),
        commit_sha,
        download_url,
        blake3_hash,
        package_name: manifest.package.name,
        version: manifest.package.version,
        pkg_class: manifest.package.class,
        description: manifest.package.description,
        license: manifest.package.license,
        constraint_defs: manifest.constraints,
        exported_constraints,
    })
}

fn list_repo_dirs_at(
    ctx: &RequestContext<'_>,
    api_base: &str,
    owner: &str,
    repo: &str,
    tag: &str,
    prefix: &str,
) -> Vec<String> {
    let clean = prefix.trim_matches('/');
    let url = if clean.is_empty() {
        format!("{}/repos/{}/{}/contents?ref={}", api_base, owner, repo, tag)
    } else {
        format!(
            "{}/repos/{}/{}/contents/{}?ref={}",
            api_base, owner, repo, clean, tag
        )
    };
    let resp = build_api_get(ctx, &url);
    if !(200..300).contains(&resp.status().as_u16()) {
        return Vec::new();
    }
    let Ok(arr) = resp.into_body().read_json::<serde_json::Value>() else {
        return Vec::new();
    };
    let mut dirs = Vec::new();
    if let Some(items) = arr.as_array() {
        for item in items {
            if item["type"].as_str() == Some("dir") {
                if let Some(path) = item["path"].as_str() {
                    dirs.push(path.to_string());
                } else if let Some(name) = item["name"].as_str() {
                    dirs.push(join_subdir_path(Some(clean), name));
                }
            }
        }
    }
    dirs.sort();
    dirs
}

fn discover_workspace_members(
    ctx: &RequestContext<'_>,
    api_base: &str,
    raw_base: &str,
    owner: &str,
    repo: &str,
    tag: &str,
    ws: &WorkspaceConfig,
) -> Result<Vec<WorkspaceMemberPreview>, (u16, String)> {
    let mut expanded: BTreeSet<String> = BTreeSet::new();
    for pat in &ws.members {
        let p = pat.trim().replace('\\', "/");
        let p = p.trim_matches('/');
        if p.is_empty() {
            continue;
        }
        if p.contains('*') || p.contains('?') {
            let prefix = match p.rsplit_once('/') {
                Some((dir, _)) if !dir.contains('*') => dir,
                _ => "",
            };
            let dirs = list_repo_dirs_at(ctx, api_base, owner, repo, tag, prefix);
            for d in dirs {
                if glob_match(p, &d) {
                    expanded.insert(d);
                }
            }
        } else if let Ok(Some(norm)) = normalize_subdir(Some(p)) {
            expanded.insert(norm);
        }
    }

    let excluded: Vec<String> = ws
        .exclude
        .iter()
        .map(|s| s.trim().replace('\\', "/").trim_matches('/').to_string())
        .collect();

    let mut previews = Vec::new();
    for dir in expanded {
        if excluded.iter().any(|ex| ex == &dir || glob_match(ex, &dir)) {
            continue;
        }
        let toml_rel = format!("{}/veyl.toml", dir);
        let Ok(toml_str) = fetch_raw_text(raw_base, owner, repo, tag, &toml_rel) else {
            continue;
        };
        if let Ok(manifest) = toml::from_str::<VeylManifest>(&toml_str) {
            let deps = manifest.dependencies.keys().cloned().collect();
            previews.push(WorkspaceMemberPreview {
                subdir: dir,
                package_name: manifest.package.name,
                version: manifest.package.version,
                class: manifest.package.class,
                description: manifest.package.description,
                deps,
            });
        }
    }
    sort_workspace_members_knot_strand_weave(previews).map_err(|e| (400, e))
}

fn check_github_ownership(
    ctx: &RequestContext<'_>,
    user_handle: &str,
    repo_owner: &str,
    package_name: &str,
) -> bool {
    let idents = ctx
        .storage
        .list_oauth_identities(user_handle)
        .unwrap_or_default();
    if let Some(gh) = idents.iter().find(|i| i.provider == "github") {
        if gh.provider_username.eq_ignore_ascii_case(repo_owner) {
            return true;
        }
    }
    if user_handle.eq_ignore_ascii_case(repo_owner) {
        return true;
    }
    if let Some((scope, _)) = package_name.split_once('/') {
        if scope
            .trim_start_matches('@')
            .eq_ignore_ascii_case(user_handle)
        {
            return true;
        }
    }
    false
}

fn commit_sparse_index_to_github_repo(
    ctx: &RequestContext<'_>,
    verified: &VerifiedGitHubRelease,
) -> Option<String> {
    let token = ctx.registry_github_token?;
    let reg_repo = ctx.registry_github_repo.unwrap_or("veyll-lang/loom");
    let api_base = ctx
        .github_api_base
        .unwrap_or("https://api.github.com")
        .trim_end_matches('/');
    let rel_path = loom_core::sparse_index_rel_path(&verified.package_name);
    let url = format!(
        "{}/repos/{}/contents/index/{}",
        api_base, reg_repo, rel_path
    );

    let existing = ureq::get(&url)
        .header("Authorization", &format!("Bearer {}", token))
        .header("User-Agent", "veyl-loom-registry")
        .call()
        .ok()
        .and_then(|r| r.into_body().read_json::<serde_json::Value>().ok());
    let sha = existing
        .as_ref()
        .and_then(|j| j["sha"].as_str().map(str::to_string));

    let mut entry = serde_json::json!({
        "name": verified.package_name,
        "vers": verified.version,
        "class": verified.pkg_class,
        "cksum": verified.blake3_hash,
        "repository": verified.repo_url,
        "repo_url": verified.repo_url,
        "release_tag": verified.release_tag,
        "commit_sha": verified.commit_sha,
        "download_url": verified.download_url,
    });
    if let Some(sub) = &verified.subdir {
        entry["subdir"] = serde_json::Value::String(sub.clone());
    }
    let entry_line = entry.to_string();

    let mut payload = serde_json::json!({
        "message": format!("index: list {}@{} from {}", verified.package_name, verified.version, verified.repo_url),
        "content": STANDARD.encode(format!("{}\n", entry_line).as_bytes()),
    });
    if let Some(s) = sha {
        payload["sha"] = serde_json::Value::String(s);
    }

    let resp = ureq::put(&url)
        .header("Authorization", &format!("Bearer {}", token))
        .header("User-Agent", "veyl-loom-registry")
        .header("Accept", "application/vnd.github+json")
        .send_json(&payload)
        .ok()?;
    let json = resp.into_body().read_json::<serde_json::Value>().ok()?;
    json["commit"]["html_url"].as_str().map(str::to_string)
}

fn resolve_target_context(
    parsed: &GitHubPkgBody,
) -> Result<(ParsedGitHubRepo, String, Option<String>), (u16, String)> {
    let repo_info = parse_github_repo_input(&parsed.repo_url).map_err(|e| (400, e))?;
    let explicit_tag = parsed.release_tag.trim();
    let tag = if !explicit_tag.is_empty() {
        explicit_tag.to_string()
    } else if let Some(ref_url) = &repo_info.ref_from_url {
        ref_url.clone()
    } else {
        return Err((
            400,
            "Enter a release tag or version (e.g. v1.0.0).".to_string(),
        ));
    };
    let explicit_sub = normalize_subdir(parsed.subdir.as_deref()).map_err(|e| (400, e))?;
    let subdir = explicit_sub.or_else(|| repo_info.subdir_from_url.clone());
    Ok((repo_info, tag, subdir))
}

pub fn handle_github_publish_route(
    req: &mut Request,
    ctx: &RequestContext<'_>,
    method: &Method,
    path: &str,
) -> Option<Response<Cursor<Vec<u8>>>> {
    // POST /api/v1/packages/github/preview
    if *method == Method::Post && path == "/api/v1/packages/github/preview" {
        let body = match read_body_string(req) {
            Ok(b) => b,
            Err(r) => return Some(r),
        };
        let parsed: GitHubPkgBody = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => return Some(json_error(400, &e.to_string())),
        };
        let (repo_info, tag, subdir) = match resolve_target_context(&parsed) {
            Ok(v) => v,
            Err((code, msg)) => return Some(json_error(code, &msg)),
        };

        let api_base = ctx
            .github_api_base
            .unwrap_or("https://api.github.com")
            .trim_end_matches('/');
        let raw_base = ctx
            .github_raw_base
            .unwrap_or("https://raw.githubusercontent.com")
            .trim_end_matches('/');

        if let Err((code, msg)) =
            check_repo_public_and_accessible(ctx, api_base, &repo_info.owner, &repo_info.repo)
        {
            return Some(json_error(code, &msg));
        }

        let actor_handle = extract_session_or_bearer(req)
            .and_then(|(t, _)| ctx.storage.authenticate_user_session(&t).ok())
            .map(|u| u.handle);
        let repo_url = format!("https://github.com/{}/{}", repo_info.owner, repo_info.repo);
        let toml_rel = join_subdir_path(subdir.as_deref(), "veyl.toml");

        let toml_str = match fetch_raw_text(
            raw_base,
            &repo_info.owner,
            &repo_info.repo,
            &tag,
            &toml_rel,
        ) {
            Ok(s) => s,
            Err(_) => {
                // If root /veyl.toml is missing and no subdir was specified, discover top-level dirs.
                if subdir.is_none() {
                    let dirs = list_repo_dirs_at(
                        ctx,
                        api_base,
                        &repo_info.owner,
                        &repo_info.repo,
                        &tag,
                        "",
                    );
                    if !dirs.is_empty() {
                        let ownership_verified = actor_handle.as_deref().is_some_and(|h| {
                            check_github_ownership(ctx, h, &repo_info.owner, &repo_info.owner)
                        });
                        return Some(json_ok(&serde_json::json!({
                            "kind": "monorepo_dirs",
                            "repo_url": repo_url,
                            "release_tag": tag,
                            "ownership_verified": ownership_verified,
                            "dirs": dirs,
                            "message": format!("No root veyl.toml found. Select a package subdirectory in {}/{}.", repo_info.owner, repo_info.repo),
                        })));
                    }
                }
                return Some(json_error(
                    400,
                    &format!(
                        "Could not find {} at tag '{}' in {}/{}.",
                        toml_rel, tag, repo_info.owner, repo_info.repo
                    ),
                ));
            }
        };

        // Check for root [workspace] (no [package]) when subdir is empty.
        if subdir.is_none() {
            if let Ok(raw_root) = toml::from_str::<RawRootToml>(&toml_str) {
                if raw_root.package.is_none() {
                    if let Some(ws_cfg) = raw_root.workspace {
                        let members = match discover_workspace_members(
                            ctx,
                            api_base,
                            raw_base,
                            &repo_info.owner,
                            &repo_info.repo,
                            &tag,
                            &ws_cfg,
                        ) {
                            Ok(m) => m,
                            Err((code, msg)) => return Some(json_error(code, &msg)),
                        };
                        let ownership_verified = actor_handle.as_deref().is_some_and(|h| {
                            check_github_ownership(ctx, h, &repo_info.owner, &repo_info.owner)
                        });
                        return Some(json_ok(&serde_json::json!({
                            "kind": "workspace",
                            "repo_url": repo_url,
                            "release_tag": tag,
                            "ownership_verified": ownership_verified,
                            "member_count": members.len(),
                            "members": members,
                        })));
                    }
                }
            }
        }

        let repo_url = format!("https://github.com/{}/{}", repo_info.owner, repo_info.repo);
        let toml_rel = join_subdir_path(subdir.as_deref(), "veyl.toml");

        let toml_str = match fetch_raw_text(
            raw_base,
            &repo_info.owner,
            &repo_info.repo,
            &tag,
            &toml_rel,
        ) {
            Ok(s) => s,
            Err(_) => {
                // If root /veyl.toml is missing and no subdir was specified, discover top-level dirs.
                if subdir.is_none() {
                    let dirs = list_repo_dirs_at(
                        ctx,
                        api_base,
                        &repo_info.owner,
                        &repo_info.repo,
                        &tag,
                        "",
                    );
                    if !dirs.is_empty() {
                        let ownership_verified = actor_handle.as_deref().is_some_and(|h| {
                            check_github_ownership(ctx, h, &repo_info.owner, &repo_info.owner)
                        });
                        return Some(json_ok(&serde_json::json!({
                            "kind": "monorepo_dirs",
                            "repo_url": repo_url,
                            "release_tag": tag,
                            "ownership_verified": ownership_verified,
                            "dirs": dirs,
                            "message": format!("No root veyl.toml found. Select a package subdirectory in {}/{}.", repo_info.owner, repo_info.repo),
                        })));
                    }
                }
                return Some(json_error(
                    400,
                    &format!(
                        "Could not find {} at tag '{}' in {}/{}.",
                        toml_rel, tag, repo_info.owner, repo_info.repo
                    ),
                ));
            }
        };

        // Check for root [workspace] (no [package]) when subdir is empty.
        if subdir.is_none() {
            if let Ok(raw_root) = toml::from_str::<RawRootToml>(&toml_str) {
                if raw_root.package.is_none() {
                    if let Some(ws_cfg) = raw_root.workspace {
                        let members = match discover_workspace_members(
                            ctx,
                            api_base,
                            raw_base,
                            &repo_info.owner,
                            &repo_info.repo,
                            &tag,
                            &ws_cfg,
                        ) {
                            Ok(m) => m,
                            Err((code, msg)) => return Some(json_error(code, &msg)),
                        };
                        let ownership_verified = actor_handle.as_deref().is_some_and(|h| {
                            check_github_ownership(ctx, h, &repo_info.owner, &repo_info.owner)
                        });
                        return Some(json_ok(&serde_json::json!({
                            "kind": "workspace",
                            "repo_url": repo_url,
                            "release_tag": tag,
                            "ownership_verified": ownership_verified,
                            "member_count": members.len(),
                            "members": members,
                        })));
                    }
                }
            }
        }

        let verified = match verify_single_manifest_at(
            ctx,
            api_base,
            raw_base,
            &repo_info.owner,
            &repo_info.repo,
            &tag,
            subdir,
            &toml_str,
        ) {
            Ok(v) => v,
            Err((code, msg)) => return Some(json_error(code, &msg)),
        };

        let ownership_verified = actor_handle.as_deref().is_some_and(|h| {
            check_github_ownership(ctx, h, &verified.owner, &verified.package_name)
        });
        let avail = match actor_handle.as_deref() {
            Some(h) => ctx
                .storage
                .check_github_package_available(h, &verified.package_name, &verified.version)
                .is_ok(),
            None => ctx
                .storage
                .check_github_package_available(
                    &verified.owner,
                    &verified.package_name,
                    &verified.version,
                )
                .is_ok(),
        };

        return Some(json_ok(&serde_json::json!({
            "kind": "package",
            "package_name": verified.package_name,
            "version": verified.version,
            "class": verified.pkg_class,
            "description": verified.description,
            "license": verified.license,
            "repo_url": verified.repo_url,
            "subdir": verified.subdir,
            "release_tag": verified.release_tag,
            "commit_sha": verified.commit_sha,
            "download_url": verified.download_url,
            "blake3_hash": verified.blake3_hash,
            "ownership_verified": ownership_verified,
            "available": avail,
            "status": if ownership_verified && avail { "ready" } else { "warning" },
        })));
    }

    // POST /api/v1/packages/github/submit
    if *method == Method::Post && path == "/api/v1/packages/github/submit" {
        let (_, acct, meta, _) = match authenticate_cookie_or_bearer(req, ctx.storage, true) {
            Ok(v) => v,
            Err(r) => return Some(r),
        };
        if let Err(r) = require_sudo(&acct, &meta) {
            return Some(r);
        }
        let body = match read_body_string(req) {
            Ok(b) => b,
            Err(r) => return Some(r),
        };
        let parsed: GitHubPkgBody = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => return Some(json_error(400, &e.to_string())),
        };
        let (repo_info, tag, subdir) = match resolve_target_context(&parsed) {
            Ok(v) => v,
            Err((code, msg)) => return Some(json_error(code, &msg)),
        };

        let api_base = ctx
            .github_api_base
            .unwrap_or("https://api.github.com")
            .trim_end_matches('/');
        let raw_base = ctx
            .github_raw_base
            .unwrap_or("https://raw.githubusercontent.com")
            .trim_end_matches('/');

        if let Err((code, msg)) =
            check_repo_public_and_accessible(ctx, api_base, &repo_info.owner, &repo_info.repo)
        {
            return Some(json_error(code, &msg));
        }

        // Batch workspace import when `import_all`, `members`, or root `[workspace]` is detected.
        let batch_requested = parsed.import_all == Some(true)
            || parsed.members.as_ref().is_some_and(|m| !m.is_empty());
        if subdir.is_none() || batch_requested {
            let root_toml = fetch_raw_text(
                raw_base,
                &repo_info.owner,
                &repo_info.repo,
                &tag,
                "veyl.toml",
            );
            if let Ok(toml_str) = root_toml {
                if let Ok(raw_root) = toml::from_str::<RawRootToml>(&toml_str) {
                    if raw_root.package.is_none() {
                        if let Some(ws_cfg) = raw_root.workspace {
                            let all_members = match discover_workspace_members(
                                ctx,
                                api_base,
                                raw_base,
                                &repo_info.owner,
                                &repo_info.repo,
                                &tag,
                                &ws_cfg,
                            ) {
                                Ok(m) => m,
                                Err((code, msg)) => return Some(json_error(code, &msg)),
                            };
                            let selected: Vec<WorkspaceMemberPreview> =
                                if let Some(filter) = &parsed.members {
                                    let filter_set: BTreeSet<String> = filter
                                        .iter()
                                        .filter_map(|s| normalize_subdir(Some(s)).ok().flatten())
                                        .collect();
                                    all_members
                                        .into_iter()
                                        .filter(|m| {
                                            filter_set.contains(&m.subdir)
                                                || filter.contains(&m.package_name)
                                        })
                                        .collect()
                                } else {
                                    all_members
                                };

                            if selected.is_empty() {
                                return Some(json_error(
                                    400,
                                    "No matching workspace members found to import.",
                                ));
                            }

                            let mut listed = Vec::new();
                            let mut failed = Vec::new();
                            for m in selected {
                                if !check_github_ownership(
                                    ctx,
                                    &acct.handle,
                                    &repo_info.owner,
                                    &m.package_name,
                                ) {
                                    failed.push(serde_json::json!({
                                        "subdir": m.subdir,
                                        "package_name": m.package_name,
                                        "error": "Ownership check failed."
                                    }));
                                    continue;
                                }
                                let m_toml_rel = format!("{}/veyl.toml", m.subdir);
                                let m_toml = match fetch_raw_text(
                                    raw_base,
                                    &repo_info.owner,
                                    &repo_info.repo,
                                    &tag,
                                    &m_toml_rel,
                                ) {
                                    Ok(s) => s,
                                    Err(_) => {
                                        failed.push(serde_json::json!({
                                            "subdir": m.subdir,
                                            "package_name": m.package_name,
                                            "error": format!("Could not read {}", m_toml_rel)
                                        }));
                                        continue;
                                    }
                                };
                                let verified = match verify_single_manifest_at(
                                    ctx,
                                    api_base,
                                    raw_base,
                                    &repo_info.owner,
                                    &repo_info.repo,
                                    &tag,
                                    Some(m.subdir.clone()),
                                    &m_toml,
                                ) {
                                    Ok(v) => v,
                                    Err((_, e)) => {
                                        failed.push(serde_json::json!({
                                            "subdir": m.subdir,
                                            "package_name": m.package_name,
                                            "error": e
                                        }));
                                        continue;
                                    }
                                };
                                let commit_url = commit_sparse_index_to_github_repo(ctx, &verified);
                                match ctx.storage.create_github_package_listing(
                                    &acct.handle,
                                    &verified.package_name,
                                    &verified.version,
                                    verified.pkg_class,
                                    &verified.description,
                                    verified.license.as_deref(),
                                    &verified.repo_url,
                                    &verified.release_tag,
                                    &verified.commit_sha,
                                    &verified.download_url,
                                    &verified.blake3_hash,
                                    "listed",
                                    commit_url.as_deref(),
                                    verified.exported_constraints,
                                    verified.constraint_defs,
                                ) {
                                    Ok(listing) => {
                                        let _ = ctx.storage.append_user_audit_event(
                                            &acct.handle,
                                            "package.github_listed",
                                            &format!(
                                                "Added package {}@{} from GitHub ({})",
                                                listing.package_name, listing.version, m.subdir
                                            ),
                                        );
                                        listed.push(listing);
                                    }
                                    Err(e) => {
                                        failed.push(serde_json::json!({
                                            "subdir": m.subdir,
                                            "package_name": m.package_name,
                                            "error": e.to_string()
                                        }));
                                    }
                                }
                            }
                            return Some(json_ok(&serde_json::json!({
                                "kind": "workspace",
                                "count": listed.len(),
                                "listed": listed,
                                "failed": failed,
                            })));
                        }
                    }
                }
            }
        }

        let api_base = ctx
            .github_api_base
            .unwrap_or("https://api.github.com")
            .trim_end_matches('/');
        let raw_base = ctx
            .github_raw_base
            .unwrap_or("https://raw.githubusercontent.com")
            .trim_end_matches('/');

        if let Err((code, msg)) =
            check_repo_public_and_accessible(ctx, api_base, &repo_info.owner, &repo_info.repo)
        {
            return Some(json_error(code, &msg));
        }

        // Batch workspace import when `import_all`, `members`, or root `[workspace]` is detected.
        let batch_requested = parsed.import_all == Some(true)
            || parsed.members.as_ref().is_some_and(|m| !m.is_empty());
        if subdir.is_none() || batch_requested {
            let root_toml = fetch_raw_text(
                raw_base,
                &repo_info.owner,
                &repo_info.repo,
                &tag,
                "veyl.toml",
            );
            if let Ok(toml_str) = root_toml {
                if let Ok(raw_root) = toml::from_str::<RawRootToml>(&toml_str) {
                    if raw_root.package.is_none() {
                        if let Some(ws_cfg) = raw_root.workspace {
                            let all_members = match discover_workspace_members(
                                ctx,
                                api_base,
                                raw_base,
                                &repo_info.owner,
                                &repo_info.repo,
                                &tag,
                                &ws_cfg,
                            ) {
                                Ok(m) => m,
                                Err((code, msg)) => return Some(json_error(code, &msg)),
                            };
                            let selected: Vec<WorkspaceMemberPreview> =
                                if let Some(filter) = &parsed.members {
                                    let filter_set: BTreeSet<String> = filter
                                        .iter()
                                        .filter_map(|s| normalize_subdir(Some(s)).ok().flatten())
                                        .collect();
                                    all_members
                                        .into_iter()
                                        .filter(|m| {
                                            filter_set.contains(&m.subdir)
                                                || filter.contains(&m.package_name)
                                        })
                                        .collect()
                                } else {
                                    all_members
                                };

                            if selected.is_empty() {
                                return Some(json_error(
                                    400,
                                    "No matching workspace members found to import.",
                                ));
                            }

                            let mut listed = Vec::new();
                            let mut failed = Vec::new();
                            for m in selected {
                                if !check_github_ownership(
                                    ctx,
                                    &acct.handle,
                                    &repo_info.owner,
                                    &m.package_name,
                                ) {
                                    failed.push(serde_json::json!({
                                        "subdir": m.subdir,
                                        "package_name": m.package_name,
                                        "error": "Ownership check failed."
                                    }));
                                    continue;
                                }
                                let m_toml_rel = format!("{}/veyl.toml", m.subdir);
                                let m_toml = match fetch_raw_text(
                                    raw_base,
                                    &repo_info.owner,
                                    &repo_info.repo,
                                    &tag,
                                    &m_toml_rel,
                                ) {
                                    Ok(s) => s,
                                    Err(_) => {
                                        failed.push(serde_json::json!({
                                            "subdir": m.subdir,
                                            "package_name": m.package_name,
                                            "error": format!("Could not read {}", m_toml_rel)
                                        }));
                                        continue;
                                    }
                                };
                                let verified = match verify_single_manifest_at(
                                    ctx,
                                    api_base,
                                    raw_base,
                                    &repo_info.owner,
                                    &repo_info.repo,
                                    &tag,
                                    Some(m.subdir.clone()),
                                    &m_toml,
                                ) {
                                    Ok(v) => v,
                                    Err((_, e)) => {
                                        failed.push(serde_json::json!({
                                            "subdir": m.subdir,
                                            "package_name": m.package_name,
                                            "error": e
                                        }));
                                        continue;
                                    }
                                };
                                let commit_url = commit_sparse_index_to_github_repo(ctx, &verified);
                                match ctx.storage.create_github_package_listing(
                                    &acct.handle,
                                    &verified.package_name,
                                    &verified.version,
                                    verified.pkg_class,
                                    &verified.description,
                                    verified.license.as_deref(),
                                    &verified.repo_url,
                                    &verified.release_tag,
                                    &verified.commit_sha,
                                    &verified.download_url,
                                    &verified.blake3_hash,
                                    "listed",
                                    commit_url.as_deref(),
                                    verified.exported_constraints,
                                    verified.constraint_defs,
                                ) {
                                    Ok(listing) => {
                                        let _ = ctx.storage.append_user_audit_event(
                                            &acct.handle,
                                            "package.github_listed",
                                            &format!(
                                                "Added package {}@{} from GitHub ({})",
                                                listing.package_name, listing.version, m.subdir
                                            ),
                                        );
                                        listed.push(listing);
                                    }
                                    Err(e) => {
                                        failed.push(serde_json::json!({
                                            "subdir": m.subdir,
                                            "package_name": m.package_name,
                                            "error": e.to_string()
                                        }));
                                    }
                                }
                            }
                            return Some(json_ok(&serde_json::json!({
                                "kind": "workspace",
                                "count": listed.len(),
                                "listed": listed,
                                "failed": failed,
                            })));
                        }
                    }
                }
            }
        }

        let toml_rel = join_subdir_path(subdir.as_deref(), "veyl.toml");
        let toml_str =
            match fetch_raw_text(raw_base, &repo_info.owner, &repo_info.repo, &tag, &toml_rel) {
                Ok(s) => s,
                Err(_) => {
                    return Some(json_error(
                        400,
                        &format!(
                            "Could not find {} at tag '{}' in {}/{}.",
                            toml_rel, tag, repo_info.owner, repo_info.repo
                        ),
                    ));
                }
            };

        let verified = match verify_single_manifest_at(
            ctx,
            api_base,
            raw_base,
            &repo_info.owner,
            &repo_info.repo,
            &tag,
            subdir,
            &toml_str,
        ) {
            Ok(v) => v,
            Err((code, msg)) => return Some(json_error(code, &msg)),
        };

        if !check_github_ownership(ctx, &acct.handle, &verified.owner, &verified.package_name) {
            return Some(json_error(
                403,
                "Connect the GitHub account that owns this repository before listing it on Loom.",
            ));
        }

        let commit_url = commit_sparse_index_to_github_repo(ctx, &verified);
        let status = "listed";

        return Some(
            match ctx.storage.create_github_package_listing(
                &acct.handle,
                &verified.package_name,
                &verified.version,
                verified.pkg_class,
                &verified.description,
                verified.license.as_deref(),
                &verified.repo_url,
                &verified.release_tag,
                &verified.commit_sha,
                &verified.download_url,
                &verified.blake3_hash,
                status,
                commit_url.as_deref(),
                verified.exported_constraints,
                verified.constraint_defs,
            ) {
                Ok(listing) => {
                    let _ = ctx.storage.append_user_audit_event(
                        &acct.handle,
                        "package.github_listed",
                        &format!(
                            "Added package {}@{} from GitHub",
                            listing.package_name, listing.version
                        ),
                    );
                    let mut out = serde_json::to_value(&listing).unwrap_or_default();
                    if let Some(sub) = &verified.subdir {
                        out["subdir"] = serde_json::Value::String(sub.clone());
                    }
                    json_ok(&out)
                }
                Err(e) => storage_err_response(e),
            },
        );
    }

    // GET /api/v1/me/packages
    if *method == Method::Get && path == "/api/v1/me/packages" {
        let (_, acct, _, _) = match authenticate_cookie_or_bearer(req, ctx.storage, false) {
            Ok(v) => v,
            Err(r) => return Some(r),
        };
        return Some(
            match ctx
                .storage
                .list_github_package_listings_for_user(&acct.handle)
            {
                Ok(list) => json_ok(&list),
                Err(e) => storage_err_response(e),
            },
        );
    }

    // POST /api/v1/packages/report
    if *method == Method::Post && path == "/api/v1/packages/report" {
        let body = match read_body_string(req) {
            Ok(b) => b,
            Err(r) => return Some(r),
        };
        let parsed: ReportPackageBody = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => return Some(json_error(400, &e.to_string())),
        };
        let reporter = extract_session_or_bearer(req)
            .and_then(|(t, _)| ctx.storage.authenticate_user_session(&t).ok())
            .map(|u| u.handle)
            .unwrap_or_else(|| "anonymous".to_string());
        let _ = ctx.storage.append_audit_log(
            &reporter,
            "package.report",
            parsed.package_name.trim(),
            "recorded",
            serde_json::json!({ "reason": parsed.reason.trim() }),
        );
        return Some(json_ok(&serde_json::json!({
            "reported": true,
            "message": "Thank you. Our maintainers will review this package."
        })));
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_github_repo_input_variants() {
        let p1 = parse_github_repo_input("xylium117/packages").unwrap();
        assert_eq!(p1.owner, "xylium117");
        assert_eq!(p1.repo, "packages");
        assert_eq!(p1.ref_from_url, None);
        assert_eq!(p1.subdir_from_url, None);

        let p2 = parse_github_repo_input("github.com/xylium117/packages").unwrap();
        assert_eq!(p2.owner, "xylium117");
        assert_eq!(p2.repo, "packages");

        let p3 = parse_github_repo_input("https://github.com/xylium117/packages.git").unwrap();
        assert_eq!(p3.owner, "xylium117");
        assert_eq!(p3.repo, "packages");

        let p4 = parse_github_repo_input(
            "https://github.com/xylium117/packages/tree/v1.0.0/double-entry",
        )
        .unwrap();
        assert_eq!(p4.owner, "xylium117");
        assert_eq!(p4.repo, "packages");
        assert_eq!(p4.ref_from_url.as_deref(), Some("v1.0.0"));
        assert_eq!(p4.subdir_from_url.as_deref(), Some("double-entry"));

        let p5 =
            parse_github_repo_input("https://github.com/org/repo/tree/main/packages/core").unwrap();
        assert_eq!(p5.ref_from_url.as_deref(), Some("main"));
        assert_eq!(p5.subdir_from_url.as_deref(), Some("packages/core"));

        assert!(parse_github_repo_input("https://github.com/org/repo/tree/main/../etc").is_err());
    }

    #[test]
    fn test_normalize_subdir_rules() {
        assert_eq!(normalize_subdir(None).unwrap(), None);
        assert_eq!(normalize_subdir(Some("")).unwrap(), None);
        assert_eq!(normalize_subdir(Some(" / ")).unwrap(), None);
        assert_eq!(
            normalize_subdir(Some("/double-entry/")).unwrap().as_deref(),
            Some("double-entry")
        );
        assert_eq!(
            normalize_subdir(Some("packages\\temporal-map"))
                .unwrap()
                .as_deref(),
            Some("packages/temporal-map")
        );
        assert!(normalize_subdir(Some("../secret")).is_err());
        assert!(normalize_subdir(Some("a/../../b")).is_err());
        assert!(normalize_subdir(Some("./pkg")).is_err());
    }

    #[test]
    fn test_sort_workspace_members_knot_strand_weave_and_deps() {
        let members = vec![
            WorkspaceMemberPreview {
                subdir: "packages/ledger".into(),
                package_name: "ledger".into(),
                version: "1.0.0".into(),
                class: PackageClass::Weave,
                description: "".into(),
                deps: vec!["temporal-map".into(), "double-entry".into()],
            },
            WorkspaceMemberPreview {
                subdir: "packages/temporal-map".into(),
                package_name: "temporal-map".into(),
                version: "1.0.0".into(),
                class: PackageClass::Strand,
                description: "".into(),
                deps: vec!["double-entry".into()],
            },
            WorkspaceMemberPreview {
                subdir: "packages/double-entry".into(),
                package_name: "double-entry".into(),
                version: "1.0.0".into(),
                class: PackageClass::Knot,
                description: "".into(),
                deps: vec![],
            },
        ];
        let sorted = sort_workspace_members_knot_strand_weave(members).unwrap();
        let names: Vec<&str> = sorted.iter().map(|m| m.package_name.as_str()).collect();
        assert_eq!(names, vec!["double-entry", "temporal-map", "ledger"]);
    }
}
