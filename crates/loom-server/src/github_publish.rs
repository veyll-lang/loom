//! GitHub-backed public registry package preview, submission, and abuse reporting.
//!
//! In public registry mode (`AuthMode::Public`), packages are stored in GitHub
//! repositories/releases rather than on `loom-server` disk or S3.

use crate::auth_routes::{
    authenticate_cookie_or_bearer, extract_session_or_bearer, read_body_string, require_sudo,
};
use crate::{json_error, json_ok, storage_err_response, RequestContext};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use loom_core::{PackageClass, VeylManifest};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::io::Cursor;
use tiny_http::{Method, Request, Response};

#[derive(Deserialize)]
struct GitHubPkgBody {
    repo_url: String,
    release_tag: String,
}

#[derive(Deserialize)]
struct ReportPackageBody {
    package_name: String,
    reason: String,
}

struct VerifiedGitHubRelease {
    owner: String,
    repo_url: String,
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

fn parse_github_owner_repo(raw: &str) -> Result<(String, String), String> {
    let trimmed = raw.trim().trim_end_matches('/').trim_end_matches(".git");
    let path = if let Some(rest) = trimmed.strip_prefix("https://github.com/") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("http://github.com/") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("github.com/") {
        rest
    } else {
        trimmed
    };
    let mut segs = path.split('/').filter(|s| !s.is_empty());
    let (Some(owner), Some(repo), None) = (segs.next(), segs.next(), segs.next()) else {
        return Err(
            "Enter a GitHub repository like github.com/owner/repo or owner/repo.".to_string(),
        );
    };
    let valid_part = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    if !valid_part(owner) || !valid_part(repo) {
        return Err("Invalid GitHub repository owner or name.".to_string());
    }
    Ok((owner.to_string(), repo.to_string()))
}

fn verify_github_release(
    ctx: &RequestContext<'_>,
    raw_repo: &str,
    raw_tag: &str,
) -> Result<VerifiedGitHubRelease, (u16, String)> {
    let (owner, repo) = parse_github_owner_repo(raw_repo).map_err(|e| (400, e))?;
    let tag = raw_tag.trim();
    if tag.is_empty() {
        return Err((
            400,
            "Enter a release tag or version (e.g. v1.0.0).".to_string(),
        ));
    }

    let api_base = ctx
        .github_api_base
        .unwrap_or("https://api.github.com")
        .trim_end_matches('/');
    let raw_base = ctx
        .github_raw_base
        .unwrap_or("https://raw.githubusercontent.com")
        .trim_end_matches('/');

    // 1. Check repository is public & accessible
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
    } else if repo_status == 403 && api_base == "https://api.github.com" {
        // Unauthenticated api.github.com requests from shared cloud IPs can hit the 60 req/hr limit;
        // verify public accessibility directly via github.com.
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
    } else {
        return Err((
            400,
            format!(
                "Could not reach GitHub repository '{}/{}' (HTTP {}). Make sure it is public.",
                owner, repo, repo_status
            ),
        ));
    }
    let repo_url = format!("https://github.com/{}/{}", owner, repo);

    // 2. Fetch veyl.toml at the tag
    let toml_url = format!("{}/{}/{}/{}/veyl.toml", raw_base, owner, repo, tag);
    let toml_resp = ureq::get(&toml_url)
        .header("User-Agent", "veyl-loom-registry")
        .call()
        .map_err(|_| {
            (
                400,
                format!(
                    "Could not find veyl.toml at tag '{}' in {}/{}.",
                    tag, owner, repo
                ),
            )
        })?;
    let toml_str = toml_resp
        .into_body()
        .read_to_string()
        .map_err(|e| (400, format!("Failed to read veyl.toml: {}", e)))?;
    let manifest: VeylManifest =
        toml::from_str(&toml_str).map_err(|e| (400, format!("Invalid veyl.toml: {}", e)))?;

    // 3. Resolve commit SHA for tag (best-effort)
    let commit_api = format!("{}/repos/{}/{}/commits/{}", api_base, owner, repo, tag);
    let commit_sha = ureq::get(&commit_api)
        .header("User-Agent", "veyl-loom-registry")
        .header("Accept", "application/vnd.github+json")
        .call()
        .ok()
        .and_then(|r| r.into_body().read_json::<serde_json::Value>().ok())
        .and_then(|j| j["sha"].as_str().map(str::to_string))
        .unwrap_or_default();

    // 4. Resolve release .vylpkg asset or pinned archive URL & compute BLAKE3 in memory
    let rel_api = format!(
        "{}/repos/{}/{}/releases/tags/{}",
        api_base, owner, repo, tag
    );
    let mut download_url = format!(
        "https://github.com/{}/{}/archive/refs/tags/{}.tar.gz",
        owner, repo, tag
    );
    if let Ok(rel_r) = ureq::get(&rel_api)
        .header("User-Agent", "veyl-loom-registry")
        .header("Accept", "application/vnd.github+json")
        .call()
    {
        if let Ok(rel_json) = rel_r.into_body().read_json::<serde_json::Value>() {
            if let Some(assets) = rel_json["assets"].as_array() {
                if let Some(vyl_asset) = assets.iter().find(|a| {
                    a["name"]
                        .as_str()
                        .is_some_and(|n| n.ends_with(".vylpkg") || n.ends_with(".tar.zst"))
                }) {
                    if let Some(u) = vyl_asset["browser_download_url"].as_str() {
                        download_url = u.to_string();
                    }
                }
            }
        }
    }

    let archive_bytes = if let Ok(dl_r) = ureq::get(&download_url)
        .header("User-Agent", "veyl-loom-registry")
        .call()
    {
        dl_r.into_body().read_to_vec().unwrap_or_default()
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
        owner,
        repo_url,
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

    let entry_line = serde_json::json!({
        "name": verified.package_name,
        "vers": verified.version,
        "class": verified.pkg_class,
        "cksum": verified.blake3_hash,
        "repo_url": verified.repo_url,
        "release_tag": verified.release_tag,
        "commit_sha": verified.commit_sha,
        "download_url": verified.download_url,
    })
    .to_string();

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
        let verified = match verify_github_release(ctx, &parsed.repo_url, &parsed.release_tag) {
            Ok(v) => v,
            Err((code, msg)) => return Some(json_error(code, &msg)),
        };

        let actor_handle = extract_session_or_bearer(req)
            .and_then(|(t, _)| ctx.storage.authenticate_user_session(&t).ok())
            .map(|u| u.handle);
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
            "package_name": verified.package_name,
            "version": verified.version,
            "class": verified.pkg_class,
            "description": verified.description,
            "license": verified.license,
            "repo_url": verified.repo_url,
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
        let verified = match verify_github_release(ctx, &parsed.repo_url, &parsed.release_tag) {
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
                    json_ok(&listing)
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
