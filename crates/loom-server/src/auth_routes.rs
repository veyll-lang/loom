//! Public-registry authentication, OAuth 2.0 (Google & GitHub), 2FA, sudo mode,
//! sessions, scoped API tokens, signing keys, and developer profile routes.
//!
//! All routes in this module are gated behind `AuthMode::Public` so local/offline
//! `loom serve` and air-gapped mirrors remain completely account-free.

use crate::{
    account_to_profile, extract_bearer, extract_user_agent, json_error, json_ok, parse_query,
    storage_err_response, RequestContext,
};
use loom_storage::{
    generate_pkce_verifier_and_challenge, generate_random_token, is_sudo_fresh, ServerStorage,
    SessionMeta, UserAccount,
};
use serde::Deserialize;
use std::io::Cursor;
use tiny_http::{Header, Method, Request, Response, StatusCode};

/// Controls whether public-registry user accounts, OAuth, and 2FA are active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthMode {
    #[default]
    Disabled,
    Public,
}

impl AuthMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Public => "public",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "public" | "enabled" | "true" | "1" => Self::Public,
            _ => Self::Disabled,
        }
    }
}

pub fn extract_cookie(req: &Request, name: &str) -> Option<String> {
    for h in req.headers() {
        if h.field.equiv("Cookie") {
            for part in h.value.as_str().split(';') {
                let trimmed = part.trim();
                if let Some((k, v)) = trimmed.split_once('=') {
                    if k.trim() == name {
                        let val = v.trim();
                        if !val.is_empty() {
                            return Some(val.to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

pub fn extract_header(req: &Request, name: &str) -> Option<String> {
    req.headers()
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str().trim().to_string())
        .filter(|s| !s.is_empty())
}

pub(crate) fn extract_session_or_bearer(req: &Request) -> Option<(String, bool)> {
    if let Some(tok) = extract_bearer(req) {
        if !tok.is_empty() {
            return Some((tok.to_string(), false));
        }
    }
    if let Some(cookie_tok) = extract_cookie(req, "loom_session") {
        return Some((cookie_tok, true));
    }
    None
}

pub fn extract_ip_hint(req: &Request) -> String {
    if let Some(fwd) = extract_header(req, "X-Forwarded-For") {
        if let Some(first) = fwd.split(',').next() {
            return mask_ip(first.trim());
        }
    }
    req.remote_addr()
        .map(|a| mask_ip(&a.ip().to_string()))
        .unwrap_or_else(|| "local".to_string())
}

fn mask_ip(ip: &str) -> String {
    if ip.contains('.') {
        let parts: Vec<&str> = ip.split('.').collect();
        if parts.len() == 4 {
            return format!("{}.{}.{}.x", parts[0], parts[1], parts[2]);
        }
    }
    ip.chars().take(24).collect()
}

pub fn is_https_request(req: &Request, public_url: Option<&str>) -> bool {
    if let Some(proto) = extract_header(req, "X-Forwarded-Proto") {
        if proto.eq_ignore_ascii_case("https") {
            return true;
        }
    }
    public_url.is_some_and(|u| u.trim().starts_with("https://"))
}

pub fn set_session_cookies(
    mut resp: Response<Cursor<Vec<u8>>>,
    raw_token: &str,
    csrf_token: &str,
    is_https: bool,
) -> Response<Cursor<Vec<u8>>> {
    let sec = if is_https { "; Secure" } else { "" };
    let sess_cookie = format!(
        "loom_session={}; HttpOnly; SameSite=Lax; Path=/; Max-Age=2592000{}",
        raw_token, sec
    );
    let csrf_cookie = format!(
        "loom_csrf={}; SameSite=Lax; Path=/; Max-Age=2592000{}",
        csrf_token, sec
    );
    let clear_pending = format!(
        "loom_2fa_pending=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0{}",
        sec
    );
    for c in [sess_cookie, csrf_cookie, clear_pending] {
        if let Ok(hdr) = Header::from_bytes(&b"Set-Cookie"[..], c.as_bytes()) {
            resp = resp.with_header(hdr);
        }
    }
    resp
}

pub fn set_pending_2fa_cookie(
    mut resp: Response<Cursor<Vec<u8>>>,
    challenge_token: &str,
    is_https: bool,
) -> Response<Cursor<Vec<u8>>> {
    let sec = if is_https { "; Secure" } else { "" };
    let cookie = format!(
        "loom_2fa_pending={}; HttpOnly; SameSite=Lax; Path=/; Max-Age=300{}",
        challenge_token, sec
    );
    if let Ok(hdr) = Header::from_bytes(&b"Set-Cookie"[..], cookie.as_bytes()) {
        resp = resp.with_header(hdr);
    }
    resp
}

pub fn clear_session_cookies(
    mut resp: Response<Cursor<Vec<u8>>>,
    is_https: bool,
) -> Response<Cursor<Vec<u8>>> {
    let sec = if is_https { "; Secure" } else { "" };
    for name in ["loom_session", "loom_csrf", "loom_2fa_pending"] {
        let http_only = if name == "loom_csrf" {
            ""
        } else {
            "; HttpOnly"
        };
        let c = format!(
            "{}=;{} SameSite=Lax; Path=/; Max-Age=0{}",
            name, http_only, sec
        );
        if let Ok(hdr) = Header::from_bytes(&b"Set-Cookie"[..], c.as_bytes()) {
            resp = resp.with_header(hdr);
        }
    }
    resp
}

pub fn redirect_response(location: &str) -> Response<Cursor<Vec<u8>>> {
    let hdr = Header::from_bytes(&b"Location"[..], location.as_bytes()).unwrap();
    Response::from_data(Vec::new())
        .with_status_code(StatusCode(302))
        .with_header(hdr)
}

pub(crate) fn read_body_string(req: &mut Request) -> Result<String, Response<Cursor<Vec<u8>>>> {
    let mut body = String::new();
    req.as_reader()
        .read_to_string(&mut body)
        .map_err(|e| json_error(400, &e.to_string()))?;
    Ok(body)
}

type AuthSessionResult =
    Result<(String, UserAccount, SessionMeta, bool), Response<Cursor<Vec<u8>>>>;

pub(crate) fn authenticate_cookie_or_bearer(
    req: &Request,
    storage: &ServerStorage,
    check_csrf_on_mutation: bool,
) -> AuthSessionResult {
    let Some((tok, is_cookie)) = extract_session_or_bearer(req) else {
        return Err(json_error(401, "Please sign in to continue."));
    };
    let (acct, meta) = match storage.authenticate_user_session_detail(&tok) {
        Ok(pair) => pair,
        Err(session_err) => {
            if !is_cookie {
                match storage.authenticate_api_token_user(&tok) {
                    Ok((acct, meta, _info)) => (acct, meta),
                    Err(tok_err) => return Err(storage_err_response(tok_err)),
                }
            } else {
                return Err(storage_err_response(session_err));
            }
        }
    };

    if check_csrf_on_mutation
        && is_cookie
        && !matches!(req.method(), Method::Get | Method::Head | Method::Options)
    {
        let provided = extract_header(req, "X-Loom-Csrf").unwrap_or_default();
        if !meta.csrf_token.is_empty() && provided != meta.csrf_token {
            return Err(json_error(
                403,
                "Security check failed (missing or invalid CSRF token). Please refresh the page.",
            ));
        }
    }
    Ok((tok, acct, meta, is_cookie))
}

pub fn require_sudo(
    acct: &UserAccount,
    meta: &SessionMeta,
) -> Result<(), Response<Cursor<Vec<u8>>>> {
    if acct.totp_enabled && !is_sudo_fresh(meta.sudo_verified_at.as_deref(), 600) {
        let body = serde_json::json!({
            "error": "Please confirm it's you before continuing.",
            "code": "sudo_required",
            "status": 403
        })
        .to_string();
        let hdr = Header::from_bytes(
            &b"Content-Type"[..],
            &b"application/json; charset=utf-8"[..],
        )
        .unwrap();
        return Err(Response::from_string(body)
            .with_status_code(StatusCode(403))
            .with_header(hdr));
    }
    Ok(())
}

#[derive(Deserialize)]
struct UpdateMeBody {
    handle: Option<String>,
    display_name: Option<String>,
    name: Option<String>,
    bio: Option<String>,
    website: Option<String>,
    company: Option<String>,
    location: Option<String>,
    google_sync_enabled: Option<bool>,
}

#[derive(Deserialize)]
struct SudoBody {
    code: Option<String>,
    password: Option<String>,
}

#[derive(Deserialize)]
struct TwoFactorConfirmBody {
    code: String,
    #[serde(default)]
    challenge_token: Option<String>,
}

#[derive(Deserialize)]
struct CreateScopedTokenBody {
    name: String,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    expires_in_days: Option<u64>,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

#[derive(Deserialize)]
struct AddSigningKeyBody {
    label: String,
    public_key: String,
}

#[derive(Deserialize)]
struct DeleteAccountBody {
    confirm_handle: String,
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn base_origin_for_request(req: &Request, ctx: &RequestContext<'_>) -> String {
    if let Ok(ext) = std::env::var("RENDER_EXTERNAL_URL") {
        let trimmed = ext.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let host = extract_header(req, "Host").unwrap_or_else(|| "127.0.0.1:7420".to_string());
    let scheme = if is_https_request(req, ctx.public_url) {
        "https"
    } else {
        "http"
    };
    format!("{}://{}", scheme, host)
}

fn frontend_redirect_url(ctx: &RequestContext<'_>, path: &str) -> String {
    match ctx.public_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pu) => {
            let base = pu.trim_end_matches('/');
            let p = path.trim_start_matches('/');
            if p.is_empty() {
                format!("{}/", base)
            } else {
                format!("{}/#/{}", base, p)
            }
        }
        None => path.to_string(),
    }
}

fn oauth_success_redirect(ctx: &RequestContext<'_>, return_to: &str, raw_tok: &str) -> String {
    match ctx.public_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pu) => format!(
            "{}/#loom_token={}",
            pu.trim_end_matches('/'),
            url_encode(raw_tok)
        ),
        None => return_to.to_string(),
    }
}

fn oauth_2fa_redirect(ctx: &RequestContext<'_>, challenge: &str) -> String {
    match ctx.public_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pu) => format!(
            "{}/#loom_2fa={}",
            pu.trim_end_matches('/'),
            url_encode(challenge)
        ),
        None => "/login/2fa".to_string(),
    }
}

/// Handle public-registry auth, OAuth, 2FA, settings, and developer profile routes.
/// Returns `Some(Response)` if the route was handled, or `None` to fall through.
pub fn handle_public_route(
    req: &mut Request,
    ctx: &RequestContext<'_>,
    method: &Method,
    path: &str,
    query: &str,
) -> Option<Response<Cursor<Vec<u8>>>> {
    // Public auth routes are strictly gated behind AuthMode::Public
    if ctx.auth_mode != AuthMode::Public {
        return None;
    }
    let storage = ctx.storage;
    let is_https = is_https_request(req, ctx.public_url);

    if let Some(resp) = crate::github_publish::handle_github_publish_route(req, ctx, method, path) {
        return Some(resp);
    }

    // GET /auth/google/start
    if *method == Method::Get && path == "/auth/google/start" {
        let Some(client_id) = ctx.google_client_id else {
            return Some(json_error(
                503,
                "Google Sign-In is not configured on this server.",
            ));
        };
        let params = parse_query(query);
        let drive_sync = params
            .get("drive_sync")
            .is_some_and(|v| v == "1" || v == "true");
        let return_to = params
            .get("return_to")
            .filter(|s| s.starts_with('/'))
            .cloned()
            .unwrap_or_else(|| "/".to_string());
        let is_link = params.get("link").is_some_and(|v| v == "1" || v == "true");
        let link_handle = if is_link {
            extract_session_or_bearer(req)
                .and_then(|(t, _)| storage.authenticate_user_session(&t).ok())
                .map(|u| u.handle)
        } else {
            None
        };

        let (verifier, challenge) = generate_pkce_verifier_and_challenge();
        let nonce = generate_random_token("n_", 16);
        let Ok(state) = storage.create_oauth_state(
            "google",
            &verifier,
            &nonce,
            link_handle.as_deref(),
            drive_sync,
            &return_to,
        ) else {
            return Some(json_error(500, "Could not start Google Sign-In."));
        };
        let redirect_uri = format!("{}/auth/google/callback", base_origin_for_request(req, ctx));
        let mut scope = "openid email profile".to_string();
        if drive_sync {
            scope.push_str(" https://www.googleapis.com/auth/drive.appdata");
        }
        let mut auth_url = format!(
            "https://accounts.google.com/o/oauth2/v2/auth?client_id={}&redirect_uri={}&response_type=code&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
            url_encode(client_id),
            url_encode(&redirect_uri),
            url_encode(&scope),
            url_encode(&state),
            url_encode(&nonce),
            url_encode(&challenge)
        );
        if drive_sync {
            auth_url.push_str("&access_type=offline&prompt=consent");
        }
        return Some(redirect_response(&auth_url));
    }

    // GET /auth/google/callback
    if *method == Method::Get && path == "/auth/google/callback" {
        let (Some(client_id), Some(client_secret)) =
            (ctx.google_client_id, ctx.google_client_secret)
        else {
            return Some(json_error(
                503,
                "Google Sign-In is not configured on this server.",
            ));
        };
        let params = parse_query(query);
        if let Some(err) = params.get("error") {
            return Some(redirect_response(&frontend_redirect_url(
                ctx,
                &format!("/login?error={}", url_encode(err)),
            )));
        }
        let (Some(code), Some(state)) = (params.get("code"), params.get("state")) else {
            return Some(redirect_response(&frontend_redirect_url(
                ctx,
                "/login?error=missing_code",
            )));
        };
        let st = match storage.consume_oauth_state(state, "google") {
            Ok(s) => s,
            Err(_) => {
                return Some(redirect_response(&frontend_redirect_url(
                    ctx,
                    "/login?error=invalid_state",
                )))
            }
        };
        let redirect_uri = format!("{}/auth/google/callback", base_origin_for_request(req, ctx));
        let token_resp = ureq::post("https://oauth2.googleapis.com/token").send_form([
            ("code", code.trim()),
            ("client_id", client_id),
            ("client_secret", client_secret),
            ("redirect_uri", redirect_uri.as_str()),
            ("grant_type", "authorization_code"),
            ("code_verifier", st.pkce_verifier.as_str()),
        ]);
        let token_json: serde_json::Value = match token_resp {
            Ok(r) => match r.into_body().read_json() {
                Ok(v) => v,
                Err(_) => {
                    return Some(redirect_response(&frontend_redirect_url(
                        ctx,
                        "/login?error=token_parse",
                    )))
                }
            },
            Err(_) => {
                return Some(redirect_response(&frontend_redirect_url(
                    ctx,
                    "/login?error=google_exchange_failed",
                )))
            }
        };
        let Some(id_token) = token_json["id_token"].as_str() else {
            return Some(redirect_response(&frontend_redirect_url(
                ctx,
                "/login?error=missing_id_token",
            )));
        };
        let access_token = token_json["access_token"].as_str();

        // Verify id_token via Google tokeninfo (checks aud + email_verified + nonce if present)
        let info_url = format!(
            "https://oauth2.googleapis.com/tokeninfo?id_token={}",
            url_encode(id_token.trim())
        );
        let Ok(info_resp) = ureq::get(&info_url).call() else {
            return Some(redirect_response(&frontend_redirect_url(
                ctx,
                "/login?error=google_verify_failed",
            )));
        };
        let Ok(info) = info_resp.into_body().read_json::<serde_json::Value>() else {
            return Some(redirect_response(&frontend_redirect_url(
                ctx,
                "/login?error=google_verify_parse",
            )));
        };
        if info["aud"].as_str().unwrap_or("") != client_id {
            return Some(redirect_response(&frontend_redirect_url(
                ctx,
                "/login?error=audience_mismatch",
            )));
        }
        if let Some(tok_nonce) = info["nonce"].as_str() {
            if !st.nonce.is_empty() && tok_nonce != st.nonce {
                return Some(redirect_response(&frontend_redirect_url(
                    ctx,
                    "/login?error=nonce_mismatch",
                )));
            }
        }
        let email_verified = info["email_verified"].as_str().unwrap_or("") == "true"
            || info["email_verified"].as_bool() == Some(true);
        let email = info["email"].as_str().unwrap_or("");
        let sub = info["sub"].as_str().unwrap_or(email);
        let name = info["name"].as_str().unwrap_or("");
        let picture = info["picture"].as_str().unwrap_or("");
        let locale = info["locale"].as_str().unwrap_or("");

        let store_access = if st.include_drive_scope {
            access_token
        } else {
            None
        };
        let account = match storage.upsert_oauth_user_and_identity(
            "google",
            sub,
            "",
            email,
            email_verified,
            name,
            picture,
            "",
            locale,
            store_access,
            st.link_user_handle.as_deref(),
        ) {
            Ok(a) => a,
            Err(e) => {
                return Some(redirect_response(&frontend_redirect_url(
                    ctx,
                    &format!("/login?error={}", url_encode(&e.to_string())),
                )));
            }
        };

        if st.link_user_handle.is_some() {
            let _ = storage.append_user_audit_event(
                &account.handle,
                "account.linked",
                "Connected Google account",
            );
            return Some(redirect_response(&frontend_redirect_url(
                ctx,
                "/settings/account?connected=google",
            )));
        }

        if account.totp_enabled {
            if let Ok(chal) = storage.create_2fa_challenge(&account.handle) {
                let resp = redirect_response(&oauth_2fa_redirect(ctx, &chal));
                return Some(set_pending_2fa_cookie(resp, &chal, is_https));
            }
        }

        let ua = extract_user_agent(req);
        let ip = extract_ip_hint(req);
        match storage.create_user_session_full(&account.handle, 30 * 86_400, &ua, &ip, false) {
            Ok((raw_tok, _, meta)) => {
                let _ = storage.append_user_audit_event(
                    &account.handle,
                    "auth.signin",
                    "Signed in with Google",
                );
                let resp = redirect_response(&oauth_success_redirect(ctx, &st.return_to, &raw_tok));
                return Some(set_session_cookies(
                    resp,
                    &raw_tok,
                    &meta.csrf_token,
                    is_https,
                ));
            }
            Err(_) => {
                return Some(redirect_response(&frontend_redirect_url(
                    ctx,
                    "/login?error=session_create",
                )))
            }
        }
    }

    // GET /auth/github/start
    if *method == Method::Get && path == "/auth/github/start" {
        let Some(client_id) = ctx.github_client_id else {
            return Some(json_error(
                503,
                "GitHub Sign-In is not configured on this server.",
            ));
        };
        let params = parse_query(query);
        let return_to = params
            .get("return_to")
            .filter(|s| s.starts_with('/'))
            .cloned()
            .unwrap_or_else(|| "/".to_string());
        let is_link = params.get("link").is_some_and(|v| v == "1" || v == "true");
        let link_handle = if is_link {
            extract_session_or_bearer(req)
                .and_then(|(t, _)| storage.authenticate_user_session(&t).ok())
                .map(|u| u.handle)
        } else {
            None
        };

        let (verifier, challenge) = generate_pkce_verifier_and_challenge();
        let Ok(state) = storage.create_oauth_state(
            "github",
            &verifier,
            "",
            link_handle.as_deref(),
            false,
            &return_to,
        ) else {
            return Some(json_error(500, "Could not start GitHub Sign-In."));
        };
        let redirect_uri = format!("{}/auth/github/callback", base_origin_for_request(req, ctx));
        let auth_url = format!(
            "https://github.com/login/oauth/authorize?client_id={}&redirect_uri={}&scope={}&state={}&code_challenge={}&code_challenge_method=S256",
            url_encode(client_id),
            url_encode(&redirect_uri),
            url_encode("read:user user:email"),
            url_encode(&state),
            url_encode(&challenge)
        );
        return Some(redirect_response(&auth_url));
    }

    // GET /auth/github/callback
    if *method == Method::Get && path == "/auth/github/callback" {
        let (Some(client_id), Some(client_secret)) =
            (ctx.github_client_id, ctx.github_client_secret)
        else {
            return Some(json_error(
                503,
                "GitHub Sign-In is not configured on this server.",
            ));
        };
        let params = parse_query(query);
        if let Some(err) = params.get("error") {
            return Some(redirect_response(&format!(
                "/login?error={}",
                url_encode(err)
            )));
        }
        let (Some(code), Some(state)) = (params.get("code"), params.get("state")) else {
            return Some(redirect_response("/login?error=missing_code"));
        };
        let st = match storage.consume_oauth_state(state, "github") {
            Ok(s) => s,
            Err(_) => return Some(redirect_response("/login?error=invalid_state")),
        };
        let redirect_uri = format!("{}/auth/github/callback", base_origin_for_request(req, ctx));
        let token_resp = ureq::post("https://github.com/login/oauth/access_token")
            .header("Accept", "application/json")
            .send_form([
                ("client_id", client_id),
                ("client_secret", client_secret),
                ("code", code.trim()),
                ("redirect_uri", redirect_uri.as_str()),
                ("code_verifier", st.pkce_verifier.as_str()),
            ]);
        let token_json: serde_json::Value = match token_resp {
            Ok(r) => match r.into_body().read_json() {
                Ok(v) => v,
                Err(_) => return Some(redirect_response("/login?error=github_token_parse")),
            },
            Err(_) => return Some(redirect_response("/login?error=github_exchange_failed")),
        };
        let Some(access_token) = token_json["access_token"].as_str() else {
            return Some(redirect_response("/login?error=missing_access_token"));
        };

        let gh_user_resp = ureq::get("https://api.github.com/user")
            .header("Authorization", &format!("Bearer {}", access_token))
            .header("User-Agent", "veyl-loom-registry")
            .call();
        let Ok(gh_user_r) = gh_user_resp else {
            return Some(redirect_response("/login?error=github_user_fetch"));
        };
        let Ok(gh_user) = gh_user_r.into_body().read_json::<serde_json::Value>() else {
            return Some(redirect_response("/login?error=github_user_parse"));
        };

        let gh_id = gh_user["id"]
            .as_i64()
            .map(|n| n.to_string())
            .or_else(|| gh_user["id"].as_str().map(str::to_string))
            .unwrap_or_default();
        let gh_login = gh_user["login"].as_str().unwrap_or("");
        let gh_name = gh_user["name"].as_str().unwrap_or(gh_login);
        let gh_avatar = gh_user["avatar_url"].as_str().unwrap_or("");
        let gh_bio = gh_user["bio"].as_str().unwrap_or("");

        let mut primary_email = gh_user["email"].as_str().unwrap_or("").to_string();
        let mut email_verified = !primary_email.is_empty();
        if let Ok(emails_r) = ureq::get("https://api.github.com/user/emails")
            .header("Authorization", &format!("Bearer {}", access_token))
            .header("User-Agent", "veyl-loom-registry")
            .call()
        {
            if let Ok(emails) = emails_r.into_body().read_json::<Vec<serde_json::Value>>() {
                if let Some(best) = emails
                    .iter()
                    .find(|e| {
                        e["primary"].as_bool() == Some(true)
                            && e["verified"].as_bool() == Some(true)
                    })
                    .or_else(|| {
                        emails
                            .iter()
                            .find(|e| e["verified"].as_bool() == Some(true))
                    })
                {
                    if let Some(em) = best["email"].as_str() {
                        primary_email = em.to_string();
                        email_verified = true;
                    }
                }
            }
        }

        let account = match storage.upsert_oauth_user_and_identity(
            "github",
            &gh_id,
            gh_login,
            &primary_email,
            email_verified,
            gh_name,
            gh_avatar,
            gh_bio,
            "",
            None,
            st.link_user_handle.as_deref(),
        ) {
            Ok(a) => a,
            Err(e) => {
                return Some(redirect_response(&frontend_redirect_url(
                    ctx,
                    &format!("/login?error={}", url_encode(&e.to_string())),
                )));
            }
        };

        if st.link_user_handle.is_some() {
            let _ = storage.append_user_audit_event(
                &account.handle,
                "account.linked",
                "Connected GitHub account",
            );
            return Some(redirect_response(&frontend_redirect_url(
                ctx,
                "/settings/account?connected=github",
            )));
        }

        if account.totp_enabled {
            if let Ok(chal) = storage.create_2fa_challenge(&account.handle) {
                let resp = redirect_response(&oauth_2fa_redirect(ctx, &chal));
                return Some(set_pending_2fa_cookie(resp, &chal, is_https));
            }
        }

        let ua = extract_user_agent(req);
        let ip = extract_ip_hint(req);
        match storage.create_user_session_full(&account.handle, 30 * 86_400, &ua, &ip, false) {
            Ok((raw_tok, _, meta)) => {
                let _ = storage.append_user_audit_event(
                    &account.handle,
                    "auth.signin",
                    "Signed in with GitHub",
                );
                let resp = redirect_response(&oauth_success_redirect(ctx, &st.return_to, &raw_tok));
                return Some(set_session_cookies(
                    resp,
                    &raw_tok,
                    &meta.csrf_token,
                    is_https,
                ));
            }
            Err(_) => {
                return Some(redirect_response(&frontend_redirect_url(
                    ctx,
                    "/login?error=session_create",
                )))
            }
        }
    }

    // POST /auth/logout or /api/v1/auth/logout
    if *method == Method::Post && (path == "/auth/logout" || path == "/api/v1/auth/logout") {
        if let Some((tok, _)) = extract_session_or_bearer(req) {
            ctx.sessions.lock().unwrap().remove(&tok);
            let _ = storage.revoke_user_session(&tok);
        }
        return Some(clear_session_cookies(
            json_ok(&serde_json::json!({ "logged_out": true })),
            is_https,
        ));
    }

    // POST /auth/2fa/verify or /api/v1/auth/2fa/verify
    if *method == Method::Post && (path == "/auth/2fa/verify" || path == "/api/v1/auth/2fa/verify")
    {
        let body = match read_body_string(req) {
            Ok(b) => b,
            Err(r) => return Some(r),
        };
        let parsed: TwoFactorConfirmBody = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => return Some(json_error(400, &e.to_string())),
        };
        let challenge = parsed
            .challenge_token
            .filter(|s| !s.trim().is_empty())
            .or_else(|| extract_cookie(req, "loom_2fa_pending"))
            .unwrap_or_default();
        if challenge.is_empty() {
            return Some(json_error(
                401,
                "Your sign-in step expired. Please sign in again.",
            ));
        }
        match storage.verify_2fa_challenge(&challenge, &parsed.code) {
            Ok(account) => {
                let ua = extract_user_agent(req);
                let ip = extract_ip_hint(req);
                match storage.create_user_session_full(&account.handle, 30 * 86_400, &ua, &ip, true)
                {
                    Ok((raw_tok, persisted, meta)) => {
                        let profile = account_to_profile(&persisted);
                        ctx.sessions
                            .lock()
                            .unwrap()
                            .insert(raw_tok.clone(), profile.clone());
                        let _ = storage.append_user_audit_event(
                            &persisted.handle,
                            "auth.2fa",
                            "Verified Two-Step Verification on sign-in",
                        );
                        let resp = json_ok(&serde_json::json!({
                            "user": profile,
                            "token": raw_tok,
                            "csrf_token": meta.csrf_token,
                        }));
                        return Some(set_session_cookies(
                            resp,
                            &raw_tok,
                            &meta.csrf_token,
                            is_https,
                        ));
                    }
                    Err(e) => return Some(storage_err_response(e)),
                }
            }
            Err(e) => return Some(storage_err_response(e)),
        }
    }

    // GET /api/v1/me
    if *method == Method::Get && path == "/api/v1/me" {
        let (_, acct, meta, _) = match authenticate_cookie_or_bearer(req, storage, false) {
            Ok(v) => v,
            Err(r) => return Some(r),
        };
        let identities = storage
            .list_oauth_identities(&acct.handle)
            .unwrap_or_default();
        let scopes = storage.scopes_owned_by(&acct.handle).unwrap_or_default();
        let packages = storage.packages_owned_by(&acct.handle).unwrap_or_default();
        let sudo_active =
            !acct.totp_enabled || is_sudo_fresh(meta.sudo_verified_at.as_deref(), 600);
        return Some(json_ok(&serde_json::json!({
            "user": acct,
            "profile": account_to_profile(&acct),
            "identities": identities,
            "organizations": scopes,
            "packages": packages,
            "sudo_active": sudo_active,
            "csrf_token": meta.csrf_token,
        })));
    }

    // PATCH /api/v1/me
    if *method == Method::Patch && path == "/api/v1/me" {
        let (tok, acct, _, _) = match authenticate_cookie_or_bearer(req, storage, true) {
            Ok(v) => v,
            Err(r) => return Some(r),
        };
        let body = match read_body_string(req) {
            Ok(b) => b,
            Err(r) => return Some(r),
        };
        let parsed: UpdateMeBody = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => return Some(json_error(400, &e.to_string())),
        };
        let next_handle = parsed.handle.as_deref().unwrap_or(&acct.handle);
        let next_name = parsed
            .display_name
            .as_deref()
            .or(parsed.name.as_deref())
            .unwrap_or(&acct.name);
        let next_bio = parsed.bio.as_deref().unwrap_or(&acct.bio);
        let next_web = parsed.website.as_deref().unwrap_or(&acct.website);
        let next_company = parsed.company.as_deref().unwrap_or(&acct.company);
        let next_location = parsed.location.as_deref().unwrap_or(&acct.location);
        let next_sync = parsed
            .google_sync_enabled
            .unwrap_or(acct.google_sync_enabled);

        match storage.update_user_profile_full(
            &acct.handle,
            next_handle,
            next_name,
            next_bio,
            next_web,
            next_company,
            next_location,
            next_sync,
        ) {
            Ok(updated) => {
                let profile = account_to_profile(&updated);
                ctx.sessions.lock().unwrap().insert(tok, profile.clone());
                let _ = storage.append_user_audit_event(
                    &updated.handle,
                    "profile.updated",
                    "Updated profile details",
                );
                return Some(json_ok(&serde_json::json!({
                    "user": updated,
                    "profile": profile,
                })));
            }
            Err(e) => return Some(storage_err_response(e)),
        }
    }

    // POST /api/v1/me/sudo
    if *method == Method::Post && path == "/api/v1/me/sudo" {
        let (tok, acct, _, _) = match authenticate_cookie_or_bearer(req, storage, true) {
            Ok(v) => v,
            Err(r) => return Some(r),
        };
        let body = match read_body_string(req) {
            Ok(b) => b,
            Err(r) => return Some(r),
        };
        let parsed: SudoBody = serde_json::from_str(&body).unwrap_or(SudoBody {
            code: None,
            password: None,
        });
        if acct.totp_enabled {
            let code = parsed.code.as_deref().unwrap_or("");
            match storage.verify_user_2fa_code(&acct.handle, code) {
                Ok(true) => {}
                Ok(false) => {
                    return Some(json_error(
                        401,
                        "That 6-digit code or backup code didn't match. Please try again.",
                    ))
                }
                Err(e) => return Some(storage_err_response(e)),
            }
        } else if let Some(pw) = parsed.password.as_deref() {
            if storage
                .authenticate_user_password(&acct.handle, pw)
                .is_err()
            {
                return Some(json_error(401, "Incorrect password."));
            }
        }
        match storage.mark_session_sudo_verified(&tok) {
            Ok(ts) => {
                let _ = storage.append_user_audit_event(
                    &acct.handle,
                    "auth.sudo",
                    "Confirmed identity for sensitive account action",
                );
                return Some(json_ok(&serde_json::json!({
                    "sudo_verified": true,
                    "sudo_verified_at": ts,
                })));
            }
            Err(e) => return Some(storage_err_response(e)),
        }
    }

    // POST /api/v1/me/sync-google
    if *method == Method::Post && path == "/api/v1/me/sync-google" {
        let (_, acct, _, _) = match authenticate_cookie_or_bearer(req, storage, true) {
            Ok(v) => v,
            Err(r) => return Some(r),
        };
        let identities = storage
            .list_oauth_identities(&acct.handle)
            .unwrap_or_default();
        if !identities.iter().any(|i| i.provider == "google") {
            return Some(json_error(
                400,
                "Connect your Google account first to save your Loom profile to Google.",
            ));
        }
        // If an encrypted Google Drive appDataFolder token is present, attempt to upload profile JSON
        let mut drive_synced = false;
        if let Ok(Some(access_token)) = storage.get_google_access_token(&acct.handle) {
            let payload = serde_json::json!({
                "handle": acct.handle,
                "display_name": acct.name,
                "bio": acct.bio,
                "website": acct.website,
                "company": acct.company,
                "location": acct.location,
            })
            .to_string();
            let meta = serde_json::json!({
                "name": "loom-profile.json",
                "parents": ["appDataFolder"]
            })
            .to_string();
            let boundary = "loom_drive_boundary_v1";
            let multipart = format!(
                "--{b}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{m}\r\n--{b}\r\nContent-Type: application/json\r\n\r\n{p}\r\n--{b}--\r\n",
                b = boundary,
                m = meta,
                p = payload
            );
            let res =
                ureq::post("https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart")
                    .header("Authorization", &format!("Bearer {}", access_token))
                    .header(
                        "Content-Type",
                        &format!("multipart/related; boundary={}", boundary),
                    )
                    .send(multipart.as_bytes());
            drive_synced = res.is_ok();
        }
        match storage.mark_google_synced(&acct.handle) {
            Ok(ts) => {
                let _ = storage.append_user_audit_event(
                    &acct.handle,
                    "profile.google_sync",
                    "Saved Loom profile & settings to Google",
                );
                return Some(json_ok(&serde_json::json!({
                    "synced": true,
                    "drive_appdata_synced": drive_synced,
                    "last_synced_at": ts,
                })));
            }
            Err(e) => return Some(storage_err_response(e)),
        }
    }

    // GET /api/v1/me/export
    if *method == Method::Get && path == "/api/v1/me/export" {
        let (_, acct, _, _) = match authenticate_cookie_or_bearer(req, storage, false) {
            Ok(v) => v,
            Err(r) => return Some(r),
        };
        let identities = storage
            .list_oauth_identities(&acct.handle)
            .unwrap_or_default();
        let keys = storage
            .list_user_signing_keys(&acct.handle)
            .unwrap_or_default();
        let audit = storage
            .list_user_audit_events(&acct.handle, 200)
            .unwrap_or_default();
        let packages = storage.packages_owned_by(&acct.handle).unwrap_or_default();
        return Some(json_ok(&serde_json::json!({
            "account": acct,
            "connected_accounts": identities,
            "signing_keys": keys,
            "packages": packages,
            "activity_log": audit,
        })));
    }

    // DELETE /api/v1/me
    if *method == Method::Delete && path == "/api/v1/me" {
        let (_, acct, meta, _) = match authenticate_cookie_or_bearer(req, storage, true) {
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
        let parsed: DeleteAccountBody = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => return Some(json_error(400, &e.to_string())),
        };
        if parsed.confirm_handle.trim().trim_start_matches('@') != acct.handle {
            return Some(json_error(
                400,
                "Please type your exact handle to confirm deleting your account.",
            ));
        }
        match storage.delete_user_account(&acct.handle) {
            Ok(()) => {
                return Some(clear_session_cookies(
                    json_ok(&serde_json::json!({ "deleted": true })),
                    is_https,
                ));
            }
            Err(e) => return Some(storage_err_response(e)),
        }
    }

    // POST /api/v1/me/identities/:provider/unlink
    if *method == Method::Post {
        if let Some(rest) = path.strip_prefix("/api/v1/me/identities/") {
            if let Some(provider) = rest.strip_suffix("/unlink") {
                let (_, acct, meta, _) = match authenticate_cookie_or_bearer(req, storage, true) {
                    Ok(v) => v,
                    Err(r) => return Some(r),
                };
                if let Err(r) = require_sudo(&acct, &meta) {
                    return Some(r);
                }
                match storage.unlink_oauth_identity(&acct.handle, provider) {
                    Ok(()) => {
                        let _ = storage.append_user_audit_event(
                            &acct.handle,
                            "account.unlinked",
                            &format!("Disconnected {} account", provider),
                        );
                        return Some(json_ok(&serde_json::json!({ "unlinked": provider })));
                    }
                    Err(e) => return Some(storage_err_response(e)),
                }
            }
        }
    }

    // 2FA: /api/v1/me/2fa/*
    if *method == Method::Post && path == "/api/v1/me/2fa/setup" {
        let (_, acct, _, _) = match authenticate_cookie_or_bearer(req, storage, true) {
            Ok(v) => v,
            Err(r) => return Some(r),
        };
        match storage.begin_totp_setup_full(&acct.handle) {
            Ok((secret, manual_key, otpauth_uri, qr_svg)) => {
                return Some(json_ok(&serde_json::json!({
                    "secret": secret,
                    "manual_key": manual_key,
                    "otpauth_uri": otpauth_uri,
                    "qr_svg": qr_svg,
                })));
            }
            Err(e) => return Some(storage_err_response(e)),
        }
    }

    if *method == Method::Post && path == "/api/v1/me/2fa/enable" {
        let (tok, acct, _, _) = match authenticate_cookie_or_bearer(req, storage, true) {
            Ok(v) => v,
            Err(r) => return Some(r),
        };
        let body = match read_body_string(req) {
            Ok(b) => b,
            Err(r) => return Some(r),
        };
        let parsed: TwoFactorConfirmBody = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => return Some(json_error(400, &e.to_string())),
        };
        match storage.enable_totp(&acct.handle, &parsed.code) {
            Ok(codes) => {
                let _ = storage.mark_session_sudo_verified(&tok);
                let _ = storage.append_user_audit_event(
                    &acct.handle,
                    "2fa.enabled",
                    "Turned on Two-Step Verification",
                );
                return Some(json_ok(&serde_json::json!({
                    "enabled": true,
                    "recovery_codes": codes,
                })));
            }
            Err(e) => return Some(storage_err_response(e)),
        }
    }

    if *method == Method::Post && path == "/api/v1/me/2fa/disable" {
        let (_, acct, meta, _) = match authenticate_cookie_or_bearer(req, storage, true) {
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
        let parsed: TwoFactorConfirmBody = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => return Some(json_error(400, &e.to_string())),
        };
        match storage.disable_totp(&acct.handle, &parsed.code) {
            Ok(()) => {
                let _ = storage.append_user_audit_event(
                    &acct.handle,
                    "2fa.disabled",
                    "Turned off Two-Step Verification",
                );
                return Some(json_ok(&serde_json::json!({ "enabled": false })));
            }
            Err(e) => return Some(storage_err_response(e)),
        }
    }

    if *method == Method::Post && path == "/api/v1/me/2fa/recovery/regenerate" {
        let (_, acct, meta, _) = match authenticate_cookie_or_bearer(req, storage, true) {
            Ok(v) => v,
            Err(r) => return Some(r),
        };
        if let Err(r) = require_sudo(&acct, &meta) {
            return Some(r);
        }
        match storage.regenerate_recovery_codes(&acct.handle) {
            Ok(codes) => {
                let _ = storage.append_user_audit_event(
                    &acct.handle,
                    "2fa.recovery_regenerated",
                    "Created new backup codes",
                );
                return Some(json_ok(&serde_json::json!({ "recovery_codes": codes })));
            }
            Err(e) => return Some(storage_err_response(e)),
        }
    }

    // Sessions: GET/DELETE /api/v1/me/sessions
    if path == "/api/v1/me/sessions" {
        if *method == Method::Get {
            let (tok, acct, _, _) = match authenticate_cookie_or_bearer(req, storage, false) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            return Some(match storage.list_user_sessions(&acct.handle, Some(&tok)) {
                Ok(list) => json_ok(&list),
                Err(e) => storage_err_response(e),
            });
        }
        if *method == Method::Delete {
            let (tok, acct, _, _) = match authenticate_cookie_or_bearer(req, storage, true) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            return Some(
                match storage.revoke_other_user_sessions(&acct.handle, &tok) {
                    Ok(n) => {
                        let _ = storage.append_user_audit_event(
                            &acct.handle,
                            "sessions.revoked_others",
                            &format!("Signed out {} other device(s)", n),
                        );
                        json_ok(&serde_json::json!({ "revoked": n }))
                    }
                    Err(e) => storage_err_response(e),
                },
            );
        }
    }
    if *method == Method::Delete {
        if let Some(sid) = path.strip_prefix("/api/v1/me/sessions/") {
            if !sid.is_empty() {
                let (_, acct, _, _) = match authenticate_cookie_or_bearer(req, storage, true) {
                    Ok(v) => v,
                    Err(r) => return Some(r),
                };
                return Some(match storage.revoke_user_session_by_id(&acct.handle, sid) {
                    Ok(true) => {
                        let _ = storage.append_user_audit_event(
                            &acct.handle,
                            "session.revoked",
                            "Signed out an active device",
                        );
                        json_ok(&serde_json::json!({ "revoked": true, "id": sid }))
                    }
                    Ok(false) => json_error(404, "Device session not found."),
                    Err(e) => storage_err_response(e),
                });
            }
        }
    }

    // API Tokens: GET/POST /api/v1/me/tokens, DELETE /api/v1/me/tokens/:id
    if path == "/api/v1/me/tokens" {
        if *method == Method::Get {
            let (_, acct, _, _) = match authenticate_cookie_or_bearer(req, storage, false) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            return Some(match storage.list_tokens() {
                Ok(mut list) => {
                    list.retain(|t| t.subject == acct.handle);
                    json_ok(&list)
                }
                Err(e) => storage_err_response(e),
            });
        }
        if *method == Method::Post {
            let (_, acct, meta, _) = match authenticate_cookie_or_bearer(req, storage, true) {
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
            let parsed: CreateScopedTokenBody = match serde_json::from_str(&body) {
                Ok(v) => v,
                Err(e) => return Some(json_error(400, &e.to_string())),
            };
            let allowed: Vec<String> = parsed
                .scopes
                .into_iter()
                .filter(|s| {
                    matches!(s.as_str(), "read" | "publish" | "yank" | "admin")
                        || s.starts_with("publish:")
                        || s.starts_with("yank:")
                })
                .collect();
            let final_scopes = if allowed.is_empty() {
                vec!["publish".to_string()]
            } else {
                allowed
            };
            let ttl_secs = parsed
                .ttl_secs
                .or_else(|| parsed.expires_in_days.map(|d| d.saturating_mul(86_400)));
            return Some(
                match storage.create_token(&parsed.name, final_scopes, Some(&acct.handle), ttl_secs)
                {
                    Ok(created) => {
                        let _ = storage.append_user_audit_event(
                            &acct.handle,
                            "token.created",
                            &format!("Created access token '{}'", created.info.name),
                        );
                        json_ok(&created)
                    }
                    Err(e) => storage_err_response(e),
                },
            );
        }
    }
    if *method == Method::Delete {
        if let Some(tid) = path.strip_prefix("/api/v1/me/tokens/") {
            if !tid.is_empty() {
                let (_, acct, meta, _) = match authenticate_cookie_or_bearer(req, storage, true) {
                    Ok(v) => v,
                    Err(r) => return Some(r),
                };
                if let Err(r) = require_sudo(&acct, &meta) {
                    return Some(r);
                }
                let owns = storage
                    .list_tokens()
                    .map(|list| {
                        list.into_iter()
                            .any(|t| t.id == tid && t.subject == acct.handle)
                    })
                    .unwrap_or(false);
                if !owns {
                    return Some(json_error(
                        403,
                        "You can only remove your own access tokens.",
                    ));
                }
                return Some(match storage.revoke_token(tid) {
                    Ok(info) => {
                        let _ = storage.append_user_audit_event(
                            &acct.handle,
                            "token.revoked",
                            &format!("Removed access token '{}'", info.name),
                        );
                        json_ok(&info)
                    }
                    Err(e) => storage_err_response(e),
                });
            }
        }
    }

    // Signing Keys: GET/POST /api/v1/me/keys, DELETE /api/v1/me/keys/:id
    if path == "/api/v1/me/keys" {
        if *method == Method::Get {
            let (_, acct, _, _) = match authenticate_cookie_or_bearer(req, storage, false) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            return Some(match storage.list_user_signing_keys(&acct.handle) {
                Ok(list) => json_ok(&list),
                Err(e) => storage_err_response(e),
            });
        }
        if *method == Method::Post {
            let (_, acct, meta, _) = match authenticate_cookie_or_bearer(req, storage, true) {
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
            let parsed: AddSigningKeyBody = match serde_json::from_str(&body) {
                Ok(v) => v,
                Err(e) => return Some(json_error(400, &e.to_string())),
            };
            return Some(
                match storage.add_user_signing_key(&acct.handle, &parsed.label, &parsed.public_key)
                {
                    Ok(k) => {
                        let _ = storage.append_user_audit_event(
                            &acct.handle,
                            "key.added",
                            &format!("Added signing key '{}'", k.label),
                        );
                        json_ok(&k)
                    }
                    Err(e) => storage_err_response(e),
                },
            );
        }
    }
    if *method == Method::Delete {
        if let Some(kid) = path.strip_prefix("/api/v1/me/keys/") {
            if !kid.is_empty() {
                let (_, acct, meta, _) = match authenticate_cookie_or_bearer(req, storage, true) {
                    Ok(v) => v,
                    Err(r) => return Some(r),
                };
                if let Err(r) = require_sudo(&acct, &meta) {
                    return Some(r);
                }
                return Some(match storage.revoke_user_signing_key(&acct.handle, kid) {
                    Ok(()) => {
                        let _ = storage.append_user_audit_event(
                            &acct.handle,
                            "key.removed",
                            "Removed a signing key",
                        );
                        json_ok(&serde_json::json!({ "removed": true, "id": kid }))
                    }
                    Err(e) => storage_err_response(e),
                });
            }
        }
    }

    // User OIDC Trusted Publisher Policies: GET/POST /api/v1/me/oidc/policies, DELETE /api/v1/me/oidc/policies/:id
    if path == "/api/v1/me/oidc/policies" {
        if *method == Method::Get {
            let (_, acct, _, _) = match authenticate_cookie_or_bearer(req, storage, false) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            return Some(match storage.list_oidc_policies_for_user(&acct.handle) {
                Ok(list) => json_ok(&list),
                Err(e) => storage_err_response(e),
            });
        }
        if *method == Method::Post {
            let (_, acct, meta, _) = match authenticate_cookie_or_bearer(req, storage, true) {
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
            #[derive(Deserialize)]
            struct UserOidcPolicyBody {
                repo: String,
                #[serde(default)]
                ref_pattern: Option<String>,
                #[serde(default)]
                audience: Option<String>,
            }
            let parsed: UserOidcPolicyBody = match serde_json::from_str(&body) {
                Ok(v) => v,
                Err(e) => return Some(json_error(400, &e.to_string())),
            };
            let clean_repo = parsed
                .repo
                .trim()
                .trim_start_matches("https://github.com/")
                .trim_start_matches("http://github.com/")
                .trim_start_matches("github.com/")
                .trim_end_matches(".git")
                .trim_matches('/');
            let segs: Vec<&str> = clean_repo.split('/').filter(|s| !s.is_empty()).collect();
            let valid_part = |s: &str| {
                !s.is_empty()
                    && s.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            };
            if segs.len() != 2 || !valid_part(segs[0]) || !valid_part(segs[1]) {
                return Some(json_error(
                    400,
                    "Enter a GitHub repository in the form owner/repo (e.g. veyll-lang/packages).",
                ));
            }
            let ref_pat = parsed
                .ref_pattern
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("*");
            let subject_pattern = if ref_pat == "*" {
                format!("repo:{}/{}:*", segs[0], segs[1])
            } else if ref_pat.starts_with("ref:") || ref_pat.starts_with("environment:") {
                format!("repo:{}/{}:{}", segs[0], segs[1], ref_pat)
            } else {
                format!("repo:{}/{}:ref:{}", segs[0], segs[1], ref_pat)
            };
            let audience = parsed
                .audience
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("https://veyll-lang.github.io/loom");
            return Some(
                match storage.add_oidc_policy_for_owner(
                    &acct.handle,
                    "https://token.actions.githubusercontent.com",
                    &subject_pattern,
                    audience,
                    vec!["publish".to_string(), "read".to_string()],
                ) {
                    Ok(pol) => {
                        let _ = storage.append_user_audit_event(
                            &acct.handle,
                            "oidc.policy.add",
                            &format!("Trusted GitHub Actions OIDC for {}", pol.subject_pattern),
                        );
                        json_ok(&pol)
                    }
                    Err(e) => storage_err_response(e),
                },
            );
        }
    }
    if *method == Method::Delete {
        if let Some(pid) = path.strip_prefix("/api/v1/me/oidc/policies/") {
            if !pid.is_empty() {
                let (_, acct, meta, _) = match authenticate_cookie_or_bearer(req, storage, true) {
                    Ok(v) => v,
                    Err(r) => return Some(r),
                };
                if let Err(r) = require_sudo(&acct, &meta) {
                    return Some(r);
                }
                return Some(
                    match storage.remove_oidc_policy_for_user(&acct.handle, pid) {
                        Ok(()) => {
                            let _ = storage.append_user_audit_event(
                                &acct.handle,
                                "oidc.policy.remove",
                                "Removed GitHub Actions OIDC trusted publisher policy",
                            );
                            json_ok(&serde_json::json!({ "removed": true, "id": pid }))
                        }
                        Err(e) => storage_err_response(e),
                    },
                );
            }
        }
    }

    // Activity Log: GET /api/v1/me/audit
    if *method == Method::Get && path == "/api/v1/me/audit" {
        let (_, acct, _, _) = match authenticate_cookie_or_bearer(req, storage, false) {
            Ok(v) => v,
            Err(r) => return Some(r),
        };
        let params = parse_query(query);
        let lim = params
            .get("limit")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(50)
            .min(200);
        return Some(match storage.list_user_audit_events(&acct.handle, lim) {
            Ok(list) => json_ok(&list),
            Err(e) => storage_err_response(e),
        });
    }

    // Public Developer Profile: GET /api/v1/users/:handle
    if *method == Method::Get {
        if let Some(handle) = path.strip_prefix("/api/v1/users/") {
            if !handle.is_empty() && handle != "me" && !handle.contains('/') {
                let Some(account) = storage.get_user_by_handle(handle).ok().flatten() else {
                    return Some(json_error(
                        404,
                        &format!("Developer '@{}' was not found.", handle),
                    ));
                };
                let packages = storage
                    .packages_owned_by(&account.handle)
                    .unwrap_or_default();
                let orgs = storage.scopes_owned_by(&account.handle).unwrap_or_default();
                let identities = storage
                    .list_oauth_identities(&account.handle)
                    .unwrap_or_default();
                let connected_providers: Vec<String> =
                    identities.into_iter().map(|i| i.provider).collect();
                let total_downloads: u64 = packages.iter().map(|p| p.downloads).sum();
                let proven = packages.iter().filter(|p| p.proof_verified).count();
                let verified_proof_rate = if packages.is_empty() {
                    0.0
                } else {
                    ((proven as f64 / packages.len() as f64) * 1000.0).round() / 10.0
                };
                let enriched_packages: Vec<serde_json::Value> = packages
                    .iter()
                    .map(|p| {
                        let mut v = serde_json::to_value(p).unwrap_or(serde_json::Value::Null);
                        if let Ok(Some(gh)) = storage.get_latest_github_listing_for_package(&p.name)
                        {
                            if let Some(obj) = v.as_object_mut() {
                                obj.insert("repo_url".to_string(), serde_json::json!(gh.repo_url));
                                obj.insert(
                                    "release_tag".to_string(),
                                    serde_json::json!(gh.release_tag),
                                );
                                obj.insert(
                                    "commit_sha".to_string(),
                                    serde_json::json!(gh.commit_sha),
                                );
                                obj.insert(
                                    "download_url".to_string(),
                                    serde_json::json!(gh.download_url),
                                );
                                obj.insert(
                                    "listing_status".to_string(),
                                    serde_json::json!(gh.status),
                                );
                                obj.insert("pr_url".to_string(), serde_json::json!(gh.pr_url));
                            }
                        }
                        v
                    })
                    .collect();
                return Some(json_ok(&serde_json::json!({
                    "handle": account.handle,
                    "name": account.name,
                    "display_name": account.name,
                    "bio": account.bio,
                    "website": account.website,
                    "company": account.company,
                    "location": account.location,
                    "avatar_url": account.avatar_url,
                    "verified": account.verified,
                    "totp_enabled": account.totp_enabled,
                    "connected_providers": connected_providers,
                    "organizations": orgs,
                    "total_downloads": total_downloads,
                    "verified_proof_rate": verified_proof_rate,
                    "package_count": packages.len(),
                    "packages": enriched_packages,
                    "created_at": account.created_at,
                })));
            }
        }
    }

    None
}
