//! Self-hostable sparse index, HTTP registry server, RBAC/OIDC auth, metrics, and web portal (`loom-server`).

pub mod auth_routes;
pub mod github_publish;
pub use auth_routes::AuthMode;

pub mod state_sync;
use loom_core::{
    check_knot_purity, extract_archive_text_files, inspect_archive_with_limit, Advisory,
    PackageAttestation, PackageClass,
};
use loom_storage::{
    derive_aead_key, BlobStoreConfig, ServerStorage, ServerStorageConfig, StorageError, UserAccount,
};
use serde::{Deserialize, Serialize};
pub use state_sync::StateSyncConfig;
use std::collections::BTreeMap;
use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};

/// Configuration for `loom-server`.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub bind: String,
    pub data_dir: PathBuf,
    pub require_auth: bool,
    pub bootstrap_token: Option<String>,
    pub rate_limit_per_min: u32,
    pub write_rate_limit_per_min: u32,
    pub auth_rate_limit_per_min: u32,
    pub max_archive_bytes: usize,
    pub max_unpacked_bytes: u64,
    pub audit_log_path: Option<PathBuf>,
    pub blob_store: Option<BlobStoreConfig>,
    pub drain_timeout_ms: u64,
    pub strict_knot_purity: bool,
    pub strict_class_immutability: bool,
    pub auth_mode: AuthMode,
    pub google_client_id: Option<String>,
    pub google_client_secret: Option<String>,
    pub github_client_id: Option<String>,
    pub github_client_secret: Option<String>,
    pub encryption_key: Option<[u8; 32]>,
    pub registry_github_repo: Option<String>,
    pub registry_github_token: Option<String>,
    pub github_api_base: Option<String>,
    pub github_raw_base: Option<String>,
    pub public_url: Option<String>,
    pub cors_origin: Option<String>,
    pub state_sync: Option<StateSyncConfig>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        let dotenv = read_dotenv_map();
        let env_or_dotenv = |key: &str| -> Option<String> {
            std::env::var(key)
                .ok()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| dotenv.get(key).cloned().filter(|s| !s.trim().is_empty()))
        };
        let creds_file = env_or_dotenv("LOOM_GOOGLE_CREDENTIALS_FILE");
        let (file_cid, file_csec) = load_google_oauth_from_file(creds_file.as_deref());
        let public_url = env_or_dotenv("LOOM_PUBLIC_URL");
        let cors_origin = env_or_dotenv("LOOM_CORS_ORIGIN")
            .or_else(|| public_url.as_deref().and_then(extract_origin));
        let auth_mode = env_or_dotenv("LOOM_AUTH_MODE")
            .map(|s| AuthMode::parse(&s))
            .unwrap_or_else(|| {
                if std::env::var("RENDER").is_ok()
                    || std::env::var("RENDER_EXTERNAL_URL").is_ok()
                    || std::env::var("PORT").is_ok()
                {
                    AuthMode::Public
                } else {
                    AuthMode::Disabled
                }
            });
        let explicit_enc_key = env_or_dotenv("LOOM_ENCRYPTION_KEY").map(|s| derive_aead_key(&s));
        let state_sync = match (
            env_or_dotenv("LOOM_STATE_GITHUB_REPO"),
            env_or_dotenv("LOOM_STATE_GITHUB_TOKEN"),
        ) {
            (Some(repo), Some(token)) => Some(StateSyncConfig {
                github_repo: repo,
                github_token: token.clone(),
                github_path: env_or_dotenv("LOOM_STATE_GITHUB_PATH")
                    .unwrap_or_else(|| "state/loom-db.enc".to_string()),
                github_branch: env_or_dotenv("LOOM_STATE_GITHUB_BRANCH")
                    .unwrap_or_else(|| "main".to_string()),
                api_base: env_or_dotenv("LOOM_STATE_API_BASE")
                    .unwrap_or_else(|| "https://api.github.com".to_string()),
                encryption_key: explicit_enc_key.unwrap_or_else(|| derive_aead_key(&token)),
            }),
            _ => None,
        };
        let encryption_key =
            explicit_enc_key.or_else(|| state_sync.as_ref().map(|s| s.encryption_key));
        Self {
            bind: "127.0.0.1:7420".to_string(),
            data_dir: PathBuf::from("./loom-data"),
            require_auth: false,
            bootstrap_token: None,
            rate_limit_per_min: 600,
            write_rate_limit_per_min: 120,
            auth_rate_limit_per_min: 60,
            max_archive_bytes: 50 * 1024 * 1024,
            max_unpacked_bytes: loom_core::MAX_UNPACKED_ARCHIVE_BYTES,
            audit_log_path: None,
            blob_store: None,
            drain_timeout_ms: 5_000,
            strict_knot_purity: false,
            strict_class_immutability: false,
            auth_mode,
            google_client_id: env_or_dotenv("LOOM_GOOGLE_CLIENT_ID").or(file_cid),
            google_client_secret: env_or_dotenv("LOOM_GOOGLE_CLIENT_SECRET").or(file_csec),
            github_client_id: env_or_dotenv("LOOM_GITHUB_CLIENT_ID"),
            github_client_secret: env_or_dotenv("LOOM_GITHUB_CLIENT_SECRET"),
            encryption_key,
            registry_github_repo: env_or_dotenv("LOOM_REGISTRY_GITHUB_REPO"),
            registry_github_token: env_or_dotenv("LOOM_REGISTRY_GITHUB_TOKEN"),
            github_api_base: env_or_dotenv("LOOM_GITHUB_API_BASE"),
            github_raw_base: env_or_dotenv("LOOM_GITHUB_RAW_BASE"),
            public_url,
            cors_origin,
            state_sync,
        }
    }
}

fn read_dotenv_map() -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Ok(raw) = std::fs::read_to_string(".env") else {
        return map;
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            if key.is_empty() {
                continue;
            }
            let val = v.trim();
            let unquoted = if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
                || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
            {
                &val[1..val.len() - 1]
            } else {
                val
            };
            map.insert(key.to_string(), unquoted.to_string());
        }
    }
    map
}

fn load_google_oauth_from_file(path_override: Option<&str>) -> (Option<String>, Option<String>) {
    let Some(path) = path_override.map(str::trim).filter(|s| !s.is_empty()) else {
        return (None, None);
    };
    let Ok(raw) = std::fs::read_to_string(path) else {
        return (None, None);
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return (None, None);
    };
    let container = json.get("web").or_else(|| json.get("installed"));
    let client_id = container
        .and_then(|c| c.get("client_id"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let client_secret = container
        .and_then(|c| c.get("client_secret"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    (client_id, client_secret)
}

/// Handle to a running `loom-server` instance.
pub struct ServerHandle {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    state_sync: Option<Arc<state_sync::StateSyncHandle>>,
}

impl ServerHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn shutdown(mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        if let Some(sync) = self.state_sync.take() {
            sync.flush_and_stop();
        }
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        if let Some(sync) = self.state_sync.take() {
            sync.flush_and_stop();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum RateTier {
    Read,
    Write,
    Auth,
}

struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

struct TokenBucketLimiter {
    read_limit: u32,
    write_limit: u32,
    auth_limit: u32,
    buckets: Mutex<BTreeMap<(String, RateTier), Bucket>>,
}

impl TokenBucketLimiter {
    fn new(read_limit: u32, write_limit: u32, auth_limit: u32) -> Self {
        Self {
            read_limit,
            write_limit,
            auth_limit,
            buckets: Mutex::new(BTreeMap::new()),
        }
    }

    fn limit_for(&self, tier: RateTier) -> u32 {
        match tier {
            RateTier::Read => self.read_limit,
            RateTier::Write => self.write_limit,
            RateTier::Auth => self.auth_limit,
        }
    }

    fn allow(&self, ip: &str, tier: RateTier) -> (bool, u32, u32) {
        let limit = self.limit_for(tier);
        if limit == 0 {
            return (true, 0, 0);
        }
        let mut map = self.buckets.lock().unwrap();
        let now = Instant::now();
        let cap = limit as f64;
        let refill_per_sec = cap / 60.0;
        let bucket = map.entry((ip.to_string(), tier)).or_insert_with(|| Bucket {
            tokens: cap,
            last_refill: now,
        });
        let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * refill_per_sec).min(cap);
        bucket.last_refill = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            (true, limit, bucket.tokens.floor() as u32)
        } else {
            (false, limit, 0)
        }
    }
}

struct ServerMetrics {
    requests_total: AtomicU64,
    rate_limit_rejections_total: AtomicU64,
    auth_failures_total: AtomicU64,
    oidc_exchanges_total: AtomicU64,
}

impl ServerMetrics {
    fn new() -> Self {
        Self {
            requests_total: AtomicU64::new(0),
            rate_limit_rejections_total: AtomicU64::new(0),
            auth_failures_total: AtomicU64::new(0),
            oidc_exchanges_total: AtomicU64::new(0),
        }
    }

    fn render_prometheus(&self, storage: &ServerStorage, inflight: usize) -> String {
        let stats = storage.health_stats().ok();
        let pkg_count = stats.as_ref().map_or(0, |s| s.package_count);
        let ver_count = stats.as_ref().map_or(0, |s| s.version_count);
        let adv_count = stats.as_ref().map_or(0, |s| s.advisory_count);
        let tok_count = storage.active_token_count().unwrap_or(0);
        let tlog_size = storage.tlog_checkpoint().map(|c| c.tree_size).unwrap_or(0);

        format!(
            "# HELP loom_http_requests_total Total HTTP requests handled.\n\
             # TYPE loom_http_requests_total counter\n\
             loom_http_requests_total {}\n\
             # HELP loom_rate_limit_rejections_total Total HTTP 429 rate-limit rejections.\n\
             # TYPE loom_rate_limit_rejections_total counter\n\
             loom_rate_limit_rejections_total {}\n\
             # HELP loom_auth_failures_total Total HTTP 401/403 authentication or RBAC failures.\n\
             # TYPE loom_auth_failures_total counter\n\
             loom_auth_failures_total {}\n\
             # HELP loom_oidc_exchanges_total Total successful OIDC JWT token exchanges.\n\
             # TYPE loom_oidc_exchanges_total counter\n\
             loom_oidc_exchanges_total {}\n\
             # HELP loom_packages_total Number of packages in registry.\n\
             # TYPE loom_packages_total gauge\n\
             loom_packages_total {}\n\
             # HELP loom_versions_total Number of published package versions.\n\
             # TYPE loom_versions_total gauge\n\
             loom_versions_total {}\n\
             # HELP loom_advisories_total Number of security/soundness advisories.\n\
             # TYPE loom_advisories_total gauge\n\
             loom_advisories_total {}\n\
             # HELP loom_active_tokens_total Number of active non-revoked tokens.\n\
             # TYPE loom_active_tokens_total gauge\n\
             loom_active_tokens_total {}\n\
             # HELP loom_tlog_tree_size Number of entries in the Merkle transparency log.\n\
             # TYPE loom_tlog_tree_size gauge\n\
             loom_tlog_tree_size {}\n\
             # HELP loom_inflight_requests Current in-flight HTTP requests.\n\
             # TYPE loom_inflight_requests gauge\n\
             loom_inflight_requests {}\n",
            self.requests_total.load(Ordering::Relaxed),
            self.rate_limit_rejections_total.load(Ordering::Relaxed),
            self.auth_failures_total.load(Ordering::Relaxed),
            self.oidc_exchanges_total.load(Ordering::Relaxed),
            pkg_count,
            ver_count,
            adv_count,
            tok_count,
            tlog_size,
            inflight
        )
    }
}

pub struct RequestContext<'a> {
    pub storage: &'a ServerStorage,
    pub require_auth: bool,
    pub max_archive_bytes: usize,
    pub max_unpacked_bytes: u64,
    metrics: &'a ServerMetrics,
    inflight: &'a AtomicUsize,
    pub sessions: &'a Mutex<BTreeMap<String, UserProfile>>,
    user_settings: &'a Mutex<BTreeMap<String, UserSettings>>,
    pub auth_mode: AuthMode,
    pub google_client_id: Option<&'a str>,
    pub google_client_secret: Option<&'a str>,
    pub github_client_id: Option<&'a str>,
    pub github_client_secret: Option<&'a str>,
    pub registry_github_repo: Option<&'a str>,
    pub registry_github_token: Option<&'a str>,
    pub github_api_base: Option<&'a str>,
    pub github_raw_base: Option<&'a str>,
    pub public_url: Option<&'a str>,
    cors_origin: Option<&'a str>,
}

fn verify_google_id_token(
    id_token: &str,
    expected_client_id: &str,
) -> Result<(String, Option<String>), String> {
    let url = format!(
        "https://oauth2.googleapis.com/tokeninfo?id_token={}",
        id_token.trim()
    );
    let resp = ureq::get(&url)
        .call()
        .map_err(|e| format!("Google token verification failed: {}", e))?;
    let info: serde_json::Value = resp
        .into_body()
        .read_json()
        .map_err(|e| format!("invalid Google tokeninfo payload: {}", e))?;
    let aud = info["aud"].as_str().unwrap_or("");
    if aud != expected_client_id {
        return Err("Google ID token audience mismatch".to_string());
    }
    let email_verified = info["email_verified"].as_str().unwrap_or("") == "true"
        || info["email_verified"].as_bool() == Some(true);
    if !email_verified {
        return Err("Google account email is not verified".to_string());
    }
    let email = info["email"]
        .as_str()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s.contains('@'))
        .ok_or_else(|| "Google tokeninfo missing verified email".to_string())?;
    let name = info["name"].as_str().map(str::to_string);
    Ok((email, name))
}

pub fn account_to_profile(account: &UserAccount) -> UserProfile {
    let initials: String = account
        .name
        .split_whitespace()
        .filter_map(|w| w.chars().next())
        .take(2)
        .collect::<String>()
        .to_ascii_uppercase();
    UserProfile {
        handle: account.handle.clone(),
        name: account.name.clone(),
        email: account.email.clone(),
        provider: account.provider.clone(),
        verified: account.verified,
        bio: account.bio.clone(),
        website: account.website.clone(),
        company: account.company.clone(),
        location: account.location.clone(),
        avatar_url: account.avatar_url.clone(),
        totp_enabled: account.totp_enabled,
        has_password: account.has_password,
        google_sync_enabled: account.google_sync_enabled,
        google_last_synced_at: account.google_last_synced_at.clone(),
        avatar_initials: if initials.is_empty() {
            account
                .handle
                .chars()
                .take(2)
                .collect::<String>()
                .to_ascii_uppercase()
        } else {
            initials
        },
    }
}

pub fn extract_user_agent(req: &Request) -> String {
    req.headers()
        .iter()
        .find(|h| h.field.equiv("User-Agent"))
        .map(|h| h.value.as_str().trim().to_string())
        .unwrap_or_default()
}

fn issue_user_session_response(
    ctx: &RequestContext<'_>,
    account: &UserAccount,
    audit_action: &str,
    user_agent: &str,
) -> Response<std::io::Cursor<Vec<u8>>> {
    match ctx
        .storage
        .create_user_session_with_agent(&account.handle, 30 * 86_400, user_agent)
    {
        Ok((token, persisted)) => {
            let profile = account_to_profile(&persisted);
            ctx.sessions
                .lock()
                .unwrap()
                .insert(token.clone(), profile.clone());
            let _ = ctx.storage.append_audit_log(
                &persisted.handle,
                audit_action,
                &persisted.email,
                "ok",
                serde_json::json!({ "provider": persisted.provider }),
            );
            json_ok(&serde_json::json!({
                "user": profile,
                "token": token,
                "provider": persisted.provider,
            }))
        }
        Err(e) => storage_err_response(e),
    }
}

fn issue_login_or_2fa(
    ctx: &RequestContext<'_>,
    account: &UserAccount,
    audit_action: &str,
    user_agent: &str,
) -> Response<std::io::Cursor<Vec<u8>>> {
    if account.totp_enabled {
        return match ctx.storage.create_2fa_challenge(&account.handle) {
            Ok(challenge_token) => json_ok(&serde_json::json!({
                "requires_2fa": true,
                "challenge_token": challenge_token,
                "handle": account.handle,
            })),
            Err(e) => storage_err_response(e),
        };
    }
    issue_user_session_response(ctx, account, audit_action, user_agent)
}

fn issue_google_session(
    ctx: &RequestContext<'_>,
    email: String,
    name: Option<String>,
    user_agent: &str,
) -> Response<std::io::Cursor<Vec<u8>>> {
    match ctx.storage.upsert_google_user(&email, name.as_deref()) {
        Ok(account) => issue_login_or_2fa(ctx, &account, "auth.google", user_agent),
        Err(e) => storage_err_response(e),
    }
}

fn classify_tier(method: &Method, path: &str) -> RateTier {
    if path.starts_with("/auth/")
        || path.starts_with("/api/v1/tokens")
        || path.starts_with("/api/v1/oidc")
        || path.starts_with("/api/v1/auth/")
        || path.starts_with("/api/v1/me/2fa/")
        || path.starts_with("/api/v1/me/tokens")
        || path.starts_with("/api/v1/me/sudo")
        || path.starts_with("/api/v1/me/identities/")
        || path.starts_with("/api/v1/packages/github/")
        || path == "/api/v1/packages/report"
    {
        return RateTier::Auth;
    }
    match method {
        Method::Get | Method::Head | Method::Options => RateTier::Read,
        _ => RateTier::Write,
    }
}

/// Start `loom-server` on a background thread and return a `ServerHandle`.
pub fn start_server(config: ServerConfig) -> anyhow::Result<ServerHandle> {
    if let Some(sync_cfg) = &config.state_sync {
        match state_sync::restore_if_missing(sync_cfg, &config.data_dir) {
            Ok(true) => eprintln!("● Restored persistent state from {}", sync_cfg.github_repo),
            Ok(false) => {}
            Err(e) => eprintln!("▲ Remote state restore skipped: {}", e),
        }
    }
    let storage = Arc::new(ServerStorage::open_with_config(ServerStorageConfig {
        data_dir: config.data_dir.clone(),
        blob_store: config.blob_store.clone(),
        max_unpacked_bytes: config.max_unpacked_bytes,
        audit_log_path: config.audit_log_path.clone(),
        strict_knot_purity: config.strict_knot_purity,
        strict_class_immutability: config.strict_class_immutability,
        encryption_key: config.encryption_key,
    })?);
    if let Some(tok) = &config.bootstrap_token {
        storage.register_token("bootstrap", tok)?;
    }

    let server = Server::http(&config.bind)
        .map_err(|e| anyhow::anyhow!("failed to bind {}: {}", config.bind, e))?;
    let addr = match server.server_addr() {
        tiny_http::ListenAddr::IP(sa) => sa,
        #[allow(unreachable_patterns)]
        _ => "127.0.0.1:7420".parse()?,
    };
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = Arc::clone(&shutdown);
    let limiter = Arc::new(TokenBucketLimiter::new(
        config.rate_limit_per_min,
        config.write_rate_limit_per_min,
        config.auth_rate_limit_per_min,
    ));
    let metrics = Arc::new(ServerMetrics::new());
    let inflight = Arc::new(AtomicUsize::new(0));
    let sessions: Arc<Mutex<BTreeMap<String, UserProfile>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let user_settings: Arc<Mutex<BTreeMap<String, UserSettings>>> =
        Arc::new(Mutex::new(BTreeMap::new()));
    let require_auth = config.require_auth;
    let max_archive_bytes = config.max_archive_bytes;
    let max_unpacked_bytes = config.max_unpacked_bytes;
    let drain_timeout_ms = config.drain_timeout_ms;
    let auth_mode = config.auth_mode;
    let google_client_id = config.google_client_id.clone();
    let google_client_secret = config.google_client_secret.clone();
    let github_client_id = config.github_client_id.clone();
    let github_client_secret = config.github_client_secret.clone();
    let registry_github_repo = config.registry_github_repo.clone();
    let registry_github_token = config.registry_github_token.clone();
    let github_api_base = config.github_api_base.clone();
    let github_raw_base = config.github_raw_base.clone();
    let public_url = config.public_url.clone();
    let cors_origin = config.cors_origin.clone();
    let state_sync_handle = config.state_sync.clone().map(|cfg| {
        Arc::new(state_sync::StateSyncHandle::start(
            cfg,
            config.data_dir.clone(),
        ))
    });
    let sync_thread_handle = state_sync_handle.clone();

    let backfill_storage = Arc::clone(&storage);
    std::thread::spawn(move || {
        if let Ok(unverified) = backfill_storage.list_unverified_github_listings() {
            for listing in unverified {
                let _ = backfill_github_listing_proof(&backfill_storage, &listing);
            }
        }
    });

    let thread = std::thread::spawn(move || {
        while !shutdown_clone.load(Ordering::SeqCst) {
            match server.recv_timeout(Duration::from_millis(100)) {
                Ok(Some(req)) => {
                    metrics.requests_total.fetch_add(1, Ordering::Relaxed);
                    let remote_ip = req
                        .remote_addr()
                        .map(|a| a.ip().to_string())
                        .unwrap_or_else(|| "unknown".to_string());
                    let path_only = req.url().split('?').next().unwrap_or(req.url());
                    let tier = classify_tier(req.method(), path_only);
                    let (allowed, limit, remaining) = limiter.allow(&remote_ip, tier);
                    if !allowed {
                        metrics
                            .rate_limit_rejections_total
                            .fetch_add(1, Ordering::Relaxed);
                        let retry_hdr =
                            Header::from_bytes(&b"Retry-After"[..], &b"60"[..]).unwrap();
                        let lim_hdr = Header::from_bytes(
                            &b"X-RateLimit-Limit"[..],
                            limit.to_string().as_bytes(),
                        )
                        .unwrap();
                        let _ = req.respond(
                            json_error(429, "rate limit exceeded")
                                .with_header(retry_hdr)
                                .with_header(lim_hdr),
                        );
                        continue;
                    }

                    inflight.fetch_add(1, Ordering::SeqCst);
                    let ctx = RequestContext {
                        storage: &storage,
                        require_auth,
                        max_archive_bytes,
                        max_unpacked_bytes,
                        metrics: &metrics,
                        inflight: &inflight,
                        sessions: &sessions,
                        user_settings: &user_settings,
                        auth_mode,
                        google_client_id: google_client_id.as_deref(),
                        google_client_secret: google_client_secret.as_deref(),
                        github_client_id: github_client_id.as_deref(),
                        github_client_secret: github_client_secret.as_deref(),
                        registry_github_repo: registry_github_repo.as_deref(),
                        registry_github_token: registry_github_token.as_deref(),
                        github_api_base: github_api_base.as_deref(),
                        github_raw_base: github_raw_base.as_deref(),
                        public_url: public_url.as_deref(),
                        cors_origin: cors_origin.as_deref(),
                    };
                    let should_mark_dirty = matches!(
                        req.method(),
                        Method::Post | Method::Put | Method::Patch | Method::Delete
                    ) || path_only == "/auth/google/callback"
                        || path_only == "/auth/github/callback";
                    handle_request(req, &ctx, limit, remaining);
                    if should_mark_dirty {
                        if let Some(h) = &sync_thread_handle {
                            h.mark_dirty();
                        }
                    }
                    inflight.fetch_sub(1, Ordering::SeqCst);
                }
                Ok(None) => {}
                Err(_) => break,
            }
        }

        let deadline = Instant::now() + Duration::from_millis(drain_timeout_ms);
        while inflight.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = storage.checkpoint_wal();
    });

    Ok(ServerHandle {
        addr,
        shutdown,
        thread: Some(thread),
        state_sync: state_sync_handle,
    })
}

#[derive(Deserialize)]
struct YankBody {
    reason: Option<String>,
}

#[derive(Deserialize)]
struct CreateTokenBody {
    name: String,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

#[derive(Deserialize)]
struct AddOidcPolicyBody {
    issuer: String,
    subject_pattern: String,
    audience: String,
    #[serde(default)]
    scopes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserProfile {
    pub handle: String,
    pub name: String,
    pub email: String,
    pub provider: String,
    pub verified: bool,
    #[serde(default)]
    pub bio: String,
    #[serde(default)]
    pub website: String,
    #[serde(default)]
    pub company: String,
    #[serde(default)]
    pub location: String,
    #[serde(default)]
    pub avatar_url: String,
    #[serde(default)]
    pub totp_enabled: bool,
    #[serde(default)]
    pub has_password: bool,
    #[serde(default)]
    pub google_sync_enabled: bool,
    #[serde(default)]
    pub google_last_synced_at: Option<String>,
    pub avatar_initials: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UserSettings {
    require_token_for_publish: bool,
    require_ed25519_sig: bool,
    strict_knot_purity: bool,
    require_oidc_ci: bool,
    immutable_class_guard: bool,
    theme: String,
}

impl Default for UserSettings {
    fn default() -> Self {
        Self {
            require_token_for_publish: true,
            require_ed25519_sig: false,
            strict_knot_purity: true,
            require_oidc_ci: false,
            immutable_class_guard: true,
            theme: "dark".to_string(),
        }
    }
}

#[derive(Deserialize)]
struct GoogleAuthBody {
    id_token: String,
}

#[derive(Deserialize)]
struct GoogleCallbackBody {
    code: String,
    code_verifier: String,
    redirect_uri: String,
}

#[derive(Deserialize)]
struct TokenAuthBody {
    token: String,
}

#[derive(Deserialize)]
struct RegisterUserBody {
    handle: String,
    email: String,
    #[serde(default)]
    name: String,
    password: String,
}

#[derive(Deserialize)]
struct LoginUserBody {
    identifier: String,
    password: String,
}

#[derive(Deserialize)]
struct UpdateProfileBody {
    handle: String,
    name: String,
    #[serde(default)]
    bio: String,
    #[serde(default)]
    website: String,
}

#[derive(Deserialize)]
struct ChangePasswordBody {
    #[serde(default)]
    current_password: Option<String>,
    new_password: String,
}

#[derive(Deserialize)]
struct TwoFactorCodeBody {
    code: String,
}

#[derive(Deserialize)]
struct TwoFactorVerifyBody {
    challenge_token: String,
    code: String,
}

#[derive(Deserialize)]
struct RegisterJwkBody {
    kid: String,
    alg: String,
    public_key_b64: String,
}

#[derive(Deserialize)]
struct ExchangeOidcBody {
    jwt: String,
    #[serde(default)]
    audience: Option<String>,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

fn with_rate_headers<R: Read>(mut resp: Response<R>, limit: u32, remaining: u32) -> Response<R> {
    let cto = Header::from_bytes(&b"X-Content-Type-Options"[..], &b"nosniff"[..]).unwrap();
    let xfo = Header::from_bytes(&b"X-Frame-Options"[..], &b"DENY"[..]).unwrap();
    let ref_pol = Header::from_bytes(&b"Referrer-Policy"[..], &b"no-referrer"[..]).unwrap();
    let hsts = Header::from_bytes(
        &b"Strict-Transport-Security"[..],
        &b"max-age=31536000; includeSubDomains"[..],
    )
    .unwrap();
    let perm = Header::from_bytes(
        &b"Permissions-Policy"[..],
        &b"camera=(), microphone=(), geolocation=()"[..],
    )
    .unwrap();
    let csp = Header::from_bytes(
        &b"Content-Security-Policy"[..],
        &b"default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'"[..],
    )
    .unwrap();
    resp = resp
        .with_header(cto)
        .with_header(xfo)
        .with_header(ref_pol)
        .with_header(hsts)
        .with_header(perm)
        .with_header(csp);
    if limit > 0 {
        let lim_hdr =
            Header::from_bytes(&b"X-RateLimit-Limit"[..], limit.to_string().as_bytes()).unwrap();
        let rem_hdr = Header::from_bytes(
            &b"X-RateLimit-Remaining"[..],
            remaining.to_string().as_bytes(),
        )
        .unwrap();
        resp = resp.with_header(lim_hdr).with_header(rem_hdr);
    }
    resp
}

fn handle_request(mut req: Request, ctx: &RequestContext<'_>, limit: u32, remaining: u32) {
    let full_url = req.url().to_string();
    let (path, query) = match full_url.split_once('?') {
        Some((p, q)) => (p, q),
        None => (full_url.as_str(), ""),
    };
    let method = req.method().clone();
    let storage = ctx.storage;

    let respond = |req: Request, resp: Response<std::io::Cursor<Vec<u8>>>| {
        let _ = req.respond(with_cors_headers(
            with_rate_headers(resp, limit, remaining),
            ctx.cors_origin,
        ));
    };

    if method == Method::Options {
        respond(
            req,
            Response::from_string("").with_status_code(StatusCode(204)),
        );
        return;
    }

    // Web UI & static assets (+ SPA routes for public registry)
    if method == Method::Get
        && (path == "/"
            || path == "/login"
            || path == "/login/2fa"
            || path == "/publish"
            || path == "/settings"
            || path.starts_with("/settings/")
            || path.starts_with("/pkg/")
            || path.starts_with("/@"))
    {
        respond(req, html_response(loom_web::INDEX_HTML));
        return;
    }
    if method == Method::Get && path == "/assets/loom.css" {
        respond(
            req,
            asset_response(loom_web::STYLE_CSS, "text/css; charset=utf-8"),
        );
        return;
    }
    if method == Method::Get && path == "/assets/loom.js" {
        respond(
            req,
            asset_response(loom_web::APP_JS, "application/javascript; charset=utf-8"),
        );
        return;
    }
    if method == Method::Get && path == "/assets/config.js" {
        respond(
            req,
            asset_response(
                "window.LOOM_API_BASE = \"\";\n",
                "application/javascript; charset=utf-8",
            ),
        );
        return;
    }
    if method == Method::Get && path == "/assets/loom-icon.svg" {
        respond(
            req,
            asset_response(loom_web::LOOM_ICON_SVG, "image/svg+xml; charset=utf-8"),
        );
        return;
    }
    if method == Method::Get && path == "/assets/loom-icon-dark.svg" {
        respond(
            req,
            asset_response(loom_web::LOOM_ICON_DARK_SVG, "image/svg+xml; charset=utf-8"),
        );
        return;
    }
    if method == Method::Get && path == "/assets/loom-icon-light.svg" {
        respond(
            req,
            asset_response(
                loom_web::LOOM_ICON_LIGHT_SVG,
                "image/svg+xml; charset=utf-8",
            ),
        );
        return;
    }
    if method == Method::Get && path == "/assets/vylpkg-icon.svg" {
        respond(
            req,
            asset_response(loom_web::VYLPKG_ICON_SVG, "image/svg+xml; charset=utf-8"),
        );
        return;
    }
    if method == Method::Get && path == "/site.webmanifest" {
        respond(
            req,
            asset_response(
                loom_web::SITE_WEBMANIFEST,
                "application/manifest+json; charset=utf-8",
            ),
        );
        return;
    }
    if method == Method::Get && path == "/assets/social/favicon.svg" {
        respond(
            req,
            asset_response(loom_web::SOCIAL_FAVICON_SVG, "image/svg+xml; charset=utf-8"),
        );
        return;
    }
    if method == Method::Get && path == "/assets/social/light/favicon.svg" {
        respond(
            req,
            asset_response(
                loom_web::SOCIAL_LIGHT_FAVICON_SVG,
                "image/svg+xml; charset=utf-8",
            ),
        );
        return;
    }
    if method == Method::Get {
        let png_asset: Option<&[u8]> = match path {
            "/assets/social/favicon-16.png" => Some(loom_web::SOCIAL_FAVICON_16_PNG),
            "/assets/social/favicon-32.png" => Some(loom_web::SOCIAL_FAVICON_32_PNG),
            "/assets/social/apple-touch-icon.png" => Some(loom_web::SOCIAL_APPLE_TOUCH_ICON_PNG),
            "/assets/social/icon-192.png" => Some(loom_web::SOCIAL_ICON_192_PNG),
            "/assets/social/icon-512.png" => Some(loom_web::SOCIAL_ICON_512_PNG),
            "/assets/social/og-image.png" => Some(loom_web::SOCIAL_OG_IMAGE_PNG),
            "/assets/social/twitter-card.png" => Some(loom_web::SOCIAL_TWITTER_CARD_PNG),
            "/assets/social/light/favicon-16.png" => Some(loom_web::SOCIAL_LIGHT_FAVICON_16_PNG),
            "/assets/social/light/favicon-32.png" => Some(loom_web::SOCIAL_LIGHT_FAVICON_32_PNG),
            "/assets/social/light/apple-touch-icon.png" => {
                Some(loom_web::SOCIAL_LIGHT_APPLE_TOUCH_ICON_PNG)
            }
            "/assets/social/light/icon-192.png" => Some(loom_web::SOCIAL_LIGHT_ICON_192_PNG),
            "/assets/social/light/icon-512.png" => Some(loom_web::SOCIAL_LIGHT_ICON_512_PNG),
            "/assets/social/light/og-image.png" => Some(loom_web::SOCIAL_LIGHT_OG_IMAGE_PNG),
            "/assets/social/light/twitter-card.png" => {
                Some(loom_web::SOCIAL_LIGHT_TWITTER_CARD_PNG)
            }
            _ => None,
        };
        if let Some(bytes) = png_asset {
            respond(req, bytes_asset_response(bytes, "image/png"));
            return;
        }
    }

    // Prometheus metrics
    if method == Method::Get && path == "/metrics" {
        let body = ctx
            .metrics
            .render_prometheus(storage, ctx.inflight.load(Ordering::Relaxed));
        respond(
            req,
            asset_response(&body, "text/plain; version=0.0.4; charset=utf-8"),
        );
        return;
    }

    // Health
    if method == Method::Get && path == "/health" {
        match storage.health_stats() {
            Ok(stats) => respond(req, json_ok(&stats)),
            Err(e) => respond(req, json_error(500, &e.to_string())),
        }
        return;
    }

    // Transparency Log (`loom-tlog`)
    if method == Method::Get && path == "/api/v1/tlog/checkpoint" {
        match storage.tlog_checkpoint() {
            Ok(cp) => respond(req, json_ok(&cp)),
            Err(e) => respond(req, json_error(500, &e.to_string())),
        }
        return;
    }
    if method == Method::Get && path == "/api/v1/tlog/entries" {
        let params = parse_query(query);
        let lim = params
            .get("limit")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(50)
            .min(500);
        match storage.tlog_list(lim) {
            Ok(entries) => respond(req, json_ok(&entries)),
            Err(e) => respond(req, json_error(500, &e.to_string())),
        }
        return;
    }
    if method == Method::Get {
        if let Some(idx_str) = path.strip_prefix("/api/v1/tlog/proof/inclusion/") {
            let Ok(idx) = idx_str.parse::<u64>() else {
                respond(req, json_error(400, "invalid tlog leaf index"));
                return;
            };
            match storage.tlog_inclusion_proof(idx) {
                Ok(proof) => respond(req, json_ok(&proof)),
                Err(e) => respond(req, storage_err_response(e)),
            }
            return;
        }
    }
    if method == Method::Get && path == "/api/v1/tlog/proof/consistency" {
        let params = parse_query(query);
        let (Some(first), Some(second)) = (
            params.get("first").and_then(|s| s.parse::<u64>().ok()),
            params.get("second").and_then(|s| s.parse::<u64>().ok()),
        ) else {
            respond(req, json_error(400, "expected ?first=<N>&second=<M>"));
            return;
        };
        match storage.tlog_consistency_proof(first, second) {
            Ok(proof) => respond(req, json_ok(&proof)),
            Err(e) => respond(req, storage_err_response(e)),
        }
        return;
    }

    // Maintainer Keys (register, list, rotate, revoke)
    if path == "/api/v1/keys" {
        if method == Method::Get {
            match storage.list_maintainer_keys() {
                Ok(keys) => respond(req, json_ok(&keys)),
                Err(e) => respond(req, json_error(500, &e.to_string())),
            }
            return;
        }
        if method == Method::Post {
            let actor = match authorize(&req, ctx, "admin", None) {
                Ok(a) => a,
                Err(resp) => {
                    respond(req, resp);
                    return;
                }
            };
            let mut body = String::new();
            if let Err(e) = req.as_reader().read_to_string(&mut body) {
                respond(req, json_error(400, &e.to_string()));
                return;
            }
            let parsed: serde_json::Value = match serde_json::from_str(&body) {
                Ok(v) => v,
                Err(e) => {
                    respond(req, json_error(400, &e.to_string()));
                    return;
                }
            };
            let (Some(key_id), Some(owner), Some(pubkey_hex)) = (
                parsed["key_id"].as_str(),
                parsed["owner"].as_str(),
                parsed["pubkey_hex"].as_str(),
            ) else {
                respond(
                    req,
                    json_error(400, "expected { key_id, owner, pubkey_hex }"),
                );
                return;
            };
            match storage.register_maintainer_key(key_id, owner, pubkey_hex) {
                Ok(rec) => {
                    let _ = storage.append_audit_log(
                        &actor,
                        "key.register",
                        key_id,
                        "ok",
                        serde_json::json!({ "owner": owner }),
                    );
                    respond(req, json_ok(&rec));
                }
                Err(e) => respond(req, storage_err_response(e)),
            }
            return;
        }
    }
    if let Some(rest) = path.strip_prefix("/api/v1/keys/") {
        if method == Method::Post && rest.ends_with("/rotate") {
            let old_key_id = rest.trim_end_matches("/rotate");
            let actor = match authorize(&req, ctx, "admin", None) {
                Ok(a) => a,
                Err(resp) => {
                    respond(req, resp);
                    return;
                }
            };
            let mut body = String::new();
            if let Err(e) = req.as_reader().read_to_string(&mut body) {
                respond(req, json_error(400, &e.to_string()));
                return;
            }
            let parsed: serde_json::Value = match serde_json::from_str(&body) {
                Ok(v) => v,
                Err(e) => {
                    respond(req, json_error(400, &e.to_string()));
                    return;
                }
            };
            let (Some(new_key_id), Some(new_pubkey_hex)) = (
                parsed["new_key_id"].as_str(),
                parsed["new_pubkey_hex"].as_str(),
            ) else {
                respond(
                    req,
                    json_error(400, "expected { new_key_id, new_pubkey_hex }"),
                );
                return;
            };
            match storage.rotate_maintainer_key(old_key_id, new_key_id, new_pubkey_hex) {
                Ok(rec) => {
                    let _ = storage.append_audit_log(
                        &actor,
                        "key.rotate",
                        old_key_id,
                        "ok",
                        serde_json::json!({ "new_key_id": new_key_id }),
                    );
                    respond(req, json_ok(&rec));
                }
                Err(e) => respond(req, storage_err_response(e)),
            }
            return;
        }
        if method == Method::Delete && !rest.is_empty() {
            let actor = match authorize(&req, ctx, "admin", None) {
                Ok(a) => a,
                Err(resp) => {
                    respond(req, resp);
                    return;
                }
            };
            match storage.revoke_maintainer_key(rest) {
                Ok(rec) => {
                    let _ = storage.append_audit_log(
                        &actor,
                        "key.revoke",
                        rest,
                        "ok",
                        serde_json::json!({}),
                    );
                    respond(req, json_ok(&rec));
                }
                Err(e) => respond(req, storage_err_response(e)),
            }
            return;
        }
    }

    // Multisig threshold policy: PUT /api/v1/policies/multisig/{target}
    if let Some(target) = path.strip_prefix("/api/v1/policies/multisig/") {
        if method == Method::Put && !target.is_empty() {
            let actor = match authorize(&req, ctx, "admin", None) {
                Ok(a) => a,
                Err(resp) => {
                    respond(req, resp);
                    return;
                }
            };
            let mut body = String::new();
            if let Err(e) = req.as_reader().read_to_string(&mut body) {
                respond(req, json_error(400, &e.to_string()));
                return;
            }
            let parsed: serde_json::Value = match serde_json::from_str(&body) {
                Ok(v) => v,
                Err(e) => {
                    respond(req, json_error(400, &e.to_string()));
                    return;
                }
            };
            let Some(threshold) = parsed["threshold"].as_u64() else {
                respond(req, json_error(400, "expected { threshold }"));
                return;
            };
            match storage.set_multisig_threshold(target, threshold as usize) {
                Ok(()) => {
                    let _ = storage.append_audit_log(
                        &actor,
                        "policy.multisig.set",
                        target,
                        "ok",
                        serde_json::json!({ "threshold": threshold }),
                    );
                    respond(
                        req,
                        json_ok(&serde_json::json!({ "target": target, "threshold": threshold })),
                    );
                }
                Err(e) => respond(req, storage_err_response(e)),
            }
            return;
        }
    }

    // Tokens: POST/GET /api/v1/tokens, DELETE /api/v1/tokens/{id}
    if path == "/api/v1/tokens" {
        let session_user =
            extract_bearer(&req).and_then(|t| storage.authenticate_user_session(t).ok());
        let actor = if let Some(ref u) = session_user {
            u.handle.clone()
        } else {
            match authorize(&req, ctx, "admin", None) {
                Ok(a) => a,
                Err(resp) => {
                    respond(req, resp);
                    return;
                }
            }
        };
        if method == Method::Get {
            match storage.list_tokens() {
                Ok(mut tokens) => {
                    if let Some(ref u) = session_user {
                        tokens.retain(|t| t.subject == u.handle);
                    }
                    respond(req, json_ok(&tokens));
                }
                Err(e) => respond(req, json_error(500, &e.to_string())),
            }
            return;
        }
        if method == Method::Post {
            let mut body = String::new();
            if let Err(e) = req.as_reader().read_to_string(&mut body) {
                respond(req, json_error(400, &e.to_string()));
                return;
            }
            let parsed: CreateTokenBody = match serde_json::from_str(&body) {
                Ok(v) => v,
                Err(e) => {
                    respond(req, json_error(400, &e.to_string()));
                    return;
                }
            };
            let (scopes, subject) = if let Some(ref u) = session_user {
                let allowed: Vec<String> = parsed
                    .scopes
                    .into_iter()
                    .filter(|s| {
                        s == "read"
                            || s == "publish"
                            || s == "yank"
                            || s.starts_with("publish:")
                            || s.starts_with("yank:")
                    })
                    .collect();
                let final_scopes = if allowed.is_empty() {
                    vec!["publish".to_string()]
                } else {
                    allowed
                };
                (final_scopes, Some(u.handle.as_str()))
            } else {
                (parsed.scopes, parsed.subject.as_deref())
            };
            match storage.create_token(&parsed.name, scopes, subject, parsed.ttl_secs) {
                Ok(created) => {
                    let _ = storage.append_audit_log(
                        &actor,
                        "token.create",
                        &created.info.id,
                        "ok",
                        serde_json::json!({ "name": created.info.name, "scopes": created.info.scopes }),
                    );
                    respond(req, json_ok(&created));
                }
                Err(e) => respond(req, storage_err_response(e)),
            }
            return;
        }
    }

    if let Some(id) = path.strip_prefix("/api/v1/tokens/") {
        if method == Method::Delete && !id.is_empty() {
            let session_user =
                extract_bearer(&req).and_then(|t| storage.authenticate_user_session(t).ok());
            let actor = if let Some(ref u) = session_user {
                let owns = storage
                    .list_tokens()
                    .map(|list| {
                        list.into_iter()
                            .any(|t| t.id == id && t.subject == u.handle)
                    })
                    .unwrap_or(false);
                if !owns {
                    respond(req, json_error(403, "cannot revoke another user's token"));
                    return;
                }
                u.handle.clone()
            } else {
                match authorize(&req, ctx, "admin", None) {
                    Ok(a) => a,
                    Err(resp) => {
                        respond(req, resp);
                        return;
                    }
                }
            };
            match storage.revoke_token(id) {
                Ok(info) => {
                    let _ = storage.append_audit_log(
                        &actor,
                        "token.revoke",
                        &info.id,
                        "ok",
                        serde_json::json!({ "name": info.name }),
                    );
                    respond(req, json_ok(&info));
                }
                Err(e) => respond(req, storage_err_response(e)),
            }
            return;
        }
    }

    // OIDC Trust Policies, JWKs, and JWT Exchange
    if path == "/api/v1/oidc/policies" {
        let actor = match authorize(&req, ctx, "admin", None) {
            Ok(a) => a,
            Err(resp) => {
                respond(req, resp);
                return;
            }
        };
        if method == Method::Get {
            match storage.list_oidc_policies() {
                Ok(list) => respond(req, json_ok(&list)),
                Err(e) => respond(req, json_error(500, &e.to_string())),
            }
            return;
        }
        if method == Method::Post {
            let mut body = String::new();
            if let Err(e) = req.as_reader().read_to_string(&mut body) {
                respond(req, json_error(400, &e.to_string()));
                return;
            }
            let parsed: AddOidcPolicyBody = match serde_json::from_str(&body) {
                Ok(v) => v,
                Err(e) => {
                    respond(req, json_error(400, &e.to_string()));
                    return;
                }
            };
            match storage.add_oidc_policy(
                &parsed.issuer,
                &parsed.subject_pattern,
                &parsed.audience,
                parsed.scopes,
            ) {
                Ok(pol) => {
                    let _ = storage.append_audit_log(
                        &actor,
                        "oidc.policy.add",
                        &pol.id,
                        "ok",
                        serde_json::json!({ "issuer": pol.issuer, "subject_pattern": pol.subject_pattern }),
                    );
                    respond(req, json_ok(&pol));
                }
                Err(e) => respond(req, storage_err_response(e)),
            }
            return;
        }
    }

    if let Some(id) = path.strip_prefix("/api/v1/oidc/policies/") {
        if method == Method::Delete && !id.is_empty() {
            let actor = match authorize(&req, ctx, "admin", None) {
                Ok(a) => a,
                Err(resp) => {
                    respond(req, resp);
                    return;
                }
            };
            match storage.remove_oidc_policy(id) {
                Ok(()) => {
                    let _ = storage.append_audit_log(
                        &actor,
                        "oidc.policy.remove",
                        id,
                        "ok",
                        serde_json::json!({}),
                    );
                    respond(req, json_ok(&serde_json::json!({ "deleted": id })));
                }
                Err(e) => respond(req, storage_err_response(e)),
            }
            return;
        }
    }

    if method == Method::Post && path == "/api/v1/oidc/jwks" {
        let actor = match authorize(&req, ctx, "admin", None) {
            Ok(a) => a,
            Err(resp) => {
                respond(req, resp);
                return;
            }
        };
        let mut body = String::new();
        if let Err(e) = req.as_reader().read_to_string(&mut body) {
            respond(req, json_error(400, &e.to_string()));
            return;
        }
        let parsed: RegisterJwkBody = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => {
                respond(req, json_error(400, &e.to_string()));
                return;
            }
        };
        match storage.register_oidc_jwk(&parsed.kid, &parsed.alg, &parsed.public_key_b64) {
            Ok(jwk) => {
                let _ = storage.append_audit_log(
                    &actor,
                    "oidc.jwk.register",
                    &jwk.kid,
                    "ok",
                    serde_json::json!({ "alg": jwk.alg }),
                );
                respond(req, json_ok(&jwk));
            }
            Err(e) => respond(req, storage_err_response(e)),
        }
        return;
    }

    if method == Method::Post && path == "/api/v1/oidc/exchange" {
        let mut body = String::new();
        if let Err(e) = req.as_reader().read_to_string(&mut body) {
            respond(req, json_error(400, &e.to_string()));
            return;
        }
        let parsed: ExchangeOidcBody = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => {
                respond(req, json_error(400, &e.to_string()));
                return;
            }
        };
        maybe_sync_github_oidc_jwks(storage, &parsed.jwt);
        match storage.exchange_oidc_jwt(&parsed.jwt, parsed.audience.as_deref(), parsed.ttl_secs) {
            Ok(res) => {
                ctx.metrics
                    .oidc_exchanges_total
                    .fetch_add(1, Ordering::Relaxed);
                let _ = storage.append_audit_log(
                    &res.subject,
                    "oidc.exchange",
                    &res.policy_id,
                    "ok",
                    serde_json::json!({ "token_id": res.token_id, "scopes": res.scopes }),
                );
                respond(req, json_ok(&res));
            }
            Err(e) => {
                ctx.metrics
                    .auth_failures_total
                    .fetch_add(1, Ordering::Relaxed);
                let _ = storage.append_audit_log(
                    "oidc",
                    "oidc.exchange",
                    "jwt",
                    "denied",
                    serde_json::json!({ "error": e.to_string() }),
                );
                respond(req, storage_err_response(e));
            }
        }
        return;
    }

    // Audit Logs: GET /api/v1/audit-logs
    if method == Method::Get && path == "/api/v1/audit-logs" {
        if let Err(resp) = authorize(&req, ctx, "admin", None) {
            respond(req, resp);
            return;
        }
        let params = parse_query(query);
        let lim = params
            .get("limit")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(50)
            .min(500);
        match storage.list_audit_logs(lim) {
            Ok(logs) => respond(req, json_ok(&logs)),
            Err(e) => respond(req, json_error(500, &e.to_string())),
        }
        return;
    }

    // Sparse index: GET /index/<prefix...>/<name> (supports scoped @org/<prefix>/<pkg>)
    if method == Method::Get && path.starts_with("/index/") {
        let rest = path.trim_start_matches("/index/");
        let segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        let name_owned = if segs.first().is_some_and(|s| s.starts_with('@')) && segs.len() >= 2 {
            format!("{}/{}", segs[0], segs[segs.len() - 1])
        } else if let Some(last) = segs.last() {
            (*last).to_string()
        } else {
            respond(req, json_error(404, "missing package name"));
            return;
        };
        let name = name_owned.as_str();
        match storage.get_index_ndjson(name) {
            Ok(Some(ndjson)) => {
                let digest = hex::encode(blake3::hash(ndjson.as_bytes()).as_bytes());
                let etag = format!("\"blake3:{}\"", &digest[..16]);
                let if_none_match = req
                    .headers()
                    .iter()
                    .find(|h| h.field.equiv("If-None-Match"))
                    .map(|h| h.value.as_str().trim().to_string());
                let etag_hdr = Header::from_bytes(&b"ETag"[..], etag.as_bytes()).unwrap();
                if if_none_match.as_deref() == Some(etag.as_str())
                    || if_none_match.as_deref() == Some("*")
                {
                    let _ = req.respond(with_rate_headers(
                        Response::empty(StatusCode(304)).with_header(etag_hdr),
                        limit,
                        remaining,
                    ));
                } else {
                    respond(
                        req,
                        asset_response(&ndjson, "application/x-ndjson; charset=utf-8")
                            .with_header(etag_hdr),
                    );
                }
            }
            Ok(None) => respond(req, json_error(404, "package not in index")),
            Err(e) => respond(req, json_error(500, &e.to_string())),
        }
        return;
    }

    // Constraints Explorer: GET /api/v1/constraints?q=<q>&limit=<N>
    if method == Method::Get && path == "/api/v1/constraints" {
        let params = parse_query(query);
        let q = params.get("q").map(String::as_str).unwrap_or("");
        let lim = params
            .get("limit")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(100)
            .min(500);
        match storage.list_constraints(q, lim) {
            Ok(list) => respond(req, json_ok(&list)),
            Err(e) => respond(req, json_error(500, &e.to_string())),
        }
        return;
    }

    // Auth & User Profile / Settings routes
    if method == Method::Get && path == "/api/v1/auth/config" {
        let public_enabled = ctx.auth_mode == AuthMode::Public;
        let google_enabled =
            public_enabled && ctx.google_client_id.is_some() && ctx.google_client_secret.is_some();
        let github_enabled =
            public_enabled && ctx.github_client_id.is_some() && ctx.github_client_secret.is_some();
        let redirect_uri = ctx
            .public_url
            .map(|u| format!("{}/", u.trim_end_matches('/')))
            .unwrap_or_default();
        respond(
            req,
            json_ok(&serde_json::json!({
                "auth_mode": ctx.auth_mode.as_str(),
                "public_auth_enabled": public_enabled,
                "google_enabled": google_enabled,
                "github_enabled": github_enabled,
                "google_client_id": if public_enabled { ctx.google_client_id } else { None },
                "google_auth_url": "https://accounts.google.com/o/oauth2/v2/auth",
                "redirect_uri": redirect_uri,
                "github_oidc_enabled": true,
                "password_auth_enabled": public_enabled,
                "registration_enabled": public_enabled,
            })),
        );
        return;
    }

    if let Some(resp) = auth_routes::handle_public_route(&mut req, ctx, &method, path, query) {
        respond(req, resp);
        return;
    }

    if ctx.auth_mode != AuthMode::Public
        && (path.starts_with("/auth/")
            || path.starts_with("/api/v1/auth/")
            || path.starts_with("/api/v1/me")
            || path.starts_with("/api/v1/users/"))
    {
        respond(
            req,
            json_error(
                404,
                "User accounts are disabled in local/offline registry mode.",
            ),
        );
        return;
    }

    if method == Method::Post && path == "/api/v1/auth/register" {
        let ua = extract_user_agent(&req);
        let mut body = String::new();
        if let Err(e) = req.as_reader().read_to_string(&mut body) {
            respond(req, json_error(400, &e.to_string()));
            return;
        }
        let parsed: RegisterUserBody = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => {
                respond(req, json_error(400, &e.to_string()));
                return;
            }
        };
        match storage.register_user(
            &parsed.handle,
            &parsed.email,
            &parsed.name,
            &parsed.password,
        ) {
            Ok(account) => respond(
                req,
                issue_user_session_response(ctx, &account, "auth.register", &ua),
            ),
            Err(e) => respond(req, storage_err_response(e)),
        }
        return;
    }

    if method == Method::Post && path == "/api/v1/auth/login" {
        let ua = extract_user_agent(&req);
        let mut body = String::new();
        if let Err(e) = req.as_reader().read_to_string(&mut body) {
            respond(req, json_error(400, &e.to_string()));
            return;
        }
        let parsed: LoginUserBody = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => {
                respond(req, json_error(400, &e.to_string()));
                return;
            }
        };
        match storage.authenticate_user_password(&parsed.identifier, &parsed.password) {
            Ok(account) => respond(req, issue_login_or_2fa(ctx, &account, "auth.login", &ua)),
            Err(e) => respond(req, storage_err_response(e)),
        }
        return;
    }

    if method == Method::Post && path == "/api/v1/auth/2fa/verify" {
        let ua = extract_user_agent(&req);
        let mut body = String::new();
        if let Err(e) = req.as_reader().read_to_string(&mut body) {
            respond(req, json_error(400, &e.to_string()));
            return;
        }
        let parsed: TwoFactorVerifyBody = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => {
                respond(req, json_error(400, &e.to_string()));
                return;
            }
        };
        match storage.verify_2fa_challenge(&parsed.challenge_token, &parsed.code) {
            Ok(account) => respond(
                req,
                issue_user_session_response(ctx, &account, "auth.2fa", &ua),
            ),
            Err(e) => respond(req, storage_err_response(e)),
        }
        return;
    }

    if method == Method::Post && path == "/api/v1/auth/google" {
        let ua = extract_user_agent(&req);
        let Some(client_id) = ctx.google_client_id else {
            respond(
                req,
                json_error(503, "Google Sign-In is not configured on this server"),
            );
            return;
        };
        let mut body = String::new();
        if let Err(e) = req.as_reader().read_to_string(&mut body) {
            respond(req, json_error(400, &e.to_string()));
            return;
        }
        let parsed: GoogleAuthBody = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => {
                respond(req, json_error(400, &e.to_string()));
                return;
            }
        };
        match verify_google_id_token(&parsed.id_token, client_id) {
            Ok((email, name)) => respond(req, issue_google_session(ctx, email, name, &ua)),
            Err(msg) => respond(req, json_error(401, &msg)),
        }
        return;
    }

    if method == Method::Post && path == "/api/v1/auth/google/callback" {
        let ua = extract_user_agent(&req);
        let (Some(client_id), Some(client_secret)) =
            (ctx.google_client_id, ctx.google_client_secret)
        else {
            respond(
                req,
                json_error(503, "Google Sign-In is not configured on this server"),
            );
            return;
        };
        let mut body = String::new();
        if let Err(e) = req.as_reader().read_to_string(&mut body) {
            respond(req, json_error(400, &e.to_string()));
            return;
        }
        let parsed: GoogleCallbackBody = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => {
                respond(req, json_error(400, &e.to_string()));
                return;
            }
        };
        let token_resp = ureq::post("https://oauth2.googleapis.com/token").send_form([
            ("code", parsed.code.trim()),
            ("client_id", client_id),
            ("client_secret", client_secret),
            ("redirect_uri", parsed.redirect_uri.trim()),
            ("grant_type", "authorization_code"),
            ("code_verifier", parsed.code_verifier.trim()),
        ]);
        let token_json: serde_json::Value = match token_resp {
            Ok(r) => match r.into_body().read_json() {
                Ok(v) => v,
                Err(e) => {
                    respond(req, json_error(502, &e.to_string()));
                    return;
                }
            },
            Err(e) => {
                respond(
                    req,
                    json_error(401, &format!("Google sign-in exchange failed: {}", e)),
                );
                return;
            }
        };
        let Some(id_token) = token_json["id_token"].as_str() else {
            respond(
                req,
                json_error(401, "Google token response missing id_token"),
            );
            return;
        };
        match verify_google_id_token(id_token, client_id) {
            Ok((email, name)) => respond(req, issue_google_session(ctx, email, name, &ua)),
            Err(msg) => respond(req, json_error(401, &msg)),
        }
        return;
    }

    if method == Method::Post && path == "/api/v1/auth/token" {
        let mut body = String::new();
        if let Err(e) = req.as_reader().read_to_string(&mut body) {
            respond(req, json_error(400, &e.to_string()));
            return;
        }
        let parsed: TokenAuthBody = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => {
                respond(req, json_error(400, &e.to_string()));
                return;
            }
        };
        match storage.authenticate_token(parsed.token.trim()) {
            Ok(info) => {
                let handle = if info.subject.trim().is_empty() {
                    info.name.clone()
                } else {
                    info.subject.clone()
                };
                let profile = UserProfile {
                    handle: handle.clone(),
                    name: info.name.clone(),
                    email: if info.subject.contains('@') {
                        info.subject.clone()
                    } else {
                        format!("{}@users.noreply.veyll.dev", handle)
                    },
                    provider: "api-token".to_string(),
                    verified: true,
                    bio: String::new(),
                    website: String::new(),
                    company: String::new(),
                    location: String::new(),
                    avatar_url: String::new(),
                    totp_enabled: false,
                    has_password: false,
                    google_sync_enabled: false,
                    google_last_synced_at: None,
                    avatar_initials: handle
                        .chars()
                        .take(2)
                        .collect::<String>()
                        .to_ascii_uppercase(),
                };
                ctx.sessions
                    .lock()
                    .unwrap()
                    .insert(parsed.token.trim().to_string(), profile.clone());
                respond(
                    req,
                    json_ok(&serde_json::json!({
                        "user": profile,
                        "token_info": info,
                    })),
                );
            }
            Err(e) => respond(req, storage_err_response(e)),
        }
        return;
    }

    if method == Method::Post && path == "/api/v1/auth/logout" {
        if let Some(tok) = extract_bearer(&req) {
            ctx.sessions.lock().unwrap().remove(tok);
            let _ = storage.revoke_user_session(tok);
        }
        respond(req, json_ok(&serde_json::json!({ "logged_out": true })));
        return;
    }

    if method == Method::Get && path == "/api/v1/auth/me" {
        let Some(tok) = extract_bearer(&req) else {
            respond(req, json_error(401, "authentication required"));
            return;
        };
        let profile = storage
            .authenticate_user_session(tok)
            .ok()
            .map(|acct| account_to_profile(&acct))
            .or_else(|| ctx.sessions.lock().unwrap().get(tok).cloned())
            .or_else(|| {
                storage.authenticate_token(tok).ok().map(|info| {
                    let h = if info.subject.trim().is_empty() {
                        info.name.clone()
                    } else {
                        info.subject
                    };
                    UserProfile {
                        handle: h.clone(),
                        name: info.name,
                        email: format!("{}@users.noreply.veyll.dev", h),
                        provider: "api-token".to_string(),
                        verified: true,
                        bio: String::new(),
                        website: String::new(),
                        company: String::new(),
                        location: String::new(),
                        avatar_url: String::new(),
                        totp_enabled: false,
                        has_password: false,
                        google_sync_enabled: false,
                        google_last_synced_at: None,
                        avatar_initials: h.chars().take(2).collect::<String>().to_ascii_uppercase(),
                    }
                })
            });
        let Some(user) = profile else {
            respond(req, json_error(401, "invalid or expired session"));
            return;
        };
        let settings = ctx
            .user_settings
            .lock()
            .unwrap()
            .get(&user.handle)
            .cloned()
            .unwrap_or_default();
        let packages = storage.packages_owned_by(&user.handle).unwrap_or_default();
        let keys = storage.list_maintainer_keys().unwrap_or_default();
        respond(
            req,
            json_ok(&serde_json::json!({
                "user": user,
                "settings": settings,
                "packages": packages,
                "key_count": keys.len(),
            })),
        );
        return;
    }

    if method == Method::Patch && path == "/api/v1/users/me/profile" {
        let Some(tok) = extract_bearer(&req).map(str::to_string) else {
            respond(req, json_error(401, "authentication required"));
            return;
        };
        let Ok(current) = storage.authenticate_user_session(&tok) else {
            respond(req, json_error(401, "valid account session required"));
            return;
        };
        let mut body = String::new();
        if let Err(e) = req.as_reader().read_to_string(&mut body) {
            respond(req, json_error(400, &e.to_string()));
            return;
        }
        let parsed: UpdateProfileBody = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => {
                respond(req, json_error(400, &e.to_string()));
                return;
            }
        };
        match storage.update_user_profile(
            &current.handle,
            &parsed.handle,
            &parsed.name,
            &parsed.bio,
            &parsed.website,
        ) {
            Ok(updated) => {
                let profile = account_to_profile(&updated);
                ctx.sessions.lock().unwrap().insert(tok, profile.clone());
                let _ = storage.append_audit_log(
                    &updated.handle,
                    "user.profile_update",
                    &current.handle,
                    "ok",
                    serde_json::json!({ "new_handle": updated.handle }),
                );
                respond(req, json_ok(&serde_json::json!({ "user": profile })));
            }
            Err(e) => respond(req, storage_err_response(e)),
        }
        return;
    }

    if method == Method::Post && path == "/api/v1/auth/password" {
        let Some(tok) = extract_bearer(&req).map(str::to_string) else {
            respond(req, json_error(401, "authentication required"));
            return;
        };
        let Ok(current) = storage.authenticate_user_session(&tok) else {
            respond(req, json_error(401, "valid account session required"));
            return;
        };
        let mut body = String::new();
        if let Err(e) = req.as_reader().read_to_string(&mut body) {
            respond(req, json_error(400, &e.to_string()));
            return;
        }
        let parsed: ChangePasswordBody = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => {
                respond(req, json_error(400, &e.to_string()));
                return;
            }
        };
        match storage.change_user_password(
            &current.handle,
            parsed.current_password.as_deref(),
            &parsed.new_password,
            Some(&tok),
        ) {
            Ok(()) => {
                let _ = storage.append_audit_log(
                    &current.handle,
                    "auth.password_change",
                    &current.handle,
                    "ok",
                    serde_json::json!({}),
                );
                respond(req, json_ok(&serde_json::json!({ "updated": true })));
            }
            Err(e) => respond(req, storage_err_response(e)),
        }
        return;
    }

    if method == Method::Post && path == "/api/v1/auth/2fa/setup" {
        let Some(tok) = extract_bearer(&req) else {
            respond(req, json_error(401, "authentication required"));
            return;
        };
        let Ok(current) = storage.authenticate_user_session(tok) else {
            respond(req, json_error(401, "valid account session required"));
            return;
        };
        match storage.begin_totp_setup(&current.handle) {
            Ok((secret, otpauth_uri)) => respond(
                req,
                json_ok(&serde_json::json!({
                    "secret": secret,
                    "otpauth_uri": otpauth_uri,
                })),
            ),
            Err(e) => respond(req, storage_err_response(e)),
        }
        return;
    }

    if method == Method::Post && path == "/api/v1/auth/2fa/enable" {
        let Some(tok) = extract_bearer(&req) else {
            respond(req, json_error(401, "authentication required"));
            return;
        };
        let Ok(current) = storage.authenticate_user_session(tok) else {
            respond(req, json_error(401, "valid account session required"));
            return;
        };
        let mut body = String::new();
        if let Err(e) = req.as_reader().read_to_string(&mut body) {
            respond(req, json_error(400, &e.to_string()));
            return;
        }
        let parsed: TwoFactorCodeBody = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => {
                respond(req, json_error(400, &e.to_string()));
                return;
            }
        };
        match storage.enable_totp(&current.handle, &parsed.code) {
            Ok(recovery_codes) => {
                let _ = storage.append_audit_log(
                    &current.handle,
                    "auth.2fa_enable",
                    &current.handle,
                    "ok",
                    serde_json::json!({}),
                );
                respond(
                    req,
                    json_ok(&serde_json::json!({
                        "enabled": true,
                        "recovery_codes": recovery_codes,
                    })),
                );
            }
            Err(e) => respond(req, storage_err_response(e)),
        }
        return;
    }

    if method == Method::Post && path == "/api/v1/auth/2fa/disable" {
        let Some(tok) = extract_bearer(&req) else {
            respond(req, json_error(401, "authentication required"));
            return;
        };
        let Ok(current) = storage.authenticate_user_session(tok) else {
            respond(req, json_error(401, "valid account session required"));
            return;
        };
        let mut body = String::new();
        if let Err(e) = req.as_reader().read_to_string(&mut body) {
            respond(req, json_error(400, &e.to_string()));
            return;
        }
        let parsed: TwoFactorCodeBody = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => {
                respond(req, json_error(400, &e.to_string()));
                return;
            }
        };
        match storage.disable_totp(&current.handle, &parsed.code) {
            Ok(()) => {
                let _ = storage.append_audit_log(
                    &current.handle,
                    "auth.2fa_disable",
                    &current.handle,
                    "ok",
                    serde_json::json!({}),
                );
                respond(req, json_ok(&serde_json::json!({ "enabled": false })));
            }
            Err(e) => respond(req, storage_err_response(e)),
        }
        return;
    }

    if method == Method::Get && path == "/api/v1/auth/sessions" {
        let Some(tok) = extract_bearer(&req) else {
            respond(req, json_error(401, "authentication required"));
            return;
        };
        let Ok(current) = storage.authenticate_user_session(tok) else {
            respond(req, json_error(401, "valid account session required"));
            return;
        };
        match storage.list_user_sessions(&current.handle, Some(tok)) {
            Ok(list) => respond(req, json_ok(&list)),
            Err(e) => respond(req, json_error(500, &e.to_string())),
        }
        return;
    }

    if method == Method::Post && path == "/api/v1/auth/sessions/revoke-all" {
        let Some(tok) = extract_bearer(&req) else {
            respond(req, json_error(401, "authentication required"));
            return;
        };
        let Ok(current) = storage.authenticate_user_session(tok) else {
            respond(req, json_error(401, "valid account session required"));
            return;
        };
        match storage.revoke_other_user_sessions(&current.handle, tok) {
            Ok(revoked) => {
                let _ = storage.append_audit_log(
                    &current.handle,
                    "auth.sessions_revoke_other",
                    &current.handle,
                    "ok",
                    serde_json::json!({ "revoked": revoked }),
                );
                respond(req, json_ok(&serde_json::json!({ "revoked": revoked })));
            }
            Err(e) => respond(req, json_error(500, &e.to_string())),
        }
        return;
    }

    if path == "/api/v1/users/me/settings" {
        let actor = extract_bearer(&req)
            .and_then(|t| {
                ctx.sessions
                    .lock()
                    .unwrap()
                    .get(t)
                    .map(|u| u.handle.clone())
            })
            .unwrap_or_else(|| "default".to_string());
        if method == Method::Get {
            let settings = ctx
                .user_settings
                .lock()
                .unwrap()
                .get(&actor)
                .cloned()
                .unwrap_or_default();
            respond(req, json_ok(&settings));
            return;
        }
        if method == Method::Put {
            let mut body = String::new();
            if let Err(e) = req.as_reader().read_to_string(&mut body) {
                respond(req, json_error(400, &e.to_string()));
                return;
            }
            let updated: UserSettings = match serde_json::from_str(&body) {
                Ok(v) => v,
                Err(e) => {
                    respond(req, json_error(400, &e.to_string()));
                    return;
                }
            };
            ctx.user_settings
                .lock()
                .unwrap()
                .insert(actor.clone(), updated.clone());
            respond(req, json_ok(&updated));
            return;
        }
    }

    if method == Method::Get {
        if let Some(handle) = path.strip_prefix("/api/v1/users/") {
            if !handle.is_empty() && handle != "me" {
                let Some(account) = storage.get_user_by_handle(handle).ok().flatten() else {
                    respond(
                        req,
                        json_error(404, &format!("developer '@{}' not found", handle)),
                    );
                    return;
                };
                let packages = storage
                    .packages_owned_by(&account.handle)
                    .unwrap_or_default();
                let total_downloads: u64 = packages.iter().map(|p| p.downloads).sum();
                respond(
                    req,
                    json_ok(&serde_json::json!({
                        "handle": account.handle,
                        "name": account.name,
                        "bio": account.bio,
                        "website": account.website,
                        "verified": account.verified,
                        "totp_enabled": account.totp_enabled,
                        "total_downloads": total_downloads,
                        "package_count": packages.len(),
                        "packages": packages,
                    })),
                );
                return;
            }
        }
    }

    // Stats: GET /api/v1/stats
    if method == Method::Get && path == "/api/v1/stats" {
        match storage.class_stats() {
            Ok(stats) => respond(req, json_ok(&stats)),
            Err(e) => respond(req, json_error(500, &e.to_string())),
        }
        return;
    }

    // Search: GET /api/v1/packages or GET /api/v1/search
    if method == Method::Get && (path == "/api/v1/packages" || path == "/api/v1/search") {
        let params = parse_query(query);
        let q = params.get("q").map(String::as_str).unwrap_or("");
        let constraint = params
            .get("constraint")
            .map(String::as_str)
            .filter(|s| !s.is_empty());
        let class_filter = match params
            .get("class")
            .map(String::as_str)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => match raw.parse::<PackageClass>() {
                Ok(c) => Some(c),
                Err(e) => {
                    respond(req, json_error(400, &e.to_string()));
                    return;
                }
            },
            None => None,
        };
        let lim = params
            .get("limit")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(50)
            .min(200);
        match storage.search(q, constraint, class_filter, lim) {
            Ok(res) => respond(req, json_ok(&res)),
            Err(e) => respond(req, json_error(500, &e.to_string())),
        }
        return;
    }

    // Publish Preflight Gatekeeper: POST /api/v1/packages/preflight
    if method == Method::Post && path == "/api/v1/packages/preflight" {
        let bytes = match read_bounded_bytes(req.as_reader(), ctx.max_archive_bytes) {
            Ok(b) => b,
            Err((code, msg)) => {
                respond(req, json_error(code, &msg));
                return;
            }
        };

        let inspected = match inspect_archive_with_limit(&bytes, ctx.max_unpacked_bytes) {
            Ok(i) => i,
            Err(e) => {
                respond(
                    req,
                    json_ok(&serde_json::json!({
                        "ready": false,
                        "steps": [{
                            "id": "archive",
                            "status": "fail",
                            "detail": e.to_string(),
                        }]
                    })),
                );
                return;
            }
        };

        let pkg_name = inspected.manifest.package.name.clone();
        let pkg_vers = inspected.manifest.package.version.clone();
        let effective_class = if inspected.manifest.package.class == PackageClass::Weave {
            inspected.inferred_class
        } else {
            inspected.manifest.package.class
        };

        let mut ready = true;
        let mut steps = Vec::new();

        // 1. Archive & Checksum
        let hdr_cksum = req
            .headers()
            .iter()
            .find(|h| h.field.equiv("X-Loom-Checksum"))
            .map(|h| h.value.as_str().trim().to_string());
        if let Some(ref c) = hdr_cksum {
            if !c.is_empty() && c != &inspected.checksum {
                ready = false;
                steps.push(serde_json::json!({
                    "id": "archive",
                    "status": "fail",
                    "detail": format!("X-Loom-Checksum '{}' != '{}'", c, inspected.checksum),
                }));
            } else {
                steps.push(serde_json::json!({
                    "id": "archive",
                    "status": "ok",
                    "detail": format!("Canonical tar.zst ({})", inspected.checksum),
                }));
            }
        } else {
            steps.push(serde_json::json!({
                "id": "archive",
                "status": "ok",
                "detail": format!("Canonical tar.zst ({})", inspected.checksum),
            }));
        }

        // 2. Classification
        let hdr_class = req
            .headers()
            .iter()
            .find(|h| h.field.equiv("X-Loom-Class"))
            .map(|h| h.value.as_str().trim().to_string());
        if let Some(ref raw_c) = hdr_class {
            match raw_c.parse::<PackageClass>() {
                Ok(pc)
                    if pc == inspected.manifest.package.class || pc == inspected.inferred_class =>
                {
                    steps.push(serde_json::json!({
                        "id": "classification",
                        "status": "ok",
                        "detail": format!("{} ({})", effective_class, inspected.classification_reason),
                    }));
                }
                Ok(pc) => {
                    ready = false;
                    steps.push(serde_json::json!({
                        "id": "classification",
                        "status": "fail",
                        "detail": format!("X-Loom-Class '{}' mismatches '{}'", pc, effective_class),
                    }));
                }
                Err(e) => {
                    ready = false;
                    steps.push(serde_json::json!({
                        "id": "classification",
                        "status": "fail",
                        "detail": e.to_string(),
                    }));
                }
            }
        } else {
            steps.push(serde_json::json!({
                "id": "classification",
                "status": "ok",
                "detail": format!("{} ({})", effective_class, inspected.classification_reason),
            }));
        }

        // 3. Knot Purity
        if effective_class == PackageClass::Knot {
            let text_files = extract_archive_text_files(&bytes).unwrap_or_default();
            let src_vec: Vec<(String, String)> = text_files.into_iter().collect();
            let purity = check_knot_purity(&src_vec);
            if purity.is_empty() {
                steps.push(serde_json::json!({
                    "id": "purity",
                    "status": "ok",
                    "detail": "Pure knot invariants verified (zero state/side effects)",
                }));
            } else {
                ready = false;
                steps.push(serde_json::json!({
                    "id": "purity",
                    "status": "fail",
                    "detail": purity.join("; "),
                }));
            }
        } else {
            steps.push(serde_json::json!({
                "id": "purity",
                "status": "ok",
                "detail": format!("Class '{}' permits temporal state/functions", effective_class),
            }));
        }

        // 4. Immutability & Class Guard
        match storage.get_package_detail(&pkg_name) {
            Ok(detail) => {
                if detail.versions.iter().any(|v| v.vers == pkg_vers) {
                    ready = false;
                    steps.push(serde_json::json!({
                        "id": "immutability",
                        "status": "fail",
                        "detail": format!("{}@{} is already published (immutable)", pkg_name, pkg_vers),
                    }));
                } else {
                    steps.push(serde_json::json!({
                        "id": "immutability",
                        "status": "ok",
                        "detail": format!("Version {} is available for {}", pkg_vers, pkg_name),
                    }));
                }
            }
            Err(_) => {
                steps.push(serde_json::json!({
                    "id": "immutability",
                    "status": "ok",
                    "detail": format!("New package {}@{}", pkg_name, pkg_vers),
                }));
            }
        }

        // 5. Proof Bundle
        if let Some(ref b) = inspected.proof_bundle {
            steps.push(serde_json::json!({
                "id": "proofs",
                "status": "ok",
                "detail": format!("META/proofs.json verified ({})", b.receipt_hash),
            }));
        } else {
            steps.push(serde_json::json!({
                "id": "proofs",
                "status": "warn",
                "detail": "No META/proofs.json attached (run `loom pack --with-proofs`)",
            }));
        }

        // 6. ACL
        match authorize(&req, ctx, "publish", Some(&pkg_name)) {
            Ok(actor) => {
                steps.push(serde_json::json!({
                    "id": "acl",
                    "status": "ok",
                    "detail": format!("Publish authorized for '{}'", actor),
                }));
            }
            Err(_) => {
                ready = false;
                steps.push(serde_json::json!({
                    "id": "acl",
                    "status": "fail",
                    "detail": format!("Publish token or ownership required for '{}'", pkg_name),
                }));
            }
        }

        respond(
            req,
            json_ok(&serde_json::json!({
                "ready": ready,
                "name": pkg_name,
                "version": pkg_vers,
                "checksum": inspected.checksum,
                "class": effective_class,
                "inferred_class": inspected.inferred_class,
                "classification_reason": inspected.classification_reason,
                "steps": steps,
            })),
        );
        return;
    }

    // Publish: PUT /api/v1/packages/new or PUT /api/v1/packages/publish
    if method == Method::Put
        && (path == "/api/v1/packages/new" || path == "/api/v1/packages/publish")
    {
        if ctx.auth_mode == AuthMode::Public {
            respond(
                req,
                json_error(
                    403,
                    "Direct package uploads are disabled on the public registry. Use Add from GitHub instead.",
                ),
            );
            return;
        }
        let raw_tok = extract_bearer(&req);
        if ctx.require_auth && raw_tok.is_none() {
            ctx.metrics
                .auth_failures_total
                .fetch_add(1, Ordering::Relaxed);
            respond(req, json_error(401, "valid bearer token required"));
            return;
        }
        if let Some(tok) = raw_tok {
            if let Err(e) = storage.authenticate_token(tok) {
                ctx.metrics
                    .auth_failures_total
                    .fetch_add(1, Ordering::Relaxed);
                respond(req, storage_err_response(e));
                return;
            }
        }

        let attestation_hdr = req
            .headers()
            .iter()
            .find(|h| h.field.equiv("X-Loom-Attestation"))
            .map(|h| h.value.as_str().to_string());
        let attestation: Option<PackageAttestation> = match attestation_hdr {
            Some(raw) => match serde_json::from_str(&raw) {
                Ok(a) => Some(a),
                Err(e) => {
                    respond(req, json_error(400, &format!("invalid attestation: {}", e)));
                    return;
                }
            },
            None => None,
        };

        let multisig_hdr = req
            .headers()
            .iter()
            .find(|h| h.field.equiv("X-Loom-MultiSig"))
            .map(|h| h.value.as_str().to_string());
        let multisig: Option<loom_core::MultiSigAttestation> = match multisig_hdr {
            Some(raw) => match serde_json::from_str(&raw) {
                Ok(m) => Some(m),
                Err(e) => {
                    respond(req, json_error(400, &format!("invalid multisig: {}", e)));
                    return;
                }
            },
            None => None,
        };

        let bytes = match read_bounded_bytes(req.as_reader(), ctx.max_archive_bytes) {
            Ok(b) => b,
            Err((code, msg)) => {
                respond(req, json_error(code, &msg));
                return;
            }
        };

        let inspected = match inspect_archive_with_limit(&bytes, ctx.max_unpacked_bytes) {
            Ok(i) => i,
            Err(e) => {
                respond(req, json_error(400, &e.to_string()));
                return;
            }
        };
        let pkg_name = inspected.manifest.package.name.clone();
        let pkg_vers = inspected.manifest.package.version.clone();
        if let Some(hdr_cksum) = req
            .headers()
            .iter()
            .find(|h| h.field.equiv("X-Loom-Checksum"))
            .map(|h| h.value.as_str().trim().to_string())
        {
            if !hdr_cksum.is_empty() && hdr_cksum != inspected.checksum {
                respond(
                    req,
                    json_error(
                        400,
                        &format!(
                            "X-Loom-Checksum '{}' does not match archive digest '{}'",
                            hdr_cksum, inspected.checksum
                        ),
                    ),
                );
                return;
            }
        }
        if let Some(hdr_class) = req
            .headers()
            .iter()
            .find(|h| h.field.equiv("X-Loom-Class"))
            .map(|h| h.value.as_str().trim().to_string())
        {
            let parsed_hdr = match hdr_class.parse::<PackageClass>() {
                Ok(c) => c,
                Err(e) => {
                    respond(req, json_error(400, &e.to_string()));
                    return;
                }
            };
            if parsed_hdr != inspected.manifest.package.class
                && parsed_hdr != inspected.inferred_class
            {
                respond(
                    req,
                    json_error(
                        400,
                        &format!(
                            "X-Loom-Class header '{}' does not match veyl.toml class '{}'",
                            parsed_hdr, inspected.manifest.package.class
                        ),
                    ),
                );
                return;
            }
        }

        let actor = match authorize(&req, ctx, "publish", Some(&pkg_name)) {
            Ok(a) => a,
            Err(resp) => {
                respond(req, resp);
                return;
            }
        };

        match storage.publish_with_multisig(&bytes, attestation, multisig) {
            Ok(entry) => {
                if actor != "anonymous" {
                    let _ = storage.add_owner(&pkg_name, &actor);
                }
                let _ = storage.append_audit_log(
                    &actor,
                    "package.publish",
                    &format!("{}@{}", pkg_name, pkg_vers),
                    "ok",
                    serde_json::json!({ "checksum": entry.cksum }),
                );
                respond(req, json_ok(&entry));
            }
            Err(StorageError::AlreadyPublished { name, version }) => {
                respond(
                    req,
                    json_error(
                        409,
                        &format!("{}@{} already exists (immutable)", name, version),
                    ),
                );
            }
            Err(e) => respond(req, storage_err_response(e)),
        }
        return;
    }

    // Advisories: GET/POST /api/v1/advisories
    if path == "/api/v1/advisories" {
        if method == Method::Get {
            match storage.list_advisories() {
                Ok(advs) => respond(req, json_ok(&advs)),
                Err(e) => respond(req, json_error(500, &e.to_string())),
            }
            return;
        }
        if method == Method::Post {
            let actor = match authorize(&req, ctx, "advisory:write", None) {
                Ok(a) => a,
                Err(resp) => {
                    respond(req, resp);
                    return;
                }
            };
            let mut body = String::new();
            if let Err(e) = req.as_reader().read_to_string(&mut body) {
                respond(req, json_error(400, &e.to_string()));
                return;
            }
            let adv: Advisory = match serde_json::from_str(&body) {
                Ok(a) => a,
                Err(e) => {
                    respond(req, json_error(400, &e.to_string()));
                    return;
                }
            };
            match storage.add_advisory(adv) {
                Ok(saved) => {
                    let _ = storage.append_audit_log(
                        &actor,
                        "advisory.add",
                        &saved.id,
                        "ok",
                        serde_json::json!({ "package": saved.package }),
                    );
                    respond(req, json_ok(&saved));
                }
                Err(e) => respond(req, storage_err_response(e)),
            }
            return;
        }
    }

    // Owners: GET/PUT/DELETE /api/v1/owners/<target> and POST /api/v1/owners/<target>/transfer
    if let Some(rest) = path.strip_prefix("/api/v1/owners/") {
        let decoded_rest = rest.replace("%40", "@");
        let trimmed = decoded_rest.trim_matches('/');
        if trimmed.is_empty() {
            respond(req, json_error(400, "missing owner target"));
            return;
        }
        if method == Method::Post && trimmed.ends_with("/transfer") {
            let target = trimmed.trim_end_matches("/transfer");
            let actor = match authorize(&req, ctx, "owner", Some(target)) {
                Ok(a) => a,
                Err(resp) => {
                    respond(req, resp);
                    return;
                }
            };
            let mut body = String::new();
            let _ = req.as_reader().read_to_string(&mut body);
            let parsed: serde_json::Value = match serde_json::from_str(&body) {
                Ok(v) => v,
                Err(e) => {
                    respond(req, json_error(400, &e.to_string()));
                    return;
                }
            };
            let (Some(from), Some(to)) = (parsed["from"].as_str(), parsed["to"].as_str()) else {
                respond(req, json_error(400, "expected { from, to }"));
                return;
            };
            match storage.transfer_owner(target, from, to) {
                Ok(list) => {
                    let _ = storage.append_audit_log(
                        &actor,
                        "owner.transfer",
                        target,
                        "ok",
                        serde_json::json!({ "from": from, "to": to }),
                    );
                    respond(req, json_ok(&list));
                }
                Err(e) => respond(req, json_error(500, &e.to_string())),
            }
            return;
        }

        if method == Method::Get {
            match storage.list_owners(trimmed) {
                Ok(list) => respond(req, json_ok(&list)),
                Err(e) => respond(req, json_error(500, &e.to_string())),
            }
            return;
        }

        if method == Method::Put || method == Method::Delete {
            let actor = match authorize(&req, ctx, "owner", Some(trimmed)) {
                Ok(a) => a,
                Err(resp) => {
                    respond(req, resp);
                    return;
                }
            };
            let mut body = String::new();
            let _ = req.as_reader().read_to_string(&mut body);
            let parsed: serde_json::Value = match serde_json::from_str(&body) {
                Ok(v) => v,
                Err(e) => {
                    respond(req, json_error(400, &e.to_string()));
                    return;
                }
            };
            let Some(owner) = parsed["owner"].as_str() else {
                respond(req, json_error(400, "expected { owner }"));
                return;
            };
            let res = if method == Method::Put {
                storage.add_owner(trimmed, owner)
            } else {
                storage.remove_owner(trimmed, owner)
            };
            match res {
                Ok(list) => {
                    let _ = storage.append_audit_log(
                        &actor,
                        if method == Method::Put {
                            "owner.add"
                        } else {
                            "owner.remove"
                        },
                        trimmed,
                        "ok",
                        serde_json::json!({ "owner": owner }),
                    );
                    respond(req, json_ok(&list));
                }
                Err(e) => respond(req, json_error(500, &e.to_string())),
            }
            return;
        }
    }

    // Package routes: /api/v1/packages/<name>[/<version>/<action>] (supports scoped @org/pkg)
    if let Some(rest) = path.strip_prefix("/api/v1/packages/") {
        let decoded_parts: Vec<String> = rest
            .split('/')
            .map(|s| {
                if let Some(tail) = s.strip_prefix("%40") {
                    format!("@{}", tail)
                } else {
                    s.replace("%40", "@")
                }
            })
            .collect();
        let parts: Vec<&str> = decoded_parts.iter().map(String::as_str).collect();
        let (pkg_name, action_parts): (String, &[&str]) =
            if parts.first().is_some_and(|s| s.starts_with('@')) && parts.len() >= 2 {
                (format!("{}/{}", parts[0], parts[1]), &parts[2..])
            } else if !parts.is_empty() {
                (parts[0].to_string(), &parts[1..])
            } else {
                respond(req, json_error(404, "unknown endpoint"));
                return;
            };
        let name = pkg_name.as_str();
        match action_parts {
            [] if method == Method::Get => match storage.get_package_detail(name) {
                Ok(mut detail) => {
                    let gh_opt = storage
                        .get_latest_github_listing_for_package(name)
                        .ok()
                        .flatten();
                    if let (Some(gh), Some(latest)) = (&gh_opt, detail.versions.last_mut()) {
                        if latest.proof_receipt_hash.is_none() {
                            if let Some(hash) = backfill_github_listing_proof(storage, gh) {
                                latest.proof_receipt_hash = Some(hash);
                            }
                        }
                    }
                    let mut val = serde_json::to_value(&detail).unwrap_or(serde_json::Value::Null);
                    if let Some(gh) = gh_opt {
                        if let Some(obj) = val.as_object_mut() {
                            obj.insert(
                                "github_listing".to_string(),
                                serde_json::to_value(&gh).unwrap_or(serde_json::Value::Null),
                            );
                        }
                    }
                    respond(req, json_ok(&val));
                }
                Err(StorageError::NotFound(m)) => respond(req, json_error(404, &m)),
                Err(e) => respond(req, json_error(500, &e.to_string())),
            },
            ["dependents"] if method == Method::Get => match storage.reverse_dependencies(name) {
                Ok(list) => respond(req, json_ok(&list)),
                Err(e) => respond(req, json_error(500, &e.to_string())),
            },
            ["diff"] if method == Method::Get => {
                let params = parse_query(query);
                let (Some(from_v), Some(to_v)) = (params.get("from"), params.get("to")) else {
                    respond(req, json_error(400, "expected ?from=<ver>&to=<ver>"));
                    return;
                };
                match storage.diff_versions(name, from_v, to_v) {
                    Ok(diff) => respond(req, json_ok(&diff)),
                    Err(e) => respond(req, storage_err_response(e)),
                }
            }
            [version, "graph"] if method == Method::Get => {
                match storage.dependency_graph(name, version) {
                    Ok(graph) => respond(req, json_ok(&graph)),
                    Err(e) => respond(req, storage_err_response(e)),
                }
            }
            [version, "docs"] if method == Method::Get => {
                match build_package_docs_with_veyl_doc(ctx, storage, name, version) {
                    Ok(docs) => respond(req, json_ok(&docs)),
                    Err(e) => respond(req, storage_err_response(e)),
                }
            }
            [version, "docs", "html"] if method == Method::Get => {
                match build_package_docs_with_veyl_doc(ctx, storage, name, version) {
                    Ok(docs) => {
                        if let Some(html) = docs.html {
                            respond(req, html_response(&html));
                        } else {
                            respond(
                                req,
                                json_error(404, "offline HTML docs not available for this version"),
                            );
                        }
                    }
                    Err(e) => respond(req, storage_err_response(e)),
                }
            }
            [version, "download"] if method == Method::Get => {
                match storage.get_archive_bytes(name, version) {
                    Ok(bytes) => {
                        let etag = format!(
                            "\"blake3:{}\"",
                            hex::encode(blake3::hash(&bytes).as_bytes())
                        );
                        let if_none_match = req
                            .headers()
                            .iter()
                            .find(|h| h.field.equiv("If-None-Match"))
                            .map(|h| h.value.as_str().trim().to_string());
                        let etag_hdr = Header::from_bytes(&b"ETag"[..], etag.as_bytes()).unwrap();
                        if if_none_match.as_deref() == Some(etag.as_str())
                            || if_none_match.as_deref() == Some("*")
                        {
                            let _ = req.respond(with_rate_headers(
                                Response::empty(StatusCode(304)).with_header(etag_hdr),
                                limit,
                                remaining,
                            ));
                        } else {
                            let header = Header::from_bytes(
                                &b"Content-Type"[..],
                                &b"application/octet-stream"[..],
                            )
                            .unwrap();
                            let _ = storage.record_download(name, version);
                            let _ = req.respond(with_rate_headers(
                                Response::from_data(bytes)
                                    .with_header(header)
                                    .with_header(etag_hdr),
                                limit,
                                remaining,
                            ));
                        }
                    }
                    Err(StorageError::NotFound(m)) => {
                        if let Ok(Some(listing)) =
                            storage.get_latest_github_listing_for_package(name)
                        {
                            if !listing.download_url.is_empty() {
                                if let Ok(dl_resp) = ureq::get(&listing.download_url)
                                    .header("User-Agent", "veyl-loom-registry")
                                    .call()
                                {
                                    if let Ok(bytes) = dl_resp.into_body().read_to_vec() {
                                        let _ = storage.record_download(name, version);
                                        let header = Header::from_bytes(
                                            &b"Content-Type"[..],
                                            &b"application/octet-stream"[..],
                                        )
                                        .unwrap();
                                        let _ = req.respond(with_rate_headers(
                                            Response::from_data(bytes).with_header(header),
                                            limit,
                                            remaining,
                                        ));
                                        return;
                                    }
                                }
                            }
                        }
                        respond(req, json_error(404, &m));
                    }
                    Err(e) => respond(req, json_error(500, &e.to_string())),
                }
            }
            [version, "yank"] if method == Method::Delete => {
                let actor = match authorize(&req, ctx, "yank", Some(name)) {
                    Ok(a) => a,
                    Err(resp) => {
                        respond(req, resp);
                        return;
                    }
                };
                let params = parse_query(query);
                let undo = params.get("undo").is_some_and(|v| v == "true" || v == "1");
                let mut body = String::new();
                let _ = req.as_reader().read_to_string(&mut body);
                let reason = serde_json::from_str::<YankBody>(&body)
                    .ok()
                    .and_then(|b| b.reason);
                match storage.yank(name, version, !undo, reason) {
                    Ok(entry) => {
                        let _ = storage.append_audit_log(
                            &actor,
                            if undo {
                                "package.unyank"
                            } else {
                                "package.yank"
                            },
                            &format!("{}@{}", name, version),
                            "ok",
                            serde_json::json!({ "yanked": entry.yanked }),
                        );
                        respond(req, json_ok(&entry));
                    }
                    Err(StorageError::NotFound(m)) => {
                        respond(req, json_error(404, &m));
                    }
                    Err(e) => respond(req, json_error(500, &e.to_string())),
                }
            }
            _ => respond(req, json_error(404, "unknown endpoint")),
        }
        return;
    }

    respond(req, json_error(404, "not found"));
}

pub(crate) fn extract_bearer(req: &Request) -> Option<&str> {
    let hdr = req
        .headers()
        .iter()
        .find(|h| h.field.equiv("Authorization"))?;
    hdr.value
        .as_str()
        .trim()
        .strip_prefix("Bearer ")
        .map(str::trim)
}

fn authorize(
    req: &Request,
    ctx: &RequestContext<'_>,
    action: &str,
    target: Option<&str>,
) -> Result<String, Response<std::io::Cursor<Vec<u8>>>> {
    match extract_bearer(req) {
        Some(tok) => {
            if action != "admin" {
                if let Ok(account) = ctx.storage.authenticate_user_session(tok) {
                    return Ok(account.handle);
                }
            }
            match ctx.storage.authorize_token(tok, action, target) {
                Ok(info) => Ok(info.subject),
                Err(e) => {
                    ctx.metrics
                        .auth_failures_total
                        .fetch_add(1, Ordering::Relaxed);
                    Err(storage_err_response(e))
                }
            }
        }
        None if ctx.require_auth => {
            ctx.metrics
                .auth_failures_total
                .fetch_add(1, Ordering::Relaxed);
            Err(json_error(401, "valid bearer token required"))
        }
        None => Ok("anonymous".to_string()),
    }
}

fn read_bounded_bytes(reader: &mut dyn Read, max_bytes: usize) -> Result<Vec<u8>, (u16, String)> {
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    reader
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| (400u16, e.to_string()))?;
    if buf.len() > max_bytes {
        return Err((
            413u16,
            format!("archive exceeds max_archive_bytes ({} bytes)", max_bytes),
        ));
    }
    Ok(buf)
}

pub(crate) fn storage_err_response(err: StorageError) -> Response<std::io::Cursor<Vec<u8>>> {
    match err {
        StorageError::Unauthorized(m) => json_error(401, &m),
        StorageError::Forbidden(m) => json_error(403, &m),
        StorageError::NotFound(m) => json_error(404, &m),
        StorageError::PayloadTooLarge(m) => json_error(413, &m),
        StorageError::AlreadyPublished { name, version } => json_error(
            409,
            &format!("{}@{} already exists (immutable)", name, version),
        ),
        StorageError::ClassChangeConflict { .. } => json_error(409, &err.to_string()),
        StorageError::InvalidInput(m) => json_error(400, &m),
        other => json_error(400, &other.to_string()),
    }
}

pub(crate) fn parse_query(q: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(url_decode(k), url_decode(v));
    }
    map
}

fn url_decode(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn html_response(body: &str) -> Response<std::io::Cursor<Vec<u8>>> {
    let hdr = Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..]).unwrap();
    Response::from_string(body).with_header(hdr)
}

fn asset_response(body: &str, ctype: &str) -> Response<std::io::Cursor<Vec<u8>>> {
    let hdr = Header::from_bytes(&b"Content-Type"[..], ctype.as_bytes()).unwrap();
    Response::from_string(body).with_header(hdr)
}

fn bytes_asset_response(body: &[u8], ctype: &str) -> Response<std::io::Cursor<Vec<u8>>> {
    let hdr = Header::from_bytes(&b"Content-Type"[..], ctype.as_bytes()).unwrap();
    Response::from_data(body.to_vec()).with_header(hdr)
}

pub(crate) fn json_ok<T: serde::Serialize>(val: &T) -> Response<std::io::Cursor<Vec<u8>>> {
    let body = serde_json::to_string_pretty(val).unwrap_or_else(|_| "{}".to_string());
    let hdr = Header::from_bytes(
        &b"Content-Type"[..],
        &b"application/json; charset=utf-8"[..],
    )
    .unwrap();
    Response::from_string(body).with_header(hdr)
}

fn extract_origin(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let (scheme, rest) = trimmed.split_once("://")?;
    let host_port = rest.split('/').next()?.trim();
    if host_port.is_empty() {
        return None;
    }
    Some(format!("{scheme}://{host_port}"))
}

fn with_cors_headers(
    mut resp: Response<std::io::Cursor<Vec<u8>>>,
    cors_origin: Option<&str>,
) -> Response<std::io::Cursor<Vec<u8>>> {
    if let Some(origin) = cors_origin.map(str::trim).filter(|s| !s.is_empty()) {
        for (name, val) in [
            ("Access-Control-Allow-Origin", origin),
            (
                "Access-Control-Allow-Methods",
                "GET, POST, PUT, PATCH, DELETE, OPTIONS",
            ),
            (
                "Access-Control-Allow-Headers",
                "Authorization, Content-Type, X-Loom-Class, X-Loom-Csrf",
            ),
            ("Access-Control-Allow-Credentials", "true"),
            ("Access-Control-Max-Age", "86400"),
            ("Vary", "Origin"),
        ] {
            if let Ok(hdr) = Header::from_bytes(name.as_bytes(), val.as_bytes()) {
                resp = resp.with_header(hdr);
            }
        }
    }
    resp
}

fn maybe_sync_github_oidc_jwks(storage: &ServerStorage, jwt: &str) {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;

    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() != 3 {
        return;
    }
    let Ok(hdr_bytes) = URL_SAFE_NO_PAD.decode(parts[0]) else {
        return;
    };
    let Ok(hdr) = serde_json::from_slice::<serde_json::Value>(&hdr_bytes) else {
        return;
    };
    if hdr["alg"].as_str() != Some("RS256") {
        return;
    }
    let kid_opt = hdr["kid"].as_str();
    if let Ok(existing) = storage.list_oidc_jwks() {
        if let Some(kid) = kid_opt {
            if existing.iter().any(|k| k.kid == kid && k.alg == "RS256") {
                return;
            }
        }
    }

    let Ok(claims_bytes) = URL_SAFE_NO_PAD.decode(parts[1]) else {
        return;
    };
    let Ok(claims) = serde_json::from_slice::<serde_json::Value>(&claims_bytes) else {
        return;
    };
    let env_jwks = std::env::var("LOOM_GITHUB_OIDC_JWKS_URL").ok();
    if claims["iss"].as_str() != Some("https://token.actions.githubusercontent.com")
        && env_jwks.is_none()
    {
        return;
    }

    let jwks_url = env_jwks
        .unwrap_or_else(|| "https://token.actions.githubusercontent.com/.well-known/jwks".into());
    let Ok(resp) = ureq::get(&jwks_url)
        .header("User-Agent", "veyl-loom-registry")
        .config()
        .http_status_as_error(false)
        .build()
        .call()
    else {
        return;
    };
    if !(200..300).contains(&resp.status().as_u16()) {
        return;
    }
    let Ok(jwks_json) = resp.into_body().read_json::<serde_json::Value>() else {
        return;
    };
    if let Some(keys) = jwks_json["keys"].as_array() {
        for key in keys {
            if key["kty"].as_str() == Some("RSA") {
                if let (Some(kid), Some(n), Some(e)) =
                    (key["kid"].as_str(), key["n"].as_str(), key["e"].as_str())
                {
                    let pub_json = serde_json::json!({ "n": n, "e": e }).to_string();
                    let _ = storage.register_oidc_jwk(kid, "RS256", &pub_json);
                }
            }
        }
    }
}

fn try_build_veyl_doc_html(
    data_dir: &std::path::Path,
    cksum: &str,
    pkg_name: &str,
    version: &str,
    files: &BTreeMap<String, String>,
) -> Option<String> {
    let cache_dir = data_dir.join("docs_cache");
    let safe_key = cksum
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect::<String>();
    let cache_file = cache_dir.join(format!("{}.html", safe_key));
    if let Ok(cached) = std::fs::read_to_string(&cache_file) {
        if !cached.trim().is_empty() {
            return Some(cached);
        }
    }
    if !files.keys().any(|k| k.ends_with(".vyl")) {
        return None;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_dir = std::env::temp_dir().join(format!("loom-doc-{}-{}", std::process::id(), nanos));
    let _ = std::fs::create_dir_all(&tmp_dir);
    for (rel, content) in files {
        let clean = rel.trim_start_matches("./").trim_start_matches('/');
        if clean.is_empty() || clean.contains("..") {
            continue;
        }
        let dest = tmp_dir.join(clean);
        if let Some(parent) = dest.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(&dest, content);
    }
    if !tmp_dir.join("veyl.toml").exists() {
        let fallback_toml = format!(
            "[package]\nname = \"{}\"\nversion = \"{}\"\nedition = \"2026\"\n",
            pkg_name, version
        );
        let _ = std::fs::write(tmp_dir.join("veyl.toml"), fallback_toml);
    }
    let out_html = tmp_dir.join("_veyl_doc_out.html");
    let status = std::process::Command::new("veyl")
        .args(["doc", "--format", "html", "-o"])
        .arg(&out_html)
        .arg(&tmp_dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    let html_opt = match status {
        Ok(st) if st.success() => std::fs::read_to_string(&out_html)
            .ok()
            .filter(|s| !s.trim().is_empty()),
        _ => None,
    };
    let _ = std::fs::remove_dir_all(&tmp_dir);
    if let Some(ref html) = html_opt {
        let _ = std::fs::create_dir_all(&cache_dir);
        let _ = std::fs::write(&cache_file, html);
    }
    html_opt
}

fn build_package_docs_with_veyl_doc(
    ctx: &RequestContext<'_>,
    storage: &ServerStorage,
    name: &str,
    version: &str,
) -> Result<loom_storage::PackageDocsResponse, StorageError> {
    let detail = storage.get_package_detail(name)?;
    let entry = detail
        .versions
        .iter()
        .find(|v| v.vers == version)
        .or_else(|| detail.versions.last())
        .ok_or_else(|| StorageError::NotFound(format!("{}@{}", name, version)))?;

    let mut files: BTreeMap<String, String> = match storage.get_archive_bytes(name, &entry.vers) {
        Ok(bytes) => extract_archive_text_files(&bytes).unwrap_or_default(),
        Err(StorageError::NotFound(_)) => BTreeMap::new(),
        Err(e) => return Err(e),
    };

    if files.is_empty() {
        if let Ok(Some(listing)) = storage.get_latest_github_listing_for_package(name) {
            if !listing.download_url.is_empty() {
                if let Ok(dl_resp) = ureq::get(&listing.download_url)
                    .header("User-Agent", "veyl-loom-registry")
                    .call()
                {
                    if let Ok(bytes) = dl_resp.into_body().read_to_vec() {
                        if let Ok(extracted) = extract_archive_text_files(&bytes) {
                            files = extracted;
                        }
                    }
                }
            }
            if files.is_empty() {
                if let Some(owner_repo) = listing
                    .repo_url
                    .trim_end_matches('/')
                    .strip_prefix("https://github.com/")
                {
                    let raw_base = ctx
                        .github_raw_base
                        .unwrap_or("https://raw.githubusercontent.com")
                        .trim_end_matches('/');
                    let sub_prefix = listing
                        .download_url
                        .strip_prefix(&format!(
                            "{}/{}/{}/",
                            raw_base, owner_repo, listing.release_tag
                        ))
                        .and_then(|rest| rest.rsplit_once('/'))
                        .map(|(dir, _)| dir.to_string());
                    for candidate in [
                        "veyl.toml",
                        "README.md",
                        "CHANGELOG.md",
                        "LICENSE",
                        "LICENSE-MIT",
                        "LICENSE-APACHE",
                        "src/lib.vyl",
                    ] {
                        let rel = match &sub_prefix {
                            Some(s) if !s.is_empty() => format!("{}/{}", s, candidate),
                            _ => candidate.to_string(),
                        };
                        let raw_url = format!(
                            "{}/{}/{}/{}",
                            raw_base, owner_repo, listing.release_tag, rel
                        );
                        if let Ok(r) = ureq::get(&raw_url)
                            .header("User-Agent", "veyl-loom-registry")
                            .call()
                        {
                            if (200..300).contains(&r.status().as_u16()) {
                                if let Ok(txt) = r.into_body().read_to_string() {
                                    files.insert(candidate.to_string(), txt);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let mut docs = ServerStorage::build_package_docs_from_files(
        name,
        &entry.vers,
        &detail,
        entry,
        files.clone(),
    );
    if docs.html.is_none() {
        docs.html =
            try_build_veyl_doc_html(storage.data_dir(), &entry.cksum, name, &entry.vers, &files);
    }
    Ok(docs)
}

fn backfill_github_listing_proof(
    storage: &ServerStorage,
    listing: &loom_storage::GitHubPackageListing,
) -> Option<String> {
    let mut proof_hash: Option<String> = None;
    if !listing.download_url.is_empty() {
        if let Ok(resp) = ureq::get(&listing.download_url)
            .header("User-Agent", "veyl-loom-registry")
            .config()
            .http_status_as_error(false)
            .build()
            .call()
        {
            if (200..300).contains(&resp.status().as_u16()) {
                if let Ok(bytes) = resp.into_body().read_to_vec() {
                    if let Ok(files) = extract_archive_text_files(&bytes) {
                        if let Some((_, content)) = files
                            .iter()
                            .find(|(p, _)| p.trim_start_matches("./") == "META/proofs.json")
                        {
                            if serde_json::from_str::<serde_json::Value>(content).is_ok() {
                                proof_hash = Some(format!(
                                    "blake3:{}",
                                    hex::encode(blake3::hash(content.as_bytes()).as_bytes())
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    if proof_hash.is_none() {
        if let Some((base_dir, _)) = listing.download_url.rsplit_once('/') {
            let slug = listing
                .package_name
                .rsplit('/')
                .next()
                .unwrap_or(&listing.package_name);
            for candidate in ["META/proofs.json".to_string(), format!("{}.vylproof", slug)] {
                let url = format!("{}/{}", base_dir, candidate);
                if let Ok(resp) = ureq::get(&url)
                    .header("User-Agent", "veyl-loom-registry")
                    .config()
                    .http_status_as_error(false)
                    .build()
                    .call()
                {
                    if (200..300).contains(&resp.status().as_u16()) {
                        if let Ok(raw) = resp.into_body().read_to_vec() {
                            if serde_json::from_slice::<serde_json::Value>(&raw).is_ok() {
                                proof_hash = Some(format!(
                                    "blake3:{}",
                                    hex::encode(blake3::hash(&raw).as_bytes())
                                ));
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(ref h) = proof_hash {
        let _ =
            storage.update_version_proof_receipt_hash(&listing.package_name, &listing.version, h);
    }
    proof_hash
}

pub(crate) fn json_error(status: u16, msg: &str) -> Response<std::io::Cursor<Vec<u8>>> {
    let body = serde_json::json!({ "error": msg, "status": status }).to_string();
    let hdr = Header::from_bytes(
        &b"Content-Type"[..],
        &b"application/json; charset=utf-8"[..],
    )
    .unwrap();
    Response::from_string(body)
        .with_status_code(StatusCode(status))
        .with_header(hdr)
}
