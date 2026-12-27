//! Self-hostable sparse index, HTTP registry server, RBAC/OIDC auth, metrics, and web portal (`loom-server`).

use loom_core::{inspect_archive_with_limit, Advisory, PackageAttestation, PackageClass};
use loom_storage::{BlobStoreConfig, ServerStorage, ServerStorageConfig, StorageError};
use serde::{Deserialize, Serialize};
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
}

impl Default for ServerConfig {
    fn default() -> Self {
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
        }
    }
}

/// Handle to a running `loom-server` instance.
pub struct ServerHandle {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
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
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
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

struct RequestContext<'a> {
    storage: &'a ServerStorage,
    require_auth: bool,
    max_archive_bytes: usize,
    max_unpacked_bytes: u64,
    metrics: &'a ServerMetrics,
    inflight: &'a AtomicUsize,
    sessions: &'a Mutex<BTreeMap<String, UserProfile>>,
    user_settings: &'a Mutex<BTreeMap<String, UserSettings>>,
}

fn classify_tier(method: &Method, path: &str) -> RateTier {
    if path.starts_with("/api/v1/tokens") || path.starts_with("/api/v1/oidc") {
        return RateTier::Auth;
    }
    match method {
        Method::Get | Method::Head | Method::Options => RateTier::Read,
        _ => RateTier::Write,
    }
}

/// Start `loom-server` on a background thread and return a `ServerHandle`.
pub fn start_server(config: ServerConfig) -> anyhow::Result<ServerHandle> {
    let storage = Arc::new(ServerStorage::open_with_config(ServerStorageConfig {
        data_dir: config.data_dir.clone(),
        blob_store: config.blob_store.clone(),
        max_unpacked_bytes: config.max_unpacked_bytes,
        audit_log_path: config.audit_log_path.clone(),
        strict_knot_purity: config.strict_knot_purity,
        strict_class_immutability: config.strict_class_immutability,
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
                    };
                    handle_request(req, &ctx, limit, remaining);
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
struct UserProfile {
    handle: String,
    name: String,
    email: String,
    provider: String,
    verified: bool,
    avatar_initials: String,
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
    email: String,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
struct TokenAuthBody {
    token: String,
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
    let csp = Header::from_bytes(
        &b"Content-Security-Policy"[..],
        &b"default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'"[..],
    )
    .unwrap();
    resp = resp
        .with_header(cto)
        .with_header(xfo)
        .with_header(ref_pol)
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
        let _ = req.respond(with_rate_headers(resp, limit, remaining));
    };

    // Web UI & static assets
    if method == Method::Get && path == "/" {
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
    if method == Method::Get && path == "/assets/loom-icon.svg" {
        respond(
            req,
            asset_response(loom_web::LOOM_ICON_SVG, "image/svg+xml; charset=utf-8"),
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
        let actor = match authorize(&req, ctx, "admin", None) {
            Ok(a) => a,
            Err(resp) => {
                respond(req, resp);
                return;
            }
        };
        if method == Method::Get {
            match storage.list_tokens() {
                Ok(tokens) => respond(req, json_ok(&tokens)),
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
            match storage.create_token(
                &parsed.name,
                parsed.scopes,
                parsed.subject.as_deref(),
                parsed.ttl_secs,
            ) {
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
            let actor = match authorize(&req, ctx, "admin", None) {
                Ok(a) => a,
                Err(resp) => {
                    respond(req, resp);
                    return;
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
    if method == Method::Post && path == "/api/v1/auth/google" {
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
        let email = parsed.email.trim().to_ascii_lowercase();
        if !email.contains('@') {
            respond(req, json_error(400, "valid Google email address required"));
            return;
        }
        let handle = email
            .split('@')
            .next()
            .unwrap_or("user")
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .collect::<String>();
        let display_name = parsed
            .name
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| handle.clone());
        let initials: String = display_name
            .split_whitespace()
            .filter_map(|w| w.chars().next())
            .take(2)
            .collect::<String>()
            .to_ascii_uppercase();
        let profile = UserProfile {
            handle: handle.clone(),
            name: display_name,
            email: email.clone(),
            provider: "google".to_string(),
            verified: true,
            avatar_initials: if initials.is_empty() {
                "VL".to_string()
            } else {
                initials
            },
        };
        let scopes = vec![
            "read".to_string(),
            "publish".to_string(),
            "yank".to_string(),
            "admin".to_string(),
        ];
        match storage.create_token(
            &format!("google-{}", handle),
            scopes,
            Some(&email),
            Some(86_400),
        ) {
            Ok(created) => {
                ctx.sessions
                    .lock()
                    .unwrap()
                    .insert(created.token.clone(), profile.clone());
                let _ = storage.append_audit_log(
                    &handle,
                    "auth.google",
                    &email,
                    "ok",
                    serde_json::json!({ "provider": "google" }),
                );
                respond(
                    req,
                    json_ok(&serde_json::json!({
                        "user": profile,
                        "token": created.token,
                        "provider": "google",
                    })),
                );
            }
            Err(e) => respond(req, storage_err_response(e)),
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
                        format!("{}@loom.veyll.org", handle)
                    },
                    provider: "api-token".to_string(),
                    verified: true,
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
        }
        respond(req, json_ok(&serde_json::json!({ "logged_out": true })));
        return;
    }

    if method == Method::Get && path == "/api/v1/auth/me" {
        let Some(tok) = extract_bearer(&req) else {
            respond(req, json_error(401, "authentication required"));
            return;
        };
        let profile = ctx.sessions.lock().unwrap().get(tok).cloned().or_else(|| {
            storage.authenticate_token(tok).ok().map(|info| {
                let h = if info.subject.trim().is_empty() {
                    info.name.clone()
                } else {
                    info.subject
                };
                UserProfile {
                    handle: h.clone(),
                    name: info.name,
                    email: format!("{}@loom.veyll.org", h),
                    provider: "api-token".to_string(),
                    verified: true,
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
        let packages = storage
            .search("", None, None, 200)
            .map(|r| r.packages)
            .unwrap_or_default();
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
                let packages = storage
                    .search("", None, None, 200)
                    .map(|r| r.packages)
                    .unwrap_or_default();
                let total_downloads: u64 = packages.iter().map(|p| p.downloads).sum();
                respond(
                    req,
                    json_ok(&serde_json::json!({
                        "handle": handle,
                        "verified": true,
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

    // Publish: PUT /api/v1/packages/new or PUT /api/v1/packages/publish
    if method == Method::Put
        && (path == "/api/v1/packages/new" || path == "/api/v1/packages/publish")
    {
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
        let trimmed = rest.trim_matches('/');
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
        let parts: Vec<&str> = rest.split('/').collect();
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
                Ok(detail) => respond(req, json_ok(&detail)),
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
                match storage.package_docs(name, version) {
                    Ok(docs) => respond(req, json_ok(&docs)),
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
                            let _ = req.respond(with_rate_headers(
                                Response::from_data(bytes)
                                    .with_header(header)
                                    .with_header(etag_hdr),
                                limit,
                                remaining,
                            ));
                        }
                    }
                    Err(StorageError::NotFound(m)) => respond(req, json_error(404, &m)),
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
                    Err(StorageError::NotFound(m)) => respond(req, json_error(404, &m)),
                    Err(e) => respond(req, json_error(500, &e.to_string())),
                }
            }
            _ => respond(req, json_error(404, "unknown endpoint")),
        }
        return;
    }

    respond(req, json_error(404, "not found"));
}

fn extract_bearer(req: &Request) -> Option<&str> {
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
        Some(tok) => match ctx.storage.authorize_token(tok, action, target) {
            Ok(info) => Ok(info.subject),
            Err(e) => {
                ctx.metrics
                    .auth_failures_total
                    .fetch_add(1, Ordering::Relaxed);
                Err(storage_err_response(e))
            }
        },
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

fn storage_err_response(err: StorageError) -> Response<std::io::Cursor<Vec<u8>>> {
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

fn parse_query(q: &str) -> BTreeMap<String, String> {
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

fn json_ok<T: serde::Serialize>(val: &T) -> Response<std::io::Cursor<Vec<u8>>> {
    let body = serde_json::to_string_pretty(val).unwrap_or_else(|_| "{}".to_string());
    let hdr = Header::from_bytes(
        &b"Content-Type"[..],
        &b"application/json; charset=utf-8"[..],
    )
    .unwrap();
    Response::from_string(body).with_header(hdr)
}

fn json_error(status: u16, msg: &str) -> Response<std::io::Cursor<Vec<u8>>> {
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
