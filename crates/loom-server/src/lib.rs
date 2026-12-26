//! Self-hostable sparse index & HTTP registry server (`loom-server`) for **Loom**.

use loom_core::{Advisory, PackageAttestation};
use loom_storage::{ServerStorage, StorageError};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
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
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:7420".to_string(),
            data_dir: PathBuf::from("./loom-data"),
            require_auth: false,
            bootstrap_token: None,
            rate_limit_per_min: 600,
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

struct RateLimiter {
    limit: u32,
    windows: Mutex<BTreeMap<String, (Instant, u32)>>,
}

impl RateLimiter {
    fn new(limit: u32) -> Self {
        Self {
            limit,
            windows: Mutex::new(BTreeMap::new()),
        }
    }

    fn allow(&self, key: &str) -> bool {
        if self.limit == 0 {
            return true;
        }
        let mut map = self.windows.lock().unwrap();
        let now = Instant::now();
        let entry = map.entry(key.to_string()).or_insert_with(|| (now, 0));
        if now.duration_since(entry.0) >= Duration::from_secs(60) {
            *entry = (now, 1);
            true
        } else if entry.1 < self.limit {
            entry.1 += 1;
            true
        } else {
            false
        }
    }
}

/// Start `loom-server` on a background thread and return a `ServerHandle`.
pub fn start_server(config: ServerConfig) -> anyhow::Result<ServerHandle> {
    let storage = Arc::new(ServerStorage::open(&config.data_dir)?);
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
    let limiter = Arc::new(RateLimiter::new(config.rate_limit_per_min));
    let require_auth = config.require_auth;

    let thread = std::thread::spawn(move || {
        while !shutdown_clone.load(Ordering::SeqCst) {
            match server.recv_timeout(Duration::from_millis(100)) {
                Ok(Some(req)) => {
                    let remote_ip = req
                        .remote_addr()
                        .map(|a| a.ip().to_string())
                        .unwrap_or_else(|| "unknown".to_string());
                    if !limiter.allow(&remote_ip) {
                        let retry_hdr =
                            Header::from_bytes(&b"Retry-After"[..], &b"60"[..]).unwrap();
                        let _ = req
                            .respond(json_error(429, "rate limit exceeded").with_header(retry_hdr));
                        continue;
                    }
                    handle_request(req, &storage, require_auth);
                }
                Ok(None) => {}
                Err(_) => break,
            }
        }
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

fn handle_request(mut req: Request, storage: &ServerStorage, require_auth: bool) {
    let full_url = req.url().to_string();
    let (path, query) = match full_url.split_once('?') {
        Some((p, q)) => (p, q),
        None => (full_url.as_str(), ""),
    };
    let method = req.method().clone();

    // Web UI & static assets
    if method == Method::Get && path == "/" {
        let _ = req.respond(html_response(loom_web::INDEX_HTML));
        return;
    }
    if method == Method::Get && path == "/assets/loom.css" {
        let _ = req.respond(asset_response(
            loom_web::STYLE_CSS,
            "text/css; charset=utf-8",
        ));
        return;
    }
    if method == Method::Get && path == "/assets/loom.js" {
        let _ = req.respond(asset_response(
            loom_web::APP_JS,
            "application/javascript; charset=utf-8",
        ));
        return;
    }
    if method == Method::Get && path == "/assets/loom-icon.svg" {
        let _ = req.respond(asset_response(
            loom_web::LOOM_ICON_SVG,
            "image/svg+xml; charset=utf-8",
        ));
        return;
    }
    if method == Method::Get && path == "/assets/vylpkg-icon.svg" {
        let _ = req.respond(asset_response(
            loom_web::VYLPKG_ICON_SVG,
            "image/svg+xml; charset=utf-8",
        ));
        return;
    }

    // Health
    if method == Method::Get && path == "/health" {
        match storage.health_stats() {
            Ok(stats) => {
                let _ = req.respond(json_ok(&stats));
            }
            Err(e) => {
                let _ = req.respond(json_error(500, &e.to_string()));
            }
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
            let _ = req.respond(json_error(404, "missing package name"));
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
                    let _ = req.respond(Response::empty(StatusCode(304)).with_header(etag_hdr));
                } else {
                    let _ = req.respond(
                        asset_response(&ndjson, "application/x-ndjson; charset=utf-8")
                            .with_header(etag_hdr),
                    );
                }
            }
            Ok(None) => {
                let _ = req.respond(json_error(404, "package not in index"));
            }
            Err(e) => {
                let _ = req.respond(json_error(500, &e.to_string()));
            }
        }
        return;
    }

    // Search: GET /api/v1/packages
    if method == Method::Get && path == "/api/v1/packages" {
        let params = parse_query(query);
        let q = params.get("q").map(String::as_str).unwrap_or("");
        let constraint = params
            .get("constraint")
            .map(String::as_str)
            .filter(|s| !s.is_empty());
        let limit = params
            .get("limit")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(50)
            .min(200);
        match storage.search(q, constraint, limit) {
            Ok(res) => {
                let _ = req.respond(json_ok(&res));
            }
            Err(e) => {
                let _ = req.respond(json_error(500, &e.to_string()));
            }
        }
        return;
    }

    // Publish: PUT /api/v1/packages/new
    if method == Method::Put && path == "/api/v1/packages/new" {
        if require_auth && !is_authorized(&req, storage) {
            let _ = req.respond(json_error(401, "valid bearer token required"));
            return;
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
                    let _ = req.respond(json_error(400, &format!("invalid attestation: {}", e)));
                    return;
                }
            },
            None => None,
        };

        let mut bytes = Vec::new();
        if let Err(e) = req.as_reader().read_to_end(&mut bytes) {
            let _ = req.respond(json_error(400, &e.to_string()));
            return;
        }
        match storage.publish(&bytes, attestation) {
            Ok(entry) => {
                let _ = req.respond(json_ok(&entry));
            }
            Err(StorageError::AlreadyPublished { name, version }) => {
                let _ = req.respond(json_error(
                    409,
                    &format!("{}@{} already exists (immutable)", name, version),
                ));
            }
            Err(e) => {
                let _ = req.respond(json_error(400, &e.to_string()));
            }
        }
        return;
    }

    // Advisories: GET/POST /api/v1/advisories
    if path == "/api/v1/advisories" {
        if method == Method::Get {
            match storage.list_advisories() {
                Ok(advs) => {
                    let _ = req.respond(json_ok(&advs));
                }
                Err(e) => {
                    let _ = req.respond(json_error(500, &e.to_string()));
                }
            }
            return;
        }
        if method == Method::Post {
            if require_auth && !is_authorized(&req, storage) {
                let _ = req.respond(json_error(401, "valid bearer token required"));
                return;
            }
            let mut body = String::new();
            if let Err(e) = req.as_reader().read_to_string(&mut body) {
                let _ = req.respond(json_error(400, &e.to_string()));
                return;
            }
            let adv: Advisory = match serde_json::from_str(&body) {
                Ok(a) => a,
                Err(e) => {
                    let _ = req.respond(json_error(400, &e.to_string()));
                    return;
                }
            };
            match storage.add_advisory(adv) {
                Ok(saved) => {
                    let _ = req.respond(json_ok(&saved));
                }
                Err(e) => {
                    let _ = req.respond(json_error(500, &e.to_string()));
                }
            }
            return;
        }
    }

    // Owners: GET/PUT/DELETE /api/v1/owners/<target> and POST /api/v1/owners/<target>/transfer
    if let Some(rest) = path.strip_prefix("/api/v1/owners/") {
        let trimmed = rest.trim_matches('/');
        if trimmed.is_empty() {
            let _ = req.respond(json_error(400, "missing owner target"));
            return;
        }
        if method == Method::Post && trimmed.ends_with("/transfer") {
            if require_auth && !is_authorized(&req, storage) {
                let _ = req.respond(json_error(401, "valid bearer token required"));
                return;
            }
            let target = trimmed.trim_end_matches("/transfer");
            let mut body = String::new();
            let _ = req.as_reader().read_to_string(&mut body);
            let parsed: serde_json::Value = match serde_json::from_str(&body) {
                Ok(v) => v,
                Err(e) => {
                    let _ = req.respond(json_error(400, &e.to_string()));
                    return;
                }
            };
            let (Some(from), Some(to)) = (parsed["from"].as_str(), parsed["to"].as_str()) else {
                let _ = req.respond(json_error(400, "expected { from, to }"));
                return;
            };
            match storage.transfer_owner(target, from, to) {
                Ok(list) => {
                    let _ = req.respond(json_ok(&list));
                }
                Err(e) => {
                    let _ = req.respond(json_error(500, &e.to_string()));
                }
            }
            return;
        }

        if method == Method::Get {
            match storage.list_owners(trimmed) {
                Ok(list) => {
                    let _ = req.respond(json_ok(&list));
                }
                Err(e) => {
                    let _ = req.respond(json_error(500, &e.to_string()));
                }
            }
            return;
        }

        if method == Method::Put || method == Method::Delete {
            if require_auth && !is_authorized(&req, storage) {
                let _ = req.respond(json_error(401, "valid bearer token required"));
                return;
            }
            let mut body = String::new();
            let _ = req.as_reader().read_to_string(&mut body);
            let parsed: serde_json::Value = match serde_json::from_str(&body) {
                Ok(v) => v,
                Err(e) => {
                    let _ = req.respond(json_error(400, &e.to_string()));
                    return;
                }
            };
            let Some(owner) = parsed["owner"].as_str() else {
                let _ = req.respond(json_error(400, "expected { owner }"));
                return;
            };
            let res = if method == Method::Put {
                storage.add_owner(trimmed, owner)
            } else {
                storage.remove_owner(trimmed, owner)
            };
            match res {
                Ok(list) => {
                    let _ = req.respond(json_ok(&list));
                }
                Err(e) => {
                    let _ = req.respond(json_error(500, &e.to_string()));
                }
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
                let _ = req.respond(json_error(404, "unknown endpoint"));
                return;
            };
        let name = pkg_name.as_str();
        match action_parts {
            [] if method == Method::Get => match storage.get_package_detail(name) {
                Ok(detail) => {
                    let _ = req.respond(json_ok(&detail));
                }
                Err(StorageError::NotFound(m)) => {
                    let _ = req.respond(json_error(404, &m));
                }
                Err(e) => {
                    let _ = req.respond(json_error(500, &e.to_string()));
                }
            },
            [version, "download"] if method == Method::Get => {
                match storage.get_archive_bytes(name, version) {
                    Ok(bytes) => {
                        let header = Header::from_bytes(
                            &b"Content-Type"[..],
                            &b"application/octet-stream"[..],
                        )
                        .unwrap();
                        let _ = req.respond(Response::from_data(bytes).with_header(header));
                    }
                    Err(StorageError::NotFound(m)) => {
                        let _ = req.respond(json_error(404, &m));
                    }
                    Err(e) => {
                        let _ = req.respond(json_error(500, &e.to_string()));
                    }
                }
            }
            [version, "yank"] if method == Method::Delete => {
                if require_auth && !is_authorized(&req, storage) {
                    let _ = req.respond(json_error(401, "valid bearer token required"));
                    return;
                }
                let params = parse_query(query);
                let undo = params.get("undo").is_some_and(|v| v == "true" || v == "1");
                let mut body = String::new();
                let _ = req.as_reader().read_to_string(&mut body);
                let reason = serde_json::from_str::<YankBody>(&body)
                    .ok()
                    .and_then(|b| b.reason);
                match storage.yank(name, version, !undo, reason) {
                    Ok(entry) => {
                        let _ = req.respond(json_ok(&entry));
                    }
                    Err(StorageError::NotFound(m)) => {
                        let _ = req.respond(json_error(404, &m));
                    }
                    Err(e) => {
                        let _ = req.respond(json_error(500, &e.to_string()));
                    }
                }
            }
            _ => {
                let _ = req.respond(json_error(404, "unknown endpoint"));
            }
        }
        return;
    }

    let _ = req.respond(json_error(404, "not found"));
}

fn is_authorized(req: &Request, storage: &ServerStorage) -> bool {
    let Some(hdr) = req
        .headers()
        .iter()
        .find(|h| h.field.equiv("Authorization"))
    else {
        return false;
    };
    let val = hdr.value.as_str().trim();
    let Some(tok) = val.strip_prefix("Bearer ") else {
        return false;
    };
    storage.verify_token(tok.trim()).unwrap_or(false)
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
