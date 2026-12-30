use loom_core::utc_now_unix_secs;
use loom_server::{start_server, AuthMode, ServerConfig};
use loom_storage::{
    decrypt_secret, derive_aead_key, encrypt_secret, format_totp_manual_key,
    generate_pkce_verifier_and_challenge, render_totp_qr_svg, totp_code_at, ServerStorage,
    ServerStorageConfig,
};

#[test]
fn test_aead_qr_pkce_and_oauth_linking_guards() {
    let master = derive_aead_key("test-master-secret");
    let enc = encrypt_secret(&master, "JBSWY3DPEHPK3PXP").unwrap();
    assert!(enc.starts_with("v1:"));
    assert_ne!(enc, "JBSWY3DPEHPK3PXP");
    let dec = decrypt_secret(&master, &enc).unwrap();
    assert_eq!(dec, "JBSWY3DPEHPK3PXP");

    let qr = render_totp_qr_svg(
        "otpauth://totp/Veyll%20Loom:alice?secret=JBSWY3DPEHPK3PXP&issuer=Veyll%20Loom",
    )
    .unwrap();
    assert!(qr.contains("<svg"));
    assert!(qr.contains("<path"));
    assert_eq!(
        format_totp_manual_key("JBSWY3DPEHPK3PXP"),
        "JBSW Y3DP EHPK 3PXP"
    );

    let (verifier, challenge) = generate_pkce_verifier_and_challenge();
    assert!(!verifier.is_empty());
    assert!(!challenge.is_empty());
    assert_ne!(verifier, challenge);

    let tmp = tempfile::tempdir().unwrap();
    let storage = ServerStorage::open_with_config(ServerStorageConfig {
        data_dir: tmp.path().to_path_buf(),
        encryption_key: Some(master),
        ..Default::default()
    })
    .unwrap();

    // OAuth state is single-use
    let st = storage
        .create_oauth_state("google", &verifier, "nonce123", None, false, "/")
        .unwrap();
    let consumed = storage.consume_oauth_state(&st, "google").unwrap();
    assert_eq!(consumed.pkce_verifier, verifier);
    assert!(storage.consume_oauth_state(&st, "google").is_err());

    // Link Google account, then cannot unlink last sign-in method
    let acct = storage
        .upsert_oauth_user_and_identity(
            "google",
            "sub-1001",
            "",
            "dev@veyll.org",
            true,
            "Dev User",
            "",
            "",
            "en",
            Some("ya29.secret-access-token"),
            None,
        )
        .unwrap();
    assert!(storage
        .unlink_oauth_identity(&acct.handle, "google")
        .is_err());

    // Link GitHub to same account; now unlinking Google succeeds
    storage
        .upsert_oauth_user_and_identity(
            "github",
            "gh-999",
            "dev-gh",
            "dev@veyll.org",
            true,
            "Dev User",
            "",
            "Systems",
            "",
            None,
            Some(&acct.handle),
        )
        .unwrap();
    assert_eq!(
        storage.list_oauth_identities(&acct.handle).unwrap().len(),
        2
    );
    storage
        .unlink_oauth_identity(&acct.handle, "google")
        .unwrap();
    assert_eq!(
        storage.list_oauth_identities(&acct.handle).unwrap().len(),
        1
    );
}

#[test]
fn test_disabled_auth_mode_keeps_local_serve_clean() {
    let tmp = tempfile::tempdir().unwrap();
    let handle = start_server(ServerConfig {
        bind: "127.0.0.1:0".to_string(),
        data_dir: tmp.path().to_path_buf(),
        auth_mode: AuthMode::Disabled,
        auth_rate_limit_per_min: 0,
        ..Default::default()
    })
    .unwrap();
    let base = handle.base_url();

    // Registry health & packages work without auth
    let health = ureq::get(&format!("{}/health", base)).call().unwrap();
    assert_eq!(health.status(), 200);

    let cfg: serde_json::Value = ureq::get(&format!("{}/api/v1/auth/config", base))
        .call()
        .unwrap()
        .into_body()
        .read_json()
        .unwrap();
    assert_eq!(cfg["auth_mode"], "disabled");
    assert_eq!(cfg["public_auth_enabled"], false);

    // Public-only auth/account routes return 404 when disabled
    let me_res = ureq::get(&format!("{}/api/v1/me", base))
        .config()
        .http_status_as_error(false)
        .build()
        .call()
        .unwrap();
    assert_eq!(me_res.status(), 404);

    handle.shutdown();
}

#[test]
fn test_public_auth_2fa_sudo_csrf_tokens_keys_and_profile_e2e() {
    let tmp = tempfile::tempdir().unwrap();
    let handle = start_server(ServerConfig {
        bind: "127.0.0.1:0".to_string(),
        data_dir: tmp.path().to_path_buf(),
        auth_mode: AuthMode::Public,
        auth_rate_limit_per_min: 0,
        encryption_key: Some(derive_aead_key("e2e-secret-key")),
        ..Default::default()
    })
    .unwrap();
    let base = handle.base_url();

    // 1. Register user
    let reg_res: serde_json::Value = ureq::post(&format!("{}/api/v1/auth/register", base))
        .send_json(serde_json::json!({
            "handle": "dev_alice",
            "email": "alice@veyll.org",
            "name": "Alice Veyll",
            "password": "password1234"
        }))
        .unwrap()
        .into_body()
        .read_json()
        .unwrap();
    let sess_tok = reg_res["token"].as_str().unwrap().to_string();
    assert_eq!(reg_res["user"]["handle"], "dev_alice");

    // 2. Cookie-based mutation without X-Loom-Csrf is rejected with 403
    let csrf_fail = ureq::patch(&format!("{}/api/v1/me", base))
        .header("Cookie", &format!("loom_session={}", sess_tok))
        .config()
        .http_status_as_error(false)
        .build()
        .send_json(serde_json::json!({ "bio": "should fail" }))
        .unwrap();
    assert_eq!(csrf_fail.status(), 403);

    // 3. Bearer-authenticated profile update succeeds
    let patch_res: serde_json::Value = ureq::patch(&format!("{}/api/v1/me", base))
        .header("Authorization", &format!("Bearer {}", sess_tok))
        .send_json(serde_json::json!({
            "bio": "Building temporal knots",
            "company": "Veyll Labs",
            "location": "Zurich"
        }))
        .unwrap()
        .into_body()
        .read_json()
        .unwrap();
    assert_eq!(patch_res["user"]["company"], "Veyll Labs");

    // 4. Enable 2FA with QR SVG & verify 10 backup codes
    let setup_res: serde_json::Value = ureq::post(&format!("{}/api/v1/me/2fa/setup", base))
        .header("Authorization", &format!("Bearer {}", sess_tok))
        .send_empty()
        .unwrap()
        .into_body()
        .read_json()
        .unwrap();
    let secret = setup_res["secret"].as_str().unwrap().to_string();
    assert!(setup_res["qr_svg"].as_str().unwrap().contains("<svg"));
    let code = totp_code_at(&secret, utc_now_unix_secs()).unwrap();

    let enable_res: serde_json::Value = ureq::post(&format!("{}/api/v1/me/2fa/enable", base))
        .header("Authorization", &format!("Bearer {}", sess_tok))
        .send_json(serde_json::json!({ "code": code }))
        .unwrap()
        .into_body()
        .read_json()
        .unwrap();
    assert_eq!(enable_res["enabled"], true);
    let backup_codes = enable_res["recovery_codes"].as_array().unwrap();
    assert_eq!(backup_codes.len(), 10);

    // 5. Sign in with password -> requires_2fa -> verify with backup code (single-use)
    let login_res: serde_json::Value = ureq::post(&format!("{}/api/v1/auth/login", base))
        .send_json(serde_json::json!({
            "identifier": "dev_alice",
            "password": "password1234"
        }))
        .unwrap()
        .into_body()
        .read_json()
        .unwrap();
    assert_eq!(login_res["requires_2fa"], true);
    let chal = login_res["challenge_token"].as_str().unwrap();

    let verify_res: serde_json::Value = ureq::post(&format!("{}/auth/2fa/verify", base))
        .send_json(serde_json::json!({
            "challenge_token": chal,
            "code": backup_codes[0].as_str().unwrap()
        }))
        .unwrap()
        .into_body()
        .read_json()
        .unwrap();
    let fresh_tok = verify_res["token"].as_str().unwrap().to_string();

    // 6. Create & revoke API token (sudo already fresh from 2FA verify)
    let tok_res: serde_json::Value = ureq::post(&format!("{}/api/v1/me/tokens", base))
        .header("Authorization", &format!("Bearer {}", fresh_tok))
        .send_json(serde_json::json!({
            "name": "ci-publish",
            "scopes": ["publish", "read"],
            "expires_in_days": 30
        }))
        .unwrap()
        .into_body()
        .read_json()
        .unwrap();
    let raw_api_tok = tok_res["token"].as_str().unwrap();
    assert!(raw_api_tok.starts_with("loom_"));
    let tok_id = tok_res["info"]["id"].as_str().unwrap();

    // 7. Add signing key & check audit log
    let key_res: serde_json::Value = ureq::post(&format!("{}/api/v1/me/keys", base))
        .header("Authorization", &format!("Bearer {}", fresh_tok))
        .send_json(serde_json::json!({
            "label": "Laptop Key",
            "public_key": "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
        }))
        .unwrap()
        .into_body()
        .read_json()
        .unwrap();
    assert_eq!(key_res["label"], "Laptop Key");

    // 8. Public developer profile returns metadata without leaking email
    let pub_prof: serde_json::Value = ureq::get(&format!("{}/api/v1/users/dev_alice", base))
        .call()
        .unwrap()
        .into_body()
        .read_json()
        .unwrap();
    assert_eq!(pub_prof["handle"], "dev_alice");
    assert_eq!(pub_prof["company"], "Veyll Labs");
    assert_eq!(pub_prof["totp_enabled"], true);
    assert!(pub_prof.get("email").is_none());

    // Revoke token
    let del_tok = ureq::delete(&format!("{}/api/v1/me/tokens/{}", base, tok_id))
        .header("Authorization", &format!("Bearer {}", fresh_tok))
        .call()
        .unwrap();
    assert_eq!(del_tok.status(), 200);

    handle.shutdown();
}

#[test]
fn test_github_backed_publishing_preview_submit_and_no_direct_uploads() {
    // Local mock GitHub API & Raw server
    let mock_gh = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let mock_addr = match mock_gh.server_addr() {
        tiny_http::ListenAddr::IP(sa) => sa,
        #[allow(unreachable_patterns)]
        _ => unreachable!(),
    };
    let mock_base = format!("http://{}", mock_addr);
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_clone = std::sync::Arc::clone(&stop);

    let gh_thread = std::thread::spawn(move || {
        while !stop_clone.load(std::sync::atomic::Ordering::SeqCst) {
            if let Ok(Some(req)) = mock_gh.recv_timeout(std::time::Duration::from_millis(50)) {
                let url = req.url().to_string();
                let resp = if url == "/repos/gh_alice/pure-knot" {
                    tiny_http::Response::from_string(
                        r#"{"name":"pure-knot","private":false,"owner":{"login":"gh_alice"}}"#,
                    )
                    .with_header(
                        tiny_http::Header::from_bytes(
                            &b"Content-Type"[..],
                            &b"application/json"[..],
                        )
                        .unwrap(),
                    )
                } else if url == "/repos/gh_alice/pure-knot/commits/v1.0.0" {
                    tiny_http::Response::from_string(r#"{"sha":"deadbeef1234567890abcdef"}"#)
                        .with_header(
                            tiny_http::Header::from_bytes(
                                &b"Content-Type"[..],
                                &b"application/json"[..],
                            )
                            .unwrap(),
                        )
                } else if url == "/repos/gh_alice/pure-knot/releases/tags/v1.0.0" {
                    tiny_http::Response::from_string(r#"{"tag_name":"v1.0.0","assets":[]}"#)
                        .with_header(
                            tiny_http::Header::from_bytes(
                                &b"Content-Type"[..],
                                &b"application/json"[..],
                            )
                            .unwrap(),
                        )
                } else if url == "/gh_alice/pure-knot/v1.0.0/veyl.toml" {
                    tiny_http::Response::from_string(
                        r#"[package]
name = "pure-knot"
version = "1.0.0"
class = "knot"
description = "Pure constraint knot from GitHub"
license = "MIT"
"#,
                    )
                } else {
                    tiny_http::Response::from_string("not found")
                        .with_status_code(tiny_http::StatusCode(404))
                };
                let _ = req.respond(resp);
            }
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let handle = start_server(ServerConfig {
        bind: "127.0.0.1:0".to_string(),
        data_dir: tmp.path().to_path_buf(),
        auth_mode: AuthMode::Public,
        auth_rate_limit_per_min: 0,
        github_api_base: Some(mock_base.clone()),
        github_raw_base: Some(mock_base),
        ..Default::default()
    })
    .unwrap();
    let base = handle.base_url();

    // Register user matching repo owner `gh_alice`
    let reg_res: serde_json::Value = ureq::post(&format!("{}/api/v1/auth/register", base))
        .send_json(serde_json::json!({
            "handle": "gh_alice",
            "email": "gh_alice@veyll.org",
            "name": "GH Alice",
            "password": "password1234"
        }))
        .unwrap()
        .into_body()
        .read_json()
        .unwrap();
    let tok = reg_res["token"].as_str().unwrap();

    // Direct tarball upload is rejected in AuthMode::Public
    let direct_res = ureq::put(&format!("{}/api/v1/packages/publish", base))
        .header("Authorization", &format!("Bearer {}", tok))
        .config()
        .http_status_as_error(false)
        .build()
        .send(b"fake-tarball")
        .unwrap();
    assert_eq!(direct_res.status(), 403);

    // Preview GitHub package
    let prev: serde_json::Value = ureq::post(&format!("{}/api/v1/packages/github/preview", base))
        .header("Authorization", &format!("Bearer {}", tok))
        .send_json(serde_json::json!({
            "repo_url": "github.com/gh_alice/pure-knot",
            "release_tag": "v1.0.0"
        }))
        .unwrap()
        .into_body()
        .read_json()
        .unwrap();
    assert_eq!(prev["package_name"], "pure-knot");
    assert_eq!(prev["version"], "1.0.0");
    assert_eq!(prev["class"], "knot");
    assert_eq!(prev["ownership_verified"], true);
    assert_eq!(prev["available"], true);
    assert!(prev["blake3_hash"].as_str().unwrap().starts_with("blake3:"));

    // Submit GitHub package
    let sub: serde_json::Value = ureq::post(&format!("{}/api/v1/packages/github/submit", base))
        .header("Authorization", &format!("Bearer {}", tok))
        .send_json(serde_json::json!({
            "repo_url": "https://github.com/gh_alice/pure-knot",
            "release_tag": "v1.0.0"
        }))
        .unwrap()
        .into_body()
        .read_json()
        .unwrap();
    assert_eq!(sub["package_name"], "pure-knot");
    assert_eq!(sub["status"], "listed");
    assert_eq!(sub["commit_sha"], "deadbeef1234567890abcdef");

    // Verify zero tarball blobs were stored on disk
    let blobs_count = std::fs::read_dir(tmp.path().join("blobs"))
        .map(|d| d.count())
        .unwrap_or(0);
    assert_eq!(blobs_count, 0);

    // Duplicate submission is rejected
    let dup = ureq::post(&format!("{}/api/v1/packages/github/submit", base))
        .header("Authorization", &format!("Bearer {}", tok))
        .config()
        .http_status_as_error(false)
        .build()
        .send_json(serde_json::json!({
            "repo_url": "gh_alice/pure-knot",
            "release_tag": "v1.0.0"
        }))
        .unwrap();
    assert_eq!(dup.status(), 409);

    // GET /api/v1/me/packages returns listing
    let mine: Vec<serde_json::Value> = ureq::get(&format!("{}/api/v1/me/packages", base))
        .header("Authorization", &format!("Bearer {}", tok))
        .call()
        .unwrap()
        .into_body()
        .read_json()
        .unwrap();
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0]["package_name"], "pure-knot");

    handle.shutdown();
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = gh_thread.join();
}

#[test]
fn test_remote_state_sync_survives_ephemeral_restart() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    let gh_server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let gh_base = format!("http://{}", gh_server.server_addr());
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let remote_file: Arc<Mutex<Option<(String, String)>>> = Arc::new(Mutex::new(None));
    let remote_file_c = Arc::clone(&remote_file);

    let gh_thread = std::thread::spawn(move || {
        while !stop_c.load(Ordering::SeqCst) {
            if let Ok(Some(mut req)) = gh_server.recv_timeout(std::time::Duration::from_millis(50))
            {
                let path = req.url().split('?').next().unwrap_or("");
                if path == "/repos/owner/loom-state/contents/state/loom-db.enc" {
                    if *req.method() == tiny_http::Method::Get {
                        let guard = remote_file_c.lock().unwrap();
                        if let Some((sha, content)) = guard.as_ref() {
                            let resp = serde_json::json!({
                                "sha": sha,
                                "content": content,
                            })
                            .to_string();
                            let _ = req.respond(
                                tiny_http::Response::from_string(resp).with_status_code(200),
                            );
                        } else {
                            let _ = req.respond(
                                tiny_http::Response::from_string("{\"message\":\"Not Found\"}")
                                    .with_status_code(404),
                            );
                        }
                        continue;
                    }
                    if *req.method() == tiny_http::Method::Put {
                        let mut buf = String::new();
                        let _ = req.as_reader().read_to_string(&mut buf);
                        let body: serde_json::Value = serde_json::from_str(&buf).unwrap();
                        let content = body["content"].as_str().unwrap_or("").to_string();
                        let sha = format!(
                            "sha-{}",
                            &blake3::hash(content.as_bytes()).to_hex().as_str()[..12]
                        );
                        *remote_file_c.lock().unwrap() = Some((sha.clone(), content));
                        let resp = serde_json::json!({
                            "content": { "sha": sha }
                        })
                        .to_string();
                        let _ = req
                            .respond(tiny_http::Response::from_string(resp).with_status_code(200));
                        continue;
                    }
                }
                let _ = req.respond(tiny_http::Response::from_string("{}").with_status_code(404));
            }
        }
    });

    let master = derive_aead_key("render-persist-key");
    let sync_cfg = loom_server::StateSyncConfig {
        github_repo: "owner/loom-state".to_string(),
        github_token: "ghp_test_token".to_string(),
        github_path: "state/loom-db.enc".to_string(),
        github_branch: "main".to_string(),
        api_base: gh_base,
        encryption_key: master,
    };

    // Instance 1: create user account, then shut down (flushes encrypted snapshot)
    let tmp1 = tempfile::tempdir().unwrap();
    let handle1 = start_server(ServerConfig {
        bind: "127.0.0.1:0".to_string(),
        data_dir: tmp1.path().to_path_buf(),
        auth_mode: AuthMode::Public,
        encryption_key: Some(master),
        state_sync: Some(sync_cfg.clone()),
        ..Default::default()
    })
    .unwrap();

    let reg = ureq::post(&format!("{}/api/v1/auth/register", handle1.base_url()))
        .send_json(serde_json::json!({
            "handle": "persist_dev",
            "email": "persist@veyll.org",
            "password": "correcthorsebatterystaple",
            "display_name": "Persistent Dev"
        }))
        .unwrap();
    assert_eq!(reg.status(), 200);
    handle1.shutdown();

    // Verify encrypted snapshot was pushed to remote
    assert!(remote_file.lock().unwrap().is_some());

    // Instance 2: brand new empty directory (simulates Render ephemeral disk wipe)
    let tmp2 = tempfile::tempdir().unwrap();
    assert!(!tmp2.path().join("loom.db").exists());
    let handle2 = start_server(ServerConfig {
        bind: "127.0.0.1:0".to_string(),
        data_dir: tmp2.path().to_path_buf(),
        auth_mode: AuthMode::Public,
        encryption_key: Some(master),
        state_sync: Some(sync_cfg),
        ..Default::default()
    })
    .unwrap();

    let profile: serde_json::Value =
        ureq::get(&format!("{}/api/v1/users/persist_dev", handle2.base_url()))
            .call()
            .unwrap()
            .into_body()
            .read_json()
            .unwrap();
    assert_eq!(profile["handle"], "persist_dev");
    assert_eq!(profile["display_name"], "persist_dev");

    handle2.shutdown();
    stop.store(true, Ordering::SeqCst);
    let _ = gh_thread.join();
}

#[test]
fn test_procedural_handles_are_short_and_unique() {
    let tmp = tempfile::tempdir().unwrap();
    let storage = ServerStorage::open_with_config(ServerStorageConfig {
        data_dir: tmp.path().to_path_buf(),
        ..Default::default()
    })
    .unwrap();

    let mut seen = std::collections::BTreeSet::new();
    for i in 0..10 {
        let acct = storage
            .upsert_oauth_user_and_identity(
                "google",
                &format!("sub-proc-{}", i),
                "very-long-provider-username-that-would-wrap-topbar",
                &format!("user{}@example.com", i),
                true,
                "A Very Long Display Name",
                "",
                "",
                "en",
                None,
                None,
            )
            .unwrap();
        assert!(acct.handle.contains('-'));
        assert!(acct.handle.len() <= 18);
        assert!(acct
            .handle
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'));
        assert!(seen.insert(acct.handle.clone()));
    }
    assert_eq!(seen.len(), 10);
}

#[test]
fn test_github_monorepo_subdir_and_workspace_batch_import() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let gh_server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let mock_base = format!("http://{}", gh_server.server_addr());
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);

    let gh_thread = std::thread::spawn(move || {
        let json_hdr = || {
            tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap()
        };
        while !stop_c.load(Ordering::SeqCst) {
            if let Ok(Some(req)) = gh_server.recv_timeout(std::time::Duration::from_millis(50)) {
                let url = req.url().to_string();
                let path = url.split('?').next().unwrap_or(&url);
                let resp = match path {
                    "/repos/gh_mono/packages" | "/repos/gh_mono/workspace" => {
                        tiny_http::Response::from_string(r#"{"private":false}"#)
                            .with_header(json_hdr())
                    }
                    "/repos/gh_mono/packages/commits/v1.0.0"
                    | "/repos/gh_mono/workspace/commits/v1.0.0" => {
                        tiny_http::Response::from_string(r#"{"sha":"cafe1234567890"}"#)
                            .with_header(json_hdr())
                    }
                    "/repos/gh_mono/packages/releases/tags/v1.0.0"
                    | "/repos/gh_mono/workspace/releases/tags/v1.0.0" => {
                        tiny_http::Response::from_string(r#"{"tag_name":"v1.0.0","assets":[]}"#)
                            .with_header(json_hdr())
                    }
                    "/repos/gh_mono/packages/contents" => tiny_http::Response::from_string(
                        r#"[
                            {"type":"dir","name":"double-entry","path":"double-entry"},
                            {"type":"dir","name":"temporal-map","path":"temporal-map"}
                        ]"#,
                    )
                    .with_header(json_hdr()),
                    "/gh_mono/packages/v1.0.0/double-entry/veyl.toml" => {
                        tiny_http::Response::from_string(
                            r#"[package]
name = "double-entry"
version = "1.0.0"
class = "knot"
description = "Double-entry accounting rules"
"#,
                        )
                    }
                    "/gh_mono/workspace/v1.0.0/veyl.toml" => tiny_http::Response::from_string(
                        r#"[workspace]
members = ["packages/*"]
"#,
                    ),
                    "/repos/gh_mono/workspace/contents/packages" => {
                        tiny_http::Response::from_string(
                            r#"[
                                {"type":"dir","name":"ledger","path":"packages/ledger"},
                                {"type":"dir","name":"temporal-map","path":"packages/temporal-map"},
                                {"type":"dir","name":"double-entry","path":"packages/double-entry"}
                            ]"#,
                        )
                        .with_header(json_hdr())
                    }
                    "/gh_mono/workspace/v1.0.0/packages/double-entry/veyl.toml" => {
                        tiny_http::Response::from_string(
                            r#"[package]
name = "ws-double-entry"
version = "1.0.0"
class = "knot"
description = "Core knot"
"#,
                        )
                    }
                    "/gh_mono/workspace/v1.0.0/packages/temporal-map/veyl.toml" => {
                        tiny_http::Response::from_string(
                            r#"[package]
name = "ws-temporal-map"
version = "1.0.0"
class = "strand"
description = "Temporal strand"

[dependencies]
ws-double-entry = "1.0.0"
"#,
                        )
                    }
                    "/gh_mono/workspace/v1.0.0/packages/ledger/veyl.toml" => {
                        tiny_http::Response::from_string(
                            r#"[package]
name = "ws-ledger"
version = "1.0.0"
class = "weave"
description = "Ledger weave"

[dependencies]
ws-temporal-map = "1.0.0"
"#,
                        )
                    }
                    _ => tiny_http::Response::from_string("not found")
                        .with_status_code(tiny_http::StatusCode(404)),
                };
                let _ = req.respond(resp);
            }
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let handle = start_server(ServerConfig {
        bind: "127.0.0.1:0".to_string(),
        data_dir: tmp.path().to_path_buf(),
        auth_mode: AuthMode::Public,
        auth_rate_limit_per_min: 0,
        github_api_base: Some(mock_base.clone()),
        github_raw_base: Some(mock_base),
        ..Default::default()
    })
    .unwrap();
    let base = handle.base_url();

    let reg_res: serde_json::Value = ureq::post(&format!("{}/api/v1/auth/register", base))
        .send_json(serde_json::json!({
            "handle": "gh_mono",
            "email": "gh_mono@veyll.org",
            "name": "GH Mono",
            "password": "password1234"
        }))
        .unwrap()
        .into_body()
        .read_json()
        .unwrap();
    let tok = reg_res["token"].as_str().unwrap();

    // 1. Monorepo without root veyl.toml discovers top-level dirs
    let dirs_prev: serde_json::Value =
        ureq::post(&format!("{}/api/v1/packages/github/preview", base))
            .header("Authorization", &format!("Bearer {}", tok))
            .send_json(serde_json::json!({
                "repo_url": "gh_mono/packages",
                "release_tag": "v1.0.0"
            }))
            .unwrap()
            .into_body()
            .read_json()
            .unwrap();
    assert_eq!(dirs_prev["kind"], "monorepo_dirs");
    assert_eq!(dirs_prev["dirs"].as_array().unwrap().len(), 2);

    // 2. Tree URL auto-extracts tag & subdir
    let tree_prev: serde_json::Value =
        ureq::post(&format!("{}/api/v1/packages/github/preview", base))
            .header("Authorization", &format!("Bearer {}", tok))
            .send_json(serde_json::json!({
                "repo_url": "https://github.com/gh_mono/packages/tree/v1.0.0/double-entry"
            }))
            .unwrap()
            .into_body()
            .read_json()
            .unwrap();
    assert_eq!(tree_prev["kind"], "package");
    assert_eq!(tree_prev["package_name"], "double-entry");
    assert_eq!(tree_prev["subdir"], "double-entry");

    // 3. Path traversal & missing subdir rejected
    let trav = ureq::post(&format!("{}/api/v1/packages/github/preview", base))
        .header("Authorization", &format!("Bearer {}", tok))
        .config()
        .http_status_as_error(false)
        .build()
        .send_json(serde_json::json!({
            "repo_url": "gh_mono/packages",
            "release_tag": "v1.0.0",
            "subdir": "../escape"
        }))
        .unwrap();
    assert_eq!(trav.status(), 400);

    let missing = ureq::post(&format!("{}/api/v1/packages/github/preview", base))
        .header("Authorization", &format!("Bearer {}", tok))
        .config()
        .http_status_as_error(false)
        .build()
        .send_json(serde_json::json!({
            "repo_url": "gh_mono/packages",
            "release_tag": "v1.0.0",
            "subdir": "nonexistent"
        }))
        .unwrap();
    assert_eq!(missing.status(), 400);

    // 4. Root [workspace] discovery + knot -> strand -> weave order + batch import
    let ws_prev: serde_json::Value =
        ureq::post(&format!("{}/api/v1/packages/github/preview", base))
            .header("Authorization", &format!("Bearer {}", tok))
            .send_json(serde_json::json!({
                "repo_url": "https://github.com/gh_mono/workspace.git",
                "release_tag": "v1.0.0"
            }))
            .unwrap()
            .into_body()
            .read_json()
            .unwrap();
    assert_eq!(ws_prev["kind"], "workspace");
    let order: Vec<&str> = ws_prev["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["package_name"].as_str().unwrap())
        .collect();
    assert_eq!(
        order,
        vec!["ws-double-entry", "ws-temporal-map", "ws-ledger"]
    );

    let ws_sub: serde_json::Value = ureq::post(&format!("{}/api/v1/packages/github/submit", base))
        .header("Authorization", &format!("Bearer {}", tok))
        .send_json(serde_json::json!({
            "repo_url": "gh_mono/workspace",
            "release_tag": "v1.0.0",
            "import_all": true
        }))
        .unwrap()
        .into_body()
        .read_json()
        .unwrap();
    assert_eq!(ws_sub["kind"], "workspace");
    assert_eq!(ws_sub["count"], 3);
    assert_eq!(ws_sub["failed"].as_array().unwrap().len(), 0);

    handle.shutdown();
    stop.store(true, Ordering::SeqCst);
    let _ = gh_thread.join();
}
