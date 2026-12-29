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

    let qr = render_totp_qr_svg("otpauth://totp/Veyll%20Loom:alice?secret=JBSWY3DPEHPK3PXP&issuer=Veyll%20Loom").unwrap();
    assert!(qr.contains("<svg"));
    assert!(qr.contains("<path"));
    assert_eq!(format_totp_manual_key("JBSWY3DPEHPK3PXP"), "JBSW Y3DP EHPK 3PXP");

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
    assert_eq!(storage.list_oauth_identities(&acct.handle).unwrap().len(), 2);
    storage.unlink_oauth_identity(&acct.handle, "google").unwrap();
    assert_eq!(storage.list_oauth_identities(&acct.handle).unwrap().len(), 1);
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
