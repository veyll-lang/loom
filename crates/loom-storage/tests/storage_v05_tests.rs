use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::SigningKey;
use loom_core::utc_now_unix_secs;
use loom_storage::{
    backup_sqlite, glob_match, migrate_down, migrate_up, migration_status, open_sqlite_wal,
    render_schema_sql, restore_sqlite, scope_allows, sign_eddsa_jwt, verify_eddsa_jwt, BlobStore,
    BlobStoreConfig, OidcJwk, ServerStorage, SqlDialect,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tiny_http::{Response, Server, StatusCode};

#[test]
fn test_sqlite_migrations_idempotency_down_backup_restore_and_postgres_sql() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let db_path = data_dir.join("loom.db");

    let conn = open_sqlite_wal(&db_path).unwrap();
    let st0 = migration_status(&conn).unwrap();
    assert_eq!(st0.current_version, 0);
    assert_eq!(st0.latest_version, 9);

    let up1 = migrate_up(&conn, None).unwrap();
    assert_eq!(up1.current_version, 9);
    assert_eq!(up1.applied_now, vec![1, 2, 3, 4, 5, 6, 7, 8, 9]);

    // Idempotent second run
    let up2 = migrate_up(&conn, None).unwrap();
    assert_eq!(up2.current_version, 9);
    assert!(up2.applied_now.is_empty());

    // Rollback 1 step (v9), then re-apply
    let down1 = migrate_down(&conn, 1).unwrap();
    assert_eq!(down1.current_version, 8);
    assert_eq!(down1.rolled_back, vec![9]);

    let up3 = migrate_up(&conn, None).unwrap();
    assert_eq!(up3.current_version, 9);
    assert_eq!(up3.applied_now, vec![9]);
    drop(conn);

    // Backup & Restore roundtrip
    let backup_file = tmp.path().join("backup/loom-snap.db");
    let brep = backup_sqlite(&data_dir, &backup_file).unwrap();
    assert!(brep.bytes > 0);
    assert!(brep.checksum.starts_with("blake3:"));

    std::fs::remove_file(&db_path).unwrap();
    let rrep = restore_sqlite(&data_dir, &backup_file).unwrap();
    assert_eq!(rrep.checksum, brep.checksum);
    assert!(db_path.is_file());

    // PostgreSQL DDL output contains expected tables
    let pg = render_schema_sql(SqlDialect::Postgres);
    assert!(pg.contains("CREATE TABLE IF NOT EXISTS packages"));
    assert!(pg.contains("CREATE TABLE IF NOT EXISTS tokens"));
    assert!(pg.contains("CREATE TABLE IF NOT EXISTS oidc_policies"));
    assert!(pg.contains("CREATE TABLE IF NOT EXISTS audit_logs"));
    assert!(pg.contains("CREATE TABLE IF NOT EXISTS users"));
    assert!(pg.contains("CREATE TABLE IF NOT EXISTS user_sessions"));
    assert!(pg.contains("CREATE TABLE IF NOT EXISTS two_factor_challenges"));
    assert!(pg.contains("CREATE TABLE IF NOT EXISTS oauth_identities"));
    assert!(pg.contains("CREATE TABLE IF NOT EXISTS oauth_states"));
    assert!(pg.contains("CREATE TABLE IF NOT EXISTS totp_recovery_codes"));
    assert!(pg.contains("CREATE TABLE IF NOT EXISTS ssh_ed25519_keys"));
    assert!(pg.contains("CREATE TABLE IF NOT EXISTS audit_events"));
    assert!(pg.contains("CREATE TABLE IF NOT EXISTS github_package_listings"));
}

#[test]
fn test_user_account_registration_login_and_sessions() {
    let tmp = tempfile::tempdir().unwrap();
    let storage = ServerStorage::open(tmp.path()).unwrap();

    let user = storage
        .register_user("alice_dev", "alice@veyll.org", "Alice Dev", "supersecret99")
        .unwrap();
    assert_eq!(user.handle, "alice_dev");
    assert_eq!(user.provider, "password");
    assert!(!user.verified);

    // Duplicate handle or email rejected
    assert!(storage
        .register_user("alice_dev", "other@veyll.org", "Other", "supersecret99")
        .is_err());
    assert!(storage
        .register_user("other_dev", "alice@veyll.org", "Other", "supersecret99")
        .is_err());

    // Wrong password fails; email or handle login succeeds
    assert!(storage
        .authenticate_user_password("alice_dev", "wrongpass")
        .is_err());
    let logged_in = storage
        .authenticate_user_password("alice@veyll.org", "supersecret99")
        .unwrap();
    assert_eq!(logged_in.handle, "alice_dev");

    // Session lifecycle
    let (sess_tok, _) = storage.create_user_session("alice_dev", 3600).unwrap();
    assert!(sess_tok.starts_with("loom_sess_"));
    assert_eq!(
        storage.authenticate_user_session(&sess_tok).unwrap().handle,
        "alice_dev"
    );
    storage.revoke_user_session(&sess_tok).unwrap();
    assert!(storage.authenticate_user_session(&sess_tok).is_err());

    // Google OAuth links existing email cleanly and marks verified
    let g_user = storage
        .upsert_google_user("alice@veyll.org", Some("Alice Verified"))
        .unwrap();
    assert_eq!(g_user.handle, "alice_dev");
    assert!(g_user.verified);

    // Profile editing & handle rename while holding an active session (tests FK migration)
    let (active_sess, _) = storage.create_user_session("alice_dev", 3600).unwrap();
    let renamed = storage
        .update_user_profile(
            "alice_dev",
            "alice-vyl",
            "Alice V.",
            "Temporal proofs author",
            "https://veyll.org",
        )
        .unwrap();
    assert_eq!(renamed.handle, "alice-vyl");
    assert_eq!(renamed.bio, "Temporal proofs author");
    assert_eq!(
        storage
            .authenticate_user_session(&active_sess)
            .unwrap()
            .handle,
        "alice-vyl"
    );

    // 2FA setup, enable, challenge verification, and single-use recovery code
    let (sec, uri) = storage.begin_totp_setup("alice-vyl").unwrap();
    assert!(uri.starts_with("otpauth://totp/Veyll%20Loom:alice-vyl?"));
    let code = loom_storage::totp_code_at(&sec, utc_now_unix_secs()).unwrap();
    let recovery = storage.enable_totp("alice-vyl", &code).unwrap();
    assert_eq!(recovery.len(), 10);

    let chal = storage.create_2fa_challenge("alice-vyl").unwrap();
    let verified_acct = storage.verify_2fa_challenge(&chal, &recovery[0]).unwrap();
    assert!(verified_acct.totp_enabled);

    // Recovery code is single-use
    let chal2 = storage.create_2fa_challenge("alice-vyl").unwrap();
    assert!(storage.verify_2fa_challenge(&chal2, &recovery[0]).is_err());

    // Brute-force lockout after 5 consecutive failed logins
    for _ in 0..5 {
        assert!(storage
            .authenticate_user_password("alice-vyl", "bad-pw")
            .is_err());
    }
    let locked_err = storage
        .authenticate_user_password("alice-vyl", "supersecret99")
        .unwrap_err()
        .to_string();
    assert!(locked_err.contains("locked"));
}

#[test]
fn test_rbac_scopes_expiry_revocation_and_oidc_jwt_exchange() {
    let tmp = tempfile::tempdir().unwrap();
    let storage = ServerStorage::open(tmp.path()).unwrap();

    // Scoped token: only publish:@acme/*
    let scoped = storage
        .create_token(
            "ci-acme",
            vec!["publish:@acme/*".to_string()],
            Some("repo:acme/vault"),
            Some(600),
        )
        .unwrap();
    assert!(scope_allows(
        &scoped.info.scopes,
        "publish",
        Some("@acme/vault-core")
    ));
    assert!(!scope_allows(
        &scoped.info.scopes,
        "publish",
        Some("other-pkg")
    ));
    assert!(storage
        .authorize_token(&scoped.token, "publish", Some("@acme/vault-core"))
        .is_ok());
    assert!(storage
        .authorize_token(&scoped.token, "publish", Some("other-pkg"))
        .is_err());

    // Revoke token -> authenticate fails
    storage.revoke_token(&scoped.info.id).unwrap();
    assert!(storage.authenticate_token(&scoped.token).is_err());

    // Glob matching
    assert!(glob_match(
        "repo:acme/*:ref:refs/heads/main",
        "repo:acme/vault:ref:refs/heads/main"
    ));
    assert!(!glob_match(
        "repo:acme/*:ref:refs/heads/main",
        "repo:evil/vault:ref:refs/heads/main"
    ));

    // EdDSA OIDC JWT sign, verify, and exchange
    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let pub_b64 = URL_SAFE_NO_PAD.encode(signing_key.verifying_key().to_bytes());
    storage
        .register_oidc_jwk("gh-2026", "EdDSA", &pub_b64)
        .unwrap();
    storage
        .add_oidc_policy(
            "https://token.actions.githubusercontent.com",
            "repo:acme/*:ref:refs/heads/main",
            "https://loom-ahzk.onrender.com",
            vec!["publish:@acme/*".to_string()],
        )
        .unwrap();

    let claims = serde_json::json!({
        "iss": "https://token.actions.githubusercontent.com",
        "sub": "repo:acme/vault:ref:refs/heads/main",
        "aud": "https://loom-ahzk.onrender.com",
        "exp": utc_now_unix_secs() + 300,
    });
    let jwt = sign_eddsa_jwt(&signing_key, "gh-2026", &claims);
    let parsed = verify_eddsa_jwt(
        &jwt,
        &[OidcJwk {
            kid: "gh-2026".to_string(),
            alg: "EdDSA".to_string(),
            public_key_b64: pub_b64,
            created_at: String::new(),
        }],
        utc_now_unix_secs(),
    )
    .unwrap();
    assert_eq!(parsed.sub, "repo:acme/vault:ref:refs/heads/main");

    let exch = storage
        .exchange_oidc_jwt(&jwt, Some("https://loom-ahzk.onrender.com"), Some(300))
        .unwrap();
    assert!(storage
        .authorize_token(&exch.token, "publish", Some("@acme/vault-core"))
        .is_ok());
}

#[test]
fn test_s3_blob_store_put_get_exists() {
    let objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let objects_srv = Arc::clone(&objects);
    let server = Server::http("127.0.0.1:0").unwrap();
    let addr = match server.server_addr() {
        tiny_http::ListenAddr::IP(sa) => sa,
        #[allow(unreachable_patterns)]
        _ => unreachable!(),
    };
    let handle = std::thread::spawn(move || {
        for _ in 0..3 {
            if let Ok(Some(mut req)) = server.recv_timeout(std::time::Duration::from_secs(5)) {
                let url = req.url().to_string();
                match req.method().as_str() {
                    "PUT" => {
                        let mut buf = Vec::new();
                        req.as_reader().read_to_end(&mut buf).unwrap();
                        objects_srv.lock().unwrap().insert(url, buf);
                        let _ = req.respond(Response::empty(StatusCode(200)));
                    }
                    "GET" => {
                        let data = objects_srv.lock().unwrap().get(&url).cloned();
                        match data {
                            Some(b) => {
                                let _ = req.respond(Response::from_data(b));
                            }
                            None => {
                                let _ = req.respond(Response::empty(StatusCode(404)));
                            }
                        }
                    }
                    "HEAD" => {
                        let exists = objects_srv.lock().unwrap().contains_key(&url);
                        let code = if exists { 200 } else { 404 };
                        let _ = req.respond(Response::empty(StatusCode(code)));
                    }
                    _ => {
                        let _ = req.respond(Response::empty(StatusCode(405)));
                    }
                }
            }
        }
    });

    let store = BlobStore::from_config(BlobStoreConfig::S3 {
        endpoint: format!("http://{}", addr),
        bucket: "loom-blobs".to_string(),
        prefix: "prod".to_string(),
        bearer_token: Some("s3-secret".to_string()),
    })
    .unwrap();

    let payload = b"vylpkg-s3-object-bytes";
    let cksum = "blake3:deadbeef";
    store.put(cksum, payload).unwrap();
    assert!(store.exists(cksum));
    assert_eq!(store.get(cksum).unwrap(), payload);

    let _ = handle.join();
}

#[test]
fn test_constant_time_eq_and_advisory_semver_validation() {
    use loom_core::{Advisory, AdvisorySeverity};
    use loom_storage::constant_time_eq;

    assert!(constant_time_eq(b"blake3:abc", b"blake3:abc"));
    assert!(!constant_time_eq(b"blake3:abc", b"blake3:abd"));
    assert!(!constant_time_eq(b"short", b"longer"));

    let tmp = tempfile::tempdir().unwrap();
    let storage = ServerStorage::open(tmp.path()).unwrap();

    let bad_adv = Advisory {
        id: "LOOM-2026-0001".to_string(),
        package: "ledger-core".to_string(),
        affected_versions: "not-a-semver-req!!!".to_string(),
        severity: AdvisorySeverity::High,
        title: "Bad semver".to_string(),
        description: "Invalid version req".to_string(),
        url: None,
        patched_versions: None,
        published_at: "2026-12-26T00:00:00Z".to_string(),
        signer_pubkey: None,
        signature_hex: None,
    };
    assert!(storage.add_advisory(bad_adv).is_err());

    let good_adv = Advisory {
        id: "LOOM-2026-0002".to_string(),
        package: "ledger-core".to_string(),
        affected_versions: ">=1.0.0, <1.2.0".to_string(),
        severity: AdvisorySeverity::Medium,
        title: "Valid advisory".to_string(),
        description: "Valid semver req".to_string(),
        url: None,
        patched_versions: Some(">=1.2.0".to_string()),
        published_at: "2026-12-26T00:00:00Z".to_string(),
        signer_pubkey: None,
        signature_hex: None,
    };
    assert!(storage.add_advisory(good_adv).is_ok());
}

#[test]
fn test_cache_file_lock_contention_and_release() {
    use loom_storage::CacheFileLock;
    use std::time::Duration;

    let tmp = tempfile::tempdir().unwrap();
    let lock_path = tmp.path().join("pkg.lock");

    let guard1 = CacheFileLock::acquire(&lock_path, Duration::from_millis(200)).unwrap();
    assert!(CacheFileLock::acquire(&lock_path, Duration::from_millis(50)).is_err());
    drop(guard1);

    let guard2 = CacheFileLock::acquire(&lock_path, Duration::from_millis(200)).unwrap();
    drop(guard2);
    assert!(!lock_path.exists());
}
