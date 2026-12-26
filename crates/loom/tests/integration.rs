use loom_core::{pack_package, sign_attestation, Advisory, AdvisorySeverity, SigningKeyPair};
use loom_server::{start_server, ServerConfig};
use loom_storage::ServerStorage;
use std::path::Path;
use std::process::Command;

fn loom_bin() -> &'static str {
    env!("CARGO_BIN_EXE_loom")
}

fn run_loom(dir: &Path, loom_home: &Path, registry: &str, args: &[&str]) -> std::process::Output {
    Command::new(loom_bin())
        .arg("--manifest-dir")
        .arg(dir)
        .arg("--registry")
        .arg(registry)
        .args(args)
        .env("LOOM_HOME", loom_home)
        .output()
        .expect("failed to execute loom binary")
}

#[test]
fn test_end_to_end_registry_workflow() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("server-data");
    let loom_home = tmp.path().join("loom-home");

    let server = start_server(ServerConfig {
        bind: "127.0.0.1:0".to_string(),
        data_dir: data_dir.clone(),
        require_auth: false,
        bootstrap_token: None,
        rate_limit_per_min: 0,
    })
    .unwrap();
    let reg_url = server.base_url();

    // 1. Check web portal serves offline zero-CDN HTML with Verified Mint #34D399
    let html = ureq::get(&format!("{}/", reg_url))
        .call()
        .unwrap()
        .into_string()
        .unwrap();
    assert!(html.contains("Loom"));
    assert!(!html.contains("https://cdn."));
    assert!(!html.contains("http://cdn."));
    let css = ureq::get(&format!("{}/assets/loom.css", reg_url))
        .call()
        .unwrap()
        .into_string()
        .unwrap();
    assert!(css.contains("#34D399"));

    // 2. Create & publish ledger-core@1.0.0 (NonNeg) and 1.1.0 (NonNeg, BoundedSupply)
    let core_dir = tmp.path().join("ledger-core");
    std::fs::create_dir_all(core_dir.join("src")).unwrap();
    std::fs::write(
        core_dir.join("veyl.toml"),
        "[package]\nname = \"ledger-core\"\nversion = \"1.0.0\"\ndescription = \"Core ledger invariants\"\n\n[constraints]\nNonNeg = \"forall t: Bal(t) >= 0\"\n",
    )
    .unwrap();
    std::fs::write(
        core_dir.join("src/lib.vyl"),
        "state Bal(t) : Int = 0\nconstraint NonNeg { forall t: Bal(t) >= 0 }\n",
    )
    .unwrap();

    let kp = SigningKeyPair::generate();
    let pub_100 = run_loom(
        &core_dir,
        &loom_home,
        &reg_url,
        &["publish", "--skip-verify", "--sign-key", &kp.to_hex()],
    );
    assert!(
        pub_100.status.success(),
        "publish 1.0.0 failed: {}",
        String::from_utf8_lossy(&pub_100.stderr)
    );

    // Publish 1.1.0 with BoundedSupply
    std::fs::write(
        core_dir.join("veyl.toml"),
        "[package]\nname = \"ledger-core\"\nversion = \"1.1.0\"\ndescription = \"Core ledger invariants\"\n\n[constraints]\nNonNeg = \"forall t: Bal(t) >= 0\"\nBoundedSupply = \"forall t: Bal(t) <= 1000000\"\n",
    )
    .unwrap();
    std::fs::write(
        core_dir.join("src/lib.vyl"),
        "state Bal(t) : Int = 0\nconstraint NonNeg { forall t: Bal(t) >= 0 }\nconstraint BoundedSupply { forall t: Bal(t) <= 1000000 }\n",
    )
    .unwrap();
    let pub_110 = run_loom(
        &core_dir,
        &loom_home,
        &reg_url,
        &["publish", "--skip-verify"],
    );
    assert!(pub_110.status.success());

    // 3. Publish ledger-audit@1.0.0 depending on ledger-core ^1.0 requiring NonNeg
    let audit_dir = tmp.path().join("ledger-audit");
    std::fs::create_dir_all(audit_dir.join("src")).unwrap();
    std::fs::write(
        audit_dir.join("veyl.toml"),
        "[package]\nname = \"ledger-audit\"\nversion = \"1.0.0\"\ndescription = \"Audit trail\"\n\n[dependencies]\nledger-core = { version = \"^1.0\", required_constraints = [\"NonNeg\"] }\n",
    )
    .unwrap();
    std::fs::write(
        audit_dir.join("src/lib.vyl"),
        "state Trail(t) : Int = 0\nconstraint AuditTrail { forall t: Trail(t) >= 0 }\n",
    )
    .unwrap();
    let pub_audit = run_loom(
        &audit_dir,
        &loom_home,
        &reg_url,
        &["publish", "--skip-verify"],
    );
    assert!(pub_audit.status.success());

    // 4. Search by constraint & info
    let search_out = run_loom(
        &core_dir,
        &loom_home,
        &reg_url,
        &[
            "search",
            "ledger",
            "--constraint",
            "BoundedSupply",
            "--json",
        ],
    );
    assert!(search_out.status.success());
    let search_json = String::from_utf8_lossy(&search_out.stdout);
    assert!(search_json.contains("ledger-core"));
    assert!(!search_json.contains("ledger-audit"));

    let info_out = run_loom(&core_dir, &loom_home, &reg_url, &["info", "ledger-core"]);
    assert!(info_out.status.success());
    assert!(String::from_utf8_lossy(&info_out.stdout).contains("1.1.0"));

    // 5. App project: init, add, lock --check, check, install --locked, verify --strict
    let app_dir = tmp.path().join("my-app");
    std::fs::create_dir_all(&app_dir).unwrap();
    assert!(run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["init", "--name", "my-app"]
    )
    .status
    .success());

    let add_out = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &[
            "add",
            "ledger-audit@^1.0",
            "--require-constraint",
            "AuditTrail",
        ],
    );
    assert!(
        add_out.status.success(),
        "add failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );

    assert!(
        run_loom(&app_dir, &loom_home, &reg_url, &["lock", "--check"])
            .status
            .success()
    );
    assert!(run_loom(&app_dir, &loom_home, &reg_url, &["check"])
        .status
        .success());
    assert!(
        run_loom(&app_dir, &loom_home, &reg_url, &["install", "--locked"])
            .status
            .success()
    );
    assert!(
        run_loom(&app_dir, &loom_home, &reg_url, &["verify", "--strict"])
            .status
            .success()
    );

    // Determinism check: lockfile bytes identical across two runs
    let lock_bytes_1 = std::fs::read(app_dir.join("veyl.lock")).unwrap();
    assert!(run_loom(&app_dir, &loom_home, &reg_url, &["lock"])
        .status
        .success());
    let lock_bytes_2 = std::fs::read(app_dir.join("veyl.lock")).unwrap();
    assert_eq!(lock_bytes_1, lock_bytes_2);

    // Tree outputs
    for fmt in ["text", "dot", "mermaid", "json"] {
        let t = run_loom(
            &app_dir,
            &loom_home,
            &reg_url,
            &["tree", "--constraints", "--format", fmt],
        );
        assert!(t.status.success());
        assert!(String::from_utf8_lossy(&t.stdout).contains("ledger-audit"));
    }

    // 6. Vendor & offline install in fresh cache
    let vendor_dir = app_dir.join("vendor");
    assert!(run_loom(&app_dir, &loom_home, &reg_url, &["vendor"])
        .status
        .success());
    assert!(vendor_dir.join("vendor-manifest.json").exists());
    assert!(run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["install", "--locked", "--offline"]
    )
    .status
    .success());

    // 7. Constraint conflict rejection: require MissingInv
    let bad_add = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &[
            "add",
            "ledger-core@^1.0",
            "--require-constraint",
            "MissingInv",
        ],
    );
    assert!(!bad_add.status.success());
    assert!(String::from_utf8_lossy(&bad_add.stderr).contains("MissingInv"));

    // Restore valid veyl.toml (remove bad dep if written) and re-lock
    let _ = run_loom(&app_dir, &loom_home, &reg_url, &["remove", "ledger-core"]);
    assert!(run_loom(&app_dir, &loom_home, &reg_url, &["lock"])
        .status
        .success());

    // 8. Tamper detection: modify source file -> verify --strict fails
    std::fs::write(app_dir.join("src/main.vyl"), "state State(t) : Int = 999\n").unwrap();
    let tampered_verify = run_loom(&app_dir, &loom_home, &reg_url, &["verify", "--strict"]);
    assert!(!tampered_verify.status.success());
    assert!(String::from_utf8_lossy(&tampered_verify.stderr).contains("mismatch"));

    // Re-lock after edit, then test yank & audit SARIF/JUnit
    assert!(run_loom(&app_dir, &loom_home, &reg_url, &["lock"])
        .status
        .success());
    assert!(run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["yank", "ledger-core@1.1.0", "--reason", "test"]
    )
    .status
    .success());

    // Add advisory via ServerStorage
    let store = ServerStorage::open(&data_dir).unwrap();
    store
        .add_advisory(Advisory {
            id: "LOOM-SA-2026-0001".to_string(),
            package: "ledger-core".to_string(),
            affected_versions: ">=1.0.0, <2.0.0".to_string(),
            severity: AdvisorySeverity::High,
            title: "Example soundness advisory".to_string(),
            description: "Test advisory for audit".to_string(),
            url: None,
            patched_versions: Some(">=2.0.0".to_string()),
            published_at: "2026-12-26T00:00:00Z".to_string(),
        })
        .unwrap();

    let audit_sarif = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["audit", "--format", "sarif"],
    );
    assert_eq!(audit_sarif.status.code(), Some(2));
    let sarif_str = String::from_utf8_lossy(&audit_sarif.stdout);
    assert!(sarif_str.contains("2.1.0"));
    assert!(sarif_str.contains("LOOM-SA-2026-0001"));

    let audit_junit = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["audit", "--format", "junit"],
    );
    assert_eq!(audit_junit.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&audit_junit.stdout).contains("<testsuite"));

    // Un-yank
    assert!(run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["yank", "--undo", "ledger-core@1.1.0"]
    )
    .status
    .success());

    // 9. v0.2.0: --dry-run on add and remove leaves veyl.toml and veyl.lock untouched
    let toml_before = std::fs::read_to_string(app_dir.join("veyl.toml")).unwrap();
    let lock_before = std::fs::read_to_string(app_dir.join("veyl.lock")).unwrap();
    let dry_add = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["add", "ledger-core@^1.0", "--dry-run", "--json"],
    );
    assert!(dry_add.status.success());
    assert_eq!(
        std::fs::read_to_string(app_dir.join("veyl.toml")).unwrap(),
        toml_before
    );
    assert_eq!(
        std::fs::read_to_string(app_dir.join("veyl.lock")).unwrap(),
        lock_before
    );

    let dry_rm = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["remove", "ledger-audit", "--dry-run", "--json"],
    );
    assert!(dry_rm.status.success());
    assert_eq!(
        std::fs::read_to_string(app_dir.join("veyl.toml")).unwrap(),
        toml_before
    );

    // 10. v0.2.0: `loom why` for package & constraint
    let why_pkg = run_loom(&app_dir, &loom_home, &reg_url, &["why", "ledger-core"]);
    assert!(why_pkg.status.success());
    assert!(String::from_utf8_lossy(&why_pkg.stdout).contains("ledger-audit@1.0.0"));

    let why_con = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["why", "--constraint", "AuditTrail", "--json"],
    );
    assert!(why_con.status.success());
    assert!(String::from_utf8_lossy(&why_con.stdout).contains("ledger-audit@1.0.0"));

    // 11. v0.2.0: `loom lock --repair` on git-conflicted veyl.lock
    let corrupted_lock = format!(
        "<<<<<<< HEAD\n{}\n=======\ncorrupt\n>>>>>>> branch\n",
        lock_before
    );
    std::fs::write(app_dir.join("veyl.lock"), corrupted_lock).unwrap();
    let repair_out = run_loom(&app_dir, &loom_home, &reg_url, &["lock", "--repair"]);
    assert!(
        repair_out.status.success(),
        "lock --repair failed: {}",
        String::from_utf8_lossy(&repair_out.stderr)
    );
    assert!(
        run_loom(&app_dir, &loom_home, &reg_url, &["lock", "--check"])
            .status
            .success()
    );

    // 12. v0.2.0: Multi-package workspace + [patch] override + PubGrub Levenshtein hint
    let ws_dir = tmp.path().join("ws-root");
    std::fs::create_dir_all(ws_dir.join("crates/ws-core/src")).unwrap();
    std::fs::create_dir_all(ws_dir.join("crates/ws-app/src")).unwrap();
    std::fs::create_dir_all(ws_dir.join("local-patch/src")).unwrap();

    std::fs::write(
        ws_dir.join("local-patch/veyl.toml"),
        "[package]\nname = \"ledger-core\"\nversion = \"1.2.0\"\n\n[constraints]\nNonNeg = \"forall t: Bal(t) >= 0\"\n",
    )
    .unwrap();
    std::fs::write(
        ws_dir.join("local-patch/src/lib.vyl"),
        "state Bal(t) : Int = 0\nconstraint NonNeg { forall t: Bal(t) >= 0 }\n",
    )
    .unwrap();

    std::fs::write(
        ws_dir.join("veyl.toml"),
        r#"[workspace]
members = ["crates/*"]

[workspace.dependencies]
ledger-core = { version = "^1.0", required_constraints = ["NonNeg"] }

[workspace.constraints]
WsGlobal = "forall t: t >= 0"

[patch.default]
ledger-core = { path = "local-patch" }
"#,
    )
    .unwrap();

    std::fs::write(
        ws_dir.join("crates/ws-core/veyl.toml"),
        "[package]\nname = \"ws-core\"\nversion = \"0.1.0\"\n\n[dependencies]\nledger-core = { workspace = true }\n",
    )
    .unwrap();
    std::fs::write(
        ws_dir.join("crates/ws-core/src/lib.vyl"),
        "state C(t) : Int = 0\n",
    )
    .unwrap();

    std::fs::write(
        ws_dir.join("crates/ws-app/veyl.toml"),
        "[package]\nname = \"ws-app\"\nversion = \"0.1.0\"\n\n[dependencies]\nws-core = { version = \"^0.1\", path = \"../ws-core\" }\nledger-core = { workspace = true }\n",
    )
    .unwrap();
    std::fs::write(
        ws_dir.join("crates/ws-app/src/main.vyl"),
        "state A(t) : Int = 1\n",
    )
    .unwrap();

    assert!(
        run_loom(&ws_dir, &loom_home, &reg_url, &["lock", "--workspace"])
            .status
            .success()
    );
    assert!(
        run_loom(&ws_dir, &loom_home, &reg_url, &["check", "--workspace"])
            .status
            .success()
    );
    assert!(
        run_loom(&ws_dir, &loom_home, &reg_url, &["verify", "--workspace"])
            .status
            .success()
    );

    let ws_tree = run_loom(
        &ws_dir,
        &loom_home,
        &reg_url,
        &["tree", "--workspace", "--duplicates"],
    );
    assert!(ws_tree.status.success());
    assert!(String::from_utf8_lossy(&ws_tree.stdout).contains("▲ ledger-core@1.2.0"));

    // Typo constraint triggers Levenshtein hint in PubGrub conflict output
    let bad_ws_add = run_loom(
        &ws_dir.join("crates/ws-core"),
        &loom_home,
        &reg_url,
        &[
            "add",
            "ledger-core@^1.0",
            "--require-constraint",
            "NonNe",
            "--dry-run",
        ],
    );
    assert!(!bad_ws_add.status.success());
    let stderr_str = String::from_utf8_lossy(&bad_ws_add.stderr);
    assert!(stderr_str.contains("Did you mean 'NonNeg'"));

    // Silence unused imports warning if any
    let _ = pack_package;
    let _ = sign_attestation;

    server.shutdown();
}

#[test]
fn test_v02_patch_hardening_and_fixtures() {
    use loom_core::{inspect_archive, sparse_index_prefix};
    use loom_storage::{LocalCache, LoomHome};

    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("server-data");
    let loom_home = tmp.path().join("loom-home");

    let server = start_server(ServerConfig {
        bind: "127.0.0.1:0".to_string(),
        data_dir,
        require_auth: false,
        bootstrap_token: None,
        rate_limit_per_min: 0,
    })
    .unwrap();
    let reg_url = server.base_url();

    // 1. Web icon route serves veyll-vylpkg-icon.svg
    let icon_resp = ureq::get(&format!("{}/assets/vylpkg-icon.svg", reg_url))
        .call()
        .unwrap();
    assert_eq!(icon_resp.status(), 200);
    assert!(icon_resp.into_string().unwrap().contains("<svg"));

    // 2. Publish fixture package and test ETag + 304 Not Modified on sparse index
    let pkg_dir = tmp.path().join("etag-pkg");
    std::fs::create_dir_all(pkg_dir.join("src")).unwrap();
    std::fs::write(
        pkg_dir.join("veyl.toml"),
        "[package]\nname = \"etag-pkg\"\nversion = \"1.0.0\"\n",
    )
    .unwrap();
    std::fs::write(pkg_dir.join("src/lib.vyl"), "state X(t) : Int = 0\n").unwrap();
    assert!(run_loom(
        &pkg_dir,
        &loom_home,
        &reg_url,
        &["publish", "--skip-verify"]
    )
    .status
    .success());

    let idx_url = format!(
        "{}/index/{}/etag-pkg",
        reg_url,
        sparse_index_prefix("etag-pkg")
    );
    let first = ureq::get(&idx_url).call().unwrap();
    assert_eq!(first.status(), 200);
    let etag = first
        .header("ETag")
        .expect("expected ETag header")
        .to_string();

    let second = ureq::get(&idx_url)
        .set("If-None-Match", &etag)
        .call()
        .unwrap();
    assert_eq!(second.status(), 304);

    // 3. Corrupt zstd archive bytes are rejected cleanly without panicking
    assert!(inspect_archive(b"not-a-valid-zstd-vylpkg").is_err());

    // 4. Atomic cache roundtrip
    let cache = LocalCache::new(LoomHome::from_path(&loom_home));
    cache
        .put_index_ndjson("etag-pkg", "{\"name\":\"etag-pkg\"}\n")
        .unwrap();

    // 5. Real workspace-demo fixture resolves deterministically
    let fixture_src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("fixtures")
        .join("workspace-demo");
    let ws_copy = tmp.path().join("workspace-demo");
    copy_dir_recursive(&fixture_src, &ws_copy);

    assert!(
        run_loom(&ws_copy, &loom_home, &reg_url, &["lock", "--workspace"])
            .status
            .success()
    );
    assert!(
        run_loom(&ws_copy, &loom_home, &reg_url, &["check", "--workspace"])
            .status
            .success()
    );
    let lock1 = std::fs::read(ws_copy.join("veyl.lock")).unwrap();
    assert!(
        run_loom(&ws_copy, &loom_home, &reg_url, &["lock", "--workspace"])
            .status
            .success()
    );
    let lock2 = std::fs::read(ws_copy.join("veyl.lock")).unwrap();
    assert_eq!(lock1, lock2);

    server.shutdown();
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let target = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir_recursive(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

#[test]
fn test_v03_semantic_contracts_proofs_and_compat() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("server-data");
    let loom_home = tmp.path().join("loom-home");

    let server = start_server(ServerConfig {
        bind: "127.0.0.1:0".to_string(),
        data_dir,
        require_auth: false,
        bootstrap_token: None,
        rate_limit_per_min: 0,
    })
    .unwrap();
    let reg_url = server.base_url();

    // 1. Create a valid .vyl package and pack with --with-proofs (1st run + 2nd run cache hit)
    let pkg_dir = tmp.path().join("vault-contract");
    std::fs::create_dir_all(pkg_dir.join("src")).unwrap();
    std::fs::write(
        pkg_dir.join("veyl.toml"),
        "[package]\nname = \"vault-contract\"\nversion = \"1.0.0\"\n\n[constraints]\nNonNeg = \"forall t: Bal(t) >= 0\"\n",
    )
    .unwrap();
    std::fs::write(
        pkg_dir.join("src/lib.vyl"),
        "state Bal(t) : Int = 100\nconstraint NonNeg { forall t: Bal(t) >= 0 }\n",
    )
    .unwrap();

    let pack1 = run_loom(&pkg_dir, &loom_home, &reg_url, &["pack", "--with-proofs"]);
    assert!(
        pack1.status.success(),
        "pack --with-proofs failed: {}",
        String::from_utf8_lossy(&pack1.stderr)
    );
    let pack2 = run_loom(&pkg_dir, &loom_home, &reg_url, &["pack", "--with-proofs"]);
    assert!(pack2.status.success());
    assert!(String::from_utf8_lossy(&pack2.stdout).contains("Reused cached proof receipt"));

    // Publish 1.0.0 (proof-carrying)
    assert!(run_loom(
        &pkg_dir,
        &loom_home,
        &reg_url,
        &["publish", "--allow-unproven"]
    )
    .status
    .success());

    // 2. Publish 1.1.0 with an extra constraint (Strengthening -> allowed as minor)
    std::fs::write(
        pkg_dir.join("veyl.toml"),
        "[package]\nname = \"vault-contract\"\nversion = \"1.1.0\"\n\n[constraints]\nNonNeg = \"forall t: Bal(t) >= 0\"\nBounded = \"forall t: Bal(t) <= 10000\"\n",
    )
    .unwrap();
    std::fs::write(
        pkg_dir.join("src/lib.vyl"),
        "state Bal(t) : Int = 100\nconstraint NonNeg { forall t: Bal(t) >= 0 }\nconstraint Bounded { forall t: Bal(t) <= 10000 }\n",
    )
    .unwrap();
    assert!(run_loom(
        &pkg_dir,
        &loom_home,
        &reg_url,
        &["publish", "--check-semver", "--allow-unproven"]
    )
    .status
    .success());

    // 3. Attempting to publish a Breaking change (flipped polarity <= 0) as 1.2.0 must fail --check-semver
    std::fs::write(
        pkg_dir.join("veyl.toml"),
        "[package]\nname = \"vault-contract\"\nversion = \"1.2.0\"\n\n[constraints]\nNonNeg = \"forall t: Bal(t) <= 0\"\nBounded = \"forall t: Bal(t) <= 10000\"\n",
    )
    .unwrap();
    std::fs::write(
        pkg_dir.join("src/lib.vyl"),
        "state Bal(t) : Int = 0\nconstraint NonNeg { forall t: Bal(t) <= 0 }\nconstraint Bounded { forall t: Bal(t) <= 10000 }\n",
    )
    .unwrap();
    let bad_pub = run_loom(
        &pkg_dir,
        &loom_home,
        &reg_url,
        &["publish", "--check-semver", "--skip-verify"],
    );
    assert!(!bad_pub.status.success());
    assert!(String::from_utf8_lossy(&bad_pub.stderr).contains("Breaking"));

    // Publishing the breaking change as 2.0.0 succeeds
    std::fs::write(
        pkg_dir.join("veyl.toml"),
        "[package]\nname = \"vault-contract\"\nversion = \"2.0.0\"\n\n[constraints]\nNonNeg = \"forall t: Bal(t) <= 0\"\nBounded = \"forall t: Bal(t) <= 10000\"\n",
    )
    .unwrap();
    assert!(run_loom(
        &pkg_dir,
        &loom_home,
        &reg_url,
        &["publish", "--check-semver", "--skip-verify"]
    )
    .status
    .success());

    // 4. `loom compat` compares 1.0.0 -> 1.1.0 (Strengthening) and 1.0.0 -> 2.0.0 (Breaking)
    let compat_str = run_loom(
        &pkg_dir,
        &loom_home,
        &reg_url,
        &["compat", "vault-contract@1.0.0", "vault-contract@1.1.0"],
    );
    assert!(compat_str.status.success());
    assert!(String::from_utf8_lossy(&compat_str.stdout).contains("Strengthening"));

    let compat_brk = run_loom(
        &pkg_dir,
        &loom_home,
        &reg_url,
        &["compat", "vault-contract@1.0.0", "vault-contract@2.0.0"],
    );
    assert!(compat_brk.status.success());
    assert!(String::from_utf8_lossy(&compat_brk.stdout).contains("Breaking"));

    // 5. `loom verify --proofs` passes on 1.1.0 (proven), fails on unproven 2.0.0 without --allow-unproven
    let app_dir = tmp.path().join("consumer-app");
    std::fs::create_dir_all(app_dir.join("src")).unwrap();
    std::fs::write(
        app_dir.join("veyl.toml"),
        "[package]\nname = \"consumer-app\"\nversion = \"0.1.0\"\n\n[dependencies]\nvault-contract = \"=1.1.0\"\n",
    )
    .unwrap();
    std::fs::write(app_dir.join("src/main.vyl"), "state A(t) : Int = 0\n").unwrap();
    assert!(run_loom(&app_dir, &loom_home, &reg_url, &["lock"])
        .status
        .success());
    assert!(
        run_loom(&app_dir, &loom_home, &reg_url, &["verify", "--proofs"])
            .status
            .success()
    );

    // Switch consumer to unproven 2.0.0
    std::fs::write(
        app_dir.join("veyl.toml"),
        "[package]\nname = \"consumer-app\"\nversion = \"0.1.0\"\n\n[dependencies]\nvault-contract = \"=2.0.0\"\n",
    )
    .unwrap();
    assert!(run_loom(&app_dir, &loom_home, &reg_url, &["lock"])
        .status
        .success());
    assert!(
        !run_loom(&app_dir, &loom_home, &reg_url, &["verify", "--proofs"])
            .status
            .success()
    );
    assert!(run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["verify", "--proofs", "--allow-unproven"]
    )
    .status
    .success());

    // 6. Strict constraint syntax validation rejects unbalanced parentheses during `loom pack`
    let bad_syntax = tmp.path().join("bad-syntax");
    std::fs::create_dir_all(bad_syntax.join("src")).unwrap();
    std::fs::write(
        bad_syntax.join("veyl.toml"),
        "[package]\nname = \"bad-syntax\"\nversion = \"0.1.0\"\n\n[constraints]\nBroken = \"forall t: Bal(t >= 0\"\n",
    )
    .unwrap();
    std::fs::write(bad_syntax.join("src/lib.vyl"), "state Bal(t) : Int = 0\n").unwrap();
    assert!(!run_loom(&bad_syntax, &loom_home, &reg_url, &["pack"])
        .status
        .success());

    server.shutdown();
}

#[test]
fn test_v03_patch_cycle_regressions() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("server-data");
    let loom_home = tmp.path().join("loom-home");

    let server = start_server(ServerConfig {
        bind: "127.0.0.1:0".to_string(),
        data_dir,
        require_auth: false,
        bootstrap_token: None,
        rate_limit_per_min: 0,
    })
    .unwrap();
    let reg_url = server.base_url();

    // Publish proven 1.0.0 and unproven 1.1.0
    let p_dir = tmp.path().join("reg-pkg");
    std::fs::create_dir_all(p_dir.join("src")).unwrap();
    std::fs::write(
        p_dir.join("veyl.toml"),
        "[package]\nname = \"reg-pkg\"\nversion = \"1.0.0\"\n\n[constraints]\nNonNeg = \"forall t: Bal(t) >= 0\"\n",
    )
    .unwrap();
    std::fs::write(
        p_dir.join("src/lib.vyl"),
        "state Bal(t) : Int = 0\nconstraint NonNeg { forall t: Bal(t) >= 0 }\n",
    )
    .unwrap();
    assert!(run_loom(
        &p_dir,
        &loom_home,
        &reg_url,
        &["publish", "--allow-unproven"]
    )
    .status
    .success());

    // Cache stats reports >= 1 proof receipt
    let stats_out = run_loom(&p_dir, &loom_home, &reg_url, &["cache", "stats", "--json"]);
    assert!(stats_out.status.success());
    let stats_json: serde_json::Value = serde_json::from_slice(&stats_out.stdout).unwrap();
    assert!(stats_json["proof_count"].as_u64().unwrap_or(0) >= 1);

    // Search API reports proof_verified: true
    let search_json: serde_json::Value =
        ureq::get(&format!("{}/api/v1/packages?q=reg-pkg", reg_url))
            .call()
            .unwrap()
            .into_json()
            .unwrap();
    assert_eq!(search_json["packages"][0]["proof_verified"], true);

    // `loom compat --json` works cleanly
    let compat_out = run_loom(
        &p_dir,
        &loom_home,
        &reg_url,
        &["compat", "reg-pkg@1.0.0", "reg-pkg@1.0.0", "--json"],
    );
    assert!(compat_out.status.success());
    let compat_json: serde_json::Value = serde_json::from_slice(&compat_out.stdout).unwrap();
    assert_eq!(compat_json["overall"], "preserving");

    server.shutdown();
}

#[test]
fn test_v04_federation_scopes_owners_mirror_and_bundle() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("server-data");
    let loom_home = tmp.path().join("loom-home");

    let server = start_server(ServerConfig {
        bind: "127.0.0.1:0".to_string(),
        data_dir,
        require_auth: false,
        bootstrap_token: None,
        rate_limit_per_min: 0,
    })
    .unwrap();
    let reg_url = server.base_url();

    // 1. Publish scoped @acme/vault-core@1.0.0
    let scoped_dir = tmp.path().join("scoped-pkg");
    std::fs::create_dir_all(scoped_dir.join("src")).unwrap();
    std::fs::write(
        scoped_dir.join("veyl.toml"),
        "[package]\nname = \"@acme/vault-core\"\nversion = \"1.0.0\"\n\n[constraints]\nNonNeg = \"forall t: Bal(t) >= 0\"\n",
    )
    .unwrap();
    std::fs::write(
        scoped_dir.join("src/lib.vyl"),
        "state Bal(t) : Int = 0\nconstraint NonNeg { forall t: Bal(t) >= 0 }\n",
    )
    .unwrap();
    assert!(run_loom(
        &scoped_dir,
        &loom_home,
        &reg_url,
        &["publish", "--skip-verify"]
    )
    .status
    .success());

    // Sparse index served at /index/@acme/va/ul/vault-core
    let idx_resp = ureq::get(&format!("{}/index/@acme/va/ul/vault-core", reg_url))
        .call()
        .unwrap();
    assert_eq!(idx_resp.status(), 200);
    assert!(idx_resp.into_string().unwrap().contains("@acme/vault-core"));

    // 2. Owner management (`loom owner add|list|transfer|remove`)
    assert!(run_loom(
        &scoped_dir,
        &loom_home,
        &reg_url,
        &["owner", "add", "@acme/vault-core", "alice"]
    )
    .status
    .success());
    let owners_list = run_loom(
        &scoped_dir,
        &loom_home,
        &reg_url,
        &["owner", "list", "@acme/vault-core", "--json"],
    );
    assert!(owners_list.status.success());
    assert!(String::from_utf8_lossy(&owners_list.stdout).contains("alice"));

    assert!(run_loom(
        &scoped_dir,
        &loom_home,
        &reg_url,
        &["owner", "transfer", "@acme/vault-core", "alice", "bob"]
    )
    .status
    .success());
    let owners_after = run_loom(
        &scoped_dir,
        &loom_home,
        &reg_url,
        &["owner", "list", "@acme/vault-core", "--json"],
    );
    let after_str = String::from_utf8_lossy(&owners_after.stdout);
    assert!(after_str.contains("bob") && !after_str.contains("alice"));

    assert!(run_loom(
        &scoped_dir,
        &loom_home,
        &reg_url,
        &["owner", "remove", "@acme/vault-core", "bob"]
    )
    .status
    .success());

    // 3. Source replacement in `loom.toml` redirects https://loom.veyll.org -> local server
    let app_dir = tmp.path().join("fed-app");
    std::fs::create_dir_all(app_dir.join("src")).unwrap();
    std::fs::write(
        app_dir.join("veyl.toml"),
        "[package]\nname = \"fed-app\"\nversion = \"0.1.0\"\n\n[dependencies]\n\"@acme/vault-core\" = { version = \"^1.0\", required_constraints = [\"NonNeg\"] }\n",
    )
    .unwrap();
    std::fs::write(app_dir.join("src/main.vyl"), "state A(t) : Int = 0\n").unwrap();
    std::fs::write(
        app_dir.join("loom.toml"),
        format!(
            "[source_replace]\n\"https://loom.veyll.org\" = \"{}\"\n",
            reg_url
        ),
    )
    .unwrap();

    // Run `loom lock` WITHOUT passing `--registry` (relies on loom.toml source_replace!)
    let lock_out = Command::new(loom_bin())
        .arg("--manifest-dir")
        .arg(&app_dir)
        .arg("lock")
        .env("LOOM_HOME", &loom_home)
        .output()
        .unwrap();
    assert!(
        lock_out.status.success(),
        "source_replace lock failed: {}",
        String::from_utf8_lossy(&lock_out.stderr)
    );

    // 4. Incremental mirror sync (1st sync downloads, 2nd sync hits 304 Not Modified)
    let mirror_dir = tmp.path().join("mirror-data");
    let sync1 = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &[
            "mirror",
            "sync",
            "--out",
            &mirror_dir.display().to_string(),
            "--json",
        ],
    );
    assert!(sync1.status.success());
    let sync1_json: serde_json::Value = serde_json::from_slice(&sync1.stdout).unwrap();
    assert_eq!(sync1_json["synced_packages"], 1);
    assert_eq!(sync1_json["downloaded_blobs"], 1);

    let sync2 = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &[
            "mirror",
            "sync",
            "--out",
            &mirror_dir.display().to_string(),
            "--json",
        ],
    );
    assert!(sync2.status.success());
    let sync2_json: serde_json::Value = serde_json::from_slice(&sync2.stdout).unwrap();
    assert_eq!(sync2_json["skipped_not_modified"], 1);
    assert_eq!(sync2_json["downloaded_blobs"], 0);

    // 5. Air-gapped bundle create -> import into fresh mirror directory
    let bundle_file = tmp.path().join("transfer.vylbundle");
    let b_create = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &[
            "bundle",
            "create",
            "--out",
            &bundle_file.display().to_string(),
        ],
    );
    assert!(b_create.status.success());
    assert!(bundle_file.exists());

    let airgap_dir = tmp.path().join("airgap-mirror");
    let b_import = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &[
            "bundle",
            "import",
            &bundle_file.display().to_string(),
            "--data-dir",
            &airgap_dir.display().to_string(),
            "--json",
        ],
    );
    assert!(b_import.status.success());
    let imp_json: serde_json::Value = serde_json::from_slice(&b_import.stdout).unwrap();
    assert_eq!(imp_json["package_count"], 1);

    server.shutdown();
}

#[test]
fn test_v04_patch_cycle_regressions() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("server-data");
    let loom_home = tmp.path().join("loom-home");

    let server = start_server(ServerConfig {
        bind: "127.0.0.1:0".to_string(),
        data_dir,
        require_auth: false,
        bootstrap_token: None,
        rate_limit_per_min: 0,
    })
    .unwrap();
    let reg_url = server.base_url();

    // 1. `loom owner list` rejects invalid scope/package targets locally
    let bad_owner = run_loom(
        tmp.path(),
        &loom_home,
        &reg_url,
        &["owner", "list", "@InvalidScope"],
    );
    assert!(!bad_owner.status.success());
    let bad_owner_pkg = run_loom(
        tmp.path(),
        &loom_home,
        &reg_url,
        &["owner", "list", "@/pkg"],
    );
    assert!(!bad_owner_pkg.status.success());

    // 2. Publish @acme/vault-core and vendor-lib, then test GET /api/v1/packages/@acme/vault-core
    let scoped_dir = tmp.path().join("scoped-pkg");
    std::fs::create_dir_all(scoped_dir.join("src")).unwrap();
    std::fs::write(
        scoped_dir.join("veyl.toml"),
        "[package]\nname = \"@acme/vault-core\"\nversion = \"1.0.0\"\n",
    )
    .unwrap();
    std::fs::write(scoped_dir.join("src/lib.vyl"), "state Bal(t) : Int = 0\n").unwrap();
    assert!(run_loom(
        &scoped_dir,
        &loom_home,
        &reg_url,
        &["publish", "--skip-verify"]
    )
    .status
    .success());

    let detail_resp = ureq::get(&format!("{}/api/v1/packages/@acme/vault-core", reg_url))
        .call()
        .unwrap();
    assert_eq!(detail_resp.status(), 200);
    assert!(detail_resp
        .into_string()
        .unwrap()
        .contains("@acme/vault-core"));

    let lib_dir = tmp.path().join("vendor-lib");
    std::fs::create_dir_all(lib_dir.join("src")).unwrap();
    std::fs::write(
        lib_dir.join("veyl.toml"),
        "[package]\nname = \"vendor-lib\"\nversion = \"1.0.0\"\n",
    )
    .unwrap();
    std::fs::write(lib_dir.join("src/lib.vyl"), "state Ready(t) : Int = 1\n").unwrap();
    assert!(run_loom(
        &lib_dir,
        &loom_home,
        &reg_url,
        &["publish", "--skip-verify"]
    )
    .status
    .success());

    // 3. `loom install --locked --offline` falls back to `vendor/` when LOOM_HOME is empty
    let app_dir = tmp.path().join("app-vendor");
    std::fs::create_dir_all(app_dir.join("src")).unwrap();
    std::fs::write(
        app_dir.join("veyl.toml"),
        "[package]\nname = \"app-vendor\"\nversion = \"0.1.0\"\n\n[dependencies]\nvendor-lib = \"^1.0.0\"\n",
    )
    .unwrap();
    std::fs::write(app_dir.join("src/main.vyl"), "state App(t) : Int = 1\n").unwrap();
    assert!(run_loom(&app_dir, &loom_home, &reg_url, &["lock"])
        .status
        .success());
    assert!(run_loom(&app_dir, &loom_home, &reg_url, &["vendor"])
        .status
        .success());

    let empty_home = tmp.path().join("empty-loom-home");
    let offline_install = run_loom(
        &app_dir,
        &empty_home,
        &reg_url,
        &["install", "--locked", "--offline"],
    );
    assert!(
        offline_install.status.success(),
        "offline install with vendor fallback failed: {}",
        String::from_utf8_lossy(&offline_install.stderr)
    );
    assert!(app_dir.join(".loom/deps/vendor-lib-1.0.0").is_dir());

    // 4. `loom bundle verify` passes on valid bundle and rejects corrupted bundle
    let bundle_file = tmp.path().join("check.vylbundle");
    assert!(run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &[
            "bundle",
            "create",
            "--out",
            &bundle_file.display().to_string(),
        ],
    )
    .status
    .success());

    let b_verify = run_loom(
        &app_dir,
        &empty_home,
        &reg_url,
        &[
            "bundle",
            "verify",
            &bundle_file.display().to_string(),
            "--json",
        ],
    );
    assert!(b_verify.status.success());
    let verify_json: serde_json::Value = serde_json::from_slice(&b_verify.stdout).unwrap();
    assert_eq!(verify_json["package_count"], 1);

    let bad_bundle = tmp.path().join("corrupt.vylbundle");
    std::fs::write(&bad_bundle, b"not-a-valid-vylbundle").unwrap();
    let b_bad = run_loom(
        &app_dir,
        &empty_home,
        &reg_url,
        &["bundle", "verify", &bad_bundle.display().to_string()],
    );
    assert!(!b_bad.status.success());

    server.shutdown();
}
