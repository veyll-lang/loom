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
        ..Default::default()
    })
    .unwrap();
    let reg_url = server.base_url();

    // 1. Check web portal serves offline zero-CDN HTML with Verified Mint #34D399
    let html = ureq::get(&format!("{}/", reg_url))
        .call()
        .unwrap()
        .into_body()
        .read_to_string()
        .unwrap();
    assert!(html.contains("Loom"));
    assert!(!html.contains("https://cdn."));
    assert!(!html.contains("http://cdn."));
    let css = ureq::get(&format!("{}/assets/loom.css", reg_url))
        .call()
        .unwrap()
        .into_body()
        .read_to_string()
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
            signer_pubkey: None,
            signature_hex: None,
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
        ..Default::default()
    })
    .unwrap();
    let reg_url = server.base_url();

    // 1. Web icon route serves veyll-vylpkg-icon.svg
    let icon_resp = ureq::get(&format!("{}/assets/vylpkg-icon.svg", reg_url))
        .call()
        .unwrap();
    assert_eq!(icon_resp.status(), 200);
    assert!(icon_resp
        .into_body()
        .read_to_string()
        .unwrap()
        .contains("<svg"));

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
        .headers()
        .get("ETag")
        .and_then(|v| v.to_str().ok())
        .expect("expected ETag header")
        .to_string();

    let second = ureq::get(&idx_url)
        .header("If-None-Match", &etag)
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
        ..Default::default()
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
    if std::process::Command::new("veyl")
        .arg("--version")
        .output()
        .is_err()
    {
        use loom_core::{
            compute_contract_bundle_hash, validate_vyl_constraint_syntax, ConstraintProofRecord,
            ProofBundle, ProofStatus,
        };
        use loom_storage::{LocalCache, LoomHome};
        use std::collections::BTreeMap;

        let sigs = validate_vyl_constraint_syntax(&pkg_dir).unwrap();
        let bundle_hash = compute_contract_bundle_hash(&sigs);
        let src_bytes = std::fs::read(pkg_dir.join("src/lib.vyl")).unwrap();
        let mut checked_files = BTreeMap::new();
        checked_files.insert(
            "src/lib.vyl".to_string(),
            format!("blake3:{}", blake3::hash(&src_bytes).to_hex()),
        );
        let mut constraints = BTreeMap::new();
        for (name, sig) in &sigs {
            constraints.insert(
                name.clone(),
                ConstraintProofRecord {
                    contract_hash: sig.contract_hash.clone(),
                    status: ProofStatus::Verified,
                    summary: sig.canonical_expr.clone(),
                },
            );
        }
        let bundle = ProofBundle::new(
            "vault-contract",
            "1.1.0",
            bundle_hash,
            Some("veyl 1.0.0-ci".to_string()),
            ProofStatus::Verified,
            checked_files,
            constraints,
            None,
        );
        let cache = LocalCache::new(LoomHome::from_path(loom_home.clone()));
        cache.put_proof_bundle(&bundle).unwrap();
    }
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
        ..Default::default()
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
            .into_body()
            .read_json()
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
        ..Default::default()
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
    assert!(idx_resp
        .into_body()
        .read_to_string()
        .unwrap()
        .contains("@acme/vault-core"));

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

    // 3. Source replacement in `loom.toml` redirects https://loom-ahzk.onrender.com -> local server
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
            "[source_replace]\n\"https://loom-ahzk.onrender.com\" = \"{}\"\n",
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
        ..Default::default()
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
        .into_body()
        .read_to_string()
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

#[test]
fn test_v05_production_server_rbac_oidc_metrics_and_quotas() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use ed25519_dalek::SigningKey;
    use loom_core::utc_now_unix_secs;
    use loom_storage::sign_eddsa_jwt;

    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("server-data");
    let loom_home = tmp.path().join("loom-home");
    let audit_jsonl = tmp.path().join("logs/audit.jsonl");

    let server = start_server(ServerConfig {
        bind: "127.0.0.1:0".to_string(),
        data_dir: data_dir.clone(),
        require_auth: true,
        bootstrap_token: Some("boot-admin".to_string()),
        rate_limit_per_min: 0,
        write_rate_limit_per_min: 0,
        auth_rate_limit_per_min: 0,
        max_archive_bytes: 64 * 1024,
        audit_log_path: Some(audit_jsonl.clone()),
        ..Default::default()
    })
    .unwrap();
    let reg_url = server.base_url();

    // 1. Create scoped token `publish:allowed-pkg` using bootstrap admin token
    let tok_out = Command::new(loom_bin())
        .arg("--manifest-dir")
        .arg(tmp.path())
        .arg("--registry")
        .arg(&reg_url)
        .args([
            "token",
            "create",
            "ci-scoped",
            "--scope",
            "publish:allowed-pkg",
            "--json",
        ])
        .env("LOOM_HOME", &loom_home)
        .env("LOOM_TOKEN", "boot-admin")
        .output()
        .unwrap();
    assert!(
        tok_out.status.success(),
        "token create failed: {}",
        String::from_utf8_lossy(&tok_out.stderr)
    );
    let tok_json: serde_json::Value = serde_json::from_slice(&tok_out.stdout).unwrap();
    let scoped_id = tok_json["info"]["id"].as_str().unwrap().to_string();
    let scoped_tok = tok_json["token"].as_str().unwrap().to_string();

    // Prepare allowed-pkg and forbidden-pkg
    let allowed_dir = tmp.path().join("allowed-pkg");
    std::fs::create_dir_all(allowed_dir.join("src")).unwrap();
    std::fs::write(
        allowed_dir.join("veyl.toml"),
        "[package]\nname = \"allowed-pkg\"\nversion = \"1.0.0\"\n",
    )
    .unwrap();
    std::fs::write(allowed_dir.join("src/lib.vyl"), "state A(t) : Int = 1\n").unwrap();

    let forbidden_dir = tmp.path().join("forbidden-pkg");
    std::fs::create_dir_all(forbidden_dir.join("src")).unwrap();
    std::fs::write(
        forbidden_dir.join("veyl.toml"),
        "[package]\nname = \"forbidden-pkg\"\nversion = \"1.0.0\"\n",
    )
    .unwrap();
    std::fs::write(forbidden_dir.join("src/lib.vyl"), "state B(t) : Int = 2\n").unwrap();

    // Scoped token can publish allowed-pkg, but is rejected (403) on forbidden-pkg
    let pub_ok = Command::new(loom_bin())
        .arg("--manifest-dir")
        .arg(&allowed_dir)
        .arg("--registry")
        .arg(&reg_url)
        .args(["publish", "--skip-verify"])
        .env("LOOM_HOME", &loom_home)
        .env("LOOM_TOKEN", &scoped_tok)
        .output()
        .unwrap();
    assert!(
        pub_ok.status.success(),
        "scoped publish failed: {}",
        String::from_utf8_lossy(&pub_ok.stderr)
    );

    let pub_forbid = Command::new(loom_bin())
        .arg("--manifest-dir")
        .arg(&forbidden_dir)
        .arg("--registry")
        .arg(&reg_url)
        .args(["publish", "--skip-verify"])
        .env("LOOM_HOME", &loom_home)
        .env("LOOM_TOKEN", &scoped_tok)
        .output()
        .unwrap();
    assert!(!pub_forbid.status.success());

    // Revoke token -> subsequent request fails
    let rev_out = Command::new(loom_bin())
        .arg("--manifest-dir")
        .arg(tmp.path())
        .arg("--registry")
        .arg(&reg_url)
        .args(["token", "revoke", &scoped_id])
        .env("LOOM_HOME", &loom_home)
        .env("LOOM_TOKEN", "boot-admin")
        .output()
        .unwrap();
    assert!(rev_out.status.success());

    // 2. OIDC Trusted Publishing: register JWK, add trust policy, exchange JWT, publish oidc-pkg
    let signing_key = SigningKey::from_bytes(&[9u8; 32]);
    let pub_b64 = URL_SAFE_NO_PAD.encode(signing_key.verifying_key().to_bytes());
    let jwk_resp = ureq::post(&format!("{}/api/v1/oidc/jwks", reg_url))
        .header("Authorization", "Bearer boot-admin")
        .send_json(serde_json::json!({
            "kid": "ci-key-1",
            "alg": "EdDSA",
            "public_key_b64": pub_b64,
        }))
        .unwrap();
    assert_eq!(jwk_resp.status(), 200);

    let trust_out = Command::new(loom_bin())
        .arg("--manifest-dir")
        .arg(tmp.path())
        .arg("--registry")
        .arg(&reg_url)
        .args([
            "oidc",
            "trust",
            "add",
            "--issuer",
            "https://token.actions.githubusercontent.com",
            "--subject",
            "repo:veyll-lang/*:ref:refs/heads/main",
            "--audience",
            "https://loom-ahzk.onrender.com",
            "--scope",
            "publish:oidc-pkg",
        ])
        .env("LOOM_HOME", &loom_home)
        .env("LOOM_TOKEN", "boot-admin")
        .output()
        .unwrap();
    assert!(trust_out.status.success());

    let jwt = sign_eddsa_jwt(
        &signing_key,
        "ci-key-1",
        &serde_json::json!({
            "iss": "https://token.actions.githubusercontent.com",
            "sub": "repo:veyll-lang/oidc-pkg:ref:refs/heads/main",
            "aud": "https://loom-ahzk.onrender.com",
            "exp": utc_now_unix_secs() + 300,
        }),
    );
    let exch_out = Command::new(loom_bin())
        .arg("--manifest-dir")
        .arg(tmp.path())
        .arg("--registry")
        .arg(&reg_url)
        .args(["oidc", "exchange", "--jwt", &jwt, "--json"])
        .env("LOOM_HOME", &loom_home)
        .output()
        .unwrap();
    assert!(
        exch_out.status.success(),
        "oidc exchange failed: {}",
        String::from_utf8_lossy(&exch_out.stderr)
    );
    let exch_json: serde_json::Value = serde_json::from_slice(&exch_out.stdout).unwrap();
    let oidc_tok = exch_json["token"].as_str().unwrap().to_string();

    let oidc_dir = tmp.path().join("oidc-pkg");
    std::fs::create_dir_all(oidc_dir.join("src")).unwrap();
    std::fs::write(
        oidc_dir.join("veyl.toml"),
        "[package]\nname = \"oidc-pkg\"\nversion = \"1.0.0\"\n",
    )
    .unwrap();
    std::fs::write(oidc_dir.join("src/lib.vyl"), "state O(t) : Int = 1\n").unwrap();
    let oidc_pub = Command::new(loom_bin())
        .arg("--manifest-dir")
        .arg(&oidc_dir)
        .arg("--registry")
        .arg(&reg_url)
        .args(["publish", "--skip-verify"])
        .env("LOOM_HOME", &loom_home)
        .env("LOOM_TOKEN", &oidc_tok)
        .output()
        .unwrap();
    assert!(
        oidc_pub.status.success(),
        "oidc publish failed: {}",
        String::from_utf8_lossy(&oidc_pub.stderr)
    );

    // 3. Archive size quota returns 413 Payload Too Large
    let big_payload = vec![b'A'; 70 * 1024];
    let big_res = ureq::put(&format!("{}/api/v1/packages/new", reg_url))
        .header("Authorization", "Bearer boot-admin")
        .header("Content-Type", "application/octet-stream")
        .send(&big_payload);
    match big_res {
        Err(ureq::Error::StatusCode(code)) => assert_eq!(code, 413),
        other => panic!("expected 413 Payload Too Large, got {:?}", other),
    }

    // 4. Prometheus /metrics and /api/v1/audit-logs + audit JSONL file
    let metrics_text = ureq::get(&format!("{}/metrics", reg_url))
        .call()
        .unwrap()
        .into_body()
        .read_to_string()
        .unwrap();
    assert!(metrics_text.contains("loom_http_requests_total"));
    assert!(metrics_text.contains("loom_oidc_exchanges_total 1"));
    assert!(metrics_text.contains("loom_packages_total 2"));

    let audit_text = ureq::get(&format!("{}/api/v1/audit-logs?limit=20", reg_url))
        .header("Authorization", "Bearer boot-admin")
        .call()
        .unwrap()
        .into_body()
        .read_to_string()
        .unwrap();
    assert!(audit_text.contains("package.publish"));
    assert!(audit_text.contains("oidc.exchange"));
    assert!(audit_jsonl.is_file());
    let jsonl_raw = std::fs::read_to_string(&audit_jsonl).unwrap();
    assert!(jsonl_raw.contains("token.create"));

    server.shutdown();

    // 5. `loom-server migrate status --json` & `backup`
    let srv_bin = std::path::PathBuf::from(loom_bin())
        .parent()
        .unwrap()
        .join(if cfg!(windows) {
            "loom-server.exe"
        } else {
            "loom-server"
        });
    if srv_bin.is_file() {
        let mig_st = Command::new(&srv_bin)
            .args([
                "migrate",
                "--data-dir",
                &data_dir.display().to_string(),
                "status",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(mig_st.status.success());
        let st_json: serde_json::Value = serde_json::from_slice(&mig_st.stdout).unwrap();
        assert_eq!(
            st_json["current_version"],
            loom_storage::latest_migration_version()
        );

        let snap = tmp.path().join("snap.db");
        let mig_bk = Command::new(&srv_bin)
            .args([
                "migrate",
                "--data-dir",
                &data_dir.display().to_string(),
                "backup",
                "--out",
                &snap.display().to_string(),
            ])
            .output()
            .unwrap();
        assert!(mig_bk.status.success());
        assert!(snap.is_file());
    }
}

#[test]
fn test_v05_patch_cycle_regressions() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("server-data");
    let loom_home = tmp.path().join("loom-home");

    let server = start_server(ServerConfig {
        bind: "127.0.0.1:0".to_string(),
        data_dir,
        require_auth: false,
        bootstrap_token: None,
        rate_limit_per_min: 0,
        write_rate_limit_per_min: 0,
        auth_rate_limit_per_min: 0,
        ..Default::default()
    })
    .unwrap();
    let reg_url = server.base_url();

    // 1. Advisory SemVer validation: malformed rejected with 400, valid accepted with 200
    let bad_adv =
        ureq::post(&format!("{}/api/v1/advisories", reg_url)).send_json(serde_json::json!({
            "id": "LOOM-BAD-1",
            "package": "@acme/vault-core",
            "affected_versions": "not-semver!!",
            "severity": "high",
            "title": "Bad",
            "description": "Bad semver",
            "published_at": "2026-12-26T00:00:00Z",
        }));
    match bad_adv {
        Err(ureq::Error::StatusCode(code)) => assert_eq!(code, 400),
        other => panic!("expected 400 for bad advisory semver, got {:?}", other),
    }

    let ok_adv = ureq::post(&format!("{}/api/v1/advisories", reg_url))
        .send_json(serde_json::json!({
            "id": "LOOM-OK-1",
            "package": "@acme/vault-core",
            "affected_versions": "<1.0.0",
            "severity": "low",
            "title": "Historical note",
            "description": "Fixed in 1.0.0",
            "published_at": "2026-12-26T00:00:00Z",
        }))
        .unwrap();
    assert_eq!(ok_adv.status(), 200);

    // 2. Publish @acme/vault-core@1.0.0, verify ETag + security headers + 304 If-None-Match
    let scoped_dir = tmp.path().join("scoped-pkg");
    std::fs::create_dir_all(scoped_dir.join("src")).unwrap();
    std::fs::write(
        scoped_dir.join("veyl.toml"),
        "[package]\nname = \"@acme/vault-core\"\nversion = \"1.0.0\"\n",
    )
    .unwrap();
    std::fs::write(scoped_dir.join("src/lib.vyl"), "state V(t) : Int = 0\n").unwrap();
    assert!(run_loom(
        &scoped_dir,
        &loom_home,
        &reg_url,
        &["publish", "--skip-verify"]
    )
    .status
    .success());

    let dl1 = ureq::get(&format!(
        "{}/api/v1/packages/@acme/vault-core/1.0.0/download",
        reg_url
    ))
    .call()
    .unwrap();
    assert_eq!(dl1.status(), 200);
    assert_eq!(
        dl1.headers()
            .get("X-Content-Type-Options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        dl1.headers()
            .get("X-Frame-Options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    let etag = dl1
        .headers()
        .get("ETag")
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_string();
    assert!(etag.starts_with("\"blake3:"));

    let dl2 = ureq::get(&format!(
        "{}/api/v1/packages/@acme/vault-core/1.0.0/download",
        reg_url
    ))
    .header("If-None-Match", &etag)
    .call()
    .unwrap();
    assert_eq!(dl2.status(), 304);

    // 3. Scoped @acme/vault-core `loom vendor` + `loom install --locked --offline` with empty LOOM_HOME
    let app_dir = tmp.path().join("scoped-consumer");
    std::fs::create_dir_all(app_dir.join("src")).unwrap();
    std::fs::write(
        app_dir.join("veyl.toml"),
        "[package]\nname = \"scoped-consumer\"\nversion = \"0.1.0\"\n\n[dependencies]\n\"@acme/vault-core\" = \"^1.0.0\"\n",
    )
    .unwrap();
    std::fs::write(app_dir.join("src/main.vyl"), "state M(t) : Int = 1\n").unwrap();
    assert!(run_loom(&app_dir, &loom_home, &reg_url, &["lock"])
        .status
        .success());
    assert!(run_loom(&app_dir, &loom_home, &reg_url, &["vendor"])
        .status
        .success());
    assert!(app_dir
        .join("vendor/@acme/vault-core-1.0.0.vylpkg")
        .is_file());

    let empty_home = tmp.path().join("empty-home");
    let offline_inst = run_loom(
        &app_dir,
        &empty_home,
        &reg_url,
        &["install", "--locked", "--offline"],
    );
    assert!(
        offline_inst.status.success(),
        "scoped vendor offline install failed: {}",
        String::from_utf8_lossy(&offline_inst.stderr)
    );

    // 4. `loom token audit-logs --limit 10 --json` returns structured audit entries
    let audit_out = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["token", "audit-logs", "--limit", "10", "--json"],
    );
    assert!(audit_out.status.success());
    let logs: serde_json::Value = serde_json::from_slice(&audit_out.stdout).unwrap();
    let arr = logs.as_array().unwrap();
    assert!(!arr.is_empty());
    assert!(arr.iter().any(|e| e["action"] == "package.publish"));

    server.shutdown();
}

#[test]
fn test_v06_tlog_keys_signed_advisories_sbom_and_audit_policy() {
    use loom_core::{sign_advisory, Advisory, AdvisorySeverity, SigningKeyPair};

    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("server-data");
    let loom_home = tmp.path().join("loom-home");

    let server = start_server(ServerConfig {
        bind: "127.0.0.1:0".to_string(),
        data_dir,
        require_auth: false,
        bootstrap_token: None,
        rate_limit_per_min: 0,
        write_rate_limit_per_min: 0,
        auth_rate_limit_per_min: 0,
        ..Default::default()
    })
    .unwrap();
    let reg_url = server.base_url();

    // 1. Publish a package and verify `loom verify --tlog` + `loom tlog` CLI
    let lib_dir = tmp.path().join("tlog-lib");
    std::fs::create_dir_all(lib_dir.join("src")).unwrap();
    std::fs::write(
        lib_dir.join("veyl.toml"),
        "[package]\nname = \"tlog-lib\"\nversion = \"1.0.0\"\n",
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

    let app_dir = tmp.path().join("tlog-app");
    std::fs::create_dir_all(app_dir.join("src")).unwrap();
    std::fs::write(
        app_dir.join("veyl.toml"),
        "[package]\nname = \"tlog-app\"\nversion = \"0.1.0\"\n\n[dependencies]\ntlog-lib = \"^1.0.0\"\n",
    )
    .unwrap();
    std::fs::write(app_dir.join("src/main.vyl"), "state App(t) : Int = 1\n").unwrap();
    assert!(run_loom(&app_dir, &loom_home, &reg_url, &["lock"])
        .status
        .success());
    assert!(
        run_loom(&app_dir, &loom_home, &reg_url, &["verify", "--tlog"])
            .status
            .success()
    );

    let cp_out = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["tlog", "checkpoint", "--json"],
    );
    assert!(cp_out.status.success());
    let cp_json: serde_json::Value = serde_json::from_slice(&cp_out.stdout).unwrap();
    assert_eq!(cp_json["tree_size"], 1);

    assert!(run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["tlog", "verify-inclusion", "0"]
    )
    .status
    .success());

    // 2. Maintainer key register -> rotate -> list via `loom key`
    let k1 = SigningKeyPair::generate();
    let k2 = SigningKeyPair::generate();
    assert!(run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &[
            "key",
            "register",
            "alice-2025",
            "--owner",
            "alice",
            "--pubkey-hex",
            &k1.public_key_hex(),
        ],
    )
    .status
    .success());
    assert!(run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &[
            "key",
            "rotate",
            "alice-2025",
            "--new-key-id",
            "alice-2026",
            "--new-pubkey-hex",
            &k2.public_key_hex(),
        ],
    )
    .status
    .success());

    // Consistency proof from 1 to 2 (after key rotate appended leaf #1)
    assert!(run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["tlog", "verify-consistency", "1", "2"]
    )
    .status
    .success());

    // 3. SBOM generation (`cyclonedx` and `spdx`)
    let cdx_path = tmp.path().join("bom.cdx.json");
    assert!(run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &[
            "sbom",
            "--format",
            "cyclonedx",
            "--out",
            &cdx_path.display().to_string(),
        ],
    )
    .status
    .success());
    let cdx: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&cdx_path).unwrap()).unwrap();
    assert_eq!(cdx["specVersion"], "1.5");

    let spdx_out = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["sbom", "--format", "spdx"],
    );
    assert!(spdx_out.status.success());
    let spdx: serde_json::Value = serde_json::from_slice(&spdx_out.stdout).unwrap();
    assert_eq!(spdx["spdxVersion"], "SPDX-2.3");

    // 4. Signed advisory + `loom audit --deny-unverified` + offline cached advisory
    let mut adv = Advisory {
        id: "LOOM-2026-SIG-1".to_string(),
        package: "tlog-lib".to_string(),
        affected_versions: ">=1.0.0".to_string(),
        severity: AdvisorySeverity::Medium,
        title: "Signed medium advisory".to_string(),
        description: "Test signed advisory".to_string(),
        url: None,
        patched_versions: None,
        published_at: "2026-12-26T00:00:00Z".to_string(),
        signer_pubkey: None,
        signature_hex: None,
    };
    sign_advisory(&k2, &mut adv);
    let adv_res = ureq::post(&format!("{}/api/v1/advisories", reg_url))
        .send_json(&adv)
        .unwrap();
    assert_eq!(adv_res.status(), 200);

    // `--fail-on high` passes on medium advisory unless `--deny-unverified` is set
    assert!(run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["audit", "--fail-on", "high"]
    )
    .status
    .success());
    let deny_unv = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["audit", "--fail-on", "high", "--deny-unverified"],
    );
    assert_eq!(deny_unv.status.code(), Some(2));

    // Online audit caches advisories; subsequent `--offline` audit still catches medium advisory
    let off_audit = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["audit", "--offline", "--format", "json"],
    );
    assert_eq!(off_audit.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&off_audit.stdout).contains("LOOM-2026-SIG-1"));

    server.shutdown();
}

#[test]
fn test_v06_patch_cycle_regressions() {
    use loom_core::{
        pack_package, sign_advisory, sign_attestation, Advisory, AdvisorySeverity,
        MultiSigAttestation, SigningKeyPair,
    };

    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("server-data");
    let loom_home = tmp.path().join("loom-home");

    let server = start_server(ServerConfig {
        bind: "127.0.0.1:0".to_string(),
        data_dir,
        require_auth: false,
        bootstrap_token: None,
        rate_limit_per_min: 0,
        write_rate_limit_per_min: 0,
        auth_rate_limit_per_min: 0,
        ..Default::default()
    })
    .unwrap();
    let reg_url = server.base_url();

    // 1. Multisig policy (2-of-2) rejects single-sig publish (403) and accepts X-Loom-MultiSig (200)
    let pol_res = ureq::put(&format!("{}/api/v1/policies/multisig/ms-pkg", reg_url))
        .send_json(serde_json::json!({ "threshold": 2 }))
        .unwrap();
    assert_eq!(pol_res.status(), 200);

    let ms_dir = tmp.path().join("ms-pkg");
    std::fs::create_dir_all(ms_dir.join("src")).unwrap();
    std::fs::write(
        ms_dir.join("veyl.toml"),
        "[package]\nname = \"ms-pkg\"\nversion = \"1.0.0\"\n",
    )
    .unwrap();
    std::fs::write(ms_dir.join("src/lib.vyl"), "state M(t) : Int = 1\n").unwrap();
    let packed = pack_package(&ms_dir).unwrap();

    let k1 = SigningKeyPair::generate();
    let k2 = SigningKeyPair::generate();
    let att1 = sign_attestation(&k1, "ms-pkg", "1.0.0", &packed.checksum, true);
    let att2 = sign_attestation(&k2, "ms-pkg", "1.0.0", &packed.checksum, true);

    let single_res = ureq::put(&format!("{}/api/v1/packages/new", reg_url))
        .header("Content-Type", "application/octet-stream")
        .header("X-Loom-Attestation", &serde_json::to_string(&att1).unwrap())
        .send(&packed.bytes);
    match single_res {
        Err(ureq::Error::StatusCode(code)) => assert_eq!(code, 403),
        other => panic!(
            "expected 403 when multisig threshold=2 not met, got {:?}",
            other
        ),
    }

    let ms = MultiSigAttestation {
        package: "ms-pkg".to_string(),
        version: "1.0.0".to_string(),
        archive_checksum: packed.checksum.clone(),
        threshold: 2,
        signatures: vec![att1, att2],
        oidc_subject: None,
        oidc_issuer: None,
    };
    let ms_res = ureq::put(&format!("{}/api/v1/packages/new", reg_url))
        .header("Content-Type", "application/octet-stream")
        .header("X-Loom-MultiSig", &serde_json::to_string(&ms).unwrap())
        .send(&packed.bytes)
        .unwrap();
    assert_eq!(ms_res.status(), 200);

    // 2. `loom sbom --format cyclonedx --deterministic` yields byte-identical output
    let app_dir = tmp.path().join("ms-consumer");
    std::fs::create_dir_all(app_dir.join("src")).unwrap();
    std::fs::write(
        app_dir.join("veyl.toml"),
        "[package]\nname = \"ms-consumer\"\nversion = \"0.1.0\"\n\n[dependencies]\nms-pkg = \"^1.0.0\"\n",
    )
    .unwrap();
    std::fs::write(app_dir.join("src/main.vyl"), "state C(t) : Int = 1\n").unwrap();
    assert!(run_loom(&app_dir, &loom_home, &reg_url, &["lock"])
        .status
        .success());

    let sbom1 = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["sbom", "--format", "cyclonedx", "--deterministic"],
    );
    let sbom2 = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["sbom", "--format", "cyclonedx", "--deterministic"],
    );
    assert!(sbom1.status.success() && sbom2.status.success());
    assert_eq!(sbom1.stdout, sbom2.stdout);

    // 3. `loom tlog entries --limit 10 --json` returns recorded publish event
    let entries_out = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["tlog", "entries", "--limit", "10", "--json"],
    );
    assert!(entries_out.status.success());
    let entries: serde_json::Value = serde_json::from_slice(&entries_out.stdout).unwrap();
    let arr = entries.as_array().unwrap();
    assert!(!arr.is_empty());
    assert_eq!(arr[0]["subject"], "ms-pkg@1.0.0");

    // 4. Tampered signed advisory is rejected with 400
    let mut adv = Advisory {
        id: "LOOM-2026-TAMPER-1".to_string(),
        package: "ms-pkg".to_string(),
        affected_versions: ">=1.0.0".to_string(),
        severity: AdvisorySeverity::High,
        title: "Legit title".to_string(),
        description: "Desc".to_string(),
        url: None,
        patched_versions: None,
        published_at: "2026-12-26T00:00:00Z".to_string(),
        signer_pubkey: None,
        signature_hex: None,
    };
    sign_advisory(&k1, &mut adv);
    adv.title = "Tampered title".to_string();
    let bad_adv = ureq::post(&format!("{}/api/v1/advisories", reg_url)).send_json(&adv);
    match bad_adv {
        Err(ureq::Error::StatusCode(code)) => assert_eq!(code, 400),
        other => panic!("expected 400 for tampered advisory, got {:?}", other),
    }

    server.shutdown();
}

#[test]
fn test_v07_web_portal_graph_diff_docs_dependents_and_constraint_explorer() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("server-data");
    let loom_home = tmp.path().join("loom-home");

    let server = start_server(ServerConfig {
        bind: "127.0.0.1:0".to_string(),
        data_dir,
        require_auth: false,
        bootstrap_token: None,
        rate_limit_per_min: 0,
        write_rate_limit_per_min: 0,
        auth_rate_limit_per_min: 0,
        ..Default::default()
    })
    .unwrap();
    let reg_url = server.base_url();

    // Publish leaf package `base-math` v1.0.0 and v1.1.0 with README.md
    let base_dir = tmp.path().join("base-math");
    std::fs::create_dir_all(base_dir.join("src")).unwrap();
    std::fs::write(
        base_dir.join("veyl.toml"),
        "[package]\nname = \"base-math\"\nversion = \"1.0.0\"\n\n[constraints]\nNonNeg = \"forall t: X(t) >= 0\"\n",
    )
    .unwrap();
    std::fs::write(base_dir.join("README.md"), "# base-math\nVerified math.\n").unwrap();
    std::fs::write(
        base_dir.join("src/lib.vyl"),
        "state X(t) : Int = 0\nconstraint NonNeg { forall t: X(t) >= 0 }\n",
    )
    .unwrap();
    assert!(run_loom(
        &base_dir,
        &loom_home,
        &reg_url,
        &["publish", "--skip-verify"]
    )
    .status
    .success());

    std::fs::write(
        base_dir.join("veyl.toml"),
        "[package]\nname = \"base-math\"\nversion = \"1.1.0\"\n\n[constraints]\nNonNeg = \"forall t: X(t) >= 0\"\nBounded = \"forall t: X(t) <= 100\"\n",
    )
    .unwrap();
    std::fs::write(
        base_dir.join("src/lib.vyl"),
        "state X(t) : Int = 1\nconstraint NonNeg { forall t: X(t) >= 0 }\nconstraint Bounded { forall t: X(t) <= 100 }\n",
    )
    .unwrap();
    assert!(run_loom(
        &base_dir,
        &loom_home,
        &reg_url,
        &["publish", "--skip-verify"]
    )
    .status
    .success());

    // Publish two mid packages depending on base-math, and top package depending on both (diamond!)
    for (mid_name, dep_req) in [("mid-a", "^1.0.0"), ("mid-b", "^1.0.0")] {
        let mid_dir = tmp.path().join(mid_name);
        std::fs::create_dir_all(mid_dir.join("src")).unwrap();
        std::fs::write(
            mid_dir.join("veyl.toml"),
            format!(
                "[package]\nname = \"{}\"\nversion = \"1.0.0\"\n\n[dependencies]\nbase-math = {{ version = \"{}\", required_constraints = [\"NonNeg\"] }}\n",
                mid_name, dep_req
            ),
        )
        .unwrap();
        std::fs::write(mid_dir.join("src/lib.vyl"), "state M(t) : Int = 1\n").unwrap();
        assert!(run_loom(
            &mid_dir,
            &loom_home,
            &reg_url,
            &["publish", "--skip-verify"]
        )
        .status
        .success());
    }

    let top_dir = tmp.path().join("top-app");
    std::fs::create_dir_all(top_dir.join("src")).unwrap();
    std::fs::write(
        top_dir.join("veyl.toml"),
        "[package]\nname = \"top-app\"\nversion = \"1.0.0\"\n\n[dependencies]\nmid-a = \"^1.0.0\"\nmid-b = \"^1.0.0\"\n",
    )
    .unwrap();
    std::fs::write(top_dir.join("src/lib.vyl"), "state Top(t) : Int = 1\n").unwrap();
    assert!(run_loom(
        &top_dir,
        &loom_home,
        &reg_url,
        &["publish", "--skip-verify"]
    )
    .status
    .success());

    // 1. Constraint explorer API
    let con_resp: serde_json::Value =
        ureq::get(&format!("{}/api/v1/constraints?q=Bounded", reg_url))
            .call()
            .unwrap()
            .into_body()
            .read_json()
            .unwrap();
    let con_arr = con_resp.as_array().unwrap();
    assert_eq!(con_arr.len(), 1);
    assert_eq!(con_arr[0]["package"], "base-math");

    // 2. Dependents ("Used By") API
    let dep_resp: serde_json::Value =
        ureq::get(&format!("{}/api/v1/packages/base-math/dependents", reg_url))
            .call()
            .unwrap()
            .into_body()
            .read_json()
            .unwrap();
    let dep_arr = dep_resp.as_array().unwrap();
    assert_eq!(dep_arr.len(), 2);

    // 3. Dependency Graph API with diamond detection on base-math
    let graph_resp: serde_json::Value =
        ureq::get(&format!("{}/api/v1/packages/top-app/1.0.0/graph", reg_url))
            .call()
            .unwrap()
            .into_body()
            .read_json()
            .unwrap();
    let nodes = graph_resp["nodes"].as_array().unwrap();
    let base_node = nodes.iter().find(|n| n["name"] == "base-math").unwrap();
    assert_eq!(base_node["diamond"], true);
    assert!(graph_resp["edges"].as_array().unwrap().len() >= 4);

    // 4. Version & Constraint Diff API
    let diff_resp: serde_json::Value = ureq::get(&format!(
        "{}/api/v1/packages/base-math/diff?from=1.0.0&to=1.1.0",
        reg_url
    ))
    .call()
    .unwrap()
    .into_body()
    .read_json()
    .unwrap();
    assert_eq!(diff_resp["compat"]["overall"], "strengthening");
    assert!(!diff_resp["file_diffs"].as_array().unwrap().is_empty());

    // 5. Package Docs API (`veyl doc` modules + README)
    let docs_resp: serde_json::Value =
        ureq::get(&format!("{}/api/v1/packages/base-math/1.1.0/docs", reg_url))
            .call()
            .unwrap()
            .into_body()
            .read_json()
            .unwrap();
    assert!(docs_resp["readme"].as_str().unwrap().contains("base-math"));
    assert_eq!(docs_resp["modules"].as_array().unwrap().len(), 1);

    // 6. Web portal HTML/JS/CSS served with zero external CDNs
    let html = ureq::get(&format!("{}/", reg_url))
        .call()
        .unwrap()
        .into_body()
        .read_to_string()
        .unwrap();
    assert!(html.contains("view-constraints"));
    let js = ureq::get(&format!("{}/assets/loom.js", reg_url))
        .call()
        .unwrap()
        .into_body()
        .read_to_string()
        .unwrap();
    assert!(js.contains("renderInteractiveDag"));
    assert!(!js.contains("https://"));

    server.shutdown();
}

#[test]
fn test_v07_patch_cycle_regressions() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("server-data");
    let loom_home = tmp.path().join("loom-home");

    let server = start_server(ServerConfig {
        bind: "127.0.0.1:0".to_string(),
        data_dir,
        require_auth: false,
        bootstrap_token: None,
        rate_limit_per_min: 0,
        write_rate_limit_per_min: 0,
        auth_rate_limit_per_min: 0,
        ..Default::default()
    })
    .unwrap();
    let reg_url = server.base_url();

    // Publish @acme/portal-lib@1.0.0 with two constraints (AlphaInv, ZetaInv)
    let scoped_dir = tmp.path().join("portal-lib");
    std::fs::create_dir_all(scoped_dir.join("src")).unwrap();
    std::fs::write(
        scoped_dir.join("veyl.toml"),
        "[package]\nname = \"@acme/portal-lib\"\nversion = \"1.0.0\"\n\n[constraints]\nZetaInv = \"forall t: Bal(t) >= 0\"\nAlphaInv = \"forall t: Bal(t) <= 500\"\n",
    )
    .unwrap();
    std::fs::write(
        scoped_dir.join("src/lib.vyl"),
        "state Bal(t) : Int = 10\nconstraint ZetaInv { forall t: Bal(t) >= 0 }\nconstraint AlphaInv { forall t: Bal(t) <= 500 }\n",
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

    // 1. Scoped portal routes work cleanly and same-version diff returns empty file_diffs
    let deps_res: serde_json::Value = ureq::get(&format!(
        "{}/api/v1/packages/@acme/portal-lib/dependents",
        reg_url
    ))
    .call()
    .unwrap()
    .into_body()
    .read_json()
    .unwrap();
    assert!(deps_res.as_array().unwrap().is_empty());

    let graph_res: serde_json::Value = ureq::get(&format!(
        "{}/api/v1/packages/@acme/portal-lib/1.0.0/graph",
        reg_url
    ))
    .call()
    .unwrap()
    .into_body()
    .read_json()
    .unwrap();
    assert_eq!(graph_res["root"], "@acme/portal-lib@1.0.0");

    let docs_res: serde_json::Value = ureq::get(&format!(
        "{}/api/v1/packages/@acme/portal-lib/1.0.0/docs",
        reg_url
    ))
    .call()
    .unwrap()
    .into_body()
    .read_json()
    .unwrap();
    assert_eq!(docs_res["package"], "@acme/portal-lib");

    let same_diff: serde_json::Value = ureq::get(&format!(
        "{}/api/v1/packages/@acme/portal-lib/diff?from=1.0.0&to=1.0.0",
        reg_url
    ))
    .call()
    .unwrap()
    .into_body()
    .read_json()
    .unwrap();
    assert_eq!(same_diff["compat"]["overall"], "preserving");
    assert!(same_diff["file_diffs"].as_array().unwrap().is_empty());

    // 2. Search matches constraint expression substring `Bal(t)`
    let search_res: serde_json::Value =
        ureq::get(&format!("{}/api/v1/packages?constraint=Bal(t)", reg_url))
            .call()
            .unwrap()
            .into_body()
            .read_json()
            .unwrap();
    assert_eq!(search_res["total"], 1);

    // 3. Constraint index returns entries sorted deterministically by (constraint, package)
    let con_res: serde_json::Value = ureq::get(&format!("{}/api/v1/constraints", reg_url))
        .call()
        .unwrap()
        .into_body()
        .read_json()
        .unwrap();
    let arr = con_res.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["constraint"], "AlphaInv");
    assert_eq!(arr[1]["constraint"], "ZetaInv");

    server.shutdown();
}

#[test]
fn test_v08_parallel_materialization_binary_index_and_determinism() {
    use loom_core::IndexEntry;
    use loom_storage::BinaryIndexCache;
    use std::collections::BTreeMap;

    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("server-data");
    let loom_home = tmp.path().join("loom-home");

    let server = start_server(ServerConfig {
        bind: "127.0.0.1:0".to_string(),
        data_dir,
        require_auth: false,
        bootstrap_token: None,
        rate_limit_per_min: 0,
        write_rate_limit_per_min: 0,
        auth_rate_limit_per_min: 0,
        ..Default::default()
    })
    .unwrap();
    let reg_url = server.base_url();

    // 1. Publish 4 packages and install in parallel (`loom install --jobs 4`)
    for i in 1..=4usize {
        let pkg_dir = tmp.path().join(format!("par-lib-{}", i));
        std::fs::create_dir_all(pkg_dir.join("src")).unwrap();
        std::fs::write(
            pkg_dir.join("veyl.toml"),
            format!("[package]\nname = \"par-lib-{}\"\nversion = \"1.0.0\"\n", i),
        )
        .unwrap();
        std::fs::write(pkg_dir.join("src/lib.vyl"), "state P(t) : Int = 1\n").unwrap();
        assert!(run_loom(
            &pkg_dir,
            &loom_home,
            &reg_url,
            &["publish", "--skip-verify"]
        )
        .status
        .success());
    }

    let app_dir = tmp.path().join("par-app");
    std::fs::create_dir_all(app_dir.join("src")).unwrap();
    std::fs::write(
        app_dir.join("veyl.toml"),
        "[package]\nname = \"par-app\"\nversion = \"0.1.0\"\n\n[dependencies]\npar-lib-1 = \"^1.0.0\"\npar-lib-2 = \"^1.0.0\"\npar-lib-3 = \"^1.0.0\"\npar-lib-4 = \"^1.0.0\"\n",
    )
    .unwrap();
    std::fs::write(app_dir.join("src/main.vyl"), "state Main(t) : Int = 1\n").unwrap();

    let inst = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["install", "--jobs", "4", "--json"],
    );
    assert!(
        inst.status.success(),
        "parallel install failed: {}",
        String::from_utf8_lossy(&inst.stderr)
    );
    let inst_json: serde_json::Value = serde_json::from_slice(&inst.stdout).unwrap();
    assert_eq!(inst_json["installed"].as_array().unwrap().len(), 4);
    for i in 1..=4usize {
        assert!(app_dir
            .join(format!(".loom/deps/par-lib-{}-1.0.0/veyl.toml", i))
            .is_file());
    }

    // 2. BinaryIndexCache (.loom-idx) save/load roundtrip & tamper detection
    let mut idx_map: BTreeMap<String, Vec<IndexEntry>> = BTreeMap::new();
    idx_map.insert("par-lib-1".to_string(), Vec::new());
    let bcache = BinaryIndexCache::at_dir(&loom_home);
    bcache.save(&idx_map).unwrap();
    assert_eq!(bcache.load().unwrap(), Some(idx_map));
    let mut corrupted = std::fs::read(bcache.path()).unwrap();
    corrupted[10] ^= 0xFF;
    std::fs::write(bcache.path(), &corrupted).unwrap();
    assert!(bcache.load().is_err());

    // 3. Repeated `loom pack` produces bit-identical archive checksum
    let p1 = tmp.path().join("p1.vylpkg");
    let p2 = tmp.path().join("p2.vylpkg");
    assert!(run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["pack", "--out", &p1.display().to_string()],
    )
    .status
    .success());
    assert!(run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["pack", "--out", &p2.display().to_string()],
    )
    .status
    .success());
    assert_eq!(std::fs::read(&p1).unwrap(), std::fs::read(&p2).unwrap());

    server.shutdown();
}

#[test]
fn test_v08_patch_cycle_regressions() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("server-data");
    let loom_home = tmp.path().join("loom-home");

    let server = start_server(ServerConfig {
        bind: "127.0.0.1:0".to_string(),
        data_dir,
        require_auth: false,
        bootstrap_token: None,
        rate_limit_per_min: 0,
        write_rate_limit_per_min: 0,
        auth_rate_limit_per_min: 0,
        ..Default::default()
    })
    .unwrap();
    let reg_url = server.base_url();

    for name in ["seq-a", "seq-b"] {
        let pkg_dir = tmp.path().join(name);
        std::fs::create_dir_all(pkg_dir.join("src")).unwrap();
        std::fs::write(
            pkg_dir.join("veyl.toml"),
            format!("[package]\nname = \"{}\"\nversion = \"1.0.0\"\n", name),
        )
        .unwrap();
        std::fs::write(pkg_dir.join("src/lib.vyl"), "state X(t) : Int = 1\n").unwrap();
        assert!(run_loom(
            &pkg_dir,
            &loom_home,
            &reg_url,
            &["publish", "--skip-verify"]
        )
        .status
        .success());
    }

    let app_dir = tmp.path().join("jobs-app");
    std::fs::create_dir_all(app_dir.join("src")).unwrap();
    std::fs::write(
        app_dir.join("veyl.toml"),
        "[package]\nname = \"jobs-app\"\nversion = \"0.1.0\"\n\n[dependencies]\nseq-a = \"^1.0.0\"\nseq-b = \"^1.0.0\"\n",
    )
    .unwrap();
    std::fs::write(app_dir.join("src/main.vyl"), "state Y(t) : Int = 1\n").unwrap();

    // 1. `--jobs 1` and `--jobs 8` yield identical `installed` output
    let j1 = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["install", "--jobs", "1", "--json"],
    );
    let j8 = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["install", "--jobs", "8", "--json"],
    );
    assert!(j1.status.success() && j8.status.success());
    let j1_json: serde_json::Value = serde_json::from_slice(&j1.stdout).unwrap();
    let j8_json: serde_json::Value = serde_json::from_slice(&j8.stdout).unwrap();
    assert_eq!(j1_json["installed"], j8_json["installed"]);

    // 2. Subsequent `--locked --offline` succeeds cleanly via CoW/hardlink cache
    let off = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["install", "--locked", "--offline"],
    );
    assert!(off.status.success());

    // 3. `loom cache stats --json` reports >= 2 blobs and >= 2 unpacked directories
    let stats_out = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["cache", "stats", "--json"],
    );
    assert!(stats_out.status.success());
    let stats: serde_json::Value = serde_json::from_slice(&stats_out.stdout).unwrap();
    assert!(stats["blob_count"].as_u64().unwrap() >= 2);
    assert!(stats["unpacked_count"].as_u64().unwrap() >= 2);

    server.shutdown();
}

#[test]
fn test_v09_rc_completions_manpage_csp_nocolor_and_upgrade_drill() {
    use loom_storage::{
        backup_sqlite, migrate_up, open_sqlite_wal, render_schema_sql, restore_sqlite, SqlDialect,
    };

    let tmp = tempfile::tempdir().unwrap();
    let loom_home = tmp.path().join("loom-home");

    // 1. `loom completions` for all 5 shells and `loom manpage` (stdout + `--out`)
    for shell in ["bash", "zsh", "fish", "powershell", "elvish"] {
        let comp = Command::new(loom_bin())
            .args(["completions", shell])
            .output()
            .unwrap();
        assert!(comp.status.success(), "completions {} failed", shell);
        assert!(!comp.stdout.is_empty());
    }

    let man_stdout = Command::new(loom_bin()).arg("manpage").output().unwrap();
    assert!(man_stdout.status.success());
    assert!(String::from_utf8_lossy(&man_stdout.stdout).contains(".TH loom 1"));

    let man_dir = tmp.path().join("man");
    let man_file = Command::new(loom_bin())
        .args(["manpage", "--out", &man_dir.display().to_string()])
        .output()
        .unwrap();
    assert!(man_file.status.success());
    assert!(man_dir.join("loom.1").is_file());

    // 2. Live upgrade drill: v1 schema -> backup -> upgrade to v4 -> start_server + publish + verify --tlog -> restore
    let data_dir = tmp.path().join("upgrade-data");
    let db_path = data_dir.join("loom.db");
    {
        let conn = open_sqlite_wal(&db_path).unwrap();
        let rep1 = migrate_up(&conn, Some(1)).unwrap();
        assert_eq!(rep1.current_version, 1);
    }

    let pre_upgrade_snap = tmp.path().join("v1-backup.db");
    let brep = backup_sqlite(&data_dir, &pre_upgrade_snap).unwrap();
    assert!(brep.bytes > 0);

    {
        let conn = open_sqlite_wal(&db_path).unwrap();
        let rep4 = migrate_up(&conn, None).unwrap();
        assert_eq!(
            rep4.current_version,
            loom_storage::latest_migration_version()
        );
    }

    let server = start_server(ServerConfig {
        bind: "127.0.0.1:0".to_string(),
        data_dir: data_dir.clone(),
        require_auth: false,
        bootstrap_token: None,
        rate_limit_per_min: 0,
        write_rate_limit_per_min: 0,
        auth_rate_limit_per_min: 0,
        ..Default::default()
    })
    .unwrap();
    let reg_url = server.base_url();

    // 3. CSP header check on GET /
    let home_resp = ureq::get(&format!("{}/", reg_url)).call().unwrap();
    let csp = home_resp
        .headers()
        .get("Content-Security-Policy")
        .and_then(|v| v.to_str().ok())
        .expect("missing Content-Security-Policy header");
    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("frame-ancestors 'none'"));

    // 4. Publish, lock, and verify --tlog with NO_COLOR=1 (zero ANSI escapes, preserves ●)
    let lib_dir = tmp.path().join("rc-lib");
    std::fs::create_dir_all(lib_dir.join("src")).unwrap();
    std::fs::write(
        lib_dir.join("veyl.toml"),
        "[package]\nname = \"rc-lib\"\nversion = \"1.0.0\"\n",
    )
    .unwrap();
    std::fs::write(lib_dir.join("src/lib.vyl"), "state R(t) : Int = 1\n").unwrap();
    assert!(run_loom(
        &lib_dir,
        &loom_home,
        &reg_url,
        &["publish", "--skip-verify"]
    )
    .status
    .success());

    let app_dir = tmp.path().join("rc-app");
    std::fs::create_dir_all(app_dir.join("src")).unwrap();
    std::fs::write(
        app_dir.join("veyl.toml"),
        "[package]\nname = \"rc-app\"\nversion = \"0.1.0\"\n\n[dependencies]\nrc-lib = \"^1.0.0\"\n",
    )
    .unwrap();
    std::fs::write(app_dir.join("src/main.vyl"), "state A(t) : Int = 1\n").unwrap();
    assert!(run_loom(&app_dir, &loom_home, &reg_url, &["lock"])
        .status
        .success());

    let verify_nocolor = Command::new(loom_bin())
        .arg("--manifest-dir")
        .arg(&app_dir)
        .arg("--registry")
        .arg(&reg_url)
        .args(["verify", "--tlog"])
        .env("LOOM_HOME", &loom_home)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert!(verify_nocolor.status.success());
    let out_str = String::from_utf8_lossy(&verify_nocolor.stdout);
    assert!(out_str.contains('●'));
    assert!(!out_str.contains("\x1b["));

    server.shutdown();

    // Restore v1 backup and verify Postgres DDL rendering
    let rrep = restore_sqlite(&data_dir, &pre_upgrade_snap).unwrap();
    assert_eq!(rrep.checksum, brep.checksum);
    let pg_sql = render_schema_sql(SqlDialect::Postgres);
    assert!(pg_sql.contains("CREATE TABLE IF NOT EXISTS tlog_entries"));
}

#[test]
fn test_v100_conformance_suite_vectors() {
    use loom_core::{
        build_consistency_proof, build_inclusion_proof, compute_leaf_hash, pack_package,
        sparse_index_prefix, sparse_index_rel_path, validate_scope_or_package,
        verify_consistency_proof, verify_inclusion_proof, TlogEventKind,
    };
    use std::path::Path;

    let conf_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance");

    // 1. Verify loom CLI version matches CARGO_PKG_VERSION
    let expected_version = env!("CARGO_PKG_VERSION");
    let version_out = std::process::Command::new(loom_bin())
        .arg("--version")
        .output()
        .unwrap();
    assert!(version_out.status.success());
    let version_str = String::from_utf8_lossy(&version_out.stdout);
    assert!(
        version_str.contains(expected_version),
        "expected {expected_version} in loom --version, got: {version_str}"
    );

    // 2. Sparse index & package naming conformance vectors
    let sparse_raw = std::fs::read_to_string(conf_dir.join("sparse_index_vectors.json")).unwrap();
    let sparse_json: serde_json::Value = serde_json::from_str(&sparse_raw).unwrap();
    for item in sparse_json["valid_names"].as_array().unwrap() {
        let name = item["name"].as_str().unwrap();
        let expected_prefix = item["prefix"].as_str().unwrap();
        let expected_rel = item["rel_path"].as_str().unwrap();
        validate_scope_or_package(name).unwrap_or_else(|e| {
            panic!("valid conformance name '{name}' rejected: {e}");
        });
        assert_eq!(
            sparse_index_prefix(name),
            expected_prefix,
            "prefix for {name}"
        );
        assert_eq!(
            sparse_index_rel_path(name),
            expected_rel,
            "rel_path for {name}"
        );
    }
    for invalid in sparse_json["invalid_names"].as_array().unwrap() {
        let name = invalid.as_str().unwrap();
        assert!(
            validate_scope_or_package(name).is_err(),
            "invalid conformance name '{name}' should be rejected"
        );
    }

    // 3. Canonical .vylpkg archive conformance vectors
    let vylpkg_raw = std::fs::read_to_string(conf_dir.join("vylpkg_vectors.json")).unwrap();
    let vylpkg_json: serde_json::Value = serde_json::from_str(&vylpkg_raw).unwrap();
    let cksum_prefix = vylpkg_json["checksum_prefix"].as_str().unwrap();
    let cksum_hex_len = vylpkg_json["checksum_hex_length"].as_u64().unwrap() as usize;

    for case in vylpkg_json["cases"].as_array().unwrap() {
        let manifest_toml = case["manifest_toml"].as_str().unwrap();
        let rel_path = case["source_rel_path"].as_str().unwrap();
        let src_lf = case["source_lf"].as_str().unwrap();
        let src_crlf = case["source_crlf"].as_str().unwrap();

        let dir_lf = tempfile::tempdir().unwrap();
        let dir_crlf = tempfile::tempdir().unwrap();
        for (dir, content) in [(dir_lf.path(), src_lf), (dir_crlf.path(), src_crlf)] {
            std::fs::write(dir.join("veyl.toml"), manifest_toml).unwrap();
            let target = dir.join(rel_path);
            std::fs::create_dir_all(target.parent().unwrap()).unwrap();
            std::fs::write(&target, content).unwrap();
            // Excluded directories must not affect canonical digest
            std::fs::create_dir_all(dir.join(".git")).unwrap();
            std::fs::write(dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        }

        let packed_lf = pack_package(dir_lf.path()).unwrap();
        let packed_crlf = pack_package(dir_crlf.path()).unwrap();
        assert_eq!(packed_lf.checksum, packed_crlf.checksum);
        assert_eq!(packed_lf.bytes, packed_crlf.bytes);
        assert!(packed_lf.checksum.starts_with(cksum_prefix));
        assert_eq!(packed_lf.checksum.len(), cksum_prefix.len() + cksum_hex_len);

        for c in case["expected_constraints"].as_array().unwrap() {
            let name = c.as_str().unwrap();
            assert!(
                packed_lf.exported_constraints.iter().any(|x| x == name),
                "missing expected constraint '{name}' in {:?}",
                packed_lf.exported_constraints
            );
        }
    }

    // 4. Transparency log Merkle proof conformance vectors
    let tlog_raw = std::fs::read_to_string(conf_dir.join("tlog_vectors.json")).unwrap();
    let tlog_json: serde_json::Value = serde_json::from_str(&tlog_raw).unwrap();
    let mut leaf_hashes = Vec::new();
    for entry in tlog_json["entries"].as_array().unwrap() {
        let idx = entry["index"].as_u64().unwrap();
        let ts = entry["timestamp_utc"].as_str().unwrap();
        let ev = match entry["event"].as_str().unwrap() {
            "publish" => TlogEventKind::Publish,
            "yank" => TlogEventKind::Yank,
            "unyank" => TlogEventKind::Unyank,
            "advisory" => TlogEventKind::Advisory,
            "key_rotate" => TlogEventKind::KeyRotate,
            "key_revoke" => TlogEventKind::KeyRevoke,
            other => panic!("unexpected tlog event kind: {other}"),
        };
        let subject = entry["subject"].as_str().unwrap();
        let payload_hash = entry["payload_hash"].as_str().unwrap();
        let signer_pubkey = entry["signer_pubkey"].as_str();
        let h1 = compute_leaf_hash(idx, ts, ev, subject, payload_hash, signer_pubkey);
        let h2 = compute_leaf_hash(idx, ts, ev, subject, payload_hash, signer_pubkey);
        assert_eq!(h1, h2);
        leaf_hashes.push(h1);
    }

    for i in 0..leaf_hashes.len() as u64 {
        let proof = build_inclusion_proof(&leaf_hashes, i).unwrap();
        verify_inclusion_proof(&proof).unwrap();
    }
    let from_size = tlog_json["consistency_from_size"].as_u64().unwrap();
    let consistency = build_consistency_proof(&leaf_hashes, from_size).unwrap();
    verify_consistency_proof(&consistency).unwrap();
}

#[test]
fn test_v100_package_class_taxonomy_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("server-data");
    let loom_home = tmp.path().join("loom-home");

    let server = start_server(ServerConfig {
        bind: "127.0.0.1:0".to_string(),
        data_dir,
        require_auth: false,
        bootstrap_token: None,
        rate_limit_per_min: 0,
        write_rate_limit_per_min: 0,
        auth_rate_limit_per_min: 0,
        ..Default::default()
    })
    .unwrap();
    let reg_url = server.base_url();

    // 1. Scaffold & publish one package of each class: knot, strand, weave, spool
    let knot_dir = tmp.path().join("nonneg-knot");
    assert!(run_loom(
        &knot_dir,
        &loom_home,
        &reg_url,
        &["init", "--name", "nonneg-knot", "--class", "knot", "--lib"]
    )
    .status
    .success());
    assert!(run_loom(
        &knot_dir,
        &loom_home,
        &reg_url,
        &["publish", "--skip-verify"]
    )
    .status
    .success());

    let strand_dir = tmp.path().join("tick-strand");
    assert!(run_loom(
        &strand_dir,
        &loom_home,
        &reg_url,
        &[
            "init",
            "--name",
            "tick-strand",
            "--class",
            "strand",
            "--lib"
        ]
    )
    .status
    .success());
    assert!(run_loom(
        &strand_dir,
        &loom_home,
        &reg_url,
        &["publish", "--skip-verify"]
    )
    .status
    .success());

    let spool_dir = tmp.path().join("sarif-spool");
    assert!(run_loom(
        &spool_dir,
        &loom_home,
        &reg_url,
        &["init", "--name", "sarif-spool", "--class", "spool", "--lib"]
    )
    .status
    .success());
    std::fs::write(
        spool_dir.join("src/lib.vyl"),
        "// Tooling/adapter weave\nfn format_report(v: Int) -> Int {\n  v\n}\n",
    )
    .unwrap();
    assert!(run_loom(
        &spool_dir,
        &loom_home,
        &reg_url,
        &["publish", "--skip-verify"]
    )
    .status
    .success());

    // 2. Verify GET /api/v1/stats and ?class= filtering on /api/v1/packages and /api/v1/search
    let stats: serde_json::Value = ureq::get(&format!("{}/api/v1/stats", reg_url))
        .call()
        .unwrap()
        .into_body()
        .read_json()
        .unwrap();
    assert_eq!(stats["total"], 3);
    assert_eq!(stats["by_class"]["knot"], 1);
    assert_eq!(stats["by_class"]["strand"], 1);
    assert_eq!(stats["by_class"]["weave"], 1);
    assert!(stats["by_class"].get("spool").is_none());

    let knot_search: serde_json::Value =
        ureq::get(&format!("{}/api/v1/search?class=knot", reg_url))
            .call()
            .unwrap()
            .into_body()
            .read_json()
            .unwrap();
    assert_eq!(knot_search["total"], 1);
    assert_eq!(knot_search["packages"][0]["name"], "nonneg-knot");
    assert_eq!(knot_search["packages"][0]["class"], "knot");

    // Invalid ?class=bogus must return 400 Bad Request
    let bad_cls = ureq::get(&format!("{}/api/v1/packages?class=bogus", reg_url)).call();
    assert!(matches!(bad_cls, Err(ureq::Error::StatusCode(400))));

    // 3. Verify X-Loom-Class header mismatch returns 400 Bad Request on PUT /api/v1/packages/publish
    let packed = loom_core::pack_package(&knot_dir).unwrap();
    let mismatch_res = ureq::put(&format!("{}/api/v1/packages/publish", reg_url))
        .header("X-Loom-Class", "weave")
        .send(&packed.bytes);
    assert!(matches!(mismatch_res, Err(ureq::Error::StatusCode(400))));

    // 4. Create a weave app depending on nonneg-knot and tick-strand; test search, info, tree, check, sbom
    let app_dir = tmp.path().join("ledger-weave");
    assert!(run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["init", "--name", "ledger-weave", "--class", "weave"]
    )
    .status
    .success());
    assert!(run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &[
            "add",
            "nonneg-knot@^0.1.0",
            "--require-constraint",
            "NonNeg"
        ]
    )
    .status
    .success());
    assert!(run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["add", "tick-strand@^0.1.0"]
    )
    .status
    .success());

    let check_out = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["check", "--strict-classes"],
    );
    assert!(check_out.status.success());

    let tree_knot = run_loom(&app_dir, &loom_home, &reg_url, &["tree", "--class", "knot"]);
    assert!(tree_knot.status.success());
    let tree_txt = String::from_utf8_lossy(&tree_knot.stdout);
    assert!(tree_txt.contains("nonneg-knot@0.1.0 [knot]"));
    assert!(!tree_txt.contains("tick-strand@0.1.0"));

    let search_cli = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["search", "--class", "strand", "tick"],
    );
    assert!(search_cli.status.success());
    assert!(String::from_utf8_lossy(&search_cli.stdout).contains("[strand]"));

    let info_cli = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["info", "--json", "nonneg-knot"],
    );
    assert!(info_cli.status.success());
    let info_json: serde_json::Value = serde_json::from_slice(&info_cli.stdout).unwrap();
    assert_eq!(info_json["class"], "knot");

    let sbom_cli = run_loom(
        &app_dir,
        &loom_home,
        &reg_url,
        &["sbom", "--format", "cyclonedx", "--deterministic"],
    );
    assert!(sbom_cli.status.success());
    let sbom_str = String::from_utf8_lossy(&sbom_cli.stdout);
    assert!(sbom_str.contains("veyll:class"));

    server.shutdown();
}

#[test]
fn test_v101_doctor_self_update_reminders_and_uninstall() {
    let tmp = tempfile::tempdir().unwrap();
    let loom_home = tmp.path().join("loom-home");
    std::fs::create_dir_all(&loom_home).unwrap();

    // 1. `loom doctor --json`
    let doc_out = std::process::Command::new(loom_bin())
        .current_dir(tmp.path())
        .env("LOOM_HOME", &loom_home)
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert!(doc_out.status.success());
    let doc_json: serde_json::Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    assert_eq!(doc_json["healthy"], true);
    let checks = doc_json["checks"].as_array().unwrap();
    assert!(checks
        .iter()
        .any(|c| c["name"] == "loom" && c["status"] == "ok"));
    assert!(checks
        .iter()
        .any(|c| c["name"] == "loom_home" && c["status"] == "ok"));

    // 2. Cached update-check.json triggers reminder on normal command, suppressed by LOOM_NO_UPDATE_CHECK / CI
    std::fs::write(
        loom_home.join("update-check.json"),
        r#"{"latest_loom": "9.9.9"}"#,
    )
    .unwrap();

    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    let init_with_reminder = std::process::Command::new(loom_bin())
        .current_dir(&proj)
        .env("LOOM_HOME", &loom_home)
        .env_remove("CI")
        .env_remove("LOOM_NO_UPDATE_CHECK")
        .args(["init", "--name", "rem-pkg"])
        .output()
        .unwrap();
    assert!(init_with_reminder.status.success());
    let stderr_str = String::from_utf8_lossy(&init_with_reminder.stderr);
    assert!(
        stderr_str.contains("Update available: loom") && stderr_str.contains("9.9.9"),
        "expected update reminder on stderr, got: {stderr_str}"
    );

    let suppressed = std::process::Command::new(loom_bin())
        .current_dir(&proj)
        .env("LOOM_HOME", &loom_home)
        .env("LOOM_NO_UPDATE_CHECK", "1")
        .args(["cache", "stats"])
        .output()
        .unwrap();
    assert!(suppressed.status.success());
    assert!(
        !String::from_utf8_lossy(&suppressed.stderr).contains("Update available"),
        "reminder should be suppressed when LOOM_NO_UPDATE_CHECK=1"
    );

    // 3. `loom self-update --check --json` and `loom update --check`
    let upd_json_out = std::process::Command::new(loom_bin())
        .current_dir(&proj)
        .env("LOOM_HOME", &loom_home)
        .args(["self-update", "--check", "--json"])
        .output()
        .unwrap();
    assert!(upd_json_out.status.success());
    let upd_json: serde_json::Value = serde_json::from_slice(&upd_json_out.stdout).unwrap();
    assert_eq!(upd_json["update_available"], true);
    assert_eq!(upd_json["target"], "9.9.9");

    let upd_alias = std::process::Command::new(loom_bin())
        .current_dir(&proj)
        .env("LOOM_HOME", &loom_home)
        .args(["update", "--check"])
        .output()
        .unwrap();
    assert!(upd_alias.status.success());
    assert!(String::from_utf8_lossy(&upd_alias.stdout).contains("9.9.9"));

    // 4. `loom uninstall` dry-run, --keep-cache, and full removal
    let prefix = tmp.path().join("install-prefix");
    let bin_dir = prefix.join("bin");
    let cache_dir = prefix.join("cache");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::create_dir_all(&cache_dir).unwrap();
    let exe_suffix = if cfg!(windows) { ".exe" } else { "" };
    let loom_exe = bin_dir.join(format!("loom{}", exe_suffix));
    let server_exe = bin_dir.join(format!("loom-server{}", exe_suffix));
    std::fs::write(&loom_exe, b"bin").unwrap();
    std::fs::write(&server_exe, b"srv").unwrap();
    std::fs::write(prefix.join("toolchain.json"), "{}").unwrap();
    std::fs::write(cache_dir.join("marker.txt"), "keep").unwrap();

    let dry = std::process::Command::new(loom_bin())
        .env("LOOM_HOME", &loom_home)
        .args([
            "uninstall",
            "--prefix",
            prefix.to_str().unwrap(),
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(dry.status.success());
    assert!(loom_exe.exists() && cache_dir.exists());

    let keep_cache = std::process::Command::new(loom_bin())
        .env("LOOM_HOME", &loom_home)
        .args([
            "uninstall",
            "--prefix",
            prefix.to_str().unwrap(),
            "--keep-cache",
            "--yes",
        ])
        .output()
        .unwrap();
    assert!(keep_cache.status.success());
    assert!(!loom_exe.exists());
    assert!(!server_exe.exists());
    assert!(cache_dir.exists());

    let full = std::process::Command::new(loom_bin())
        .env("LOOM_HOME", &loom_home)
        .args(["uninstall", "--prefix", prefix.to_str().unwrap(), "--yes"])
        .output()
        .unwrap();
    assert!(full.status.success());
    assert!(!cache_dir.exists());
}

#[test]
fn test_v101_publish_preflight_and_github_workflow_scaffold() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("server-data");
    let loom_home = tmp.path().join("loom-home");

    let server = start_server(ServerConfig {
        bind: "127.0.0.1:0".to_string(),
        data_dir,
        require_auth: false,
        bootstrap_token: None,
        rate_limit_per_min: 0,
        write_rate_limit_per_min: 0,
        auth_rate_limit_per_min: 0,
        ..Default::default()
    })
    .unwrap();
    let reg_url = server.base_url();

    // 1. Scaffold pure knot + GitHub Actions publish workflow
    let pkg_dir = tmp.path().join("pure-knot");
    assert!(run_loom(
        &pkg_dir,
        &loom_home,
        &reg_url,
        &["init", "--name", "pure-knot", "--class", "knot", "--lib"]
    )
    .status
    .success());
    let wf_out = run_loom(
        &pkg_dir,
        &loom_home,
        &reg_url,
        &["publish", "--init-workflow"],
    );
    assert!(wf_out.status.success());
    let wf_file = pkg_dir.join(".github/workflows/loom-publish.yml");
    assert!(wf_file.exists());
    let wf_text = std::fs::read_to_string(&wf_file).unwrap();
    assert!(wf_text.contains("publish-package.yml@main"));
    assert!(wf_text.contains("id-token: write"));

    // 2. POST /api/v1/packages/preflight succeeds for valid knot, fails on checksum mismatch
    let packed = loom_core::pack_package(&pkg_dir).unwrap();
    let pf_ok: serde_json::Value = ureq::post(&format!("{}/api/v1/packages/preflight", reg_url))
        .header("X-Loom-Checksum", &packed.checksum)
        .header("X-Loom-Class", "knot")
        .send(&packed.bytes)
        .unwrap()
        .into_body()
        .read_json()
        .unwrap();
    assert_eq!(pf_ok["ready"], true);
    assert_eq!(pf_ok["class"], "knot");
    assert_eq!(pf_ok["steps"].as_array().unwrap().len(), 6);

    let pf_bad_cksum: serde_json::Value =
        ureq::post(&format!("{}/api/v1/packages/preflight", reg_url))
            .header("X-Loom-Checksum", &format!("blake3:{}", "0".repeat(64)))
            .send(&packed.bytes)
            .unwrap()
            .into_body()
            .read_json()
            .unwrap();
    assert_eq!(pf_bad_cksum["ready"], false);

    // 3. `loom publish --skip-verify --strict-classes` succeeds and preflight rejects duplicate
    assert!(run_loom(
        &pkg_dir,
        &loom_home,
        &reg_url,
        &["publish", "--skip-verify", "--strict-classes"]
    )
    .status
    .success());

    let pf_dup: serde_json::Value = ureq::post(&format!("{}/api/v1/packages/preflight", reg_url))
        .send(&packed.bytes)
        .unwrap()
        .into_body()
        .read_json()
        .unwrap();
    assert_eq!(pf_dup["ready"], false);

    // 4. Impure knot rejected under `--strict-classes`
    let bad_knot = tmp.path().join("impure-knot");
    assert!(run_loom(
        &bad_knot,
        &loom_home,
        &reg_url,
        &["init", "--name", "impure-knot", "--class", "knot", "--lib"]
    )
    .status
    .success());
    std::fs::write(
        bad_knot.join("src/lib.vyl"),
        "state X(t) : Int = 0\nX(t) ~> X(t) + 1\n",
    )
    .unwrap();
    let impure_pub = run_loom(
        &bad_knot,
        &loom_home,
        &reg_url,
        &["publish", "--skip-verify", "--strict-classes"],
    );
    assert!(!impure_pub.status.success());

    server.shutdown();
}
