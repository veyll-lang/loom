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

    // Silence unused imports warning if any
    let _ = pack_package;
    let _ = sign_attestation;

    server.shutdown();
}
