#![forbid(unsafe_code)]

use loom_core::{IndexDep, IndexEntry};
use loom_resolver::{
    diff_lockfiles, resolve_project, ConflictCause, InMemoryIndex, PackageChange,
    ResolutionWarning, ResolveError, ResolveOptions,
};
use std::collections::{BTreeMap, BTreeSet};

fn entry(
    name: &str,
    vers: &str,
    deps: Vec<(&str, &str, Vec<&str>)>,
    constraints: Vec<&str>,
    yanked: bool,
) -> IndexEntry {
    IndexEntry {
        name: name.to_string(),
        vers: vers.to_string(),
        class: Default::default(),
        deps: deps
            .into_iter()
            .map(|(n, r, c)| IndexDep {
                name: n.to_string(),
                req: r.to_string(),
                required_constraints: c.into_iter().map(str::to_string).collect(),
                required_constraint_sigs: BTreeMap::new(),
            })
            .collect(),
        cksum: format!("blake3:{}", "a".repeat(64)),
        exported_constraints: constraints.into_iter().map(str::to_string).collect(),
        constraint_defs: BTreeMap::new(),
        contract_hashes: BTreeMap::new(),
        proof_receipt_hash: None,
        yanked,
        yanked_reason: if yanked {
            Some("soundness regression".to_string())
        } else {
            None
        },
        published_at: "2026-12-26T00:00:00Z".to_string(),
        attestation: None,
        tlog_index: None,
        multisig: None,
    }
}

#[test]
fn test_diamond_backtracking_with_temporal_constraints() {
    // Root -> A (^1.0), B (^1.0)
    // A@1.0.0 -> C (^1.0, req [NonNeg])
    // B@1.0.0 -> C (^1.2, req [Bounded])
    // C@1.4.0 exports [NonNeg] (dropped Bounded!)
    // C@1.3.0 exports [NonNeg, Bounded] -> solver must backtrack from 1.4.0 to 1.3.0!
    let mut idx = InMemoryIndex::default();
    idx.add_entry(entry(
        "pkg-a",
        "1.0.0",
        vec![("pkg-c", "^1.0", vec!["NonNeg"])],
        vec![],
        false,
    ));
    idx.add_entry(entry(
        "pkg-b",
        "1.0.0",
        vec![("pkg-c", "^1.2", vec!["Bounded"])],
        vec![],
        false,
    ));
    idx.add_entry(entry("pkg-c", "1.4.0", vec![], vec!["NonNeg"], false));
    idx.add_entry(entry(
        "pkg-c",
        "1.3.0",
        vec![],
        vec!["NonNeg", "Bounded"],
        false,
    ));
    idx.add_entry(entry(
        "pkg-c",
        "1.1.0",
        vec![],
        vec!["NonNeg", "Bounded"],
        false,
    ));

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("veyl.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\npkg-a = \"^1.0\"\npkg-b = \"^1.0\"\n",
    )
    .unwrap();

    let res = resolve_project(dir.path(), &idx, &ResolveOptions::default()).unwrap();
    assert_eq!(res.lockfile.packages["pkg-c"].version, "1.3.0");

    // Determinism check: running twice produces identical lockfile
    let res2 = resolve_project(dir.path(), &idx, &ResolveOptions::default()).unwrap();
    assert_eq!(res.lockfile, res2.lockfile);
}

#[test]
fn test_missing_constraint_diagnostic() {
    let mut idx = InMemoryIndex::default();
    idx.add_entry(entry("ledger", "1.0.0", vec![], vec!["NonNeg"], false));

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("veyl.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\nledger = { version = \"^1.0\", required_constraints = [\"NonNeg\", \"StrictMonotonic\"] }\n",
    )
    .unwrap();

    let err = resolve_project(dir.path(), &idx, &ResolveOptions::default()).unwrap_err();
    match err {
        ResolveError::Conflict(rep) => {
            assert!(matches!(
                rep.cause,
                ConflictCause::MissingConstraints { .. }
            ));
            assert!(rep.message.contains("StrictMonotonic"));
        }
        other => panic!("unexpected error: {:?}", other),
    }
}

#[test]
fn test_yanked_skipped_fresh_and_warned_when_locked() {
    let mut idx = InMemoryIndex::default();
    idx.add_entry(entry("core", "1.0.0", vec![], vec!["NonNeg"], false));
    idx.add_entry(entry("core", "1.1.0", vec![], vec!["NonNeg"], true));

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("veyl.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\ncore = \"^1.0\"\n",
    )
    .unwrap();

    // Fresh resolution skips yanked 1.1.0
    let fresh = resolve_project(dir.path(), &idx, &ResolveOptions::default()).unwrap();
    assert_eq!(fresh.lockfile.packages["core"].version, "1.0.0");

    // Existing lock pinning 1.1.0 honors it with ▲ YankedPackage warning
    let mut pinned = fresh.lockfile.clone();
    pinned.packages.get_mut("core").unwrap().version = "1.1.0".to_string();
    let opts = ResolveOptions {
        existing_lock: Some(pinned),
        upgrade_targets: None,
        allow_yanked_from_lock: true,
        ..Default::default()
    };
    let locked_res = resolve_project(dir.path(), &idx, &opts).unwrap();
    assert_eq!(locked_res.lockfile.packages["core"].version, "1.1.0");
    assert!(locked_res
        .warnings
        .iter()
        .any(|w| matches!(w, ResolutionWarning::YankedPackage { .. })));

    // Diff between 1.0.0 and 1.1.0
    let diff = diff_lockfiles(Some(&fresh.lockfile), &locked_res.lockfile);
    assert_eq!(diff.changes.len(), 1);
    assert!(matches!(diff.changes[0], PackageChange::Updated { .. }));
}

#[test]
fn test_cycle_detection_in_registry_deps() {
    let mut idx = InMemoryIndex::default();
    idx.add_entry(entry(
        "a",
        "1.0.0",
        vec![("b", "^1.0", vec![])],
        vec![],
        false,
    ));
    idx.add_entry(entry(
        "b",
        "1.0.0",
        vec![("a", "^1.0", vec![])],
        vec![],
        false,
    ));

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("veyl.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\na = \"^1.0\"\n",
    )
    .unwrap();

    let err = resolve_project(dir.path(), &idx, &ResolveOptions::default()).unwrap_err();
    match err {
        ResolveError::Conflict(rep) => {
            assert!(matches!(rep.cause, ConflictCause::CycleDetected { .. }));
        }
        other => panic!("expected cycle error, got {:?}", other),
    }

    // Also test upgrade_targets selective upgrade
    let mut idx2 = InMemoryIndex::default();
    idx2.add_entry(entry("x", "1.0.0", vec![], vec![], false));
    idx2.add_entry(entry("x", "1.1.0", vec![], vec![], false));
    std::fs::write(
        dir.path().join("veyl.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\nx = \"^1.0\"\n",
    )
    .unwrap();
    let base = resolve_project(dir.path(), &idx2, &ResolveOptions::default()).unwrap();
    assert_eq!(base.lockfile.packages["x"].version, "1.1.0");
    let mut locked_old = base.lockfile.clone();
    locked_old.packages.get_mut("x").unwrap().version = "1.0.0".to_string();
    let mut targets = BTreeSet::new();
    targets.insert("x".to_string());
    let upgraded = resolve_project(
        dir.path(),
        &idx2,
        &ResolveOptions {
            existing_lock: Some(locked_old),
            upgrade_targets: Some(targets),
            allow_yanked_from_lock: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(upgraded.lockfile.packages["x"].version, "1.1.0");
}

#[test]
fn test_workspace_resolution_patch_override_and_why() {
    use loom_core::load_workspace;
    use loom_resolver::{explain_why_constraint, explain_why_package, resolve_workspace};

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("crates/lib-a/src")).unwrap();
    std::fs::create_dir_all(root.join("crates/app-b/src")).unwrap();
    std::fs::create_dir_all(root.join("patched-shared/src")).unwrap();

    std::fs::write(
        root.join("patched-shared/veyl.toml"),
        "[package]\nname = \"shared\"\nversion = \"1.2.0\"\n\n[constraints]\nNonNeg = \"forall t: X(t) >= 0\"\n",
    )
    .unwrap();
    std::fs::write(
        root.join("patched-shared/src/lib.vyl"),
        "state X(t) : Int = 0\nconstraint NonNeg { forall t: X(t) >= 0 }\n",
    )
    .unwrap();

    std::fs::write(
        root.join("veyl.toml"),
        r#"[workspace]
members = ["crates/*"]

[patch.default]
shared = { path = "patched-shared" }
"#,
    )
    .unwrap();

    std::fs::write(
        root.join("crates/lib-a/veyl.toml"),
        "[package]\nname = \"lib-a\"\nversion = \"1.0.0\"\n\n[dependencies]\nshared = { version = \"^1.0\", required_constraints = [\"NonNeg\"] }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("crates/lib-a/src/lib.vyl"),
        "state A(t) : Int = 1\n",
    )
    .unwrap();

    std::fs::write(
        root.join("crates/app-b/veyl.toml"),
        "[package]\nname = \"app-b\"\nversion = \"1.0.0\"\n\n[dependencies]\nlib-a = { version = \"^1.0\", path = \"../lib-a\" }\nshared = { version = \"^1.0\", required_constraints = [\"NonNeg\"] }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("crates/app-b/src/main.vyl"),
        "state B(t) : Int = 2\n",
    )
    .unwrap();

    let mut idx = InMemoryIndex::default();
    idx.add_entry(entry("shared", "1.0.0", vec![], vec!["NonNeg"], false));

    let ws = load_workspace(root).unwrap().unwrap();
    let res = resolve_workspace(&ws, &idx, &ResolveOptions::default()).unwrap();
    assert!(res.lockfile.packages["shared"]
        .source
        .starts_with("patch+path+"));
    assert_eq!(res.lockfile.packages["shared"].version, "1.2.0");
    assert!(res.warnings.iter().any(
        |w| matches!(w, ResolutionWarning::PatchedDependency { package, .. } if package == "shared")
    ));

    let why_pkg = explain_why_package(&res.lockfile, "shared");
    assert_eq!(why_pkg.resolved_version.as_deref(), Some("1.2.0"));
    assert!(!why_pkg.paths.is_empty());

    let why_con = explain_why_constraint(root, &res.lockfile, "NonNeg").unwrap();
    assert!(why_con.exporters.iter().any(|e| e == "shared@1.2.0"));
    assert_eq!(why_con.requirers.len(), 2);
}

#[test]
fn test_pubgrub_derivation_and_levenshtein_remediation() {
    let mut idx = InMemoryIndex::default();
    idx.add_entry(entry("ledger", "1.0.0", vec![], vec!["NonNeg"], false));

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("veyl.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\nledger = { version = \"^1.0\", required_constraints = [\"NonNe\"] }\n",
    )
    .unwrap();

    let err = resolve_project(dir.path(), &idx, &ResolveOptions::default()).unwrap_err();
    let rendered = err.to_string();
    assert!(rendered.contains("because app@0.1.0 depends on ledger"));
    assert!(rendered.contains("Did you mean 'NonNeg' instead of 'NonNe'?"));
    if let ResolveError::Conflict(rep) = &err {
        assert!(rep.summary_line().starts_with("✕ ledger "));
    } else {
        panic!("expected Conflict");
    }

    // LockDiff::summary_line check
    let diff = diff_lockfiles(
        None,
        &loom_core::VeylLockfile {
            version: 1,
            root_package: "app@0.1.0".to_string(),
            root_checksum: "0x00".to_string(),
            packages: BTreeMap::new(),
        },
    );
    assert_eq!(diff.summary_line(), "● 0 lockfile changes");
}

#[test]
fn test_semantic_contract_signature_backtracking() {
    let mut e10 = entry("ledger", "1.0.0", vec![], vec!["NonNeg"], false);
    e10.constraint_defs
        .insert("NonNeg".to_string(), "forall t: Bal(t) >= 0".to_string());

    // 1.1.0 flips polarity of NonNeg (<= 0) -> solver must reject 1.1.0 and pick 1.0.0!
    let mut e11 = entry("ledger", "1.1.0", vec![], vec!["NonNeg"], false);
    e11.constraint_defs
        .insert("NonNeg".to_string(), "forall t: Bal(t) <= 0".to_string());

    let mut idx = InMemoryIndex::default();
    idx.add_entry(e10);
    idx.add_entry(e11);

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("veyl.toml"),
        r#"[package]
name = "app"
version = "0.1.0"

[dependencies]
ledger = { version = "^1.0", required_constraints = ["NonNeg"], required_constraint_sigs = { NonNeg = "forall t: Bal(t) >= 0" } }
"#,
    )
    .unwrap();

    let res = resolve_project(dir.path(), &idx, &ResolveOptions::default()).unwrap();
    assert_eq!(res.lockfile.packages["ledger"].version, "1.0.0");
}

#[test]
fn test_path_dependency_semantic_contract_rejection() {
    let tmp = tempfile::tempdir().unwrap();
    let dep_dir = tmp.path().join("local-ledger");
    let app_dir = tmp.path().join("app");
    std::fs::create_dir_all(dep_dir.join("src")).unwrap();
    std::fs::create_dir_all(app_dir.join("src")).unwrap();

    std::fs::write(
        dep_dir.join("veyl.toml"),
        "[package]\nname = \"local-ledger\"\nversion = \"1.0.0\"\n",
    )
    .unwrap();
    std::fs::write(
        dep_dir.join("src/lib.vyl"),
        "state Bal(t) : Int = 0\nconstraint NonNeg { forall t: Bal(t) <= 0 }\n",
    )
    .unwrap();

    std::fs::write(
        app_dir.join("veyl.toml"),
        r#"[package]
name = "app"
version = "0.1.0"

[dependencies]
local-ledger = { version = "^1.0", path = "../local-ledger", required_constraints = ["NonNeg"], required_constraint_sigs = { NonNeg = "forall t: Bal(t) >= 0" } }
"#,
    )
    .unwrap();
    std::fs::write(app_dir.join("src/main.vyl"), "state A(t) : Int = 0\n").unwrap();

    let err = resolve_project(
        &app_dir,
        &InMemoryIndex::default(),
        &ResolveOptions::default(),
    )
    .unwrap_err();
    match err {
        ResolveError::Conflict(rep) => {
            assert!(matches!(
                rep.cause,
                ConflictCause::IncompatibleContract { .. }
            ));
        }
        other => panic!("expected IncompatibleContract, got {:?}", other),
    }
}

#[test]
fn test_cross_registry_diamond_isolation() {
    use loom_resolver::PackageIndex;

    struct DualRegistryIndex {
        primary: InMemoryIndex,
        enterprise: InMemoryIndex,
    }
    impl PackageIndex for DualRegistryIndex {
        fn get_versions(&self, name: &str) -> Result<Vec<IndexEntry>, ResolveError> {
            self.primary.get_versions(name)
        }
        fn source_url(&self) -> &str {
            self.primary.source_url()
        }
        fn get_versions_from(
            &self,
            registry: Option<&str>,
            name: &str,
        ) -> Result<Vec<IndexEntry>, ResolveError> {
            match registry {
                Some("enterprise") => self.enterprise.get_versions(name),
                _ => self.primary.get_versions(name),
            }
        }
        fn resolve_source_url(&self, registry: Option<&str>) -> String {
            match registry {
                Some("enterprise") => "https://loom.internal.corp".to_string(),
                _ => self.primary.source_url().to_string(),
            }
        }
    }

    let mut primary = InMemoryIndex::new("https://loom-ahzk.onrender.com");
    primary.add_entry(entry(
        "pkg-a",
        "1.0.0",
        vec![("shared", "^1.0", vec![])],
        vec![],
        false,
    ));
    primary.add_entry(entry("shared", "1.0.0", vec![], vec![], false));

    let mut enterprise = InMemoryIndex::new("https://loom.internal.corp");
    enterprise.add_entry(entry("shared", "1.0.0", vec![], vec![], false));

    let idx = DualRegistryIndex {
        primary,
        enterprise,
    };

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("veyl.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\npkg-a = \"^1.0\"\nshared = { version = \"^1.0\", registry = \"enterprise\" }\n",
    )
    .unwrap();

    let err = resolve_project(dir.path(), &idx, &ResolveOptions::default()).unwrap_err();
    match err {
        ResolveError::Conflict(rep) => {
            assert!(matches!(
                rep.cause,
                ConflictCause::CrossRegistryDiamond { .. }
            ));
        }
        other => panic!("expected CrossRegistryDiamond, got {:?}", other),
    }
}

#[test]
fn test_memoized_index_large_graph_scalability() {
    use loom_core::{IndexDep, IndexEntry};
    use loom_resolver::MemoizedPackageIndex;
    use std::collections::BTreeMap;

    let mut idx = InMemoryIndex::default();
    for i in 0..1_050usize {
        let name = format!("pkg-{:04}", i);
        let deps = if i > 0 && i < 60 {
            vec![IndexDep {
                name: format!("pkg-{:04}", i - 1),
                req: "^1.0.0".to_string(),
                required_constraints: vec!["Inv".to_string()],
                required_constraint_sigs: BTreeMap::new(),
            }]
        } else {
            Vec::new()
        };
        idx.add_entry(IndexEntry {
            name,
            vers: "1.0.0".to_string(),
            deps,
            cksum: format!("blake3:{}", "a".repeat(64)),
            exported_constraints: vec!["Inv".to_string()],
            constraint_defs: BTreeMap::new(),
            contract_hashes: BTreeMap::new(),
            proof_receipt_hash: None,
            yanked: false,
            yanked_reason: None,
            published_at: "2026-12-26T00:00:00Z".to_string(),
            attestation: None,
            tlog_index: None,
            multisig: None,
            class: Default::default(),
        });
    }

    let memo = MemoizedPackageIndex::new(idx);
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    std::fs::write(
        tmp.path().join("veyl.toml"),
        "[package]\nname = \"scale-app\"\nversion = \"0.1.0\"\n\n[dependencies]\npkg-0059 = { version = \"^1.0.0\", required_constraints = [\"Inv\"] }\n",
    )
    .unwrap();
    std::fs::write(tmp.path().join("src/main.vyl"), "state S(t) : Int = 0\n").unwrap();

    let res = resolve_project(tmp.path(), &memo, &ResolveOptions::default()).unwrap();
    assert_eq!(res.lockfile.packages.len(), 60);
    assert_eq!(memo.cached_count(), 60);
}

#[test]
fn test_class_layering_policy_strict_and_warnings() {
    use loom_core::{IndexEntry, PackageClass};
    use std::collections::BTreeMap;

    let mut idx = InMemoryIndex::default();
    idx.add_entry(IndexEntry {
        name: "core-weave".to_string(),
        vers: "1.0.0".to_string(),
        class: PackageClass::Weave,
        deps: vec![],
        cksum: format!("blake3:{}", "a".repeat(64)),
        exported_constraints: vec!["Inv".to_string()],
        constraint_defs: BTreeMap::new(),
        contract_hashes: BTreeMap::new(),
        proof_receipt_hash: None,
        yanked: false,
        yanked_reason: None,
        published_at: "2026-12-26T00:00:00Z".to_string(),
        attestation: None,
        tlog_index: None,
        multisig: None,
    });
    idx.add_entry(IndexEntry {
        name: "pure-knot".to_string(),
        vers: "1.0.0".to_string(),
        class: PackageClass::Knot,
        deps: vec![],
        cksum: format!("blake3:{}", "b".repeat(64)),
        exported_constraints: vec!["NonNeg".to_string()],
        constraint_defs: BTreeMap::new(),
        contract_hashes: BTreeMap::new(),
        proof_receipt_hash: None,
        yanked: false,
        yanked_reason: None,
        published_at: "2026-12-26T00:00:00Z".to_string(),
        attestation: None,
        tlog_index: None,
        multisig: None,
    });

    // Knot depending on Weave fails under strict_classes=true, warns under strict_classes=false
    let knot_dir = tempfile::tempdir().unwrap();
    std::fs::write(
        knot_dir.path().join("veyl.toml"),
        "[package]\nname = \"my-knot\"\nversion = \"1.0.0\"\nclass = \"knot\"\n\n[dependencies]\ncore-weave = \"^1.0.0\"\n",
    )
    .unwrap();
    let non_strict = resolve_project(knot_dir.path(), &idx, &ResolveOptions::default()).unwrap();
    assert!(non_strict
        .warnings
        .iter()
        .any(|w| matches!(w, ResolutionWarning::ClassLayering { .. })));

    let strict_opts = ResolveOptions {
        strict_classes: true,
        ..Default::default()
    };
    let err = resolve_project(knot_dir.path(), &idx, &strict_opts).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("knot my-knot@1.0.0 cannot depend on weave core-weave@1.0.0"));

    // Knot depending on Knot succeeds under strict_classes=true
    let pure_knot_dir = tempfile::tempdir().unwrap();
    std::fs::write(
        pure_knot_dir.path().join("veyl.toml"),
        "[package]\nname = \"good-knot\"\nversion = \"1.0.0\"\nclass = \"knot\"\n\n[dependencies]\npure-knot = \"^1.0.0\"\n",
    )
    .unwrap();
    let ok_res = resolve_project(pure_knot_dir.path(), &idx, &strict_opts).unwrap();
    assert_eq!(
        ok_res.lockfile.packages["pure-knot"].class,
        PackageClass::Knot
    );
}
