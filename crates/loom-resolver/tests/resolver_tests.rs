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
        deps: deps
            .into_iter()
            .map(|(n, r, c)| IndexDep {
                name: n.to_string(),
                req: r.to_string(),
                required_constraints: c.into_iter().map(str::to_string).collect(),
            })
            .collect(),
        cksum: format!("blake3:{}", "a".repeat(64)),
        exported_constraints: constraints.into_iter().map(str::to_string).collect(),
        constraint_defs: BTreeMap::new(),
        yanked,
        yanked_reason: if yanked {
            Some("soundness regression".to_string())
        } else {
            None
        },
        published_at: "2026-12-26T00:00:00Z".to_string(),
        attestation: None,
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
        },
    )
    .unwrap();
    assert_eq!(upgraded.lockfile.packages["x"].version, "1.1.0");
}
