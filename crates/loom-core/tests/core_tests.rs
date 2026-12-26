#![forbid(unsafe_code)]

use loom_core::attestation::{sign_attestation, verify_attestation, SigningKeyPair};
use loom_core::index::sparse_index_prefix;
use loom_core::manifest::{
    collect_exported_constraints, compute_package_checksum, load_lockfile, load_manifest,
    write_lockfile, VeylLockfile, VeylManifest,
};
use loom_core::pkg::{inspect_archive, pack_package, unpack_package, verify_archive_checksum};
use loom_core::LoomError;
use std::collections::BTreeMap;

#[test]
fn test_manifest_and_lockfile_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("veyl.toml"),
        r#"[package]
name = "ledger-core"
version = "0.1.0"
edition = "2026"
description = "Core ledger invariants"

[dependencies]
math-base = { version = "^1.0.0", required_constraints = ["Bounded"] }

[constraints]
NonNeg = "forall t: Balance(t) >= 0"
"#,
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/lib.vyl"),
        "state Balance(t) : Int = 0\nconstraint NonNeg { forall t: Balance(t) >= 0 }\ninvariant Monotonic { forall t: Balance(t + 1) >= Balance(t) }\n",
    )
    .unwrap();

    let manifest: VeylManifest = load_manifest(dir.path()).unwrap();
    assert_eq!(manifest.package.name, "ledger-core");
    let exported = collect_exported_constraints(dir.path(), &manifest);
    assert!(exported.contains("NonNeg"));
    assert!(exported.contains("Monotonic"));

    let cksum = compute_package_checksum(dir.path()).unwrap();
    assert!(cksum.starts_with("0x"));
    assert_eq!(cksum.len(), 66);

    let lock = VeylLockfile {
        version: 1,
        root_package: "ledger-core@0.1.0".to_string(),
        root_checksum: cksum,
        packages: BTreeMap::new(),
    };
    let lock_path = dir.path().join("veyl.lock");
    write_lockfile(&lock_path, &lock).unwrap();
    let loaded = load_lockfile(dir.path()).unwrap();
    assert_eq!(lock, loaded);
}

#[test]
fn test_vylpkg_crlf_lf_determinism_and_tamper_detection() {
    let dir_lf = tempfile::tempdir().unwrap();
    let dir_crlf = tempfile::tempdir().unwrap();
    for d in [dir_lf.path(), dir_crlf.path()] {
        std::fs::create_dir_all(d.join("src")).unwrap();
    }

    let toml_lf = "[package]\nname = \"det-pkg\"\nversion = \"1.2.3\"\n";
    let vyl_lf = "state Bal(t) : Int = 10\nconstraint NonNeg { forall t: Bal(t) >= 0 }\n";

    std::fs::write(dir_lf.path().join("veyl.toml"), toml_lf).unwrap();
    std::fs::write(dir_lf.path().join("src/lib.vyl"), vyl_lf).unwrap();

    std::fs::write(
        dir_crlf.path().join("veyl.toml"),
        toml_lf.replace('\n', "\r\n"),
    )
    .unwrap();
    std::fs::write(
        dir_crlf.path().join("src/lib.vyl"),
        vyl_lf.replace('\n', "\r\n"),
    )
    .unwrap();

    let packed_lf = pack_package(dir_lf.path()).unwrap();
    let packed_crlf = pack_package(dir_crlf.path()).unwrap();

    assert_eq!(packed_lf.checksum, packed_crlf.checksum);
    assert_eq!(packed_lf.bytes, packed_crlf.bytes);
    assert!(packed_lf.exported_constraints.contains("NonNeg"));

    // Inspect in-memory
    let info = inspect_archive(&packed_lf.bytes).unwrap();
    assert_eq!(info.manifest.package.name, "det-pkg");
    assert!(info.exported_constraints.contains("NonNeg"));

    // Unpack with valid checksum
    let out = tempfile::tempdir().unwrap();
    let report = unpack_package(&packed_lf.bytes, Some(&packed_lf.checksum), out.path()).unwrap();
    assert_eq!(report.file_count, 2);

    // Tamper 1 byte -> must fail checksum verification
    let mut tampered = packed_lf.bytes.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0xFF;
    let err = verify_archive_checksum(&tampered, &packed_lf.checksum).unwrap_err();
    assert!(matches!(err, LoomError::ChecksumMismatch { .. }));
}

#[test]
fn test_rejects_path_traversal_archive() {
    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        let data = b"evil";
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        // Manually write a `..` path into header bytes
        let path_bytes = b"../escape.txt";
        header.as_mut_bytes()[..path_bytes.len()].copy_from_slice(path_bytes);
        header.set_cksum();
        builder
            .append(&header, std::io::Cursor::new(&data[..]))
            .unwrap();
        builder.finish().unwrap();
    }
    let compressed = zstd::stream::encode_all(std::io::Cursor::new(&tar_buf), 3).unwrap();
    let out = tempfile::tempdir().unwrap();
    let err = unpack_package(&compressed, None, out.path()).unwrap_err();
    assert!(matches!(err, LoomError::UnsafeArchivePath(_)));
}

#[test]
fn test_ed25519_attestation_sign_and_verify() {
    let kp = SigningKeyPair::generate();
    let mut att = sign_attestation(&kp, "ledger-core", "1.0.0", "blake3:abcd", true);
    assert!(verify_attestation(&att).is_ok());

    att.archive_checksum = "blake3:tampered".to_string();
    assert!(verify_attestation(&att).is_err());
}

#[test]
fn test_sparse_index_prefix() {
    assert_eq!(sparse_index_prefix("a"), "1");
    assert_eq!(sparse_index_prefix("ab"), "2");
    assert_eq!(sparse_index_prefix("abc"), "3/a");
    assert_eq!(sparse_index_prefix("ledger-core"), "le/dg");
}

#[test]
fn test_normalize_rel_path_and_conflict_hints() {
    use loom_core::{detect_lockfile_conflicts, extract_conflict_hints, normalize_rel_path};
    use std::path::Path;

    let from = Path::new(r"\\?\D:\Projects\veyll-lang\loom\crates\app");
    let to = Path::new(r"\\?\D:\Projects\veyll-lang\loom\crates\shared");
    assert_eq!(normalize_rel_path(from, to), "../shared");

    let conflicted = r#"
version = 1
root_package = "app@0.1.0"
root_checksum = "0x1234"

[packages.ledger-core]
name = "ledger-core"
version = "1.1.0"
source = "registry+https://loom.veyll.org"
checksum = "blake3:abcd"

<<<<<<< HEAD
[packages.other-pkg]
version = "1.0.0"
=======
[packages.other-pkg]
version = "1.2.0"
>>>>>>> feature
"#;
    assert!(detect_lockfile_conflicts(conflicted));
    let hints = extract_conflict_hints(conflicted);
    assert_eq!(hints.get("ledger-core").map(String::as_str), Some("1.1.0"));
    assert!(!hints.contains_key("other-pkg"));
}

#[test]
fn test_workspace_loading_inheritance_and_topological_order() {
    use loom_core::load_workspace;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("crates/core-lib/src")).unwrap();
    std::fs::create_dir_all(root.join("crates/app-bin/src")).unwrap();
    std::fs::create_dir_all(root.join("crates/ignored/src")).unwrap();

    std::fs::write(
        root.join("veyl.toml"),
        r#"[workspace]
members = ["crates/*"]
exclude = ["crates/ignored"]

[workspace.dependencies]
core-lib = { version = "^1.0.0", path = "crates/core-lib", required_constraints = ["NonNeg"] }

[workspace.constraints]
WorkspaceInv = "forall t: t >= 0"
"#,
    )
    .unwrap();

    std::fs::write(
        root.join("crates/core-lib/veyl.toml"),
        "[package]\nname = \"core-lib\"\nversion = \"1.0.0\"\n",
    )
    .unwrap();
    std::fs::write(
        root.join("crates/core-lib/src/lib.vyl"),
        "state Bal(t) : Int = 0\nconstraint NonNeg { forall t: Bal(t) >= 0 }\n",
    )
    .unwrap();

    std::fs::write(
        root.join("crates/app-bin/veyl.toml"),
        "[package]\nname = \"app-bin\"\nversion = \"1.0.0\"\n\n[dependencies]\ncore-lib = { workspace = true, required_constraints = [\"Extra\"] }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("crates/app-bin/src/main.vyl"),
        "state Ready(t) : Int = 1\n",
    )
    .unwrap();

    std::fs::write(
        root.join("crates/ignored/veyl.toml"),
        "[package]\nname = \"ignored\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();

    let ws = load_workspace(root).unwrap().expect("expected workspace");
    assert_eq!(ws.members.len(), 2);
    assert!(!ws.members.contains_key("ignored"));

    let app = &ws.members["app-bin"];
    assert_eq!(
        app.manifest.dependencies["core-lib"].path(),
        Some("../core-lib")
    );
    assert_eq!(
        app.manifest.dependencies["core-lib"].required_constraints(),
        &["Extra".to_string(), "NonNeg".to_string()]
    );
    assert!(app.manifest.constraints.contains_key("WorkspaceInv"));

    let order = ws.topological_member_order().unwrap();
    assert_eq!(order[0].name, "core-lib");
    assert_eq!(order[1].name, "app-bin");
}

#[test]
fn test_normalize_manifest_and_pub_constraint_scanner() {
    use loom_core::manifest::extract_constraints_from_source;
    use loom_core::{normalize_manifest, DetailedDependency, PackageMeta};
    use std::collections::BTreeSet;

    let src = r#"
// constraint IgnoredInComment { true }
/* invariant IgnoredBlock { true } */
const MSG: String = "constraint \"IgnoredEscaped\" { true }"
pub constraint PublicNonNeg { forall t: X(t) >= 0 }
pub invariant PublicMonotonic { forall t: X(t + 1) >= X(t) }
"#;
    let mut found = BTreeSet::new();
    extract_constraints_from_source(src, &mut found);
    assert!(found.contains("PublicNonNeg"));
    assert!(found.contains("PublicMonotonic"));
    assert!(!found.contains("IgnoredInComment"));
    assert!(!found.contains("IgnoredBlock"));
    assert!(!found.contains("IgnoredEscaped"));

    let mut deps = BTreeMap::new();
    deps.insert(
        "dep-a".to_string(),
        loom_core::DependencySpec::Detailed(DetailedDependency {
            version: "^1.0".to_string(),
            path: None,
            required_constraints: vec!["Zed".to_string(), "Alpha".to_string(), "Zed".to_string()],
            required_constraint_sigs: BTreeMap::new(),
            registry: None,
            workspace: false,
        }),
    );
    let mut m = VeylManifest {
        package: PackageMeta {
            name: "norm-pkg".to_string(),
            version: "0.1.0".to_string(),
            edition: "2026".to_string(),
            description: String::new(),
            license: None,
            repository: None,
            authors: vec!["B".to_string(), "A".to_string(), "B".to_string()],
            keywords: vec!["z".to_string(), "a".to_string(), "a".to_string()],
        },
        dependencies: deps,
        constraints: BTreeMap::new(),
        patch: BTreeMap::new(),
        registries: BTreeMap::new(),
    };
    normalize_manifest(&mut m);
    assert_eq!(m.package.authors, vec!["A", "B"]);
    assert_eq!(m.package.keywords, vec!["a", "z"]);
    assert_eq!(
        m.dependencies["dep-a"].required_constraints(),
        &["Alpha".to_string(), "Zed".to_string()]
    );
}

#[test]
fn test_semantic_contracts_compat_and_proof_carrying_archive() {
    use loom_core::{
        compare_contracts, compute_contract_bundle_hash, pack_package_with_proofs,
        parse_constraint_signature, CompatLevel, ConstraintProofRecord, ProofBundle, ProofStatus,
        SemverBump,
    };

    // Strict syntax check rejects unbalanced parentheses
    assert!(parse_constraint_signature("Bad", "forall t: Bal(t >= 0").is_err());

    let s_v1 = parse_constraint_signature("NonNeg", "forall t: Bal(t) >= 0").unwrap();
    let s_v2_stronger = parse_constraint_signature("NonNeg", "forall t: Bal(t) >= 10").unwrap();
    let s_v2_broken = parse_constraint_signature("NonNeg", "forall t: Bal(t) <= 0").unwrap();
    let s_extra = parse_constraint_signature("Bounded", "forall t: Bal(t) <= 1000").unwrap();

    let mut old = BTreeMap::new();
    old.insert("NonNeg".to_string(), s_v1.clone());

    let mut new_strengthened = BTreeMap::new();
    new_strengthened.insert("NonNeg".to_string(), s_v2_stronger);
    new_strengthened.insert("Bounded".to_string(), s_extra);
    let rep_str = compare_contracts(&old, &new_strengthened);
    assert_eq!(rep_str.overall, CompatLevel::Strengthening);
    assert_eq!(rep_str.required_bump, SemverBump::Minor);

    let mut new_broken = BTreeMap::new();
    new_broken.insert("NonNeg".to_string(), s_v2_broken);
    let rep_brk = compare_contracts(&old, &new_broken);
    assert_eq!(rep_brk.overall, CompatLevel::Breaking);
    assert_eq!(rep_brk.required_bump, SemverBump::Major);

    // Proof-carrying .vylpkg roundtrip + tamper detection
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("veyl.toml"),
        "[package]\nname = \"proof-pkg\"\nversion = \"1.0.0\"\n\n[constraints]\nNonNeg = \"forall t: Bal(t) >= 0\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/lib.vyl"),
        "state Bal(t) : Int = 0\nconstraint NonNeg { forall t: Bal(t) >= 0 }\n",
    )
    .unwrap();

    let bundle_hash = compute_contract_bundle_hash(&old);
    let mut files = BTreeMap::new();
    files.insert("src/lib.vyl".to_string(), "blake3:abcd".to_string());
    let mut crecs = BTreeMap::new();
    crecs.insert(
        "NonNeg".to_string(),
        ConstraintProofRecord {
            contract_hash: s_v1.contract_hash.clone(),
            status: ProofStatus::Verified,
            summary: "verified".to_string(),
        },
    );
    let mut bundle = ProofBundle::new(
        "proof-pkg",
        "1.0.0",
        bundle_hash,
        Some("1.0.0".to_string()),
        ProofStatus::Verified,
        files,
        crecs,
        None,
    );
    assert!(bundle.verify_integrity().is_ok());

    let packed = pack_package_with_proofs(dir.path(), Some(&bundle)).unwrap();
    let inspected = inspect_archive(&packed.bytes).unwrap();
    assert!(inspected.proof_bundle.is_some());
    assert!(inspected.contract_signatures.contains_key("NonNeg"));

    bundle.status = ProofStatus::Unproven;
    assert!(bundle.verify_integrity().is_err());

    // Unbounded forall narrowed to bounded forall -> Breaking
    let mut bounded_map = BTreeMap::new();
    bounded_map.insert(
        "NonNeg".to_string(),
        parse_constraint_signature("NonNeg", "forall t in 0..10: Bal(t) >= 0").unwrap(),
    );
    let rep_dom = compare_contracts(&old, &bounded_map);
    assert_eq!(rep_dom.overall, CompatLevel::Breaking);
    assert!(rep_dom.summary_line().contains("1 breaking"));
}

#[test]
fn test_scoped_package_names_and_sparse_index_paths() {
    use loom_core::{
        sparse_index_prefix, sparse_index_rel_path, split_package_scope, validate_package_name,
    };

    assert!(validate_package_name("@acme/vault-core").is_ok());
    assert!(validate_package_name("@acme").is_err());
    assert!(validate_package_name("@/pkg").is_err());
    assert_eq!(
        split_package_scope("@acme/vault-core"),
        (Some("@acme"), "vault-core")
    );
    assert_eq!(sparse_index_prefix("@acme/vault-core"), "@acme/va/ul");
    assert_eq!(
        sparse_index_rel_path("@acme/vault-core"),
        "@acme/va/ul/vault-core"
    );
    assert_eq!(sparse_index_rel_path("ledger-core"), "le/dg/ledger-core");
}

#[test]
fn test_validate_scope_or_package() {
    use loom_core::validate_scope_or_package;

    assert!(validate_scope_or_package("@acme").is_ok());
    assert!(validate_scope_or_package("@acme/vault-core").is_ok());
    assert!(validate_scope_or_package("ledger-core").is_ok());
    assert!(validate_scope_or_package("@").is_err());
    assert!(validate_scope_or_package("@Acme").is_err());
    assert!(validate_scope_or_package("@acme/").is_err());
    assert!(validate_scope_or_package("@/pkg").is_err());
    assert!(validate_scope_or_package("Invalid_Name").is_err());
}
