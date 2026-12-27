use criterion::{criterion_group, criterion_main, Criterion};
use loom_core::{IndexDep, IndexEntry};
use loom_resolver::{resolve_project, InMemoryIndex, MemoizedPackageIndex, ResolveOptions};
use std::collections::BTreeMap;

fn bench_resolver_scale(c: &mut Criterion) {
    let mut idx = InMemoryIndex::default();
    for i in 0..200usize {
        let name = format!("pkg-{:03}", i);
        let deps = if i > 0 {
            vec![IndexDep {
                name: format!("pkg-{:03}", i - 1),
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
            class: Default::default(),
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
        });
    }

    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    std::fs::write(
        tmp.path().join("veyl.toml"),
        "[package]\nname = \"bench-app\"\nversion = \"0.1.0\"\n\n[dependencies]\npkg-199 = { version = \"^1.0.0\", required_constraints = [\"Inv\"] }\n",
    )
    .unwrap();
    std::fs::write(tmp.path().join("src/main.vyl"), "state S(t) : Int = 0\n").unwrap();

    c.bench_function("resolve_200_chain_memoized", |b| {
        b.iter(|| {
            let memo = MemoizedPackageIndex::new(idx.clone());
            resolve_project(tmp.path(), &memo, &ResolveOptions::default()).unwrap()
        });
    });
}

criterion_group!(benches, bench_resolver_scale);
criterion_main!(benches);
