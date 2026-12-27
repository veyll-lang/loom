use criterion::{criterion_group, criterion_main, Criterion};
use loom_core::{
    inspect_archive, pack_package, unpack_package_streaming, MAX_UNPACKED_ARCHIVE_BYTES,
};

fn bench_pkg_pipeline(c: &mut Criterion) {
    let tmp = tempfile::tempdir().unwrap();
    let pkg_dir = tmp.path().join("bench-pkg");
    std::fs::create_dir_all(pkg_dir.join("src")).unwrap();
    std::fs::write(
        pkg_dir.join("veyl.toml"),
        "[package]\nname = \"bench-pkg\"\nversion = \"1.0.0\"\n\n[constraints]\nNonNeg = \"forall t: Bal(t) >= 0\"\n",
    )
    .unwrap();
    std::fs::write(
        pkg_dir.join("src/lib.vyl"),
        "state Bal(t) : Int = 0\nconstraint NonNeg { forall t: Bal(t) >= 0 }\n",
    )
    .unwrap();

    let packed = pack_package(&pkg_dir).unwrap();

    c.bench_function("pack_package", |b| {
        b.iter(|| pack_package(&pkg_dir).unwrap());
    });
    c.bench_function("inspect_archive", |b| {
        b.iter(|| inspect_archive(&packed.bytes).unwrap());
    });
    c.bench_function("unpack_package_streaming", |b| {
        b.iter(|| {
            let out = tempfile::tempdir().unwrap();
            unpack_package_streaming(
                &packed.bytes,
                out.path(),
                Some(&packed.checksum),
                MAX_UNPACKED_ARCHIVE_BYTES,
            )
            .unwrap()
        });
    });
}

criterion_group!(benches, bench_pkg_pipeline);
criterion_main!(benches);
