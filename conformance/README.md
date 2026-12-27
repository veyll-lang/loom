# Veyll Loom v1.0.0 Conformance Suite

Language-agnostic test vectors for validating third-party registries, mirrors, and tooling against **Veyll Loom v1.0.0** specifications.

## Vector Files

| File | Specification | Covers |
| :--- | :--- | :--- |
| [`sparse_index_vectors.json`](sparse_index_vectors.json) | [`spec/LoomRegistrySpec.md`](../spec/LoomRegistrySpec.md) | Package name validation, scoped `@org/pkg` rules, sparse index prefix & path mapping |
| [`vylpkg_vectors.json`](vylpkg_vectors.json) | [`spec/VylPkgSpec.md`](../spec/VylPkgSpec.md) | Canonical `.vylpkg` tar.zst packing, CRLF/LF normalization, excluded paths, `blake3:` digest format |
| [`tlog_vectors.json`](tlog_vectors.json) | [`docs/CONTRACTS_V1.md`](../docs/CONTRACTS_V1.md) | Transparency log leaf hashing, Merkle inclusion proofs, and consistency proofs |

## Running Conformance Checks

In this repository, the conformance suite is executed automatically as part of the integration test suite:

```sh
cargo test -p loom --test integration test_v100_conformance_suite_vectors
```
