#![forbid(unsafe_code)]

use crate::contracts::{
    extract_constraint_blocks, parse_constraint_signature, validate_vyl_constraint_syntax,
    ConstraintSignature,
};
use crate::error::LoomError;
use crate::manifest::{
    extract_constraints_from_source, infer_package_class, is_ignored_dir, load_manifest,
    PackageClass, VeylManifest,
};
use crate::proof::ProofBundle;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};
use std::path::{Component, Path};
use walkdir::WalkDir;

/// Maximum decompressed tar stream size permitted for a `.vylpkg` archive (128 MiB).
pub const MAX_UNPACKED_ARCHIVE_BYTES: u64 = 128 * 1024 * 1024;
/// Maximum number of file entries permitted inside a `.vylpkg` archive.
pub const MAX_ARCHIVE_FILES: usize = 10_000;
/// Maximum permitted zstd expansion ratio above the 64 KiB floor (decompression-bomb guard).
pub const MAX_DECOMPRESSION_RATIO: u64 = 100;
const DECOMPRESSION_RATIO_FLOOR_BYTES: u64 = 64 * 1024;

struct BoundedReader<R> {
    inner: R,
    read_bytes: u64,
    max_bytes: u64,
    compressed_len: u64,
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read_bytes = self.read_bytes.saturating_add(n as u64);
        if self.read_bytes > self.max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "archive exceeds maximum unpacked size budget ({} bytes)",
                    self.max_bytes
                ),
            ));
        }
        if self.read_bytes > DECOMPRESSION_RATIO_FLOOR_BYTES
            && self.read_bytes > self.compressed_len.saturating_mul(MAX_DECOMPRESSION_RATIO)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "archive exceeds maximum decompression ratio ({}x)",
                    MAX_DECOMPRESSION_RATIO
                ),
            ));
        }
        Ok(n)
    }
}

fn decode_zstd_with_limit(bytes: &[u8], max_bytes: u64) -> Result<Vec<u8>, LoomError> {
    let decoder = zstd::stream::read::Decoder::new(Cursor::new(bytes))?;
    let mut reader = BoundedReader {
        inner: decoder,
        read_bytes: 0,
        max_bytes,
        compressed_len: bytes.len() as u64,
    };
    let mut out = Vec::new();
    reader
        .read_to_end(&mut out)
        .map_err(|e| LoomError::InvalidArchive(e.to_string()))?;
    Ok(out)
}

fn decode_zstd_bounded(bytes: &[u8]) -> Result<Vec<u8>, LoomError> {
    decode_zstd_with_limit(bytes, MAX_UNPACKED_ARCHIVE_BYTES)
}

/// Result of packing a directory into a canonical `.vylpkg` archive.
#[derive(Debug, Clone)]
pub struct PackedArchive {
    pub bytes: Vec<u8>,
    pub checksum: String,
    pub manifest: VeylManifest,
    pub inferred_class: PackageClass,
    pub classification_reason: String,
    pub exported_constraints: BTreeSet<String>,
    pub contract_signatures: BTreeMap<String, ConstraintSignature>,
    pub proof_bundle: Option<ProofBundle>,
    pub file_count: usize,
}

/// Report returned after unpacking a `.vylpkg` archive.
#[derive(Debug, Clone)]
pub struct UnpackReport {
    pub checksum: String,
    pub file_count: usize,
    pub manifest: VeylManifest,
}

/// Metadata inspected directly from compressed `.vylpkg` bytes.
#[derive(Debug, Clone)]
pub struct ArchiveInspection {
    pub checksum: String,
    pub manifest: VeylManifest,
    pub inferred_class: PackageClass,
    pub classification_reason: String,
    pub exported_constraints: BTreeSet<String>,
    pub contract_signatures: BTreeMap<String, ConstraintSignature>,
    pub proof_bundle: Option<ProofBundle>,
    pub files: BTreeSet<String>,
}

fn is_text_file(rel: &str) -> bool {
    let ext = Path::new(rel)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    matches!(
        ext,
        "vyl"
            | "vylspec"
            | "vyltest"
            | "toml"
            | "md"
            | "txt"
            | "json"
            | "yml"
            | "yaml"
            | "css"
            | "svg"
            | "lock"
    )
}

fn normalize_crlf(bytes: Vec<u8>, rel: &str) -> Vec<u8> {
    if !is_text_file(rel) {
        return bytes;
    }
    if let Ok(s) = std::str::from_utf8(&bytes) {
        if s.contains("\r\n") {
            return s.replace("\r\n", "\n").into_bytes();
        }
    }
    bytes
}

/// Pack `project_dir` into a canonical, bit-for-bit deterministic `.vylpkg` (`tar.zst`) archive.
///
/// Rules:
/// - Validates `.vyl` and `[constraints]` syntax strictly before packing.
/// - Excludes `.git`, `target`, `.veyll-cache`, `.loom`, `vendor`, `loom-data`, and `*.vylpkg`.
/// - Paths sorted lexicographically with `/` separators.
/// - Text files normalized to LF line endings.
/// - Fixed metadata (`mtime = 0`, `uid = 0`, `gid = 0`, `mode = 0644` or `0755` for `.sh`).
/// - Compressed with zstd level 3.
pub fn pack_package(project_dir: &Path) -> Result<PackedArchive, LoomError> {
    pack_package_with_proofs(project_dir, None)
}

/// Pack `project_dir` into a canonical `.vylpkg` archive, optionally embedding `META/proofs.json`.
pub fn pack_package_with_proofs(
    project_dir: &Path,
    proofs: Option<&ProofBundle>,
) -> Result<PackedArchive, LoomError> {
    let manifest = load_manifest(project_dir)?;
    let contract_signatures = validate_vyl_constraint_syntax(project_dir)?;
    let mut entries_map: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut exported_constraints: BTreeSet<String> = manifest.constraints.keys().cloned().collect();

    for entry in WalkDir::new(project_dir)
        .into_iter()
        .filter_entry(|e| !is_ignored_dir(e))
        .filter_map(|e| e.ok())
    {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) == Some("vylpkg") {
            continue;
        }
        let rel = path
            .strip_prefix(project_dir)
            .map_err(|e| LoomError::InvalidArchive(e.to_string()))?;
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if rel_str == "veyl.lock" {
            // Lockfiles are project-level, not packaged inside reusable library archives.
            continue;
        }
        let raw = std::fs::read(path)?;
        let normalized = normalize_crlf(raw, &rel_str);
        if rel_str.ends_with(".vyl") {
            if let Ok(src) = std::str::from_utf8(&normalized) {
                extract_constraints_from_source(src, &mut exported_constraints);
            }
        }
        entries_map.insert(rel_str, normalized);
    }

    if let Some(bundle) = proofs {
        bundle.verify_integrity()?;
        let json = serde_json::to_string_pretty(bundle)?.replace("\r\n", "\n");
        entries_map.insert("META/proofs.json".to_string(), json.into_bytes());
    }

    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        for (rel, data) in &entries_map {
            let mut header = tar::Header::new_ustar();
            header.set_size(data.len() as u64);
            header.set_mtime(0);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mode(if rel.ends_with(".sh") { 0o755 } else { 0o644 });
            header.set_entry_type(tar::EntryType::Regular);
            header.set_cksum();
            builder.append_data(&mut header, rel, Cursor::new(data))?;
        }
        builder.finish()?;
    }

    let compressed = zstd::stream::encode_all(Cursor::new(&tar_buf), 3)?;
    let checksum = format!(
        "blake3:{}",
        hex::encode(blake3::hash(&compressed).as_bytes())
    );
    let source_texts: Vec<(String, String)> = entries_map
        .iter()
        .filter(|(rel, _)| rel.ends_with(".vyl") || rel.ends_with(".vylspec"))
        .filter_map(|(rel, bytes)| {
            std::str::from_utf8(bytes)
                .ok()
                .map(|s| (rel.clone(), s.to_string()))
        })
        .collect();
    let (inferred_class, classification_reason) = infer_package_class(&manifest, &source_texts);

    Ok(PackedArchive {
        bytes: compressed,
        checksum,
        manifest,
        inferred_class,
        classification_reason,
        exported_constraints,
        contract_signatures,
        proof_bundle: proofs.cloned(),
        file_count: entries_map.len(),
    })
}

/// Verify that `bytes` match `expected_checksum` (`blake3:<hex>` or raw `<hex>`).
pub fn verify_archive_checksum(bytes: &[u8], expected: &str) -> Result<String, LoomError> {
    let actual_hex = hex::encode(blake3::hash(bytes).as_bytes());
    let actual = format!("blake3:{}", actual_hex);
    let expected_norm = expected.strip_prefix("blake3:").unwrap_or(expected);
    if !actual_hex.eq_ignore_ascii_case(expected_norm) {
        return Err(LoomError::ChecksumMismatch {
            target: "archive.vylpkg".to_string(),
            expected: format!("blake3:{}", expected_norm),
            actual,
        });
    }
    Ok(actual)
}

fn validate_safe_rel_path(path: &Path) -> Result<(), LoomError> {
    for comp in path.components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(LoomError::UnsafeArchivePath(
                    path.to_string_lossy().to_string(),
                ));
            }
        }
    }
    Ok(())
}

fn unpack_from_tar_reader<R: Read>(
    archive: &mut tar::Archive<R>,
    dest_dir: &Path,
) -> Result<usize, LoomError> {
    std::fs::create_dir_all(dest_dir)?;

    let mut file_count = 0usize;
    for entry_res in archive.entries()? {
        file_count += 1;
        if file_count > MAX_ARCHIVE_FILES {
            return Err(LoomError::InvalidArchive(format!(
                "archive exceeds maximum entry limit ({} files)",
                MAX_ARCHIVE_FILES
            )));
        }
        let mut entry = entry_res?;
        if !entry.header().entry_type().is_file() {
            return Err(LoomError::InvalidArchive(
                "only regular files are permitted in .vylpkg archives".to_string(),
            ));
        }
        let rel_path = entry.path()?.into_owned();
        validate_safe_rel_path(&rel_path)?;
        let target = dest_dir.join(&rel_path);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut content = Vec::new();
        entry.read_to_end(&mut content)?;
        std::fs::write(&target, content)?;
    }
    Ok(file_count)
}

/// Unpack a `.vylpkg` archive into `dest_dir`, verifying checksum before decompression
/// and rejecting any path traversal or non-regular entries.
pub fn unpack_package(
    bytes: &[u8],
    expected_checksum: Option<&str>,
    dest_dir: &Path,
) -> Result<UnpackReport, LoomError> {
    unpack_package_streaming(
        bytes,
        dest_dir,
        expected_checksum,
        MAX_UNPACKED_ARCHIVE_BYTES,
    )
}

/// Stream-unpack a `.vylpkg` archive directly from zstd into `dest_dir` with bounded memory
/// and decompression-bomb ratio protection.
pub fn unpack_package_streaming(
    bytes: &[u8],
    dest_dir: &Path,
    expected_checksum: Option<&str>,
    max_unpacked_bytes: u64,
) -> Result<UnpackReport, LoomError> {
    let actual_checksum = if let Some(exp) = expected_checksum {
        verify_archive_checksum(bytes, exp)?
    } else {
        format!("blake3:{}", hex::encode(blake3::hash(bytes).as_bytes()))
    };

    let decoder = zstd::stream::read::Decoder::new(Cursor::new(bytes))?;
    let bounded = BoundedReader {
        inner: decoder,
        read_bytes: 0,
        max_bytes: max_unpacked_bytes,
        compressed_len: bytes.len() as u64,
    };
    let mut archive = tar::Archive::new(bounded);
    let file_count = unpack_from_tar_reader(&mut archive, dest_dir)?;

    let manifest = load_manifest(dest_dir)?;
    Ok(UnpackReport {
        checksum: actual_checksum,
        file_count,
        manifest,
    })
}

/// Inspect a `.vylpkg` archive in memory without writing to disk.
pub fn inspect_archive(bytes: &[u8]) -> Result<ArchiveInspection, LoomError> {
    inspect_archive_with_limit(bytes, MAX_UNPACKED_ARCHIVE_BYTES)
}

/// Inspect a `.vylpkg` archive in memory with a configurable maximum unpacked byte budget.
pub fn inspect_archive_with_limit(
    bytes: &[u8],
    max_unpacked_bytes: u64,
) -> Result<ArchiveInspection, LoomError> {
    let checksum = format!("blake3:{}", hex::encode(blake3::hash(bytes).as_bytes()));
    let decompressed = decode_zstd_with_limit(bytes, max_unpacked_bytes)?;
    let mut archive = tar::Archive::new(Cursor::new(&decompressed));

    let mut files = BTreeSet::new();
    let mut manifest_opt: Option<VeylManifest> = None;
    let mut exported_constraints = BTreeSet::new();
    let mut contract_signatures = BTreeMap::new();
    let mut proof_bundle: Option<ProofBundle> = None;
    let mut source_texts: Vec<(String, String)> = Vec::new();

    for (idx, entry_res) in archive.entries()?.enumerate() {
        if idx >= MAX_ARCHIVE_FILES {
            return Err(LoomError::InvalidArchive(format!(
                "archive exceeds maximum entry limit ({} files)",
                MAX_ARCHIVE_FILES
            )));
        }
        let mut entry = entry_res?;
        if !entry.header().entry_type().is_file() {
            return Err(LoomError::InvalidArchive(
                "only regular files are permitted in .vylpkg archives".to_string(),
            ));
        }
        let rel_path = entry.path()?.into_owned();
        validate_safe_rel_path(&rel_path)?;
        let rel_str = rel_path.to_string_lossy().replace('\\', "/");
        files.insert(rel_str.clone());

        let mut content = Vec::new();
        entry.read_to_end(&mut content)?;

        if rel_str == "veyl.toml" {
            let raw = std::str::from_utf8(&content)
                .map_err(|e| LoomError::InvalidArchive(e.to_string()))?;
            let m: VeylManifest = toml::from_str(raw).map_err(|source| LoomError::TomlParse {
                path: "veyl.toml".to_string(),
                source,
            })?;
            for (c, expr) in &m.constraints {
                exported_constraints.insert(c.clone());
                if let Ok(sig) = parse_constraint_signature(c, expr) {
                    contract_signatures.entry(c.clone()).or_insert(sig);
                }
            }
            manifest_opt = Some(m);
        } else if rel_str == "META/proofs.json" {
            let bundle: ProofBundle = serde_json::from_slice(&content)?;
            bundle.verify_integrity()?;
            proof_bundle = Some(bundle);
        } else if rel_str.ends_with(".vyl") || rel_str.ends_with(".vylspec") {
            if let Ok(src) = std::str::from_utf8(&content) {
                source_texts.push((rel_str.clone(), src.to_string()));
                extract_constraints_from_source(src, &mut exported_constraints);
                if let Ok(blocks) = extract_constraint_blocks(src) {
                    for (c_name, c_body) in blocks {
                        if let Ok(sig) = parse_constraint_signature(&c_name, &c_body) {
                            contract_signatures.insert(c_name, sig);
                        }
                    }
                }
            }
        }
    }

    let manifest = manifest_opt.ok_or_else(|| {
        LoomError::InvalidArchive("archive does not contain veyl.toml".to_string())
    })?;
    let (inferred_class, classification_reason) = infer_package_class(&manifest, &source_texts);

    Ok(ArchiveInspection {
        checksum,
        manifest,
        inferred_class,
        classification_reason,
        exported_constraints,
        contract_signatures,
        proof_bundle,
        files,
    })
}

/// Extract UTF-8 text source/doc files (`veyl.toml`, `README.md`, `*.vyl`, `*.vylspec`, `*.vyltest`)
/// from compressed `.vylpkg` bytes into a deterministic `BTreeMap<rel_path, content>`.
pub fn extract_archive_text_files(bytes: &[u8]) -> Result<BTreeMap<String, String>, LoomError> {
    let decompressed = decode_zstd_bounded(bytes)?;
    let mut archive = tar::Archive::new(Cursor::new(&decompressed));
    let mut out = BTreeMap::new();

    for (idx, entry_res) in archive.entries()?.enumerate() {
        if idx >= MAX_ARCHIVE_FILES {
            return Err(LoomError::InvalidArchive(format!(
                "archive exceeds maximum entry limit ({} files)",
                MAX_ARCHIVE_FILES
            )));
        }
        let mut entry = entry_res?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let rel_path = entry.path()?.into_owned();
        validate_safe_rel_path(&rel_path)?;
        let rel_str = rel_path.to_string_lossy().replace('\\', "/");
        if rel_str == "veyl.toml"
            || rel_str.eq_ignore_ascii_case("README.md")
            || rel_str.ends_with(".vyl")
            || rel_str.ends_with(".vylspec")
            || rel_str.ends_with(".vyltest")
        {
            let mut content = Vec::new();
            entry.read_to_end(&mut content)?;
            if let Ok(text) = std::str::from_utf8(&content) {
                out.insert(rel_str, text.to_string());
            }
        }
    }

    Ok(out)
}
