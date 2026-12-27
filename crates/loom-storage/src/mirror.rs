#![forbid(unsafe_code)]

use crate::cache::LocalCache;
use crate::client::RegistryClient;
use crate::error::StorageError;
use crate::server_store::ServerStorage;
use loom_core::{verify_archive_checksum, PackageClass, VeylLockfile};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};
use std::path::Path;

/// Options for `loom mirror sync`.
#[derive(Debug, Clone)]
pub struct MirrorOptions {
    pub upstream: String,
    pub out_dir: std::path::PathBuf,
    pub allowlist: BTreeSet<String>,
    pub denylist: BTreeSet<String>,
    pub class_allowlist: BTreeSet<PackageClass>,
}

/// Summary of an incremental mirror sync.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MirrorSyncReport {
    pub upstream: String,
    pub out_dir: String,
    pub synced_packages: usize,
    pub skipped_not_modified: usize,
    pub downloaded_blobs: usize,
}

impl MirrorSyncReport {
    pub fn summary_line(&self) -> String {
        format!(
            "● Synced {} package(s) ({} unchanged 304, {} new blobs) to {}",
            self.synced_packages, self.skipped_not_modified, self.downloaded_blobs, self.out_dir
        )
    }
}

/// Incrementally sync an upstream Loom registry into a local `ServerStorage` mirror directory,
/// using `ETag` / `If-None-Match` (`304 Not Modified`) for delta index synchronization.
pub fn sync_mirror(
    opts: &MirrorOptions,
    cache: &LocalCache,
) -> Result<MirrorSyncReport, StorageError> {
    let client = RegistryClient::new(&opts.upstream, cache.clone(), false, None);
    let dest_store = ServerStorage::open(&opts.out_dir)?;
    let search = client.search("", None, None, 200)?;

    let mut synced_packages = 0usize;
    let mut skipped_not_modified = 0usize;
    let mut downloaded_blobs = 0usize;

    for pkg in &search.packages {
        if !opts.allowlist.is_empty() && !opts.allowlist.contains(&pkg.name) {
            continue;
        }
        if opts.denylist.contains(&pkg.name) {
            continue;
        }
        if !opts.class_allowlist.is_empty() && !opts.class_allowlist.contains(&pkg.class) {
            continue;
        }

        let (entries, not_modified) = client.fetch_index_delta(&pkg.name)?;
        if not_modified {
            skipped_not_modified += 1;
        }
        for entry in &entries {
            let bytes = client.download_archive(&entry.name, &entry.vers, &entry.cksum)?;
            verify_archive_checksum(&bytes, &entry.cksum)?;
            if dest_store
                .get_archive_bytes(&entry.name, &entry.vers)
                .is_err()
            {
                let _ = dest_store.publish(&bytes, entry.attestation.clone());
                downloaded_blobs += 1;
            }
            if entry.yanked {
                let _ =
                    dest_store.yank(&entry.name, &entry.vers, true, entry.yanked_reason.clone());
            }
        }
        synced_packages += 1;
    }

    Ok(MirrorSyncReport {
        upstream: opts.upstream.clone(),
        out_dir: opts.out_dir.display().to_string(),
        synced_packages,
        skipped_not_modified,
        downloaded_blobs,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AirgapBundleManifest {
    pub version: u32,
    pub root_package: String,
    pub archives: BTreeMap<String, String>,
}

/// Report returned after creating or importing a `.vylbundle` air-gapped transfer archive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BundleReport {
    pub file: String,
    pub package_count: usize,
    pub checksum: String,
}

/// Pack all locked registry `.vylpkg` archives into a single deterministic `.vylbundle` (`tar.zst`).
pub fn create_airgap_bundle(
    lockfile: &VeylLockfile,
    client: &RegistryClient,
    out_file: &Path,
) -> Result<BundleReport, StorageError> {
    let mut entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut archives_meta: BTreeMap<String, String> = BTreeMap::new();

    for (key, pkg) in &lockfile.packages {
        if pkg.source.starts_with("path+")
            || pkg.source.starts_with("workspace+")
            || pkg.source.starts_with("patch+path+")
        {
            continue;
        }
        let bytes = client.download_archive(&pkg.name, &pkg.version, &pkg.checksum)?;
        verify_archive_checksum(&bytes, &pkg.checksum)?;
        let safe_name = pkg.name.replace('/', "__");
        let filename = format!("archives/{}-{}.vylpkg", safe_name, pkg.version);
        archives_meta.insert(key.clone(), pkg.checksum.clone());
        entries.insert(filename, bytes);
    }

    let manifest = AirgapBundleManifest {
        version: 1,
        root_package: lockfile.root_package.clone(),
        archives: archives_meta,
    };
    entries.insert(
        "bundle-manifest.json".to_string(),
        serde_json::to_string_pretty(&manifest)?.into_bytes(),
    );

    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        for (rel, data) in &entries {
            let mut header = tar::Header::new_ustar();
            header.set_size(data.len() as u64);
            header.set_mtime(0);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mode(0o644);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_cksum();
            builder.append_data(&mut header, rel, Cursor::new(data))?;
        }
        builder.finish()?;
    }

    let compressed = zstd::stream::encode_all(Cursor::new(&tar_buf), 3)?;
    if let Some(parent) = out_file.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(out_file, &compressed)?;
    let checksum = format!(
        "blake3:{}",
        hex::encode(blake3::hash(&compressed).as_bytes())
    );

    Ok(BundleReport {
        file: out_file.display().to_string(),
        package_count: manifest.archives.len(),
        checksum,
    })
}

/// Import a `.vylbundle` into a local `ServerStorage` mirror directory, verifying every archive.
pub fn import_airgap_bundle(
    bundle_file: &Path,
    dest_dir: &Path,
) -> Result<BundleReport, StorageError> {
    let bytes = std::fs::read(bundle_file)?;
    let checksum = format!("blake3:{}", hex::encode(blake3::hash(&bytes).as_bytes()));
    let decompressed = zstd::stream::decode_all(Cursor::new(&bytes))?;
    let mut archive = tar::Archive::new(Cursor::new(&decompressed));
    let dest_store = ServerStorage::open(dest_dir)?;

    let mut imported = 0usize;
    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let rel = entry.path()?.to_string_lossy().replace('\\', "/");
        if rel.starts_with("archives/") && rel.ends_with(".vylpkg") {
            let mut data = Vec::new();
            entry.read_to_end(&mut data)?;
            match dest_store.publish(&data, None) {
                Ok(_) => imported += 1,
                Err(StorageError::AlreadyPublished { .. }) => {}
                Err(e) => return Err(e),
            }
        }
    }

    Ok(BundleReport {
        file: bundle_file.display().to_string(),
        package_count: imported,
        checksum,
    })
}

/// Verify an air-gapped `.vylbundle` archive: checks `bundle-manifest.json` presence,
/// archive count, and BLAKE3 checksum of every contained `.vylpkg`.
pub fn verify_airgap_bundle(bundle_file: &Path) -> Result<BundleReport, StorageError> {
    let bytes = std::fs::read(bundle_file)?;
    let checksum = format!("blake3:{}", hex::encode(blake3::hash(&bytes).as_bytes()));
    let decompressed = zstd::stream::decode_all(Cursor::new(&bytes))?;
    let mut archive = tar::Archive::new(Cursor::new(&decompressed));

    let mut manifest: Option<AirgapBundleManifest> = None;
    let mut blobs: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let rel = entry.path()?.to_string_lossy().replace('\\', "/");
        let mut data = Vec::new();
        entry.read_to_end(&mut data)?;
        if rel == "bundle-manifest.json" {
            manifest = Some(serde_json::from_slice(&data)?);
        } else if rel.starts_with("archives/") && rel.ends_with(".vylpkg") {
            blobs.insert(rel, data);
        }
    }

    let manifest = manifest.ok_or_else(|| {
        StorageError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "missing bundle-manifest.json in air-gap bundle",
        ))
    })?;

    if blobs.len() != manifest.archives.len() {
        return Err(StorageError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "bundle archive count mismatch: manifest lists {}, found {}",
                manifest.archives.len(),
                blobs.len()
            ),
        )));
    }

    let mut verified_names = std::collections::BTreeSet::new();
    for data in blobs.values() {
        let inspected = loom_core::inspect_archive(data)?;
        let pkg_name = &inspected.manifest.package.name;
        let expected = manifest.archives.get(pkg_name).ok_or_else(|| {
            StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "unexpected package '{}' not listed in bundle-manifest.json",
                    pkg_name
                ),
            ))
        })?;
        verify_archive_checksum(data, expected)?;
        verified_names.insert(pkg_name.clone());
    }

    if verified_names.len() != manifest.archives.len() {
        return Err(StorageError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "bundle-manifest.json references missing package archive(s)",
        )));
    }

    Ok(BundleReport {
        file: bundle_file.display().to_string(),
        package_count: blobs.len(),
        checksum,
    })
}
