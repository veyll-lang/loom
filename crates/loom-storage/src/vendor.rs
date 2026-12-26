#![forbid(unsafe_code)]

use crate::client::RegistryClient;
use crate::error::StorageError;
use loom_core::{verify_archive_checksum, VeylLockfile};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VendorManifest {
    pub version: u32,
    pub root_package: String,
    pub archives: BTreeMap<String, VendoredArchiveInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VendoredArchiveInfo {
    pub version: String,
    pub filename: String,
    pub checksum: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VendorReport {
    pub out_dir: String,
    pub vendored_count: usize,
}

/// Download and vendor all registry packages from `lockfile` into `out_dir` for air-gapped builds.
pub fn vendor_packages(
    lockfile: &VeylLockfile,
    client: &RegistryClient,
    out_dir: &Path,
) -> Result<VendorReport, StorageError> {
    std::fs::create_dir_all(out_dir)?;
    let mut archives = BTreeMap::new();

    for (key, pkg) in &lockfile.packages {
        if pkg.source.starts_with("path+") {
            continue;
        }
        let bytes = client.download_archive(&pkg.name, &pkg.version, &pkg.checksum)?;
        let filename = format!("{}-{}.vylpkg", pkg.name, pkg.version);
        std::fs::write(out_dir.join(&filename), &bytes)?;
        archives.insert(
            key.clone(),
            VendoredArchiveInfo {
                version: pkg.version.clone(),
                filename,
                checksum: pkg.checksum.clone(),
            },
        );
    }

    let manifest = VendorManifest {
        version: 1,
        root_package: lockfile.root_package.clone(),
        archives,
    };
    let json = serde_json::to_string_pretty(&manifest)?;
    std::fs::write(out_dir.join("vendor-manifest.json"), json)?;

    Ok(VendorReport {
        out_dir: out_dir.display().to_string(),
        vendored_count: manifest.archives.len(),
    })
}

/// Verify all vendored `.vylpkg` archives against `lockfile` BLAKE3 checksums.
pub fn verify_vendored(lockfile: &VeylLockfile, vendor_dir: &Path) -> Result<usize, StorageError> {
    let mut count = 0usize;
    for pkg in lockfile.packages.values() {
        if pkg.source.starts_with("path+") {
            continue;
        }
        let filename = format!("{}-{}.vylpkg", pkg.name, pkg.version);
        let path = vendor_dir.join(&filename);
        if !path.exists() {
            return Err(StorageError::NotFound(path.display().to_string()));
        }
        let bytes = std::fs::read(&path)?;
        verify_archive_checksum(&bytes, &pkg.checksum)?;
        count += 1;
    }
    Ok(count)
}
