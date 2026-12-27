#![forbid(unsafe_code)]

use crate::cache::LocalCache;
use crate::client::RegistryClient;
use crate::error::StorageError;
use loom_core::{verify_archive_checksum, LockedPackage, VeylLockfile};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

/// Download, verify BLAKE3 checksums, and CoW-materialize all registry packages in `lock`
/// using bounded worker concurrency (`jobs.clamp(1, 16)`), returning deterministically sorted `pkg@ver`.
pub fn materialize_lockfile_parallel(
    lock: &VeylLockfile,
    client: &RegistryClient,
    cache: &LocalCache,
    deps_dir: &Path,
    jobs: usize,
) -> Result<Vec<String>, StorageError> {
    std::fs::create_dir_all(deps_dir)?;
    let items: Vec<&LockedPackage> = lock
        .packages
        .values()
        .filter(|pkg| {
            !pkg.source.starts_with("path+")
                && !pkg.source.starts_with("workspace+")
                && !pkg.source.starts_with("patch+path+")
        })
        .collect();

    if items.is_empty() {
        return Ok(Vec::new());
    }

    let worker_count = jobs.clamp(1, 16).min(items.len());
    let next_idx = AtomicUsize::new(0);
    let results: Mutex<Vec<String>> = Mutex::new(Vec::with_capacity(items.len()));
    let first_err: Mutex<Option<StorageError>> = Mutex::new(None);

    std::thread::scope(|s| {
        for _ in 0..worker_count {
            s.spawn(|| loop {
                if first_err.lock().unwrap().is_some() {
                    break;
                }
                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                let Some(pkg) = items.get(idx) else {
                    break;
                };
                let res = (|| -> Result<String, StorageError> {
                    let bytes = client.download_archive(&pkg.name, &pkg.version, &pkg.checksum)?;
                    verify_archive_checksum(&bytes, &pkg.checksum)?;
                    let target = deps_dir.join(format!("{}-{}", pkg.name, pkg.version));
                    cache.materialize_to(&pkg.checksum, &target)?;
                    Ok(format!("{}@{}", pkg.name, pkg.version))
                })();
                match res {
                    Ok(label) => results.lock().unwrap().push(label),
                    Err(e) => {
                        let mut guard = first_err.lock().unwrap();
                        if guard.is_none() {
                            *guard = Some(e);
                        }
                        break;
                    }
                }
            });
        }
    });

    if let Some(err) = first_err.into_inner().unwrap() {
        return Err(err);
    }

    let mut out = results.into_inner().unwrap();
    out.sort();
    Ok(out)
}
