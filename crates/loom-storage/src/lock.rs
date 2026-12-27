#![forbid(unsafe_code)]

use crate::error::StorageError;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// Cross-process advisory file lock using atomic `create_new` lockfiles with stale recovery.
#[derive(Debug)]
pub struct CacheFileLock {
    path: PathBuf,
}

impl CacheFileLock {
    pub fn acquire(path: &Path, timeout: Duration) -> Result<Self, StorageError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let deadline = Instant::now() + timeout;
        loop {
            match OpenOptions::new().write(true).create_new(true).open(path) {
                Ok(mut f) => {
                    let _ = writeln!(f, "pid={}", std::process::id());
                    return Ok(Self {
                        path: path.to_path_buf(),
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if let Ok(meta) = std::fs::metadata(path) {
                        if let Ok(modified) = meta.modified() {
                            if SystemTime::now()
                                .duration_since(modified)
                                .unwrap_or_default()
                                > Duration::from_secs(60)
                            {
                                let _ = std::fs::remove_file(path);
                                continue;
                            }
                        }
                    }
                    if Instant::now() >= deadline {
                        return Err(StorageError::Io(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            format!("timed out waiting for cache lock {}", path.display()),
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(e) => return Err(StorageError::Io(e)),
            }
        }
    }
}

impl Drop for CacheFileLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}
