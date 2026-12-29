use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use loom_storage::{backup_sqlite, decrypt_secret, encrypt_secret, restore_sqlite};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct StateSyncConfig {
    pub github_repo: String,
    pub github_token: String,
    pub github_path: String,
    pub github_branch: String,
    pub api_base: String,
    pub encryption_key: [u8; 32],
}

fn contents_url(cfg: &StateSyncConfig) -> String {
    let base = cfg.api_base.trim_end_matches('/');
    let repo = cfg.github_repo.trim_matches('/');
    let path = cfg.github_path.trim_start_matches('/');
    format!("{}/repos/{}/contents/{}", base, repo, path)
}

fn fetch_remote_file(cfg: &StateSyncConfig) -> anyhow::Result<Option<(String, String)>> {
    let url = format!("{}?ref={}", contents_url(cfg), cfg.github_branch);
    let resp = ureq::get(&url)
        .header("Authorization", &format!("Bearer {}", cfg.github_token))
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "veyl-loom-server")
        .config()
        .http_status_as_error(false)
        .build()
        .call()?;

    let status = resp.status().as_u16();
    if status == 404 {
        return Ok(None);
    }
    if !(200..300).contains(&status) {
        anyhow::bail!("GitHub state fetch failed with HTTP {}", status);
    }

    let body: serde_json::Value = resp.into_body().read_json()?;
    let sha = body["sha"].as_str().unwrap_or("").to_string();
    let content_b64: String = body["content"]
        .as_str()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if content_b64.is_empty() {
        return Ok(None);
    }
    Ok(Some((sha, content_b64)))
}

/// Restore `loom.db` from the encrypted GitHub state snapshot if the local DB does not exist yet.
pub fn restore_if_missing(cfg: &StateSyncConfig, data_dir: &Path) -> anyhow::Result<bool> {
    let db_path = data_dir.join("loom.db");
    if db_path.exists() {
        return Ok(false);
    }

    let Some((_sha, content_b64)) = fetch_remote_file(cfg)? else {
        return Ok(false);
    };

    let enc_bytes = B64.decode(content_b64.as_bytes())?;
    let enc_str = String::from_utf8(enc_bytes)?;
    let inner_b64 = decrypt_secret(&cfg.encryption_key, &enc_str)
        .map_err(|e| anyhow::anyhow!("decrypt state failed: {}", e))?;
    let compressed = B64.decode(inner_b64.as_bytes())?;
    let sqlite_bytes = zstd::decode_all(&compressed[..])?;

    std::fs::create_dir_all(data_dir)?;
    let tmp_restore = data_dir.join(".loom-restore.tmp.db");
    std::fs::write(&tmp_restore, &sqlite_bytes)?;
    let res = restore_sqlite(data_dir, &tmp_restore);
    let _ = std::fs::remove_file(&tmp_restore);
    res?;
    Ok(true)
}

fn push_snapshot(
    cfg: &StateSyncConfig,
    data_dir: &Path,
    last_sha: &Mutex<Option<String>>,
) -> anyhow::Result<()> {
    let db_path = data_dir.join("loom.db");
    if !db_path.exists() {
        return Ok(());
    }

    let tmp_backup = data_dir.join(".loom-sync.tmp.db");
    backup_sqlite(data_dir, &tmp_backup)?;
    let raw = std::fs::read(&tmp_backup);
    let _ = std::fs::remove_file(&tmp_backup);
    let raw = raw?;

    let compressed = zstd::encode_all(&raw[..], 3)?;
    let inner_b64 = B64.encode(&compressed);
    let enc_str = encrypt_secret(&cfg.encryption_key, &inner_b64)
        .map_err(|e| anyhow::anyhow!("encrypt state failed: {}", e))?;
    let content_b64 = B64.encode(enc_str.as_bytes());

    for attempt in 0..2 {
        let current_sha = {
            let mut guard = last_sha.lock().unwrap();
            if guard.is_none() || attempt > 0 {
                if let Ok(Some((remote_sha, _))) = fetch_remote_file(cfg) {
                    *guard = Some(remote_sha);
                }
            }
            guard.clone()
        };

        let mut payload = serde_json::json!({
            "message": "chore(loom-state): sync encrypted snapshot",
            "content": content_b64,
            "branch": cfg.github_branch,
        });
        if let Some(sha) = current_sha {
            payload["sha"] = serde_json::Value::String(sha);
        }

        let resp = ureq::put(&contents_url(cfg))
            .header("Authorization", &format!("Bearer {}", cfg.github_token))
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", "veyl-loom-server")
            .config()
            .http_status_as_error(false)
            .build()
            .send_json(&payload)?;

        let status = resp.status().as_u16();
        if status == 409 && attempt == 0 {
            continue;
        }
        if !(200..300).contains(&status) {
            anyhow::bail!("GitHub state upload failed with HTTP {}", status);
        }

        let body: serde_json::Value = resp.into_body().read_json()?;
        if let Some(new_sha) = body["content"]["sha"].as_str() {
            let mut guard = last_sha.lock().unwrap();
            *guard = Some(new_sha.to_string());
        }
        return Ok(());
    }

    Ok(())
}

pub struct StateSyncHandle {
    dirty: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl StateSyncHandle {
    pub fn start(cfg: StateSyncConfig, data_dir: PathBuf) -> Self {
        let dirty = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let dirty_c = Arc::clone(&dirty);
        let stop_c = Arc::clone(&stop);

        let thread = std::thread::spawn(move || {
            let last_sha = Mutex::new(None);
            while !stop_c.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_secs(2));
                if dirty_c.swap(false, Ordering::SeqCst) {
                    if let Err(e) = push_snapshot(&cfg, &data_dir, &last_sha) {
                        eprintln!("▲ Remote state sync failed: {}", e);
                        dirty_c.store(true, Ordering::SeqCst);
                    }
                }
            }
            if dirty_c.swap(false, Ordering::SeqCst) {
                if let Err(e) = push_snapshot(&cfg, &data_dir, &last_sha) {
                    eprintln!("▲ Final remote state sync failed: {}", e);
                }
            }
        });

        Self {
            dirty,
            stop,
            thread: Mutex::new(Some(thread)),
        }
    }

    pub fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::SeqCst);
    }

    pub fn flush_and_stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.lock().unwrap().take() {
            let _ = t.join();
        }
    }
}
