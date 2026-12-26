#![forbid(unsafe_code)]

use crate::client::{PackageDetailResponse, PackageSummary, SearchResponse};
use crate::error::StorageError;
use loom_core::{
    inspect_archive, sparse_index_rel_path, utc_now_rfc3339, verify_attestation, Advisory,
    IndexDep, IndexEntry, PackageAttestation,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PackageMetadataRecord {
    pub description: String,
    pub license: Option<String>,
    pub repository: Option<String>,
    pub keywords: Vec<String>,
    pub downloads: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct MetadataDb {
    pub packages: BTreeMap<String, PackageMetadataRecord>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct AdvisoriesDb {
    pub advisories: Vec<Advisory>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct TokensDb {
    /// Map of token_id -> blake3 hex hash of bearer token
    pub token_hashes: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct OwnersDb {
    /// Map of package or `@org` namespace -> sorted list of owner identifiers
    pub owners: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthStats {
    pub status: String,
    pub package_count: usize,
    pub version_count: usize,
    pub advisory_count: usize,
}

/// Persistent filesystem + JSON metadata store for `loom-server`.
pub struct ServerStorage {
    data_dir: PathBuf,
    lock: RwLock<()>,
}

impl ServerStorage {
    pub fn open(data_dir: impl Into<PathBuf>) -> Result<Self, StorageError> {
        let data_dir = data_dir.into();
        std::fs::create_dir_all(data_dir.join("blobs"))?;
        std::fs::create_dir_all(data_dir.join("index"))?;
        std::fs::create_dir_all(data_dir.join("meta"))?;
        Ok(Self {
            data_dir,
            lock: RwLock::new(()),
        })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    fn meta_path(&self, name: &str) -> PathBuf {
        self.data_dir.join("meta").join(name)
    }

    fn blob_path(&self, checksum: &str) -> PathBuf {
        let hex_part = checksum.strip_prefix("blake3:").unwrap_or(checksum);
        self.data_dir
            .join("blobs")
            .join(format!("{}.vylpkg", hex_part))
    }

    fn index_path(&self, name: &str) -> PathBuf {
        self.data_dir
            .join("index")
            .join(sparse_index_rel_path(name))
    }

    fn read_meta_db(&self) -> Result<MetadataDb, StorageError> {
        let path = self.meta_path("packages.json");
        if !path.exists() {
            return Ok(MetadataDb::default());
        }
        Ok(serde_json::from_str(&std::fs::read_to_string(path)?)?)
    }

    fn write_meta_db(&self, db: &MetadataDb) -> Result<(), StorageError> {
        atomic_write(
            &self.meta_path("packages.json"),
            serde_json::to_string_pretty(db)?.as_bytes(),
        )
    }

    fn read_advisories_db(&self) -> Result<AdvisoriesDb, StorageError> {
        let path = self.meta_path("advisories.json");
        if !path.exists() {
            return Ok(AdvisoriesDb::default());
        }
        Ok(serde_json::from_str(&std::fs::read_to_string(path)?)?)
    }

    fn write_advisories_db(&self, db: &AdvisoriesDb) -> Result<(), StorageError> {
        atomic_write(
            &self.meta_path("advisories.json"),
            serde_json::to_string_pretty(db)?.as_bytes(),
        )
    }

    fn read_tokens_db(&self) -> Result<TokensDb, StorageError> {
        let path = self.meta_path("tokens.json");
        if !path.exists() {
            return Ok(TokensDb::default());
        }
        Ok(serde_json::from_str(&std::fs::read_to_string(path)?)?)
    }

    fn write_tokens_db(&self, db: &TokensDb) -> Result<(), StorageError> {
        atomic_write(
            &self.meta_path("tokens.json"),
            serde_json::to_string_pretty(db)?.as_bytes(),
        )
    }

    pub fn register_token(&self, token_id: &str, raw_token: &str) -> Result<(), StorageError> {
        let _guard = self.lock.write().unwrap();
        let mut db = self.read_tokens_db()?;
        let hash = hex::encode(blake3::hash(raw_token.as_bytes()).as_bytes());
        db.token_hashes.insert(token_id.to_string(), hash);
        self.write_tokens_db(&db)
    }

    pub fn verify_token(&self, raw_token: &str) -> Result<bool, StorageError> {
        let _guard = self.lock.read().unwrap();
        let db = self.read_tokens_db()?;
        let hash = hex::encode(blake3::hash(raw_token.as_bytes()).as_bytes());
        Ok(db.token_hashes.values().any(|h| h == &hash))
    }

    fn read_owners_db(&self) -> Result<OwnersDb, StorageError> {
        let path = self.meta_path("owners.json");
        if !path.exists() {
            return Ok(OwnersDb::default());
        }
        Ok(serde_json::from_str(&std::fs::read_to_string(path)?)?)
    }

    fn write_owners_db(&self, db: &OwnersDb) -> Result<(), StorageError> {
        atomic_write(
            &self.meta_path("owners.json"),
            serde_json::to_string_pretty(db)?.as_bytes(),
        )
    }

    pub fn list_owners(&self, target: &str) -> Result<Vec<String>, StorageError> {
        let _guard = self.lock.read().unwrap();
        let db = self.read_owners_db()?;
        Ok(db.owners.get(target).cloned().unwrap_or_default())
    }

    pub fn add_owner(&self, target: &str, owner: &str) -> Result<Vec<String>, StorageError> {
        let _guard = self.lock.write().unwrap();
        let mut db = self.read_owners_db()?;
        let list = db.owners.entry(target.to_string()).or_default();
        if !list.iter().any(|o| o == owner) {
            list.push(owner.to_string());
            list.sort();
        }
        let res = list.clone();
        self.write_owners_db(&db)?;
        Ok(res)
    }

    pub fn remove_owner(&self, target: &str, owner: &str) -> Result<Vec<String>, StorageError> {
        let _guard = self.lock.write().unwrap();
        let mut db = self.read_owners_db()?;
        let list = db.owners.entry(target.to_string()).or_default();
        list.retain(|o| o != owner);
        let res = list.clone();
        self.write_owners_db(&db)?;
        Ok(res)
    }

    pub fn transfer_owner(
        &self,
        target: &str,
        from: &str,
        to: &str,
    ) -> Result<Vec<String>, StorageError> {
        let _guard = self.lock.write().unwrap();
        let mut db = self.read_owners_db()?;
        let list = db.owners.entry(target.to_string()).or_default();
        list.retain(|o| o != from);
        if !list.iter().any(|o| o == to) {
            list.push(to.to_string());
            list.sort();
        }
        let res = list.clone();
        self.write_owners_db(&db)?;
        Ok(res)
    }

    fn read_index_entries_unlocked(&self, name: &str) -> Result<Vec<IndexEntry>, StorageError> {
        let path = self.index_path(name);
        if !path.exists() {
            return Ok(Vec::new());
        }
        let raw = std::fs::read_to_string(&path)?;
        let mut entries = Vec::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                entries.push(serde_json::from_str::<IndexEntry>(trimmed)?);
            }
        }
        Ok(entries)
    }

    fn write_index_entries_unlocked(
        &self,
        name: &str,
        entries: &[IndexEntry],
    ) -> Result<(), StorageError> {
        let path = self.index_path(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut buf = String::new();
        for e in entries {
            buf.push_str(&serde_json::to_string(e)?);
            buf.push('\n');
        }
        atomic_write(&path, buf.as_bytes())
    }

    /// Publish a `.vylpkg` archive to the registry. Versions are immutable once published.
    pub fn publish(
        &self,
        archive_bytes: &[u8],
        attestation: Option<PackageAttestation>,
    ) -> Result<IndexEntry, StorageError> {
        let inspection = inspect_archive(archive_bytes)?;
        let name = inspection.manifest.package.name.clone();
        let vers = inspection.manifest.package.version.clone();

        if let Some(att) = &attestation {
            verify_attestation(att)?;
            if att.package != name
                || att.version != vers
                || att.archive_checksum != inspection.checksum
            {
                return Err(StorageError::Core(loom_core::LoomError::AttestationFailed(
                    "attestation metadata does not match archive".to_string(),
                )));
            }
        }

        let _guard = self.lock.write().unwrap();
        let mut entries = self.read_index_entries_unlocked(&name)?;
        if entries.iter().any(|e| e.vers == vers) {
            return Err(StorageError::AlreadyPublished {
                name,
                version: vers,
            });
        }

        let blob = self.blob_path(&inspection.checksum);
        atomic_write(&blob, archive_bytes)?;

        if let Some(bundle) = &inspection.proof_bundle {
            bundle.verify_integrity()?;
        }

        let deps: Vec<IndexDep> = inspection
            .manifest
            .dependencies
            .iter()
            .map(|(dname, dspec)| IndexDep {
                name: dname.clone(),
                req: dspec.version_req().to_string(),
                required_constraints: dspec.required_constraints().to_vec(),
                required_constraint_sigs: dspec
                    .required_constraint_sigs()
                    .cloned()
                    .unwrap_or_default(),
            })
            .collect();

        let contract_hashes: BTreeMap<String, String> = inspection
            .contract_signatures
            .iter()
            .map(|(k, sig)| (k.clone(), sig.contract_hash.clone()))
            .collect();
        let mut constraint_defs = inspection.manifest.constraints.clone();
        for (k, sig) in &inspection.contract_signatures {
            constraint_defs
                .entry(k.clone())
                .or_insert_with(|| sig.canonical_expr.clone());
        }

        let entry = IndexEntry {
            name: name.clone(),
            vers,
            deps,
            cksum: inspection.checksum,
            exported_constraints: inspection.exported_constraints.into_iter().collect(),
            constraint_defs,
            contract_hashes,
            proof_receipt_hash: inspection.proof_bundle.map(|b| b.receipt_hash),
            yanked: false,
            yanked_reason: None,
            published_at: utc_now_rfc3339(),
            attestation,
        };
        entries.push(entry.clone());
        self.write_index_entries_unlocked(&name, &entries)?;

        let mut meta = self.read_meta_db()?;
        let rec = meta.packages.entry(name).or_default();
        rec.description = inspection.manifest.package.description;
        rec.license = inspection.manifest.package.license;
        rec.repository = inspection.manifest.package.repository;
        rec.keywords = inspection.manifest.package.keywords;
        self.write_meta_db(&meta)?;

        Ok(entry)
    }

    pub fn yank(
        &self,
        name: &str,
        version: &str,
        yanked: bool,
        reason: Option<String>,
    ) -> Result<IndexEntry, StorageError> {
        let _guard = self.lock.write().unwrap();
        let mut entries = self.read_index_entries_unlocked(name)?;
        let Some(entry) = entries.iter_mut().find(|e| e.vers == version) else {
            return Err(StorageError::NotFound(format!("{}@{}", name, version)));
        };
        entry.yanked = yanked;
        entry.yanked_reason = if yanked { reason } else { None };
        let updated = entry.clone();
        self.write_index_entries_unlocked(name, &entries)?;
        Ok(updated)
    }

    pub fn get_index_ndjson(&self, name: &str) -> Result<Option<String>, StorageError> {
        let _guard = self.lock.read().unwrap();
        let path = self.index_path(name);
        if !path.exists() {
            return Ok(None);
        }
        Ok(Some(std::fs::read_to_string(path)?))
    }

    pub fn get_archive_bytes(&self, name: &str, version: &str) -> Result<Vec<u8>, StorageError> {
        let _guard = self.lock.write().unwrap();
        let entries = self.read_index_entries_unlocked(name)?;
        let Some(entry) = entries.iter().find(|e| e.vers == version) else {
            return Err(StorageError::NotFound(format!("{}@{}", name, version)));
        };
        let bytes = std::fs::read(self.blob_path(&entry.cksum))?;
        let mut meta = self.read_meta_db()?;
        if let Some(rec) = meta.packages.get_mut(name) {
            rec.downloads += 1;
            self.write_meta_db(&meta)?;
        }
        Ok(bytes)
    }

    pub fn search(
        &self,
        query: &str,
        constraint: Option<&str>,
        limit: usize,
    ) -> Result<SearchResponse, StorageError> {
        let _guard = self.lock.read().unwrap();
        let meta = self.read_meta_db()?;
        let q_lower = query.to_ascii_lowercase();
        let mut results = Vec::new();

        for (name, rec) in &meta.packages {
            let entries = self.read_index_entries_unlocked(name)?;
            let Some(latest) = entries.last() else {
                continue;
            };
            if !q_lower.is_empty()
                && !name.to_ascii_lowercase().contains(&q_lower)
                && !rec.description.to_ascii_lowercase().contains(&q_lower)
                && !rec
                    .keywords
                    .iter()
                    .any(|k| k.to_ascii_lowercase().contains(&q_lower))
            {
                continue;
            }
            if let Some(c) = constraint {
                if !latest
                    .exported_constraints
                    .iter()
                    .any(|ec| ec.eq_ignore_ascii_case(c))
                {
                    continue;
                }
            }
            results.push(PackageSummary {
                name: name.clone(),
                latest_version: latest.vers.clone(),
                description: rec.description.clone(),
                exported_constraints: latest.exported_constraints.clone(),
                yanked: latest.yanked,
                downloads: rec.downloads,
                checksum: latest.cksum.clone(),
                proof_verified: latest.proof_receipt_hash.is_some(),
            });
        }

        let total = results.len();
        results.truncate(limit);
        Ok(SearchResponse {
            packages: results,
            total,
        })
    }

    pub fn get_package_detail(&self, name: &str) -> Result<PackageDetailResponse, StorageError> {
        let _guard = self.lock.read().unwrap();
        let entries = self.read_index_entries_unlocked(name)?;
        if entries.is_empty() {
            return Err(StorageError::NotFound(name.to_string()));
        }
        let meta = self.read_meta_db()?;
        let rec = meta.packages.get(name).cloned().unwrap_or_default();
        Ok(PackageDetailResponse {
            name: name.to_string(),
            description: rec.description,
            license: rec.license,
            repository: rec.repository,
            downloads: rec.downloads,
            versions: entries,
        })
    }

    pub fn list_advisories(&self) -> Result<Vec<Advisory>, StorageError> {
        let _guard = self.lock.read().unwrap();
        Ok(self.read_advisories_db()?.advisories)
    }

    pub fn add_advisory(&self, adv: Advisory) -> Result<Advisory, StorageError> {
        let _guard = self.lock.write().unwrap();
        let mut db = self.read_advisories_db()?;
        db.advisories.retain(|a| a.id != adv.id);
        db.advisories.push(adv.clone());
        self.write_advisories_db(&db)?;
        Ok(adv)
    }

    pub fn health_stats(&self) -> Result<HealthStats, StorageError> {
        let _guard = self.lock.read().unwrap();
        let meta = self.read_meta_db()?;
        let adv = self.read_advisories_db()?;
        let mut version_count = 0usize;
        for name in meta.packages.keys() {
            version_count += self.read_index_entries_unlocked(name)?.len();
        }
        Ok(HealthStats {
            status: "ok".to_string(),
            package_count: meta.packages.len(),
            version_count,
            advisory_count: adv.advisories.len(),
        })
    }
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), StorageError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}
