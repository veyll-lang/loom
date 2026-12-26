#![forbid(unsafe_code)]

use crate::error::ResolveError;
use loom_core::{IndexEntry, DEFAULT_REGISTRY_URL};
use std::collections::BTreeMap;

/// Abstraction over a package registry index (sparse HTTP, local cache, federated, or in-memory).
pub trait PackageIndex {
    fn get_versions(&self, name: &str) -> Result<Vec<IndexEntry>, ResolveError>;
    fn source_url(&self) -> &str;

    /// Fetch versions from a named registry alias or URL (defaults to primary registry).
    fn get_versions_from(
        &self,
        _registry: Option<&str>,
        name: &str,
    ) -> Result<Vec<IndexEntry>, ResolveError> {
        self.get_versions(name)
    }

    /// Resolve a registry alias or URL to its canonical base URL.
    fn resolve_source_url(&self, _registry: Option<&str>) -> String {
        self.source_url().to_string()
    }
}

/// Deterministic in-memory index for unit tests and offline fixture resolution.
#[derive(Debug, Clone)]
pub struct InMemoryIndex {
    source: String,
    packages: BTreeMap<String, Vec<IndexEntry>>,
}

impl Default for InMemoryIndex {
    fn default() -> Self {
        Self::new(DEFAULT_REGISTRY_URL)
    }
}

impl InMemoryIndex {
    pub fn new(source: impl Into<String>) -> Self {
        Self {
            source: source.into(),
            packages: BTreeMap::new(),
        }
    }

    pub fn add_entry(&mut self, entry: IndexEntry) {
        self.packages
            .entry(entry.name.clone())
            .or_default()
            .push(entry);
    }
}

impl PackageIndex for InMemoryIndex {
    fn get_versions(&self, name: &str) -> Result<Vec<IndexEntry>, ResolveError> {
        Ok(self.packages.get(name).cloned().unwrap_or_default())
    }

    fn source_url(&self) -> &str {
        &self.source
    }
}
