#![forbid(unsafe_code)]

use crate::error::ResolveError;
use loom_core::{IndexEntry, DEFAULT_REGISTRY_URL};
use std::collections::BTreeMap;

/// Abstraction over a package registry index (sparse HTTP, local cache, or in-memory).
pub trait PackageIndex {
    fn get_versions(&self, name: &str) -> Result<Vec<IndexEntry>, ResolveError>;
    fn source_url(&self) -> &str;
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
