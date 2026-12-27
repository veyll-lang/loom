#![forbid(unsafe_code)]

use crate::error::ResolveError;
use loom_core::{IndexEntry, DEFAULT_REGISTRY_URL};
use std::cell::RefCell;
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

type IndexCacheMap = BTreeMap<(Option<String>, String), Vec<IndexEntry>>;

/// Memoizing wrapper around any `PackageIndex` to avoid repeated index reads/parses
/// during deep backtracking on large dependency graphs.
pub struct MemoizedPackageIndex<I> {
    inner: I,
    cache: RefCell<IndexCacheMap>,
}

impl<I: PackageIndex> MemoizedPackageIndex<I> {
    pub fn new(inner: I) -> Self {
        Self {
            inner,
            cache: RefCell::new(BTreeMap::new()),
        }
    }

    pub fn cached_count(&self) -> usize {
        self.cache.borrow().len()
    }
}

impl<I: PackageIndex> PackageIndex for MemoizedPackageIndex<I> {
    fn get_versions(&self, name: &str) -> Result<Vec<IndexEntry>, ResolveError> {
        self.get_versions_from(None, name)
    }

    fn source_url(&self) -> &str {
        self.inner.source_url()
    }

    fn get_versions_from(
        &self,
        registry: Option<&str>,
        name: &str,
    ) -> Result<Vec<IndexEntry>, ResolveError> {
        let key = (registry.map(str::to_string), name.to_string());
        if let Some(hit) = self.cache.borrow().get(&key) {
            return Ok(hit.clone());
        }
        let fetched = self.inner.get_versions_from(registry, name)?;
        self.cache.borrow_mut().insert(key, fetched.clone());
        Ok(fetched)
    }

    fn resolve_source_url(&self, registry: Option<&str>) -> String {
        self.inner.resolve_source_url(registry)
    }
}
