#![forbid(unsafe_code)]

use crate::error::StorageError;
use crate::home::LoomHome;
use loom_core::DEFAULT_REGISTRY_URL;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// Global (`~/.loom/config.toml`) and project-local (`loom.toml`) registry & mirror configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LoomConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_registry: Option<String>,
    #[serde(default)]
    pub registries: BTreeMap<String, String>,
    #[serde(default)]
    pub source_replace: BTreeMap<String, String>,
    #[serde(default)]
    pub fallback_registries: Vec<String>,
}

/// Load `~/.loom/config.toml` and overlay optional `<project_dir>/loom.toml`.
pub fn load_config(
    home: &LoomHome,
    project_dir: Option<&Path>,
) -> Result<LoomConfig, StorageError> {
    let mut cfg = LoomConfig::default();

    let global_path = home.root().join("config.toml");
    if global_path.exists() {
        let raw = std::fs::read_to_string(&global_path)?;
        let g: LoomConfig = toml::from_str(&raw)?;
        merge_config(&mut cfg, g);
    }

    if let Some(dir) = project_dir {
        let local_path = dir.join("loom.toml");
        if local_path.exists() {
            let raw = std::fs::read_to_string(&local_path)?;
            let l: LoomConfig = toml::from_str(&raw)?;
            merge_config(&mut cfg, l);
        }
    }

    Ok(cfg)
}

fn merge_config(dst: &mut LoomConfig, src: LoomConfig) {
    if src.default_registry.is_some() {
        dst.default_registry = src.default_registry;
    }
    for (k, v) in src.registries {
        dst.registries.insert(k, v);
    }
    for (k, v) in src.source_replace {
        dst.source_replace.insert(k, v);
    }
    for fb in src.fallback_registries {
        if !dst.fallback_registries.contains(&fb) {
            dst.fallback_registries.push(fb);
        }
    }
}

impl LoomConfig {
    /// Resolve a registry alias or URL, then apply any `source_replace` redirect rule.
    pub fn resolve_registry_url(
        &self,
        alias_or_url: Option<&str>,
        manifest_registries: &BTreeMap<String, String>,
        cli_override: Option<&str>,
    ) -> String {
        let raw = match alias_or_url {
            Some(s) => manifest_registries
                .get(s)
                .or_else(|| self.registries.get(s))
                .map(String::as_str)
                .unwrap_or(s),
            None => cli_override
                .or(self.default_registry.as_deref())
                .unwrap_or(DEFAULT_REGISTRY_URL),
        };
        let norm = raw.trim().trim_end_matches('/');
        for (from, to) in &self.source_replace {
            if from.trim().trim_end_matches('/') == norm {
                return to.trim().trim_end_matches('/').to_string();
            }
        }
        norm.to_string()
    }
}
