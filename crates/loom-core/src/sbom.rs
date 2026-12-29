#![forbid(unsafe_code)]

use crate::index::utc_now_rfc3339;
use crate::manifest::{VeylLockfile, VeylManifest};
use serde::{Deserialize, Serialize};

/// Supported Software Bill of Materials (SBOM) export formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SbomFormat {
    CycloneDx,
    Spdx,
}

fn purl_for(name: &str, version: &str) -> String {
    if let Some((scope, pkg)) = name.strip_prefix('@').and_then(|s| s.split_once('/')) {
        format!("pkg:loom/%40{}/{}@{}", scope, pkg, version)
    } else {
        format!("pkg:loom/{}@{}", name, version)
    }
}

/// Generate a deterministic CycloneDX 1.5 JSON SBOM including temporal constraint properties.
pub fn generate_cyclonedx_1_5(
    manifest: Option<&VeylManifest>,
    lock: &VeylLockfile,
) -> serde_json::Value {
    generate_cyclonedx_1_5_with_timestamp(manifest, lock, None)
}

/// Generate a CycloneDX 1.5 JSON SBOM with an explicit UTC timestamp for bit-for-bit reproducibility.
pub fn generate_cyclonedx_1_5_with_timestamp(
    manifest: Option<&VeylManifest>,
    lock: &VeylLockfile,
    timestamp_utc: Option<&str>,
) -> serde_json::Value {
    let timestamp = timestamp_utc
        .map(str::to_string)
        .unwrap_or_else(utc_now_rfc3339);
    let (root_name, root_version) = match manifest {
        Some(m) => (m.package.name.clone(), m.package.version.clone()),
        None => match lock.root_package.rsplit_once('@') {
            Some((n, v)) => (n.to_string(), v.to_string()),
            None => (lock.root_package.clone(), "0.0.0".to_string()),
        },
    };
    let root_bom_ref = purl_for(&root_name, &root_version);

    let mut components = Vec::new();
    let mut dependencies = Vec::new();
    let mut root_deps = Vec::new();

    if let Some(m) = manifest {
        for dep_name in m.dependencies.keys() {
            if let Some(locked) = lock.packages.get(dep_name) {
                root_deps.push(purl_for(&locked.name, &locked.version));
            }
        }
    } else {
        for locked in lock.packages.values() {
            root_deps.push(purl_for(&locked.name, &locked.version));
        }
    }
    dependencies.push(serde_json::json!({
        "ref": root_bom_ref,
        "dependsOn": root_deps,
    }));

    for pkg in lock.packages.values() {
        let bom_ref = purl_for(&pkg.name, &pkg.version);
        let mut props: Vec<serde_json::Value> = vec![
            serde_json::json!({
                "name": "veyll:class",
                "value": pkg.class.to_string(),
            }),
            serde_json::json!({
                "name": "veyll:source",
                "value": pkg.source,
            }),
        ];
        for c in &pkg.exported_constraints {
            props.push(serde_json::json!({
                "name": "veyll:exported_constraint",
                "value": c,
            }));
        }
        let hex_hash = pkg
            .checksum
            .strip_prefix("blake3:")
            .unwrap_or(&pkg.checksum)
            .to_string();
        components.push(serde_json::json!({
            "type": "library",
            "bom-ref": bom_ref,
            "name": pkg.name,
            "version": pkg.version,
            "purl": bom_ref,
            "hashes": [{
                "alg": "BLAKE3",
                "content": hex_hash,
            }],
            "properties": props,
        }));

        let mut pkg_deps = Vec::new();
        for d in &pkg.dependencies {
            if let Some(child) = lock.packages.get(d) {
                pkg_deps.push(purl_for(&child.name, &child.version));
            }
        }
        dependencies.push(serde_json::json!({
            "ref": bom_ref,
            "dependsOn": pkg_deps,
        }));
    }

    let serial = format!(
        "urn:uuid:{}",
        &hex::encode(blake3::hash(lock.root_checksum.as_bytes()).as_bytes())[..32]
    );

    serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": [{
                "vendor": "Veyll",
                "name": "loom",
                "version": env!("CARGO_PKG_VERSION"),
            }],
            "component": {
                "type": "application",
                "bom-ref": root_bom_ref,
                "name": root_name,
                "version": root_version,
                "purl": root_bom_ref,
            }
        },
        "components": components,
        "dependencies": dependencies,
    })
}

/// Generate a deterministic SPDX 2.3 JSON SBOM including temporal constraint annotations.
pub fn generate_spdx_2_3(
    manifest: Option<&VeylManifest>,
    lock: &VeylLockfile,
) -> serde_json::Value {
    generate_spdx_2_3_with_timestamp(manifest, lock, None)
}

/// Generate an SPDX 2.3 JSON SBOM with an explicit UTC timestamp for bit-for-bit reproducibility.
pub fn generate_spdx_2_3_with_timestamp(
    manifest: Option<&VeylManifest>,
    lock: &VeylLockfile,
    timestamp_utc: Option<&str>,
) -> serde_json::Value {
    let timestamp = timestamp_utc
        .map(str::to_string)
        .unwrap_or_else(utc_now_rfc3339);
    let (root_name, root_version) = match manifest {
        Some(m) => (m.package.name.clone(), m.package.version.clone()),
        None => match lock.root_package.rsplit_once('@') {
            Some((n, v)) => (n.to_string(), v.to_string()),
            None => (lock.root_package.clone(), "0.0.0".to_string()),
        },
    };
    let sanitize_id = |s: &str| -> String {
        s.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                    c
                } else {
                    '-'
                }
            })
            .collect()
    };
    let root_spdx_id = format!("SPDXRef-Package-{}", sanitize_id(&root_name));

    let mut packages = vec![serde_json::json!({
        "name": root_name,
        "SPDXID": root_spdx_id,
        "versionInfo": root_version,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": false,
    })];
    let mut relationships = vec![serde_json::json!({
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": root_spdx_id,
    })];

    for pkg in lock.packages.values() {
        let spdx_id = format!("SPDXRef-Package-{}", sanitize_id(&pkg.name));
        let hex_hash = pkg
            .checksum
            .strip_prefix("blake3:")
            .unwrap_or(&pkg.checksum)
            .to_string();
        let comment = if pkg.exported_constraints.is_empty() {
            format!("class={}; exported_constraints=[]", pkg.class)
        } else {
            format!(
                "class={}; exported_constraints=[{}]",
                pkg.class,
                pkg.exported_constraints.join(", ")
            )
        };
        packages.push(serde_json::json!({
            "name": pkg.name,
            "SPDXID": spdx_id,
            "versionInfo": pkg.version,
            "downloadLocation": pkg.source,
            "filesAnalyzed": false,
            "checksums": [{
                "algorithm": "BLAKE3",
                "checksumValue": hex_hash,
            }],
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": purl_for(&pkg.name, &pkg.version),
            }],
            "comment": comment,
        }));

        for d in &pkg.dependencies {
            if let Some(child) = lock.packages.get(d) {
                relationships.push(serde_json::json!({
                    "spdxElementId": spdx_id,
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": format!("SPDXRef-Package-{}", sanitize_id(&child.name)),
                }));
            }
        }
    }

    if let Some(m) = manifest {
        for dep_name in m.dependencies.keys() {
            if let Some(locked) = lock.packages.get(dep_name) {
                relationships.push(serde_json::json!({
                    "spdxElementId": root_spdx_id,
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": format!("SPDXRef-Package-{}", sanitize_id(&locked.name)),
                }));
            }
        }
    }

    serde_json::json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": format!("{}@{}", root_name, root_version),
        "documentNamespace": format!("https://veyll-lang.github.io/loom/spdx/{}-{}", sanitize_id(&root_name), root_version),
        "creationInfo": {
            "created": timestamp,
            "creators": [format!("Tool: loom-{}", env!("CARGO_PKG_VERSION"))],
        },
        "packages": packages,
        "relationships": relationships,
    })
}
