use crate::cli::AuditFormat;
use loom_core::{Advisory, VeylLockfile};
use loom_storage::RegistryClient;
use semver::{Version, VersionReq};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct AuditFinding {
    pub kind: String,
    pub severity: String,
    pub package: String,
    pub version: String,
    pub id: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditReport {
    pub passed: bool,
    pub findings: Vec<AuditFinding>,
}

pub fn run_audit(
    lock: &VeylLockfile,
    client: &RegistryClient,
    offline: bool,
) -> anyhow::Result<AuditReport> {
    let mut findings = Vec::new();

    // 1. Check checksum presence
    for pkg in lock.packages.values() {
        if pkg.checksum.trim().is_empty() {
            findings.push(AuditFinding {
                kind: "missing_checksum".to_string(),
                severity: "high".to_string(),
                package: pkg.name.clone(),
                version: pkg.version.clone(),
                id: "LOOM-CKSUM-001".to_string(),
                message: format!(
                    "Package {}@{} is missing a BLAKE3 checksum",
                    pkg.name, pkg.version
                ),
            });
        }
    }

    if !offline {
        // 2. Check advisories from registry
        let advisories: Vec<Advisory> = client.fetch_advisories().unwrap_or_default();
        for pkg in lock.packages.values() {
            let Ok(ver) = Version::parse(&pkg.version) else {
                continue;
            };
            for adv in &advisories {
                if adv.package != pkg.name {
                    continue;
                }
                if let Ok(req) = VersionReq::parse(&adv.affected_versions) {
                    if req.matches(&ver) {
                        findings.push(AuditFinding {
                            kind: "advisory".to_string(),
                            severity: adv.severity.to_string(),
                            package: pkg.name.clone(),
                            version: pkg.version.clone(),
                            id: adv.id.clone(),
                            message: format!("{}: {}", adv.title, adv.description),
                        });
                    }
                }
            }

            // 3. Check yanked status in registry index
            if !pkg.source.starts_with("path+") {
                if let Ok(entries) = client.fetch_index(&pkg.name) {
                    if let Some(entry) = entries.iter().find(|e| e.vers == pkg.version) {
                        if entry.yanked {
                            findings.push(AuditFinding {
                                kind: "yanked".to_string(),
                                severity: "medium".to_string(),
                                package: pkg.name.clone(),
                                version: pkg.version.clone(),
                                id: "LOOM-YANK-001".to_string(),
                                message: format!(
                                    "Version {}@{} is yanked{}",
                                    pkg.name,
                                    pkg.version,
                                    entry
                                        .yanked_reason
                                        .as_deref()
                                        .map(|r| format!(" ({})", r))
                                        .unwrap_or_default()
                                ),
                            });
                        }
                    }
                }
            }
        }
    }

    Ok(AuditReport {
        passed: findings.is_empty(),
        findings,
    })
}

pub fn format_audit(report: &AuditReport, format: AuditFormat) -> anyhow::Result<String> {
    match format {
        AuditFormat::Json => Ok(serde_json::to_string_pretty(report)?),
        AuditFormat::Text => {
            if report.findings.is_empty() {
                return Ok(
                    "● Audit passed: 0 advisories, 0 yanked packages, all checksums present."
                        .to_string(),
                );
            }
            let mut out = String::new();
            for f in &report.findings {
                let marker = if f.kind == "yanked" { "▲" } else { "✕" };
                out.push_str(&format!(
                    "{} [{}] {} {}@{}: {}\n",
                    marker,
                    f.severity.to_uppercase(),
                    f.id,
                    f.package,
                    f.version,
                    f.message
                ));
            }
            Ok(out)
        }
        AuditFormat::Sarif => {
            let results: Vec<serde_json::Value> = report
                .findings
                .iter()
                .map(|f| {
                    let level = match f.severity.as_str() {
                        "critical" | "high" => "error",
                        "medium" => "warning",
                        _ => "note",
                    };
                    serde_json::json!({
                        "ruleId": f.id,
                        "level": level,
                        "message": { "text": format!("{}@{}: {}", f.package, f.version, f.message) },
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": { "uri": "veyl.lock" }
                            }
                        }],
                        "properties": {
                            "package": f.package,
                            "version": f.version,
                            "kind": f.kind,
                            "severity": f.severity
                        }
                    })
                })
                .collect();
            let sarif = serde_json::json!({
                "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "version": "2.1.0",
                "runs": [{
                    "tool": {
                        "driver": {
                            "name": "loom-audit",
                            "informationUri": "https://loom.veyll.org"
                        }
                    },
                    "results": results
                }]
            });
            Ok(serde_json::to_string_pretty(&sarif)?)
        }
        AuditFormat::Junit => {
            let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
            xml.push_str(&format!(
                "<testsuite name=\"loom-audit\" tests=\"{}\" failures=\"{}\">\n",
                report.findings.len().max(1),
                report.findings.len()
            ));
            if report.findings.is_empty() {
                xml.push_str("  <testcase classname=\"loom.audit\" name=\"lockfile-audit\"/>\n");
            } else {
                for f in &report.findings {
                    xml.push_str(&format!(
                        "  <testcase classname=\"loom.audit\" name=\"{}@{} ({})\">\n",
                        xml_escape(&f.package),
                        xml_escape(&f.version),
                        xml_escape(&f.id)
                    ));
                    xml.push_str(&format!(
                        "    <failure message=\"{}\" type=\"{}\">{}</failure>\n",
                        xml_escape(&f.message),
                        xml_escape(&f.severity),
                        xml_escape(&f.message)
                    ));
                    xml.push_str("  </testcase>\n");
                }
            }
            xml.push_str("</testsuite>\n");
            Ok(xml)
        }
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
