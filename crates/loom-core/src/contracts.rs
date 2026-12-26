#![forbid(unsafe_code)]

use crate::error::LoomError;
use crate::manifest::{is_ignored_dir, load_manifest};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use walkdir::WalkDir;

/// Quantifier form of a temporal constraint expression.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum QuantifierKind {
    Forall,
    Exists,
    Unquantified,
}

/// Semantic polarity / shape classification of a temporal constraint.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ContractPolarity {
    LowerBound,
    UpperBound,
    Equality,
    Monotonic,
    Implication,
    General,
}

/// Normalized semantic signature of a Veyll temporal constraint or invariant.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConstraintSignature {
    pub name: String,
    pub quantifier: QuantifierKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_var: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_bounds: Option<String>,
    pub referenced_states: BTreeSet<String>,
    pub polarity: ContractPolarity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<i64>,
    pub canonical_expr: String,
    pub contract_hash: String,
}

/// Compatibility classification when comparing two versions of a package's contracts.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum CompatLevel {
    Preserving,
    Strengthening,
    Breaking,
}

impl std::fmt::Display for CompatLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CompatLevel::Preserving => write!(f, "● Preserving"),
            CompatLevel::Strengthening => write!(f, "▲ Strengthening"),
            CompatLevel::Breaking => write!(f, "✕ Breaking"),
        }
    }
}

/// Minimum SemVer bump required by a contract change.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum SemverBump {
    Patch,
    Minor,
    Major,
}

impl std::fmt::Display for SemverBump {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SemverBump::Patch => write!(f, "patch"),
            SemverBump::Minor => write!(f, "minor"),
            SemverBump::Major => write!(f, "major"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompatItem {
    pub constraint: String,
    pub level: CompatLevel,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompatReport {
    pub overall: CompatLevel,
    pub required_bump: SemverBump,
    pub items: Vec<CompatItem>,
}

impl CompatReport {
    /// Concise single-line summary of contract compatibility and minimum SemVer bump.
    pub fn summary_line(&self) -> String {
        let mut preserving = 0usize;
        let mut strengthening = 0usize;
        let mut breaking = 0usize;
        for item in &self.items {
            match item.level {
                CompatLevel::Preserving => preserving += 1,
                CompatLevel::Strengthening => strengthening += 1,
                CompatLevel::Breaking => breaking += 1,
            }
        }
        format!(
            "{} ({} preserving, {} strengthening, {} breaking; minimum SemVer bump: {})",
            self.overall, preserving, strengthening, breaking, self.required_bump
        )
    }
}

/// Parse and strictly validate a temporal constraint expression into a normalized `ConstraintSignature`.
pub fn parse_constraint_signature(
    name: &str,
    raw_expr: &str,
) -> Result<ConstraintSignature, LoomError> {
    let trimmed = raw_expr.trim();
    if trimmed.is_empty() {
        return Err(LoomError::InvalidContract(format!(
            "constraint '{}' has an empty body",
            name
        )));
    }
    validate_balanced_delimiters(name, trimmed)?;

    let canonical_expr = collapse_whitespace(trimmed);
    let (quantifier, domain_var, domain_bounds, body) =
        parse_quantifier_prefix(name, &canonical_expr)?;
    let referenced_states = extract_state_calls(body);
    let (polarity, threshold) = classify_polarity_and_threshold(body);

    let hash_input = format!(
        "v1|{}|{:?}|{:?}|{:?}|{}|{:?}|{:?}|{}",
        name,
        quantifier,
        domain_var,
        domain_bounds,
        referenced_states
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join(","),
        polarity,
        threshold,
        canonical_expr
    );
    let contract_hash = format!(
        "blake3:{}",
        hex::encode(blake3::hash(hash_input.as_bytes()).as_bytes())
    );

    Ok(ConstraintSignature {
        name: name.to_string(),
        quantifier,
        domain_var,
        domain_bounds,
        referenced_states,
        polarity,
        threshold,
        canonical_expr,
        contract_hash,
    })
}

fn validate_balanced_delimiters(name: &str, expr: &str) -> Result<(), LoomError> {
    let mut stack: Vec<char> = Vec::new();
    let mut in_str = false;
    let mut escape = false;
    for ch in expr.chars() {
        if in_str {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        if ch == '"' {
            in_str = true;
            continue;
        }
        match ch {
            '(' | '{' | '[' => stack.push(ch),
            ')' if stack.pop() != Some('(') => {
                return Err(LoomError::InvalidContract(format!(
                    "unbalanced ')' in constraint '{}'",
                    name
                )));
            }
            '}' if stack.pop() != Some('{') => {
                return Err(LoomError::InvalidContract(format!(
                    "unbalanced '}}' in constraint '{}'",
                    name
                )));
            }
            ']' if stack.pop() != Some('[') => {
                return Err(LoomError::InvalidContract(format!(
                    "unbalanced ']' in constraint '{}'",
                    name
                )));
            }
            _ => {}
        }
    }
    if in_str {
        return Err(LoomError::InvalidContract(format!(
            "unterminated string literal in constraint '{}'",
            name
        )));
    }
    if !stack.is_empty() {
        return Err(LoomError::InvalidContract(format!(
            "unclosed delimiter '{}' in constraint '{}'",
            stack.last().unwrap(),
            name
        )));
    }
    Ok(())
}

fn collapse_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_ws = false;
    for ch in s.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    out.trim().to_string()
}

type ParsedQuantifier<'a> = (QuantifierKind, Option<String>, Option<String>, &'a str);

fn parse_quantifier_prefix<'a>(
    name: &str,
    expr: &'a str,
) -> Result<ParsedQuantifier<'a>, LoomError> {
    let (kind, rest) = if let Some(r) = expr.strip_prefix("forall ") {
        (QuantifierKind::Forall, r)
    } else if let Some(r) = expr.strip_prefix("exists ") {
        (QuantifierKind::Exists, r)
    } else {
        return Ok((QuantifierKind::Unquantified, None, None, expr));
    };

    let Some((header, body)) = rest.split_once(':') else {
        return Err(LoomError::InvalidContract(format!(
            "quantifier in constraint '{}' is missing ':' separator",
            name
        )));
    };
    let header = header.trim();
    let body = body.trim();
    if body.is_empty() {
        return Err(LoomError::InvalidContract(format!(
            "quantifier body in constraint '{}' cannot be empty",
            name
        )));
    }

    if let Some((var, bounds)) = header.split_once(" in ") {
        Ok((
            kind,
            Some(var.trim().to_string()),
            Some(bounds.trim().to_string()),
            body,
        ))
    } else {
        Ok((kind, Some(header.to_string()), None, body))
    }
}

fn extract_state_calls(body: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let bytes = body.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &body[start..i];
            let mut j = i;
            while j < len && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < len && bytes[j] == b'(' && !matches!(ident, "forall" | "exists") {
                out.insert(ident.to_string());
            }
        } else {
            i += 1;
        }
    }
    out
}

fn classify_polarity_and_threshold(body: &str) -> (ContractPolarity, Option<i64>) {
    if body.contains("=>") {
        return (ContractPolarity::Implication, None);
    }
    if (body.contains("+ 1") || body.contains("+1")) && (body.contains(">=") || body.contains("<="))
    {
        return (ContractPolarity::Monotonic, None);
    }
    if let Some((_, rhs)) = body.split_once(">=").or_else(|| body.split_once('>')) {
        let thresh = rhs.trim().trim_end_matches(';').parse::<i64>().ok();
        return (ContractPolarity::LowerBound, thresh);
    }
    if let Some((_, rhs)) = body.split_once("<=").or_else(|| body.split_once('<')) {
        let thresh = rhs.trim().trim_end_matches(';').parse::<i64>().ok();
        return (ContractPolarity::UpperBound, thresh);
    }
    if let Some((_, rhs)) = body.split_once("==") {
        let thresh = rhs.trim().trim_end_matches(';').parse::<i64>().ok();
        return (ContractPolarity::Equality, thresh);
    }
    (ContractPolarity::General, None)
}

/// Extract and strictly validate all `constraint <Name> { ... }` and `invariant <Name> { ... }`
/// blocks from a `.vyl` file, plus `[constraints]` in `veyl.toml`.
pub fn validate_vyl_constraint_syntax(
    dir: &Path,
) -> Result<BTreeMap<String, ConstraintSignature>, LoomError> {
    let manifest = load_manifest(dir)?;
    let mut sigs = BTreeMap::new();

    for entry in WalkDir::new(dir)
        .into_iter()
        .filter_entry(|e| !is_ignored_dir(e))
        .filter_map(|e| e.ok())
    {
        let p = entry.path();
        if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("vyl") {
            let src = std::fs::read_to_string(p)?;
            for (c_name, c_body) in extract_constraint_blocks(&src)? {
                let sig = parse_constraint_signature(&c_name, &c_body)?;
                sigs.insert(c_name, sig);
            }
        }
    }

    for (c_name, c_expr) in &manifest.constraints {
        let sig = parse_constraint_signature(c_name, c_expr)?;
        sigs.entry(c_name.clone()).or_insert(sig);
    }

    Ok(sigs)
}

/// Extract `(name, body)` pairs for `constraint Name { ... }` and `invariant Name { ... }` blocks.
pub fn extract_constraint_blocks(src: &str) -> Result<Vec<(String, String)>, LoomError> {
    let mut results = Vec::new();
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        // Skip comments and strings
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(len);
            continue;
        }
        if bytes[i] == b'"' {
            i += 1;
            while i < len {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(len);
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let kw = &src[start..i];
            if matches!(kw, "constraint" | "invariant") {
                let mut j = i;
                while j < len && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                let name_start = j;
                while j < len && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                    j += 1;
                }
                let c_name = &src[name_start..j];
                while j < len && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if !c_name.is_empty() && j < len && bytes[j] == b'{' {
                    let body_start = j + 1;
                    let mut depth = 1usize;
                    let mut k = body_start;
                    while k < len && depth > 0 {
                        if bytes[k] == b'{' {
                            depth += 1;
                        } else if bytes[k] == b'}' {
                            depth -= 1;
                        }
                        k += 1;
                    }
                    if depth != 0 {
                        return Err(LoomError::InvalidContract(format!(
                            "unclosed '{{' in {} '{}'",
                            kw, c_name
                        )));
                    }
                    let body = src[body_start..k - 1].trim().to_string();
                    results.push((c_name.to_string(), body));
                    i = k;
                    continue;
                }
            }
            continue;
        }
        i += 1;
    }

    Ok(results)
}

/// Check whether `exported` semantically satisfies `required`.
pub fn signatures_compatible(
    required: &ConstraintSignature,
    exported: &ConstraintSignature,
) -> Result<(), String> {
    if required.quantifier != exported.quantifier {
        return Err(format!(
            "quantifier mismatch for '{}': required {:?}, exported {:?}",
            required.name, required.quantifier, exported.quantifier
        ));
    }
    if required.quantifier == QuantifierKind::Forall
        && required.domain_bounds.is_none()
        && exported.domain_bounds.is_some()
    {
        return Err(format!(
            "weakened quantifier domain for '{}': required unbounded forall, exported bounded ({})",
            required.name,
            exported.domain_bounds.as_deref().unwrap_or("")
        ));
    }
    if required.polarity != exported.polarity {
        return Err(format!(
            "polarity mismatch for '{}': required {:?}, exported {:?}",
            required.name, required.polarity, exported.polarity
        ));
    }
    if let (Some(req_t), Some(exp_t)) = (required.threshold, exported.threshold) {
        match required.polarity {
            ContractPolarity::LowerBound if exp_t < req_t => {
                return Err(format!(
                    "weakened lower bound for '{}': required >= {}, exported >= {}",
                    required.name, req_t, exp_t
                ));
            }
            ContractPolarity::UpperBound if exp_t > req_t => {
                return Err(format!(
                    "weakened upper bound for '{}': required <= {}, exported <= {}",
                    required.name, req_t, exp_t
                ));
            }
            ContractPolarity::Equality if exp_t != req_t => {
                return Err(format!(
                    "equality threshold mismatch for '{}': required {}, exported {}",
                    required.name, req_t, exp_t
                ));
            }
            _ => {}
        }
    }
    if !required
        .referenced_states
        .is_subset(&exported.referenced_states)
    {
        return Err(format!(
            "state symbol mismatch for '{}': required {:?}, exported {:?}",
            required.name, required.referenced_states, exported.referenced_states
        ));
    }
    Ok(())
}

/// Compare two versions' constraint sets and classify compatibility + required SemVer bump.
pub fn compare_contracts(
    old: &BTreeMap<String, ConstraintSignature>,
    new: &BTreeMap<String, ConstraintSignature>,
) -> CompatReport {
    let mut items = Vec::new();
    let mut overall = CompatLevel::Preserving;

    let all_names: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    for name in all_names {
        match (old.get(name), new.get(name)) {
            (Some(_), None) => {
                overall = CompatLevel::Breaking;
                items.push(CompatItem {
                    constraint: name.clone(),
                    level: CompatLevel::Breaking,
                    detail: "removed exported constraint".to_string(),
                });
            }
            (None, Some(n)) => {
                if overall < CompatLevel::Strengthening {
                    overall = CompatLevel::Strengthening;
                }
                items.push(CompatItem {
                    constraint: name.clone(),
                    level: CompatLevel::Strengthening,
                    detail: format!("added exported constraint ({})", n.canonical_expr),
                });
            }
            (Some(o), Some(n)) => {
                if o.contract_hash == n.contract_hash {
                    items.push(CompatItem {
                        constraint: name.clone(),
                        level: CompatLevel::Preserving,
                        detail: "unchanged".to_string(),
                    });
                } else {
                    match signatures_compatible(o, n) {
                        Ok(()) => {
                            if overall < CompatLevel::Strengthening {
                                overall = CompatLevel::Strengthening;
                            }
                            items.push(CompatItem {
                                constraint: name.clone(),
                                level: CompatLevel::Strengthening,
                                detail: format!(
                                    "strengthened/refined ({} -> {})",
                                    o.canonical_expr, n.canonical_expr
                                ),
                            });
                        }
                        Err(reason) => {
                            overall = CompatLevel::Breaking;
                            items.push(CompatItem {
                                constraint: name.clone(),
                                level: CompatLevel::Breaking,
                                detail: reason,
                            });
                        }
                    }
                }
            }
            (None, None) => {}
        }
    }

    let required_bump = match overall {
        CompatLevel::Preserving => SemverBump::Patch,
        CompatLevel::Strengthening => SemverBump::Minor,
        CompatLevel::Breaking => SemverBump::Major,
    };

    CompatReport {
        overall,
        required_bump,
        items,
    }
}

/// Deterministic BLAKE3 hash across all normalized constraint signatures in a package.
pub fn compute_contract_bundle_hash(sigs: &BTreeMap<String, ConstraintSignature>) -> String {
    let mut hasher = blake3::Hasher::new();
    for (name, sig) in sigs {
        hasher.update(&(name.len() as u64).to_le_bytes());
        hasher.update(name.as_bytes());
        hasher.update(sig.contract_hash.as_bytes());
    }
    format!("blake3:{}", hex::encode(hasher.finalize().as_bytes()))
}
