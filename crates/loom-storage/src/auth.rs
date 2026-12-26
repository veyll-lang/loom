#![forbid(unsafe_code)]

use crate::error::StorageError;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

/// Metadata about an API token (never includes the raw secret).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenInfo {
    pub id: String,
    pub name: String,
    pub scopes: Vec<String>,
    pub subject: String,
    pub expires_at: Option<String>,
    pub revoked_at: Option<String>,
    pub created_at: String,
}

/// Newly created token response containing the one-time plaintext bearer secret.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreatedToken {
    pub info: TokenInfo,
    pub token: String,
}

/// OIDC trusted-publisher policy (e.g. GitHub Actions or GitLab CI).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OidcTrustPolicy {
    pub id: String,
    pub issuer: String,
    pub subject_pattern: String,
    pub audience: String,
    pub scopes: Vec<String>,
    pub created_at: String,
}

/// Ed25519 JWK (`kty=OKP`, `crv=Ed25519`) registered for OIDC JWT verification.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OidcJwk {
    pub kid: String,
    pub alg: String,
    pub public_key_b64: String,
    pub created_at: String,
}

/// Verified OIDC JWT claims.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OidcClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: u64,
}

/// Response returned from `POST /api/v1/oidc/exchange`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OidcExchangeResponse {
    pub token: String,
    pub token_id: String,
    pub expires_at: String,
    pub scopes: Vec<String>,
    pub policy_id: String,
    pub subject: String,
}

/// Structured audit log record stored in SQLite and optional JSONL log file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditLogEntry {
    pub id: i64,
    pub timestamp: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub outcome: String,
    pub detail: serde_json::Value,
}

/// Check whether `granted_scopes` permits `required_action` on optional `target`.
///
/// Supported scope syntax:
/// - `"admin"` or `"*"`
/// - `"<action>:*"` (e.g. `"publish:*"`, `"yank:*"`, `"advisory:write"`)
/// - `"<action>:<exact>"` (e.g. `"publish:ledger-core"`, `"publish:@acme/vault-core"`)
/// - `"<action>:@org/*"` (prefix wildcard for scoped namespaces)
pub fn scope_allows(
    granted_scopes: &[String],
    required_action: &str,
    target: Option<&str>,
) -> bool {
    for raw in granted_scopes {
        let s = raw.trim();
        if s == "admin" || s == "*" || s == required_action {
            return true;
        }
        let Some((act, pat)) = s.split_once(':') else {
            continue;
        };
        if act != required_action && act != "*" {
            continue;
        }
        if pat == "*" {
            return true;
        }
        if let Some(t) = target {
            if glob_match(pat, t) {
                return true;
            }
        }
    }
    false
}

/// Deterministic wildcard (`*`) glob matcher.
pub fn glob_match(pattern: &str, value: &str) -> bool {
    let p = pattern.as_bytes();
    let v = value.as_bytes();
    let (mut pi, mut vi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut match_vi = 0usize;

    while vi < v.len() {
        if pi < p.len() && p[pi] == v[vi] {
            pi += 1;
            vi += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            match_vi = vi;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            match_vi += 1;
            vi = match_vi;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Sign an RFC 8037 EdDSA (Ed25519) JWT for OIDC trusted-publisher testing and verification.
pub fn sign_eddsa_jwt(signing_key: &SigningKey, kid: &str, claims: &serde_json::Value) -> String {
    let header = serde_json::json!({
        "alg": "EdDSA",
        "typ": "JWT",
        "kid": kid,
    });
    let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap_or_default());
    let c_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap_or_default());
    let signing_input = format!("{}.{}", h_b64, c_b64);
    let sig: Signature = signing_key.sign(signing_input.as_bytes());
    let s_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    format!("{}.{}", signing_input, s_b64)
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

/// Verify an EdDSA (Ed25519) JWT against registered `jwks` and check `exp > now_unix`.
pub fn verify_eddsa_jwt(
    jwt: &str,
    jwks: &[OidcJwk],
    now_unix: u64,
) -> Result<OidcClaims, StorageError> {
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() != 3 {
        return Err(StorageError::Unauthorized(
            "malformed OIDC JWT (expected 3 segments)".to_string(),
        ));
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|e| StorageError::Unauthorized(format!("invalid JWT header base64: {}", e)))?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|e| StorageError::Unauthorized(format!("invalid JWT header JSON: {}", e)))?;
    if header.alg != "EdDSA" {
        return Err(StorageError::Unauthorized(format!(
            "unsupported OIDC JWT alg '{}' (expected EdDSA)",
            header.alg
        )));
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|e| StorageError::Unauthorized(format!("invalid JWT signature base64: {}", e)))?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
        StorageError::Unauthorized("EdDSA JWT signature must be 64 bytes".to_string())
    })?;
    let signature = Signature::from_bytes(&sig_arr);

    let candidates: Vec<&OidcJwk> = match &header.kid {
        Some(kid) => jwks.iter().filter(|k| &k.kid == kid).collect(),
        None => jwks.iter().collect(),
    };
    if candidates.is_empty() {
        return Err(StorageError::Unauthorized(
            "no matching OIDC JWK found for token".to_string(),
        ));
    }

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let mut verified = false;
    for jwk in candidates {
        let Ok(pk_bytes) = URL_SAFE_NO_PAD.decode(&jwk.public_key_b64) else {
            continue;
        };
        let Ok(pk_arr) = <[u8; 32]>::try_from(pk_bytes) else {
            continue;
        };
        let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
            continue;
        };
        if vk.verify(signing_input.as_bytes(), &signature).is_ok() {
            verified = true;
            break;
        }
    }
    if !verified {
        return Err(StorageError::Unauthorized(
            "OIDC JWT signature verification failed".to_string(),
        ));
    }

    let claims_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|e| StorageError::Unauthorized(format!("invalid JWT claims base64: {}", e)))?;
    let claims: OidcClaims = serde_json::from_slice(&claims_bytes)
        .map_err(|e| StorageError::Unauthorized(format!("invalid OIDC claims JSON: {}", e)))?;

    if claims.exp <= now_unix {
        return Err(StorageError::Unauthorized(
            "OIDC JWT has expired".to_string(),
        ));
    }
    Ok(claims)
}

/// Constant-time byte-slice equality comparison (safe XOR fold, no early exit on content).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
