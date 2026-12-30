#![forbid(unsafe_code)]

use crate::error::StorageError;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use qrcode::{Color, QrCode};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Metadata about an API token (never includes the raw secret).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenInfo {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub prefix: String,
    pub scopes: Vec<String>,
    pub subject: String,
    pub expires_at: Option<String>,
    #[serde(default)]
    pub last_used_at: Option<String>,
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
    #[serde(default)]
    pub owner_handle: String,
}

/// Ed25519 or RSA JWK registered for OIDC JWT verification.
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
    #[serde(default)]
    pub repository: Option<String>,
    #[serde(default)]
    pub repository_owner: Option<String>,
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

/// Persistent developer account stored in SQLite/PostgreSQL.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserAccount {
    pub handle: String,
    pub email: String,
    pub name: String,
    pub provider: String,
    pub verified: bool,
    pub bio: String,
    pub website: String,
    #[serde(default)]
    pub company: String,
    #[serde(default)]
    pub location: String,
    #[serde(default)]
    pub avatar_url: String,
    #[serde(default)]
    pub locale: String,
    pub totp_enabled: bool,
    pub has_password: bool,
    #[serde(default)]
    pub google_sync_enabled: bool,
    #[serde(default)]
    pub google_last_synced_at: Option<String>,
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
}

/// Active developer session metadata (never includes raw session secret).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserSessionInfo {
    pub id: String,
    pub created_at: String,
    pub expires_at: String,
    pub last_seen_at: String,
    pub user_agent: String,
    #[serde(default)]
    pub ip_hint: String,
    #[serde(default)]
    pub sudo_verified_at: Option<String>,
    pub current: bool,
}

/// Internal session metadata returned on cookie/bearer authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionMeta {
    pub session_id: String,
    pub csrf_token: String,
    pub sudo_verified_at: Option<String>,
}

/// Connected OAuth 2.0 / OIDC identity linked to a developer account.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OAuthIdentity {
    pub id: String,
    pub user_handle: String,
    pub provider: String,
    pub provider_user_id: String,
    pub provider_username: String,
    pub email: String,
    pub avatar_url: String,
    pub linked_at: String,
}

/// Single-use OAuth PKCE/state record consumed during callback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthStateRecord {
    pub provider: String,
    pub pkce_verifier: String,
    pub nonce: String,
    pub link_user_handle: Option<String>,
    pub include_drive_scope: bool,
    pub return_to: String,
}

/// User-scoped Ed25519 signing key record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserSigningKey {
    pub id: String,
    pub user_handle: String,
    pub label: String,
    pub public_key: String,
    pub fingerprint: String,
    pub created_at: String,
    pub revoked_at: Option<String>,
}

/// User-facing chronological security activity event.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserAuditEvent {
    pub id: i64,
    pub user_handle: String,
    pub event_type: String,
    pub summary: String,
    pub created_at: String,
}

/// GitHub-backed public registry package listing (no tarball stored on server).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitHubPackageListing {
    pub id: String,
    pub user_handle: String,
    pub package_name: String,
    pub version: String,
    pub class: String,
    pub description: String,
    pub license: Option<String>,
    pub repo_url: String,
    pub release_tag: String,
    pub commit_sha: String,
    pub download_url: String,
    pub blake3_hash: String,
    pub status: String,
    pub pr_url: Option<String>,
    pub created_at: String,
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

/// Sign an RS256 (RSA PKCS#1 v1.5 SHA-256) JWT for OIDC trusted-publisher testing.
pub fn sign_rs256_jwt(
    signing_key: &rsa::RsaPrivateKey,
    kid: &str,
    claims: &serde_json::Value,
) -> String {
    use rsa::pkcs1v15::SigningKey as RsaSigningKey;
    use rsa::signature::{SignatureEncoding, Signer as RsaSigner};
    let header = serde_json::json!({
        "alg": "RS256",
        "typ": "JWT",
        "kid": kid,
    });
    let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap_or_default());
    let c_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap_or_default());
    let signing_input = format!("{}.{}", h_b64, c_b64);
    let sk = RsaSigningKey::<Sha256>::new(signing_key.clone());
    let sig = sk.sign(signing_input.as_bytes());
    let s_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    format!("{}.{}", signing_input, s_b64)
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

/// Verify an EdDSA (Ed25519) or RS256 (RSA PKCS#1 v1.5 SHA-256) OIDC JWT against registered `jwks` and check `exp > now_unix`.
pub fn verify_oidc_jwt(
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
    if header.alg != "EdDSA" && header.alg != "RS256" {
        return Err(StorageError::Unauthorized(format!(
            "unsupported OIDC JWT alg '{}' (expected EdDSA or RS256)",
            header.alg
        )));
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|e| StorageError::Unauthorized(format!("invalid JWT signature base64: {}", e)))?;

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
    if header.alg == "EdDSA" {
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            StorageError::Unauthorized("EdDSA JWT signature must be 64 bytes".to_string())
        })?;
        let signature = Signature::from_bytes(&sig_arr);
        for jwk in candidates {
            if jwk.alg != "EdDSA" {
                continue;
            }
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
    } else {
        use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaVerifyingKey};
        use rsa::signature::Verifier as RsaVerifier;
        use rsa::{BigUint, RsaPublicKey};
        let Ok(rsa_sig) = RsaSignature::try_from(sig_bytes.as_slice()) else {
            return Err(StorageError::Unauthorized(
                "invalid RS256 JWT signature bytes".to_string(),
            ));
        };
        for jwk in candidates {
            if jwk.alg != "RS256" {
                continue;
            }
            let Ok(val) = serde_json::from_str::<serde_json::Value>(&jwk.public_key_b64) else {
                continue;
            };
            let (Some(n_b64), Some(e_b64)) = (val["n"].as_str(), val["e"].as_str()) else {
                continue;
            };
            let (Ok(n_bytes), Ok(e_bytes)) =
                (URL_SAFE_NO_PAD.decode(n_b64), URL_SAFE_NO_PAD.decode(e_b64))
            else {
                continue;
            };
            let n = BigUint::from_bytes_be(&n_bytes);
            let e = BigUint::from_bytes_be(&e_bytes);
            let Ok(pk) = RsaPublicKey::new(n, e) else {
                continue;
            };
            let vk = RsaVerifyingKey::<Sha256>::new(pk);
            if vk.verify(signing_input.as_bytes(), &rsa_sig).is_ok() {
                verified = true;
                break;
            }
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

/// Verify an EdDSA (Ed25519) JWT against registered `jwks` and check `exp > now_unix`.
pub fn verify_eddsa_jwt(
    jwt: &str,
    jwks: &[OidcJwk],
    now_unix: u64,
) -> Result<OidcClaims, StorageError> {
    verify_oidc_jwt(jwt, jwks, now_unix)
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

const PASSWORD_HASH_ROUNDS: u32 = 100_000;

/// Hash a plaintext password using a random 16-byte salt and 100,000 iterated BLAKE3 rounds.
pub fn hash_password(password: &str) -> String {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let digest = derive_password_digest(password.as_bytes(), &salt, PASSWORD_HASH_ROUNDS);
    format!(
        "blake3-iter${}${}${}",
        PASSWORD_HASH_ROUNDS,
        hex::encode(salt),
        hex::encode(digest)
    )
}

/// Verify a plaintext password against a stored `blake3-iter$...` hash in constant time.
pub fn verify_password(password: &str, stored: &str) -> bool {
    let mut parts = stored.split('$');
    let Some(alg) = parts.next() else {
        return false;
    };
    if alg != "blake3-iter" {
        return false;
    }
    let Some(rounds_str) = parts.next() else {
        return false;
    };
    let Ok(rounds) = rounds_str.parse::<u32>() else {
        return false;
    };
    if rounds == 0 || rounds > 5_000_000 {
        return false;
    }
    let (Some(salt_hex), Some(expected_hex), None) = (parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let (Ok(salt), Ok(expected)) = (hex::decode(salt_hex), hex::decode(expected_hex)) else {
        return false;
    };
    let actual = derive_password_digest(password.as_bytes(), &salt, rounds);
    constant_time_eq(&actual, &expected)
}

fn derive_password_digest(password: &[u8], salt: &[u8], rounds: u32) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"loom-pw-v1");
    hasher.update(salt);
    hasher.update(password);
    let mut state = *hasher.finalize().as_bytes();
    for _ in 1..rounds {
        let mut step = blake3::Hasher::new();
        step.update(&state);
        step.update(salt);
        state = *step.finalize().as_bytes();
    }
    state
}

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Generate a random 160-bit Base32-encoded TOTP secret (RFC 6238).
pub fn generate_totp_secret() -> String {
    let mut bytes = [0u8; 20];
    OsRng.fill_bytes(&mut bytes);
    base32_encode(&bytes)
}

/// Generate `count` single-use recovery codes (`XXXX-XXXX`) and their BLAKE3 hashes.
pub fn generate_recovery_codes(count: usize) -> (Vec<String>, Vec<String>) {
    let mut plain = Vec::with_capacity(count);
    let mut hashed = Vec::with_capacity(count);
    for _ in 0..count {
        let mut bytes = [0u8; 4];
        OsRng.fill_bytes(&mut bytes);
        let h = hex::encode_upper(bytes);
        let code = format!("{}-{}", &h[0..4], &h[4..8]);
        let digest = blake3::hash(code.as_bytes()).to_hex().to_string();
        plain.push(code);
        hashed.push(digest);
    }
    (plain, hashed)
}

const HANDLE_ADJECTIVES: [&str; 64] = [
    "amber", "brisk", "calm", "clean", "clear", "clever", "cozy", "crisp", "deft", "eager",
    "early", "easy", "fair", "fast", "fine", "firm", "fond", "fresh", "glad", "good", "grand",
    "green", "hale", "happy", "hardy", "honest", "jolly", "keen", "kind", "light", "lively",
    "lucid", "lucky", "merry", "mild", "mint", "neat", "noble", "plucky", "polite", "proud",
    "pure", "quick", "quiet", "ready", "rich", "rosy", "safe", "sharp", "sleek", "smart", "snug",
    "solid", "sound", "spry", "steady", "stout", "sunny", "sure", "sweet", "swift", "tidy", "true",
    "warm",
];

const HANDLE_NOUNS: [&str; 64] = [
    "acorn", "badger", "bear", "beaver", "birch", "bobcat", "brook", "cedar", "cloud", "crane",
    "creek", "crow", "deer", "dove", "duck", "eagle", "elf", "elk", "elm", "falcon", "fern",
    "finch", "fox", "frog", "gecko", "grove", "gull", "hare", "hawk", "heron", "ibis", "jay",
    "kite", "koala", "lark", "leaf", "lemur", "loom", "lynx", "maple", "martin", "mink", "mole",
    "moose", "moth", "newt", "oak", "osprey", "otter", "owl", "panda", "peach", "pine", "plover",
    "puffin", "quail", "rabbit", "raven", "robin", "seal", "sparrow", "swan", "tiger", "wren",
];

/// Generate a short, friendly procedural handle like `tidy-elf`.
pub fn generate_procedural_handle(seed: &[u8], attempt: u32) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(seed);
    hasher.update(&attempt.to_le_bytes());
    let digest = hasher.finalize();
    let b = digest.as_bytes();
    let adj_idx = u16::from_le_bytes([b[0], b[1]]) as usize % HANDLE_ADJECTIVES.len();
    let noun_idx = u16::from_le_bytes([b[2], b[3]]) as usize % HANDLE_NOUNS.len();
    let adj = HANDLE_ADJECTIVES[adj_idx];
    let noun = HANDLE_NOUNS[noun_idx];
    if attempt < 32 {
        format!("{}-{}", adj, noun)
    } else {
        let num = u16::from_le_bytes([b[4], b[5]]) % 900 + 100;
        format!("{}-{}-{}", adj, noun, num)
    }
}

/// Build an `otpauth://` URI for authenticator apps.
pub fn build_totp_uri(handle: &str, secret_b32: &str) -> String {
    format!(
        "otpauth://totp/Veyll%20Loom:{}?secret={}&issuer=Veyll%20Loom&digits=6&period=30",
        handle, secret_b32
    )
}

/// Compute a 6-digit TOTP code at `unix_secs` (30s period, SHA-1).
pub fn totp_code_at(secret_b32: &str, unix_secs: u64) -> Option<String> {
    let key = base32_decode(secret_b32)?;
    if key.is_empty() {
        return None;
    }
    let counter = unix_secs / 30;
    let mac = hmac_sha1(&key, &counter.to_be_bytes());
    let offset = (mac[19] & 0x0f) as usize;
    let bin = ((u32::from(mac[offset]) & 0x7f) << 24)
        | (u32::from(mac[offset + 1]) << 16)
        | (u32::from(mac[offset + 2]) << 8)
        | u32::from(mac[offset + 3]);
    Some(format!("{:06}", bin % 1_000_000))
}

/// Verify a 6-digit TOTP code with +/- 2 step (60s) clock-skew tolerance.
pub fn verify_totp_code(secret_b32: &str, code: &str, unix_secs: u64) -> bool {
    let clean: String = code.chars().filter(|c| c.is_ascii_digit()).collect();
    if clean.len() != 6 {
        return false;
    }
    for delta in [-60i64, -30, 0, 30, 60] {
        let ts = if delta < 0 {
            unix_secs.saturating_sub(delta.unsigned_abs())
        } else {
            unix_secs.saturating_add(delta as u64)
        };
        if let Some(expected) = totp_code_at(secret_b32, ts) {
            if constant_time_eq(clean.as_bytes(), expected.as_bytes()) {
                return true;
            }
        }
    }
    false
}

fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut buf: u16 = 0;
    let mut bits: u8 = 0;
    for &b in data {
        buf = (buf << 8) | u16::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32_ALPHABET[((buf >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32_ALPHABET[((buf << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in s.bytes() {
        if b == b'=' || b == b' ' || b == b'-' {
            continue;
        }
        let val = match b.to_ascii_uppercase() {
            b'A'..=b'Z' => b - b'A',
            b'2'..=b'7' => b - b'2' + 26,
            _ => return None,
        };
        buf = (buf << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha1_digest(key);
        k[..20].copy_from_slice(&hashed);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_hash = sha1_digest(&inner);

    let mut outer = Vec::with_capacity(64 + 20);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha1_digest(&outer)
}

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let bit_len = (data.len() as u64) * 8;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Derive a 256-bit AEAD master key from a server secret string.
pub fn derive_aead_key(secret: &str) -> [u8; 32] {
    blake3::derive_key("veyll-loom-aead-v1", secret.as_bytes())
}

/// Encrypt a secret string at rest using XChaCha20-Poly1305 with a random 24-byte nonce.
pub fn encrypt_secret(master_key: &[u8; 32], plaintext: &str) -> Result<String, StorageError> {
    let cipher = XChaCha20Poly1305::new(master_key.into());
    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_bytes())
        .map_err(|_| StorageError::InvalidInput("secret encryption failed".to_string()))?;
    let mut combined = Vec::with_capacity(24 + ciphertext.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&ciphertext);
    Ok(format!("v1:{}", URL_SAFE_NO_PAD.encode(&combined)))
}

/// Decrypt a `v1:<base64url>` XChaCha20-Poly1305 encrypted secret.
pub fn decrypt_secret(master_key: &[u8; 32], encoded: &str) -> Result<String, StorageError> {
    let payload = encoded.strip_prefix("v1:").ok_or_else(|| {
        StorageError::InvalidInput("unsupported encrypted secret format".to_string())
    })?;
    let raw = URL_SAFE_NO_PAD.decode(payload).map_err(|e| {
        StorageError::InvalidInput(format!("invalid encrypted secret encoding: {}", e))
    })?;
    if raw.len() < 24 + 16 {
        return Err(StorageError::InvalidInput(
            "encrypted secret payload truncated".to_string(),
        ));
    }
    let (nonce_bytes, ct) = raw.split_at(24);
    let cipher = XChaCha20Poly1305::new(master_key.into());
    let nonce = XNonce::from_slice(nonce_bytes);
    let pt = cipher
        .decrypt(nonce, ct)
        .map_err(|_| StorageError::Unauthorized("failed to decrypt secret".to_string()))?;
    String::from_utf8(pt)
        .map_err(|_| StorageError::InvalidInput("decrypted secret is not valid UTF-8".to_string()))
}

/// Format a Base32 TOTP secret in 4-character space-separated blocks for manual entry.
pub fn format_totp_manual_key(secret_b32: &str) -> String {
    let clean: String = secret_b32
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    clean
        .as_bytes()
        .chunks(4)
        .map(|chunk| std::str::from_utf8(chunk).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Render a local, zero-external-API crisp SVG QR code for an `otpauth://` URI.
pub fn render_totp_qr_svg(otpauth_uri: &str) -> Result<String, StorageError> {
    let code = QrCode::new(otpauth_uri.as_bytes())
        .map_err(|e| StorageError::InvalidInput(format!("QR code generation failed: {}", e)))?;
    let width = code.width();
    let quiet = 2usize;
    let total = width + quiet * 2;
    let mut path_data = String::new();
    for y in 0..width {
        for x in 0..width {
            if code[(x, y)] == Color::Dark {
                let px = x + quiet;
                let py = y + quiet;
                path_data.push_str(&format!("M{} {}h1v1h-1z", px, py));
            }
        }
    }
    Ok(format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {total} {total}\" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"Two-Step Verification QR code\"><rect width=\"{total}\" height=\"{total}\" fill=\"#FFFFFF\"/><path d=\"{path_data}\" fill=\"#07090D\"/></svg>",
        total = total,
        path_data = path_data
    ))
}

/// Generate `count` single-use backup codes (`XXXX-XXXX`) and their salted BLAKE3 hashes.
pub fn generate_salted_recovery_codes(count: usize) -> (Vec<String>, Vec<String>) {
    let mut plain = Vec::with_capacity(count);
    let mut hashed = Vec::with_capacity(count);
    for _ in 0..count {
        let mut bytes = [0u8; 4];
        OsRng.fill_bytes(&mut bytes);
        let h = hex::encode_upper(bytes);
        let code = format!("{}-{}", &h[0..4], &h[4..8]);
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let digest = salted_recovery_digest(&code, &salt);
        plain.push(code);
        hashed.push(format!("v1${}${}", hex::encode(salt), hex::encode(digest)));
    }
    (plain, hashed)
}

/// Verify a backup code against a salted (`v1$<salt>$<hash>`) or legacy unsalted hash.
pub fn verify_salted_recovery_code(code: &str, stored_hash: &str) -> bool {
    let clean = code.trim().to_ascii_uppercase();
    if let Some(rest) = stored_hash.strip_prefix("v1$") {
        let Some((salt_hex, expected_hex)) = rest.split_once('$') else {
            return false;
        };
        let (Ok(salt), Ok(expected)) = (hex::decode(salt_hex), hex::decode(expected_hex)) else {
            return false;
        };
        let actual = salted_recovery_digest(&clean, &salt);
        return constant_time_eq(&actual, &expected);
    }
    let legacy_digest = blake3::hash(clean.as_bytes()).to_hex().to_string();
    constant_time_eq(legacy_digest.as_bytes(), stored_hash.as_bytes())
}

fn salted_recovery_digest(code: &str, salt: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"loom-recovery-v1");
    hasher.update(salt);
    hasher.update(code.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Generate a PKCE code_verifier and S256 code_challenge pair.
pub fn generate_pkce_verifier_and_challenge() -> (String, String) {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    let verifier = URL_SAFE_NO_PAD.encode(raw);
    let digest = Sha256::digest(verifier.as_bytes());
    let challenge = URL_SAFE_NO_PAD.encode(digest);
    (verifier, challenge)
}

/// Generate a prefixed random URL-safe token.
pub fn generate_random_token(prefix: &str, random_bytes: usize) -> String {
    let mut raw = vec![0u8; random_bytes];
    OsRng.fill_bytes(&mut raw);
    format!("{}{}", prefix, hex::encode(raw))
}

#[cfg(test)]
mod oidc_rs256_tests {
    use super::*;
    use rsa::traits::PublicKeyParts;

    #[test]
    fn test_rs256_oidc_jwt_sign_and_verify() {
        let mut rng = OsRng;
        let priv_key = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let pub_key = priv_key.to_public_key();
        let n_b64 = URL_SAFE_NO_PAD.encode(pub_key.n().to_bytes_be());
        let e_b64 = URL_SAFE_NO_PAD.encode(pub_key.e().to_bytes_be());
        let jwk = OidcJwk {
            kid: "gh-key-1".to_string(),
            alg: "RS256".to_string(),
            public_key_b64: serde_json::json!({ "n": n_b64, "e": e_b64 }).to_string(),
            created_at: "2026-01-01T00:00:00Z".to_string(),
        };
        let claims = serde_json::json!({
            "iss": "https://token.actions.githubusercontent.com",
            "sub": "repo:xylium117/packages:ref:refs/tags/v1.0.0",
            "aud": "https://veyll-lang.github.io/loom",
            "repository": "xylium117/packages",
            "exp": 4102444800u64,
        });
        let jwt = sign_rs256_jwt(&priv_key, "gh-key-1", &claims);
        let parsed = verify_oidc_jwt(&jwt, &[jwk], 1700000000).unwrap();
        assert_eq!(parsed.iss, "https://token.actions.githubusercontent.com");
        assert_eq!(parsed.sub, "repo:xylium117/packages:ref:refs/tags/v1.0.0");
        assert_eq!(parsed.repository.as_deref(), Some("xylium117/packages"));
    }
}
