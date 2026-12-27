#![forbid(unsafe_code)]

use crate::error::LoomError;
use crate::index::utc_now_rfc3339;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};

/// Ed25519 keypair for signing `.vylpkg` provenance attestations.
#[derive(Clone)]
pub struct SigningKeyPair {
    signing_key: SigningKey,
}

impl SigningKeyPair {
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        Self {
            signing_key: SigningKey::from_bytes(&seed),
        }
    }

    pub fn from_hex(secret_hex: &str) -> Result<Self, LoomError> {
        let bytes = hex::decode(secret_hex.trim())
            .map_err(|e| LoomError::AttestationFailed(format!("invalid key hex: {}", e)))?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| {
            LoomError::AttestationFailed("Ed25519 secret key must be 32 bytes".to_string())
        })?;
        Ok(Self {
            signing_key: SigningKey::from_bytes(&arr),
        })
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.signing_key.to_bytes())
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.signing_key.verifying_key().to_bytes())
    }
}

/// Signed provenance attestation attached to a published `.vylpkg` release.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackageAttestation {
    pub package: String,
    pub version: String,
    pub archive_checksum: String,
    pub signer_pubkey: String,
    pub signature_hex: String,
    pub timestamp_utc: String,
    pub veyl_verified: bool,
}

fn attestation_payload(
    package: &str,
    version: &str,
    archive_checksum: &str,
    timestamp_utc: &str,
    veyl_verified: bool,
) -> Vec<u8> {
    format!(
        "veyll-loom-attestation-v1\npackage={}\nversion={}\nchecksum={}\ntimestamp={}\nveyl_verified={}\n",
        package, version, archive_checksum, timestamp_utc, veyl_verified
    )
    .into_bytes()
}

/// Sign a package release attestation with `keypair`.
pub fn sign_attestation(
    keypair: &SigningKeyPair,
    package: &str,
    version: &str,
    archive_checksum: &str,
    veyl_verified: bool,
) -> PackageAttestation {
    let timestamp_utc = utc_now_rfc3339();
    let payload = attestation_payload(
        package,
        version,
        archive_checksum,
        &timestamp_utc,
        veyl_verified,
    );
    let sig: Signature = keypair.signing_key.sign(&payload);
    PackageAttestation {
        package: package.to_string(),
        version: version.to_string(),
        archive_checksum: archive_checksum.to_string(),
        signer_pubkey: keypair.public_key_hex(),
        signature_hex: hex::encode(sig.to_bytes()),
        timestamp_utc,
        veyl_verified,
    }
}

/// Verify an attestation's Ed25519 signature against its fields.
pub fn verify_attestation(att: &PackageAttestation) -> Result<(), LoomError> {
    let pk_bytes = hex::decode(&att.signer_pubkey)
        .map_err(|e| LoomError::AttestationFailed(format!("invalid pubkey hex: {}", e)))?;
    let pk_arr: [u8; 32] = pk_bytes.try_into().map_err(|_| {
        LoomError::AttestationFailed("Ed25519 public key must be 32 bytes".to_string())
    })?;
    let verifying_key = VerifyingKey::from_bytes(&pk_arr)
        .map_err(|e| LoomError::AttestationFailed(format!("invalid pubkey: {}", e)))?;

    let sig_bytes = hex::decode(&att.signature_hex)
        .map_err(|e| LoomError::AttestationFailed(format!("invalid signature hex: {}", e)))?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
        LoomError::AttestationFailed("Ed25519 signature must be 64 bytes".to_string())
    })?;
    let signature = Signature::from_bytes(&sig_arr);

    let payload = attestation_payload(
        &att.package,
        &att.version,
        &att.archive_checksum,
        &att.timestamp_utc,
        att.veyl_verified,
    );
    verifying_key
        .verify(&payload, &signature)
        .map_err(|e| LoomError::AttestationFailed(format!("signature mismatch: {}", e)))
}

/// Maintainer Ed25519 key record supporting rotation and revocation without breaking historical proofs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MaintainerKeyRecord {
    pub key_id: String,
    pub owner: String,
    pub pubkey_hex: String,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_by: Option<String>,
}

/// M-of-N maintainer threshold attestation (optionally paired with keyless OIDC provenance).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MultiSigAttestation {
    pub package: String,
    pub version: String,
    pub archive_checksum: String,
    pub threshold: usize,
    pub signatures: Vec<PackageAttestation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_issuer: Option<String>,
}

/// Verify an `M-of-N` multi-signature attestation against registered maintainer keys.
/// Revoked keys remain valid for historical signatures timestamped strictly before `revoked_at`.
pub fn verify_multisig_attestation(
    att: &MultiSigAttestation,
    keys: &[MaintainerKeyRecord],
) -> Result<(), LoomError> {
    if att.threshold == 0 {
        return Err(LoomError::AttestationFailed(
            "multisig threshold must be at least 1".to_string(),
        ));
    }
    let mut valid_signers = std::collections::BTreeSet::new();
    for sig in &att.signatures {
        if sig.package != att.package
            || sig.version != att.version
            || sig.archive_checksum != att.archive_checksum
        {
            return Err(LoomError::AttestationFailed(
                "multisig member attestation does not match package/version/checksum".to_string(),
            ));
        }
        verify_attestation(sig)?;
        if let Some(rec) = keys.iter().find(|k| k.pubkey_hex == sig.signer_pubkey) {
            if let Some(revoked_at) = &rec.revoked_at {
                if sig.timestamp_utc.as_str() >= revoked_at.as_str() {
                    return Err(LoomError::AttestationFailed(format!(
                        "signer key '{}' was revoked at {}",
                        rec.key_id, revoked_at
                    )));
                }
            }
        }
        valid_signers.insert(sig.signer_pubkey.clone());
    }
    if valid_signers.len() < att.threshold {
        return Err(LoomError::AttestationFailed(format!(
            "multisig threshold not met: required {}, got {} distinct valid signature(s)",
            att.threshold,
            valid_signers.len()
        )));
    }
    Ok(())
}

fn advisory_payload(adv: &crate::index::Advisory) -> Vec<u8> {
    format!(
        "veyll-loom-advisory-v1\nid={}\npackage={}\naffected={}\nseverity={}\ntitle={}\ndescription={}\npatched={}\npublished={}\n",
        adv.id,
        adv.package,
        adv.affected_versions,
        adv.severity,
        adv.title,
        adv.description,
        adv.patched_versions.as_deref().unwrap_or(""),
        adv.published_at,
    )
    .into_bytes()
}

/// Sign a security/soundness advisory with `keypair`.
pub fn sign_advisory(keypair: &SigningKeyPair, adv: &mut crate::index::Advisory) {
    let payload = advisory_payload(adv);
    let sig: Signature = keypair.signing_key.sign(&payload);
    adv.signer_pubkey = Some(keypair.public_key_hex());
    adv.signature_hex = Some(hex::encode(sig.to_bytes()));
}

/// Verify an advisory's Ed25519 signature.
pub fn verify_advisory_signature(adv: &crate::index::Advisory) -> Result<(), LoomError> {
    let (Some(pk_hex), Some(sig_hex)) = (&adv.signer_pubkey, &adv.signature_hex) else {
        return Err(LoomError::AttestationFailed(
            "advisory is missing signer_pubkey or signature_hex".to_string(),
        ));
    };
    let pk_bytes = hex::decode(pk_hex)
        .map_err(|e| LoomError::AttestationFailed(format!("invalid advisory pubkey hex: {}", e)))?;
    let pk_arr: [u8; 32] = pk_bytes.try_into().map_err(|_| {
        LoomError::AttestationFailed("advisory public key must be 32 bytes".to_string())
    })?;
    let verifying_key = VerifyingKey::from_bytes(&pk_arr)
        .map_err(|e| LoomError::AttestationFailed(format!("invalid advisory pubkey: {}", e)))?;
    let sig_bytes = hex::decode(sig_hex).map_err(|e| {
        LoomError::AttestationFailed(format!("invalid advisory signature hex: {}", e))
    })?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
        LoomError::AttestationFailed("advisory signature must be 64 bytes".to_string())
    })?;
    let signature = Signature::from_bytes(&sig_arr);
    let payload = advisory_payload(adv);
    verifying_key
        .verify(&payload, &signature)
        .map_err(|e| LoomError::AttestationFailed(format!("advisory signature mismatch: {}", e)))
}
