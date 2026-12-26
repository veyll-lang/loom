#![forbid(unsafe_code)]

use crate::error::LoomError;
use crate::index::utc_now_rfc3339;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};

/// Ed25519 keypair for signing `.vylpkg` provenance attestations.
#[derive(Clone)]
pub struct SigningKeyPair {
    signing_key: SigningKey,
}

impl SigningKeyPair {
    pub fn generate() -> Self {
        let mut csprng = OsRng;
        let signing_key = SigningKey::generate(&mut csprng);
        Self { signing_key }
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
