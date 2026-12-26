#![forbid(unsafe_code)]

use crate::error::LoomError;
use serde::{Deserialize, Serialize};

/// Event kind recorded in the append-only BLAKE3 Merkle transparency log (`loom-tlog`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum TlogEventKind {
    Publish,
    Yank,
    Unyank,
    Advisory,
    KeyRotate,
    KeyRevoke,
}

impl std::fmt::Display for TlogEventKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TlogEventKind::Publish => write!(f, "publish"),
            TlogEventKind::Yank => write!(f, "yank"),
            TlogEventKind::Unyank => write!(f, "unyank"),
            TlogEventKind::Advisory => write!(f, "advisory"),
            TlogEventKind::KeyRotate => write!(f, "key_rotate"),
            TlogEventKind::KeyRevoke => write!(f, "key_revoke"),
        }
    }
}

/// One immutable leaf entry in `loom-tlog`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TlogEntry {
    pub index: u64,
    pub timestamp_utc: String,
    pub event: TlogEventKind,
    pub subject: String,
    pub payload_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_pubkey: Option<String>,
    pub leaf_hash: String,
}

/// Signed/verifiable root checkpoint of the transparency log.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TlogCheckpoint {
    pub tree_size: u64,
    pub root_hash: String,
    pub timestamp_utc: String,
}

/// RFC 6962-style Merkle inclusion proof for `leaf_index` in a tree of `tree_size`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InclusionProof {
    pub leaf_index: u64,
    pub tree_size: u64,
    pub leaf_hash: String,
    pub root_hash: String,
    pub hashes: Vec<String>,
}

/// RFC 6962-style Merkle consistency proof between `first_size` and `second_size`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConsistencyProof {
    pub first_size: u64,
    pub second_size: u64,
    pub first_root: String,
    pub second_root: String,
    pub hashes: Vec<String>,
}

fn hash_leaf_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&[0x00]);
    h.update(data);
    *h.finalize().as_bytes()
}

fn hash_node_bytes(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&[0x01]);
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

fn encode_hash(bytes: &[u8; 32]) -> String {
    format!("blake3:{}", hex::encode(bytes))
}

fn decode_hash(s: &str) -> Result<[u8; 32], LoomError> {
    let hex_part = s.strip_prefix("blake3:").unwrap_or(s);
    let raw = hex::decode(hex_part)
        .map_err(|e| LoomError::AttestationFailed(format!("invalid merkle hash hex: {}", e)))?;
    raw.try_into()
        .map_err(|_| LoomError::AttestationFailed("merkle hash must be 32 bytes".to_string()))
}

fn largest_power_of_two_less_than(n: u64) -> u64 {
    debug_assert!(n > 1);
    1u64 << (63 - (n - 1).leading_zeros())
}

fn mth(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => *blake3::hash(&[]).as_bytes(),
        1 => leaves[0],
        n => {
            let k = largest_power_of_two_less_than(n as u64) as usize;
            hash_node_bytes(&mth(&leaves[..k]), &mth(&leaves[k..]))
        }
    }
}

/// Compute the domain-separated (`0x00`) leaf hash for a transparency log entry.
pub fn compute_leaf_hash(
    index: u64,
    timestamp_utc: &str,
    event: TlogEventKind,
    subject: &str,
    payload_hash: &str,
    signer_pubkey: Option<&str>,
) -> String {
    let canonical = format!(
        "loom-tlog-v1\nindex={}\ntimestamp={}\nevent={}\nsubject={}\npayload={}\nsigner={}\n",
        index,
        timestamp_utc,
        event,
        subject,
        payload_hash,
        signer_pubkey.unwrap_or("")
    );
    encode_hash(&hash_leaf_bytes(canonical.as_bytes()))
}

/// Compute the Merkle tree root hash over ordered leaf hashes (`"blake3:..."`).
pub fn merkle_root(leaf_hashes: &[String]) -> Result<String, LoomError> {
    let mut leaves = Vec::with_capacity(leaf_hashes.len());
    for h in leaf_hashes {
        leaves.push(decode_hash(h)?);
    }
    Ok(encode_hash(&mth(&leaves)))
}

fn inclusion_path(m: u64, leaves: &[[u8; 32]], out: &mut Vec<[u8; 32]>) {
    let n = leaves.len() as u64;
    if n <= 1 {
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if m < k {
        inclusion_path(m, &leaves[..k as usize], out);
        out.push(mth(&leaves[k as usize..]));
    } else {
        inclusion_path(m - k, &leaves[k as usize..], out);
        out.push(mth(&leaves[..k as usize]));
    }
}

/// Build a Merkle inclusion proof for `leaf_index` in `leaf_hashes`.
pub fn build_inclusion_proof(
    leaf_hashes: &[String],
    leaf_index: u64,
) -> Result<InclusionProof, LoomError> {
    let tree_size = leaf_hashes.len() as u64;
    if leaf_index >= tree_size {
        return Err(LoomError::AttestationFailed(format!(
            "tlog leaf index {} out of range (tree_size={})",
            leaf_index, tree_size
        )));
    }
    let mut leaves = Vec::with_capacity(leaf_hashes.len());
    for h in leaf_hashes {
        leaves.push(decode_hash(h)?);
    }
    let mut path = Vec::new();
    inclusion_path(leaf_index, &leaves, &mut path);
    Ok(InclusionProof {
        leaf_index,
        tree_size,
        leaf_hash: leaf_hashes[leaf_index as usize].clone(),
        root_hash: encode_hash(&mth(&leaves)),
        hashes: path.iter().map(encode_hash).collect(),
    })
}

fn reconstruct_inclusion(
    m: u64,
    n: u64,
    leaf: [u8; 32],
    hashes: &mut &[[u8; 32]],
) -> Result<[u8; 32], LoomError> {
    if n == 1 {
        return Ok(leaf);
    }
    let k = largest_power_of_two_less_than(n);
    if m < k {
        let left = reconstruct_inclusion(m, k, leaf, hashes)?;
        let Some((&right, rest)) = hashes.split_first() else {
            return Err(LoomError::AttestationFailed(
                "truncated Merkle inclusion proof".to_string(),
            ));
        };
        *hashes = rest;
        Ok(hash_node_bytes(&left, &right))
    } else {
        let right = reconstruct_inclusion(m - k, n - k, leaf, hashes)?;
        let Some((&left, rest)) = hashes.split_first() else {
            return Err(LoomError::AttestationFailed(
                "truncated Merkle inclusion proof".to_string(),
            ));
        };
        *hashes = rest;
        Ok(hash_node_bytes(&left, &right))
    }
}

/// Verify an RFC 6962 Merkle inclusion proof against `proof.root_hash`.
pub fn verify_inclusion_proof(proof: &InclusionProof) -> Result<(), LoomError> {
    if proof.tree_size == 0 || proof.leaf_index >= proof.tree_size {
        return Err(LoomError::AttestationFailed(
            "invalid tlog inclusion proof bounds".to_string(),
        ));
    }
    let leaf = decode_hash(&proof.leaf_hash)?;
    let expected_root = decode_hash(&proof.root_hash)?;
    let mut parsed_hashes = Vec::with_capacity(proof.hashes.len());
    for h in &proof.hashes {
        parsed_hashes.push(decode_hash(h)?);
    }
    let mut slice: &[[u8; 32]] = &parsed_hashes;
    let computed = reconstruct_inclusion(proof.leaf_index, proof.tree_size, leaf, &mut slice)?;
    if !slice.is_empty() {
        return Err(LoomError::AttestationFailed(
            "unexpected trailing hashes in Merkle inclusion proof".to_string(),
        ));
    }
    if computed != expected_root {
        return Err(LoomError::AttestationFailed(format!(
            "Merkle inclusion proof root mismatch: expected {}, got {}",
            proof.root_hash,
            encode_hash(&computed)
        )));
    }
    Ok(())
}

fn consistency_subproof(m: u64, leaves: &[[u8; 32]], b: bool, out: &mut Vec<[u8; 32]>) {
    let n = leaves.len() as u64;
    if m == n {
        if !b {
            out.push(mth(leaves));
        }
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if m <= k {
        consistency_subproof(m, &leaves[..k as usize], b, out);
        out.push(mth(&leaves[k as usize..]));
    } else {
        consistency_subproof(m - k, &leaves[k as usize..], false, out);
        out.push(mth(&leaves[..k as usize]));
    }
}

/// Build an RFC 6962 Merkle consistency proof from `first_size` to `leaf_hashes.len()`.
pub fn build_consistency_proof(
    leaf_hashes: &[String],
    first_size: u64,
) -> Result<ConsistencyProof, LoomError> {
    let second_size = leaf_hashes.len() as u64;
    if first_size == 0 || first_size > second_size {
        return Err(LoomError::AttestationFailed(format!(
            "invalid consistency proof sizes: first={}, second={}",
            first_size, second_size
        )));
    }
    let mut leaves = Vec::with_capacity(leaf_hashes.len());
    for h in leaf_hashes {
        leaves.push(decode_hash(h)?);
    }
    let first_root = encode_hash(&mth(&leaves[..first_size as usize]));
    let second_root = encode_hash(&mth(&leaves));
    let mut hashes = Vec::new();
    if first_size < second_size {
        consistency_subproof(first_size, &leaves, true, &mut hashes);
    }
    Ok(ConsistencyProof {
        first_size,
        second_size,
        first_root,
        second_root,
        hashes: hashes.iter().map(encode_hash).collect(),
    })
}

fn reconstruct_consistency(
    m: u64,
    n: u64,
    b: bool,
    first_root: [u8; 32],
    hashes: &mut &[[u8; 32]],
) -> Result<([u8; 32], [u8; 32]), LoomError> {
    if m == n {
        if b {
            return Ok((first_root, first_root));
        }
        let Some((&h, rest)) = hashes.split_first() else {
            return Err(LoomError::AttestationFailed(
                "truncated Merkle consistency proof".to_string(),
            ));
        };
        *hashes = rest;
        return Ok((h, h));
    }
    let k = largest_power_of_two_less_than(n);
    if m <= k {
        let (hm, hk) = reconstruct_consistency(m, k, b, first_root, hashes)?;
        let Some((&right, rest)) = hashes.split_first() else {
            return Err(LoomError::AttestationFailed(
                "truncated Merkle consistency proof".to_string(),
            ));
        };
        *hashes = rest;
        Ok((hm, hash_node_bytes(&hk, &right)))
    } else {
        let (hm_tail, hn_tail) = reconstruct_consistency(m - k, n - k, false, first_root, hashes)?;
        let Some((&left, rest)) = hashes.split_first() else {
            return Err(LoomError::AttestationFailed(
                "truncated Merkle consistency proof".to_string(),
            ));
        };
        *hashes = rest;
        Ok((
            hash_node_bytes(&left, &hm_tail),
            hash_node_bytes(&left, &hn_tail),
        ))
    }
}

/// Verify an RFC 6962 Merkle consistency proof that `second_root` extends `first_root` append-only.
pub fn verify_consistency_proof(proof: &ConsistencyProof) -> Result<(), LoomError> {
    if proof.first_size == 0 || proof.first_size > proof.second_size {
        return Err(LoomError::AttestationFailed(
            "invalid tlog consistency proof sizes".to_string(),
        ));
    }
    let first_root = decode_hash(&proof.first_root)?;
    let second_root = decode_hash(&proof.second_root)?;
    if proof.first_size == proof.second_size {
        if !proof.hashes.is_empty() || first_root != second_root {
            return Err(LoomError::AttestationFailed(
                "consistency proof mismatch for equal tree sizes".to_string(),
            ));
        }
        return Ok(());
    }
    let mut parsed_hashes = Vec::with_capacity(proof.hashes.len());
    for h in &proof.hashes {
        parsed_hashes.push(decode_hash(h)?);
    }
    let mut slice: &[[u8; 32]] = &parsed_hashes;
    let (hm, hn) = reconstruct_consistency(
        proof.first_size,
        proof.second_size,
        true,
        first_root,
        &mut slice,
    )?;
    if !slice.is_empty() {
        return Err(LoomError::AttestationFailed(
            "unexpected trailing hashes in Merkle consistency proof".to_string(),
        ));
    }
    if hm != first_root || hn != second_root {
        return Err(LoomError::AttestationFailed(
            "Merkle consistency proof root mismatch".to_string(),
        ));
    }
    Ok(())
}
