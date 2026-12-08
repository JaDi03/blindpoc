// Copyright (c) 2026 BlindPoC
// SPDX-License-Identifier: Apache-2.0

use crate::EnclaveError;
use fastcrypto::encoding::{Encoding, Hex};
use fastcrypto::hash::{HashFunction, Keccak256};
use fastcrypto::secp256k1::{Secp256k1KeyPair, Secp256k1PublicKey};
use fastcrypto::traits::{KeyPair, RecoverableSigner};
use revm::primitives::U256;

pub const DOMAIN_NAME: &str = "BlindEvaluator";
pub const DOMAIN_VERSION: &str = "2";
pub const MAX_DESCRIPTION_BYTES: usize = 256;

const EIP712_DOMAIN_TYPE_SIG: &[u8] =
    b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";
const VERDICT_TYPE_SIG: &[u8] =
    b"Verdict(uint256 jobId,bytes32 deliverable,bytes32 descriptionHash,bool pass,bytes32 verdictHash)";

/// Half of the secp256k1 group order n (floor(n / 2)), used to enforce low-s signatures.
const SECP256K1_HALF_ORDER: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x5D, 0x57, 0x6E, 0x73, 0x57, 0xA4, 0x50, 0x1D, 0xDF, 0xE9, 0x2F, 0x46, 0x68, 0x1B, 0x20, 0xA0,
];

pub fn keccak256(bytes: &[u8]) -> [u8; 32] {
    Keccak256::digest(bytes).digest
}

pub fn evm_address_bytes_from_pubkey(pk: &Secp256k1PublicKey) -> [u8; 20] {
    let uncompressed = pk.pubkey.serialize_uncompressed();
    let hash = keccak256(&uncompressed[1..]);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..32]);
    addr
}

pub fn evm_address_from_pubkey(pk: &Secp256k1PublicKey) -> String {
    format!("0x{}", Hex::encode(evm_address_bytes_from_pubkey(pk)))
}

pub fn evm_address_from_keypair(kp: &Secp256k1KeyPair) -> String {
    evm_address_from_pubkey(kp.public())
}

pub fn eip712_domain_typehash() -> [u8; 32] {
    keccak256(EIP712_DOMAIN_TYPE_SIG)
}

pub fn verdict_typehash() -> [u8; 32] {
    keccak256(VERDICT_TYPE_SIG)
}

pub fn domain_separator(chain_id: u64, verifying_contract: [u8; 20]) -> [u8; 32] {
    let mut buf = [0u8; 160];
    buf[0..32].copy_from_slice(&eip712_domain_typehash());
    buf[32..64].copy_from_slice(&keccak256(DOMAIN_NAME.as_bytes()));
    buf[64..96].copy_from_slice(&keccak256(DOMAIN_VERSION.as_bytes()));
    buf[96..128].copy_from_slice(&U256::from(chain_id).to_be_bytes::<32>());
    // ABI address encoding: 12 zero bytes followed by 20 address bytes.
    buf[140..160].copy_from_slice(&verifying_contract);
    keccak256(&buf)
}

pub fn verdict_struct_hash(
    job_id: U256,
    deliverable: [u8; 32],
    description_hash: [u8; 32],
    pass: bool,
    verdict_hash: [u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 192];
    buf[0..32].copy_from_slice(&verdict_typehash());
    buf[32..64].copy_from_slice(&job_id.to_be_bytes::<32>());
    buf[64..96].copy_from_slice(&deliverable);
    buf[96..128].copy_from_slice(&description_hash);
    if pass {
        buf[159] = 1;
    }
    buf[160..192].copy_from_slice(&verdict_hash);
    keccak256(&buf)
}

pub fn eip712_signing_input(domain_sep: [u8; 32], struct_hash: [u8; 32]) -> [u8; 66] {
    let mut buf = [0u8; 66];
    buf[0] = 0x19;
    buf[1] = 0x01;
    buf[2..34].copy_from_slice(&domain_sep);
    buf[34..66].copy_from_slice(&struct_hash);
    buf
}

pub fn eip712_digest(domain_sep: [u8; 32], struct_hash: [u8; 32]) -> [u8; 32] {
    keccak256(&eip712_signing_input(domain_sep, struct_hash))
}

/// Sign an EIP-712 digest input with the enclave's ephemeral secp256k1 keypair.
/// Returns `(digest, sig_65)` where `sig_65` is `r || s || v` with `v` in `{27, 28}` and low `s`.
pub fn sign_verdict(
    evm_kp: &Secp256k1KeyPair,
    domain_sep: [u8; 32],
    struct_hash: [u8; 32],
) -> Result<([u8; 32], [u8; 65]), EnclaveError> {
    let input = eip712_signing_input(domain_sep, struct_hash);
    let digest = keccak256(&input);
    let sig = evm_kp.sign_recoverable_with_hash::<Keccak256>(&input);

    let mut sig_bytes = [0u8; 65];
    sig_bytes.copy_from_slice(sig.as_ref());

    if &sig_bytes[32..64] > SECP256K1_HALF_ORDER.as_slice() {
        return Err(EnclaveError::GenericError(
            "Generated high-s secp256k1 signature".to_string(),
        ));
    }
    if sig_bytes[64] > 1 {
        return Err(EnclaveError::GenericError(
            "Invalid secp256k1 recovery id".to_string(),
        ));
    }
    sig_bytes[64] += 27;

    Ok((digest, sig_bytes))
}

/// Parse `specHash` from the canonical BountyPool description format:
/// `"blindpoc pool <decimal poolId> spec 0x<64 lowercase hex>"`.
pub fn parse_spec_hash_from_description(description: &str) -> Result<[u8; 32], EnclaveError> {
    if description.len() > MAX_DESCRIPTION_BYTES {
        return Err(EnclaveError::GenericError(
            "Description exceeds maximum length".to_string(),
        ));
    }
    let rest = description.strip_prefix("blindpoc pool ").ok_or_else(|| {
        EnclaveError::GenericError("Description must start with 'blindpoc pool '".to_string())
    })?;
    let (pool_id, spec_part) = rest.split_once(" spec ").ok_or_else(|| {
        EnclaveError::GenericError("Description must contain ' spec '".to_string())
    })?;
    if pool_id.is_empty()
        || !pool_id.bytes().all(|b| b.is_ascii_digit())
        || (pool_id.len() > 1 && pool_id.starts_with('0'))
    {
        return Err(EnclaveError::GenericError(
            "Description poolId must be canonical decimal".to_string(),
        ));
    }
    let hex_digits = spec_part.strip_prefix("0x").ok_or_else(|| {
        EnclaveError::GenericError("Description specHash must be 0x-prefixed".to_string())
    })?;
    if hex_digits.len() != 64
        || !hex_digits
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(EnclaveError::GenericError(
            "Description specHash must be 64 lowercase hex chars".to_string(),
        ));
    }
    parse_fixed_hex_32(spec_part)
}

pub fn parse_fixed_hex_32(input: &str) -> Result<[u8; 32], EnclaveError> {
    let hex_digits = input.strip_prefix("0x").ok_or_else(|| {
        EnclaveError::GenericError("Expected 0x-prefixed 32-byte hex".to_string())
    })?;
    if hex_digits.len() != 64 || !hex_digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(EnclaveError::GenericError(
            "Expected 64 hex characters".to_string(),
        ));
    }
    let bytes = Hex::decode(hex_digits)
        .map_err(|_| EnclaveError::GenericError("Invalid 32-byte hex".to_string()))?;
    bytes
        .try_into()
        .map_err(|_| EnclaveError::GenericError("Invalid 32-byte length".to_string()))
}

pub fn parse_fixed_hex_20(input: &str) -> Result<[u8; 20], EnclaveError> {
    let hex_digits = input
        .strip_prefix("0x")
        .ok_or_else(|| EnclaveError::GenericError("Expected 0x-prefixed address".to_string()))?;
    if hex_digits.len() != 40 || !hex_digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(EnclaveError::GenericError(
            "Expected 40 hex characters for address".to_string(),
        ));
    }
    let bytes = Hex::decode(hex_digits)
        .map_err(|_| EnclaveError::GenericError("Invalid address hex".to_string()))?;
    bytes
        .try_into()
        .map_err(|_| EnclaveError::GenericError("Invalid address length".to_string()))
}
