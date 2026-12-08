// Copyright (c) 2026 BlindPoC
// SPDX-License-Identifier: Apache-2.0

use crate::apps::blindpoc_evaluator::eip712::{parse_fixed_hex_20, MAX_DESCRIPTION_BYTES};
use crate::EnclaveError;
use fastcrypto::encoding::{Encoding, Hex};
use reqwest::Client;
use revm::primitives::U256;
use serde::Deserialize;
use serde_json::{json, Value};
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

/// `getJob(uint256)` selector from `AgenticEscrow.sol`.
pub const GET_JOB_SELECTOR: [u8; 4] = [0xbf, 0x22, 0xc4, 0x57];
pub const MAX_ARC_RPC_RESPONSE_BYTES: usize = 64 * 1024;
const ARC_RPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const ARC_RPC_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArcConfig {
    pub chain_id: u64,
    pub rpc_host: String,
    pub escrow_address: [u8; 20],
    pub blind_evaluator_address: [u8; 20],
    pub bounty_pool_address: [u8; 20],
}

#[derive(Debug, Deserialize)]
struct ArcConfigRaw {
    chain_id: u64,
    rpc_host: String,
    escrow_address: String,
    blind_evaluator_address: String,
    bounty_pool_address: String,
}

fn is_valid_rpc_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-'))
        && !host.starts_with('.')
        && !host.ends_with('.')
}

impl TryFrom<ArcConfigRaw> for ArcConfig {
    type Error = String;

    fn try_from(raw: ArcConfigRaw) -> Result<Self, Self::Error> {
        if raw.chain_id == 0 {
            return Err("chain_id must be non-zero".to_string());
        }
        if !is_valid_rpc_host(&raw.rpc_host) {
            return Err("rpc_host must be a valid hostname".to_string());
        }
        let escrow_address = parse_fixed_hex_20(&raw.escrow_address)
            .map_err(|_| "invalid escrow_address".to_string())?;
        if escrow_address == [0u8; 20] {
            return Err("escrow_address must be non-zero".to_string());
        }
        let blind_evaluator_address = parse_fixed_hex_20(&raw.blind_evaluator_address)
            .map_err(|_| "invalid blind_evaluator_address".to_string())?;
        let bounty_pool_address = parse_fixed_hex_20(&raw.bounty_pool_address)
            .map_err(|_| "invalid bounty_pool_address".to_string())?;

        Ok(Self {
            chain_id: raw.chain_id,
            rpc_host: raw.rpc_host,
            escrow_address,
            blind_evaluator_address,
            bounty_pool_address,
        })
    }
}

lazy_static::lazy_static! {
    pub static ref ARC_CONFIG: ArcConfig = {
        let config_str = include_str!("arc_config.yaml");
        let raw: ArcConfigRaw = serde_yaml::from_str(config_str)
            .expect("Failed to parse arc_config.yaml");
        ArcConfig::try_from(raw).expect("Invalid arc_config.yaml")
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum JobStatus {
    Open = 0,
    Funded = 1,
    Submitted = 2,
    Completed = 3,
    Rejected = 4,
    Expired = 5,
}

impl TryFrom<u8> for JobStatus {
    type Error = EnclaveError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Open),
            1 => Ok(Self::Funded),
            2 => Ok(Self::Submitted),
            3 => Ok(Self::Completed),
            4 => Ok(Self::Rejected),
            5 => Ok(Self::Expired),
            _ => Err(EnclaveError::GenericError(
                "Invalid Arc RPC response".to_string(),
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnchainJob {
    pub id: U256,
    pub client: [u8; 20],
    pub provider: [u8; 20],
    pub evaluator: [u8; 20],
    pub description: String,
    pub budget: U256,
    pub expired_at: U256,
    pub status: JobStatus,
    pub hook: [u8; 20],
    pub deliverable: [u8; 32],
    pub funded_at: U256,
}

pub fn encode_get_job_calldata(job_id: U256) -> [u8; 36] {
    let mut out = [0u8; 36];
    out[0..4].copy_from_slice(&GET_JOB_SELECTOR);
    out[4..36].copy_from_slice(&job_id.to_be_bytes::<32>());
    out
}

fn read_word(raw: &[u8], offset: usize) -> Result<&[u8; 32], EnclaveError> {
    let slice = raw
        .get(offset..offset + 32)
        .ok_or_else(|| EnclaveError::GenericError("Invalid Arc RPC response".to_string()))?;
    slice
        .try_into()
        .map_err(|_| EnclaveError::GenericError("Invalid Arc RPC response".to_string()))
}

fn word_to_usize(word: &[u8; 32]) -> Result<usize, EnclaveError> {
    if word[..24].iter().any(|&b| b != 0) {
        return Err(EnclaveError::GenericError(
            "Invalid Arc RPC response".to_string(),
        ));
    }
    let val = u64::from_be_bytes(
        word[24..32]
            .try_into()
            .map_err(|_| EnclaveError::GenericError("Invalid Arc RPC response".to_string()))?,
    );
    usize::try_from(val)
        .map_err(|_| EnclaveError::GenericError("Invalid Arc RPC response".to_string()))
}

fn word_to_address(word: &[u8; 32]) -> Result<[u8; 20], EnclaveError> {
    if word[..12].iter().any(|&b| b != 0) {
        return Err(EnclaveError::GenericError(
            "Invalid Arc RPC response".to_string(),
        ));
    }
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&word[12..32]);
    Ok(addr)
}

fn word_to_u8(word: &[u8; 32]) -> Result<u8, EnclaveError> {
    if word[..31].iter().any(|&b| b != 0) {
        return Err(EnclaveError::GenericError(
            "Invalid Arc RPC response".to_string(),
        ));
    }
    Ok(word[31])
}

/// Strictly decode the ABI-encoded `IAgenticCommerce.Job` tuple returned by `escrow.getJob(uint256)`.
pub fn decode_get_job_output(raw: &[u8]) -> Result<OnchainJob, EnclaveError> {
    // 1 outer tuple offset word + 11 tuple head words = 12 * 32 bytes minimum.
    if raw.len() < 12 * 32 || raw.len() > MAX_ARC_RPC_RESPONSE_BYTES {
        return Err(EnclaveError::GenericError(
            "Invalid Arc RPC response".to_string(),
        ));
    }
    let outer_offset = word_to_usize(read_word(raw, 0)?)?;
    if outer_offset != 32 {
        return Err(EnclaveError::GenericError(
            "Invalid Arc RPC response".to_string(),
        ));
    }
    let base = outer_offset;

    let id = U256::from_be_bytes(*read_word(raw, base)?);
    let client = word_to_address(read_word(raw, base + 32)?)?;
    let provider = word_to_address(read_word(raw, base + 2 * 32)?)?;
    let evaluator = word_to_address(read_word(raw, base + 3 * 32)?)?;
    let desc_rel_offset = word_to_usize(read_word(raw, base + 4 * 32)?)?;
    let budget = U256::from_be_bytes(*read_word(raw, base + 5 * 32)?);
    let expired_at = U256::from_be_bytes(*read_word(raw, base + 6 * 32)?);
    let status = JobStatus::try_from(word_to_u8(read_word(raw, base + 7 * 32)?)?)?;
    let hook = word_to_address(read_word(raw, base + 8 * 32)?)?;
    let deliverable = *read_word(raw, base + 9 * 32)?;
    let funded_at = U256::from_be_bytes(*read_word(raw, base + 10 * 32)?);

    let desc_offset = base
        .checked_add(desc_rel_offset)
        .ok_or_else(|| EnclaveError::GenericError("Invalid Arc RPC response".to_string()))?;
    if desc_offset < base + 11 * 32 {
        return Err(EnclaveError::GenericError(
            "Invalid Arc RPC response".to_string(),
        ));
    }
    let desc_len = word_to_usize(read_word(raw, desc_offset)?)?;
    if desc_len > MAX_DESCRIPTION_BYTES {
        return Err(EnclaveError::GenericError(
            "Invalid Arc RPC response".to_string(),
        ));
    }
    let desc_start = desc_offset + 32;
    let desc_end = desc_start
        .checked_add(desc_len)
        .ok_or_else(|| EnclaveError::GenericError("Invalid Arc RPC response".to_string()))?;
    let desc_bytes = raw
        .get(desc_start..desc_end)
        .ok_or_else(|| EnclaveError::GenericError("Invalid Arc RPC response".to_string()))?;
    let description = std::str::from_utf8(desc_bytes)
        .map_err(|_| EnclaveError::GenericError("Invalid Arc RPC response".to_string()))?
        .to_string();

    Ok(OnchainJob {
        id,
        client,
        provider,
        evaluator,
        description,
        budget,
        expired_at,
        status,
        hook,
        deliverable,
        funded_at,
    })
}

pub trait ArcRpcClient: Send + Sync {
    fn get_job(
        &self,
        escrow_address: [u8; 20],
        job_id: U256,
    ) -> Pin<Box<dyn Future<Output = Result<OnchainJob, EnclaveError>> + Send + '_>>;
}

pub struct HttpArcRpcClient {
    client: Client,
    endpoint_url: String,
}

impl HttpArcRpcClient {
    pub fn new(rpc_host: &str) -> Result<Self, EnclaveError> {
        if !is_valid_rpc_host(rpc_host) {
            return Err(EnclaveError::GenericError(
                "Invalid Arc RPC host configuration".to_string(),
            ));
        }
        let client = Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(ARC_RPC_CONNECT_TIMEOUT)
            .timeout(ARC_RPC_TIMEOUT)
            .build()
            .map_err(|_| EnclaveError::GenericError("Arc RPC client init failed".to_string()))?;

        Ok(Self {
            client,
            endpoint_url: format!("https://{rpc_host}"),
        })
    }
}

impl ArcRpcClient for HttpArcRpcClient {
    fn get_job(
        &self,
        escrow_address: [u8; 20],
        job_id: U256,
    ) -> Pin<Box<dyn Future<Output = Result<OnchainJob, EnclaveError>> + Send + '_>> {
        Box::pin(async move {
            let calldata = encode_get_job_calldata(job_id);
            let payload = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "eth_call",
                "params": [
                    {
                        "to": format!("0x{}", Hex::encode(escrow_address)),
                        "data": format!("0x{}", Hex::encode(calldata))
                    },
                    "latest"
                ]
            });

            let response = self
                .client
                .post(&self.endpoint_url)
                .json(&payload)
                .send()
                .await
                .map_err(|_| EnclaveError::UpstreamError("Arc RPC request failed".to_string()))?;

            if !response.status().is_success() {
                return Err(EnclaveError::UpstreamError(
                    "Arc RPC request failed".to_string(),
                ));
            }

            let body = response
                .bytes()
                .await
                .map_err(|_| EnclaveError::UpstreamError("Arc RPC request failed".to_string()))?;
            if body.len() > MAX_ARC_RPC_RESPONSE_BYTES {
                return Err(EnclaveError::UpstreamError(
                    "Invalid Arc RPC response".to_string(),
                ));
            }

            let rpc_json: Value = serde_json::from_slice(&body)
                .map_err(|_| EnclaveError::UpstreamError("Invalid Arc RPC response".to_string()))?;
            if rpc_json.get("error").is_some_and(|v| !v.is_null()) {
                return Err(EnclaveError::UpstreamError(
                    "Invalid Arc RPC response".to_string(),
                ));
            }
            let result_hex = rpc_json
                .get("result")
                .and_then(Value::as_str)
                .and_then(|s| s.strip_prefix("0x"))
                .ok_or_else(|| {
                    EnclaveError::UpstreamError("Invalid Arc RPC response".to_string())
                })?;

            if result_hex.len() % 2 != 0
                || result_hex.len() / 2 > MAX_ARC_RPC_RESPONSE_BYTES
                || !result_hex.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(EnclaveError::UpstreamError(
                    "Invalid Arc RPC response".to_string(),
                ));
            }

            let raw = Hex::decode(result_hex)
                .map_err(|_| EnclaveError::UpstreamError("Invalid Arc RPC response".to_string()))?;
            decode_get_job_output(&raw)
        })
    }
}
