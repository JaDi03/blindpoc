// Copyright (c) 2026 BlindPoC
// SPDX-License-Identifier: Apache-2.0

pub mod arc;
pub mod eip712;
pub mod handover;
pub mod runner;
pub mod seal;
pub mod verdict;

use crate::common::{to_signed_response, IntentMessage, ProcessDataRequest, ProcessedDataResponse};
use crate::{AppState, EnclaveError};
use axum::extract::State;
use axum::Json;
use fastcrypto::encoding::{Encoding, Hex};
use fastcrypto::hash::{HashFunction, Sha256};
use revm::primitives::U256;
use serde::{Deserialize, Serialize};
use serde_repr::{Deserialize_repr, Serialize_repr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub use handover::{handover, HandoverRequest, HandoverResponse};
pub use seal::{InitSealFetchRequest, InitSealFetchResponse};
pub use verdict::PublicVerdict;

/// Intent scope for BlindPoC EVM identity messages signed by the enclave Ed25519 key.
/// Must match `IntentScope::EvmIdentity = 0` in `blindpoc_spike`.
#[derive(Serialize_repr, Deserialize_repr, Debug)]
#[repr(u8)]
pub enum IntentScope {
    EvmIdentity = 0,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvmIdentityRequest {}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct EvmIdentityResponse {
    pub evm_address: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "camelCase")]
pub struct EvaluateRequest {
    pub job_id: String,
    pub description: String,
    pub deliverable: String,
    pub spec_json: String,
    pub seal_request_id: String,
    pub encrypted_poc: String,
    pub seal_responses: String,
    pub chain_id: u64,
    pub verifying_contract: String,
}

#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct EvaluateResponse {
    pub verdict: PublicVerdict,
    pub verdict_json: String,
    pub verdict_hash: String,
    pub description_hash: String,
    pub digest: String,
    pub signature: String,
    pub evm_address: String,
}

pub async fn process_data(
    State(state): State<Arc<AppState>>,
    Json(_request): Json<ProcessDataRequest<EvmIdentityRequest>>,
) -> Result<Json<ProcessedDataResponse<IntentMessage<EvmIdentityResponse>>>, EnclaveError> {
    let timestamp_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| EnclaveError::GenericError(format!("Failed to read system clock: {e}")))?
        .as_millis() as u64;

    let evm_address = eip712::evm_address_from_keypair(&state.evm_kp);

    Ok(Json(to_signed_response(
        &state.eph_kp,
        EvmIdentityResponse { evm_address },
        timestamp_ms,
        IntentScope::EvmIdentity as u8,
    )))
}

pub async fn init_seal_fetch(
    State(state): State<Arc<AppState>>,
    Json(request): Json<InitSealFetchRequest>,
) -> Result<Json<InitSealFetchResponse>, EnclaveError> {
    let resp = seal::init_seal_fetch_inner(&state.sui_kp_bytes, request).await?;
    Ok(Json(resp))
}

pub(crate) fn parse_job_id_u256(s: &str) -> Result<U256, EnclaveError> {
    if s.is_empty()
        || s.len() > 78
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return Err(EnclaveError::GenericError(
            "jobId must be a canonical decimal uint256".to_string(),
        ));
    }
    U256::from_str_radix(s, 10)
        .map_err(|_| EnclaveError::GenericError("jobId overflows uint256".to_string()))
}

pub(crate) struct EvaluatePlaintextInput<'a> {
    pub job_id_str: &'a str,
    pub description: &'a str,
    pub deliverable_hex: &'a str,
    pub spec_json: &'a str,
    pub chain_id: u64,
    pub verifying_contract_hex: &'a str,
    pub poc_bytes: &'a [u8],
}

/// Core evaluation logic over already-decrypted PoC bytes (never exposed directly over HTTP).
pub(crate) async fn evaluate_plaintext_bytes(
    state: &AppState,
    input: EvaluatePlaintextInput<'_>,
) -> Result<EvaluateResponse, EnclaveError> {
    if input.chain_id == 0 {
        return Err(EnclaveError::GenericError(
            "chainId must be non-zero".to_string(),
        ));
    }
    let job_id = parse_job_id_u256(input.job_id_str)?;
    let deliverable = eip712::parse_fixed_hex_32(input.deliverable_hex)?;
    let verifying_contract = eip712::parse_fixed_hex_20(input.verifying_contract_hex)?;

    if input.spec_json.len() > runner::MAX_SPEC_BYTES {
        return Err(EnclaveError::GenericError(
            "specJson exceeds maximum length".to_string(),
        ));
    }
    let spec_hash = eip712::parse_spec_hash_from_description(input.description)?;
    if eip712::keccak256(input.spec_json.as_bytes()) != spec_hash {
        return Err(EnclaveError::GenericError(
            "specJson keccak256 does not match description specHash".to_string(),
        ));
    }

    let poc_sha256 = Sha256::digest(input.poc_bytes).digest;
    if poc_sha256 != deliverable {
        return Err(EnclaveError::GenericError(
            "Decrypted PoC sha256 does not match deliverable".to_string(),
        ));
    }

    // Bind encrypted PoC to description specHash before parsing the host spec or running revm.
    runner::verify_poc_spec_hash(input.poc_bytes, spec_hash)
        .map_err(|e| EnclaveError::GenericError(e.to_string()))?;

    let spec = runner::parse_spec(input.spec_json.as_bytes())
        .map_err(|e| EnclaveError::GenericError(format!("Invalid spec: {e}")))?;

    let known_callers: Vec<String> = spec.accounts.keys().cloned().collect();
    let poc = runner::parse_poc_for_spec(input.poc_bytes, spec_hash, &known_callers)
        .map_err(|e| EnclaveError::GenericError(format!("Invalid PoC: {e}")))?;

    let run_result = tokio::task::spawn_blocking(move || runner::run_poc(&spec, &poc))
        .await
        .map_err(|_| EnclaveError::GenericError("Runner task failed".to_string()))?
        .map_err(|_| EnclaveError::GenericError("Runner execution failed".to_string()))?;

    let evm_address = eip712::evm_address_from_keypair(&state.evm_kp);
    let public_verdict = PublicVerdict::from_run_result(
        input.job_id_str,
        spec_hash,
        deliverable,
        evm_address.clone(),
        &run_result,
    );
    let (verdict_json, verdict_hash) = verdict::serialize_canonical(&public_verdict)?;
    let description_hash = eip712::keccak256(input.description.as_bytes());
    let domain_sep = eip712::domain_separator(input.chain_id, verifying_contract);
    let struct_hash = eip712::verdict_struct_hash(
        job_id,
        deliverable,
        description_hash,
        public_verdict.pass,
        verdict_hash,
    );
    let (digest, sig_bytes) = eip712::sign_verdict(&state.evm_kp, domain_sep, struct_hash)?;

    Ok(EvaluateResponse {
        verdict: public_verdict,
        verdict_json,
        verdict_hash: format!("0x{}", Hex::encode(verdict_hash)),
        description_hash: format!("0x{}", Hex::encode(description_hash)),
        digest: format!("0x{}", Hex::encode(digest)),
        signature: format!("0x{}", Hex::encode(sig_bytes)),
        evm_address,
    })
}

pub async fn evaluate(
    State(state): State<Arc<AppState>>,
    Json(request): Json<EvaluateRequest>,
) -> Result<Json<EvaluateResponse>, EnclaveError> {
    let _permit = state
        .eval_semaphore
        .acquire()
        .await
        .map_err(|_| EnclaveError::GenericError("Evaluator shutting down".to_string()))?;

    // Validate cheap job/spec bindings before touching Seal state, or consume Seal session after
    // basic sanity checks so malformed descriptions cannot burn valid sessions unnecessarily.
    if request.chain_id == 0 {
        return Err(EnclaveError::GenericError(
            "chainId must be non-zero".to_string(),
        ));
    }
    let _ = parse_job_id_u256(&request.job_id)?;
    let _ = eip712::parse_fixed_hex_32(&request.deliverable)?;
    let _ = eip712::parse_fixed_hex_20(&request.verifying_contract)?;
    let spec_hash = eip712::parse_spec_hash_from_description(&request.description)?;
    if request.spec_json.len() > runner::MAX_SPEC_BYTES {
        return Err(EnclaveError::GenericError(
            "specJson exceeds maximum length".to_string(),
        ));
    }
    if eip712::keccak256(request.spec_json.as_bytes()) != spec_hash {
        return Err(EnclaveError::GenericError(
            "specJson keccak256 does not match description specHash".to_string(),
        ));
    }

    let poc_bytes = seal::decrypt_poc_bytes(
        &request.seal_request_id,
        &request.encrypted_poc,
        &request.seal_responses,
    )
    .await?;

    let resp = evaluate_plaintext_bytes(
        &state,
        EvaluatePlaintextInput {
            job_id_str: &request.job_id,
            description: &request.description,
            deliverable_hex: &request.deliverable,
            spec_json: &request.spec_json,
            chain_id: request.chain_id,
            verifying_contract_hex: &request.verifying_contract,
            poc_bytes: &poc_bytes,
        },
    )
    .await?;

    Ok(Json(resp))
}

#[cfg(test)]
mod tests;
