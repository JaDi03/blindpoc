// Copyright (c) 2026 BlindPoC
// SPDX-License-Identifier: Apache-2.0

use crate::apps::blindpoc_evaluator::eip712::keccak256;
use crate::apps::blindpoc_evaluator::runner::RunResult;
use crate::EnclaveError;
use fastcrypto::encoding::{Encoding, Hex};
use serde::Serialize;

/// Public per-step trace entry; omits caller, calldata, and value so no exploit details leak.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PublicStepTrace {
    pub index: usize,
    pub phase: String,
    pub ok: bool,
    pub gas_used: String,
}

/// Public verdict artifact hashed into EIP-712 `Verdict.verdictHash`.
/// Field order is fixed and serialized without whitespace for deterministic hashing.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PublicVerdict {
    pub job_id: String,
    pub spec_hash: String,
    pub deliverable: String,
    pub pass: bool,
    pub target_balance: String,
    pub total_claims: String,
    pub attacker_profit: String,
    pub trace: Vec<PublicStepTrace>,
    pub enclave_evm_address: String,
}

impl PublicVerdict {
    pub fn from_run_result(
        job_id: &str,
        spec_hash: [u8; 32],
        deliverable: [u8; 32],
        enclave_evm_address: String,
        result: &RunResult,
    ) -> Self {
        let trace = result
            .trace
            .iter()
            .map(|step| PublicStepTrace {
                index: step.index,
                phase: step.phase.as_str().to_string(),
                ok: step.ok,
                gas_used: step.gas_used.to_string(),
            })
            .collect();

        Self {
            job_id: job_id.to_string(),
            spec_hash: format!("0x{}", Hex::encode(spec_hash)),
            deliverable: format!("0x{}", Hex::encode(deliverable)),
            pass: result.broken,
            target_balance: result.target_balance.to_string(),
            total_claims: result.total_claims.to_string(),
            attacker_profit: result.attacker_profit.to_string(),
            trace,
            enclave_evm_address: enclave_evm_address.to_ascii_lowercase(),
        }
    }
}

/// Serialize `PublicVerdict` into compact JSON with fixed key order and compute its non-zero Keccak-256 hash.
pub fn serialize_canonical(verdict: &PublicVerdict) -> Result<(String, [u8; 32]), EnclaveError> {
    let json = serde_json::to_string(verdict).map_err(|e| {
        EnclaveError::GenericError(format!("Failed to serialize public verdict: {e}"))
    })?;
    let hash = keccak256(json.as_bytes());
    if hash == [0u8; 32] {
        return Err(EnclaveError::GenericError(
            "Verdict hash unexpectedly zero".to_string(),
        ));
    }
    Ok((json, hash))
}
