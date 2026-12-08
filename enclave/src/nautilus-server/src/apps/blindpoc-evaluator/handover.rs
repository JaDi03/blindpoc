// Copyright (c) 2026 BlindPoC
// SPDX-License-Identifier: Apache-2.0

use crate::apps::blindpoc_evaluator::arc::{
    ArcConfig, ArcRpcClient, HttpArcRpcClient, JobStatus, ARC_CONFIG,
};
use crate::apps::blindpoc_evaluator::eip712::{keccak256, parse_spec_hash_from_description};
use crate::apps::blindpoc_evaluator::parse_job_id_u256;
use crate::apps::blindpoc_evaluator::runner;
use crate::apps::blindpoc_evaluator::seal::{
    decrypt_poc_bytes_for_file_with_sessions, enclave_sui_address, PendingSealSession,
    PENDING_SEAL_SESSIONS, SEAL_CONFIG,
};
use crate::{AppState, EnclaveError};
use axum::extract::State;
use axum::Json;
use fastcrypto::encoding::{Base64, Encoding};
use fastcrypto::hash::{HashFunction, Sha256};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;
use sui_crypto::ed25519::Ed25519PrivateKey;
use sui_crypto::SuiSigner;
use sui_sdk_types::{
    Address, Argument, Command, Digest, GasPayment, Identifier, Input, MoveCall, ObjectReference,
    ProgrammableTransaction, Transaction, TransactionExpiration, TransactionKind,
};
use tokio::sync::RwLock;

pub const MAX_GAS_OBJECTS: usize = 8;
pub const MIN_GAS_BUDGET: u64 = 1_000;
pub const MAX_GAS_BUDGET: u64 = 100_000_000;
pub const MIN_GAS_PRICE: u64 = 1;
pub const MAX_GAS_PRICE: u64 = 100_000;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "camelCase")]
pub struct GasObjectInput {
    pub object_id: String,
    pub version: u64,
    pub digest: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "camelCase")]
pub struct HandoverRequest {
    pub job_id: String,
    pub description: String,
    pub spec_json: String,
    pub file_id: String,
    pub initial_shared_version: u64,
    pub seal_request_id: String,
    pub encrypted_poc: String,
    pub seal_responses: String,
    pub gas_sponsor: String,
    pub gas_objects: Vec<GasObjectInput>,
    pub gas_price: u64,
    pub gas_budget: u64,
    /// Last Sui epoch in which the signed transaction may execute.
    pub expiration_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HandoverResponse {
    pub tx_bytes: String,
    pub enclave_signature: String,
    pub transaction_digest: String,
    pub enclave_sui_address: String,
    pub client_sui_address: String,
    pub file_id: String,
}

#[allow(clippy::too_many_arguments)]
pub fn build_add_client_transaction(
    package_id: Address,
    box_id: Address,
    initial_shared_version: u64,
    client_sui_address: Address,
    sender: Address,
    gas_sponsor: Address,
    gas_objects: Vec<ObjectReference>,
    gas_price: u64,
    gas_budget: u64,
    expiration_epoch: u64,
) -> Result<Transaction, EnclaveError> {
    let box_input = Input::Shared {
        object_id: box_id,
        initial_shared_version,
        mutable: true,
    };
    let client_input = Input::Pure {
        value: bcs::to_bytes(&client_sui_address).map_err(|_| {
            EnclaveError::GenericError("Failed to serialize clientSuiAddress".to_string())
        })?,
    };
    let move_call = MoveCall {
        package: package_id,
        module: Identifier::new("poc_box")
            .map_err(|_| EnclaveError::GenericError("Invalid module id".to_string()))?,
        function: Identifier::new("add_client")
            .map_err(|_| EnclaveError::GenericError("Invalid function id".to_string()))?,
        type_arguments: vec![],
        arguments: vec![Argument::Input(0), Argument::Input(1)],
    };
    let ptb = ProgrammableTransaction {
        inputs: vec![box_input, client_input],
        commands: vec![Command::MoveCall(move_call)],
    };

    Ok(Transaction {
        kind: TransactionKind::ProgrammableTransaction(ptb),
        sender,
        gas_payment: GasPayment {
            objects: gas_objects,
            owner: gas_sponsor,
            price: gas_price,
            budget: gas_budget,
        },
        expiration: TransactionExpiration::Epoch(expiration_epoch),
    })
}

fn parse_gas_objects(inputs: &[GasObjectInput]) -> Result<Vec<ObjectReference>, EnclaveError> {
    if inputs.is_empty() || inputs.len() > MAX_GAS_OBJECTS {
        return Err(EnclaveError::GenericError(format!(
            "gasObjects must have 1 to {MAX_GAS_OBJECTS} items"
        )));
    }
    let mut seen = HashSet::with_capacity(inputs.len());
    let mut refs = Vec::with_capacity(inputs.len());
    for item in inputs {
        let object_id = Address::from_str(&item.object_id)
            .map_err(|_| EnclaveError::GenericError("Invalid gas objectId".to_string()))?;
        if item.version == 0 {
            return Err(EnclaveError::GenericError(
                "Gas object version must be non-zero".to_string(),
            ));
        }
        if !seen.insert(object_id) {
            return Err(EnclaveError::GenericError(
                "Duplicate gas objectId".to_string(),
            ));
        }
        let digest = Digest::from_str(&item.digest)
            .map_err(|_| EnclaveError::GenericError("Invalid gas object digest".to_string()))?;
        refs.push(ObjectReference::new(object_id, item.version, digest));
    }
    Ok(refs)
}

pub trait SealPocDecryptor: Send + Sync {
    fn decrypt_for_file<'a>(
        &'a self,
        sessions_lock: &'a RwLock<HashMap<String, PendingSealSession>>,
        request_id: &'a str,
        file_id: Address,
        initial_shared_version: u64,
        encrypted_poc_hex: &'a str,
        seal_responses_hex: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Vec<u8>, EnclaveError>> + Send + 'a>,
    >;
}

pub struct LiveSealPocDecryptor;

impl SealPocDecryptor for LiveSealPocDecryptor {
    fn decrypt_for_file<'a>(
        &'a self,
        sessions_lock: &'a RwLock<HashMap<String, PendingSealSession>>,
        request_id: &'a str,
        file_id: Address,
        initial_shared_version: u64,
        encrypted_poc_hex: &'a str,
        seal_responses_hex: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Vec<u8>, EnclaveError>> + Send + 'a>,
    > {
        Box::pin(decrypt_poc_bytes_for_file_with_sessions(
            sessions_lock,
            request_id,
            file_id,
            initial_shared_version,
            encrypted_poc_hex,
            seal_responses_hex,
        ))
    }
}

pub async fn handover_with_deps(
    state: &AppState,
    arc_config: &ArcConfig,
    arc_client: &dyn ArcRpcClient,
    decryptor: &dyn SealPocDecryptor,
    sessions_lock: &RwLock<HashMap<String, PendingSealSession>>,
    request: HandoverRequest,
) -> Result<HandoverResponse, EnclaveError> {
    if arc_config.blind_evaluator_address == [0u8; 20] {
        return Err(EnclaveError::GenericError(
            "BlindEvaluator address is not configured".to_string(),
        ));
    }
    if arc_config.bounty_pool_address == [0u8; 20] {
        return Err(EnclaveError::GenericError(
            "BountyPool address is not configured".to_string(),
        ));
    }
    if SEAL_CONFIG.package_id == Address::ZERO {
        return Err(EnclaveError::GenericError(
            "Seal package is not configured".to_string(),
        ));
    }

    let job_id = parse_job_id_u256(&request.job_id)?;
    let file_id = Address::from_str(&request.file_id)
        .map_err(|_| EnclaveError::GenericError("Invalid fileId".to_string()))?;
    if request.initial_shared_version == 0 {
        return Err(EnclaveError::GenericError(
            "initialSharedVersion must be non-zero".to_string(),
        ));
    }

    let enclave_addr = enclave_sui_address(&state.sui_kp_bytes);
    let gas_sponsor = Address::from_str(&request.gas_sponsor)
        .map_err(|_| EnclaveError::GenericError("Invalid gasSponsor".to_string()))?;
    if gas_sponsor == enclave_addr {
        return Err(EnclaveError::GenericError(
            "gasSponsor cannot be the enclave address".to_string(),
        ));
    }
    if !(MIN_GAS_BUDGET..=MAX_GAS_BUDGET).contains(&request.gas_budget) {
        return Err(EnclaveError::GenericError(
            "gasBudget out of allowed range".to_string(),
        ));
    }
    if !(MIN_GAS_PRICE..=MAX_GAS_PRICE).contains(&request.gas_price) {
        return Err(EnclaveError::GenericError(
            "gasPrice out of allowed range".to_string(),
        ));
    }
    let gas_objects = parse_gas_objects(&request.gas_objects)?;

    // Step 1: Validate specJson against description specHash and parse clientSuiAddress.
    if request.spec_json.len() > runner::MAX_SPEC_BYTES {
        return Err(EnclaveError::GenericError(
            "specJson exceeds maximum length".to_string(),
        ));
    }
    let spec_hash = parse_spec_hash_from_description(&request.description)?;
    if keccak256(request.spec_json.as_bytes()) != spec_hash {
        return Err(EnclaveError::GenericError(
            "specJson keccak256 does not match description specHash".to_string(),
        ));
    }
    let spec = runner::parse_spec(request.spec_json.as_bytes())
        .map_err(|e| EnclaveError::GenericError(format!("Invalid spec: {e}")))?;
    let client_sui_addr = Address::from_str(&spec.client_sui_address)
        .map_err(|_| EnclaveError::GenericError("Invalid clientSuiAddress".to_string()))?;

    // Step 2: Query Arc escrow directly over HTTPS inside the enclave.
    let job = arc_client
        .get_job(arc_config.escrow_address, job_id)
        .await?;
    if job.id != job_id {
        return Err(EnclaveError::GenericError(
            "On-chain jobId mismatch".to_string(),
        ));
    }
    if job.status != JobStatus::Completed {
        return Err(EnclaveError::GenericError(
            "Job is not Completed".to_string(),
        ));
    }
    if job.client != arc_config.bounty_pool_address {
        return Err(EnclaveError::GenericError(
            "Job client does not match configured BountyPool".to_string(),
        ));
    }
    if job.evaluator != arc_config.blind_evaluator_address {
        return Err(EnclaveError::GenericError(
            "Job evaluator does not match configured BlindEvaluator".to_string(),
        ));
    }
    if keccak256(job.description.as_bytes()) != keccak256(request.description.as_bytes())
        || job.description != request.description
    {
        return Err(EnclaveError::GenericError(
            "Job description does not match on-chain job".to_string(),
        ));
    }
    if job.deliverable == [0u8; 32] {
        return Err(EnclaveError::GenericError(
            "On-chain deliverable is empty".to_string(),
        ));
    }

    // Step 3: Decrypt PoC using the file-bound one-time Seal session and verify deliverable + specHash.
    let poc_bytes = decryptor
        .decrypt_for_file(
            sessions_lock,
            &request.seal_request_id,
            file_id,
            request.initial_shared_version,
            &request.encrypted_poc,
            &request.seal_responses,
        )
        .await?;

    let poc_sha256 = Sha256::digest(&poc_bytes).digest;
    if poc_sha256 != job.deliverable {
        return Err(EnclaveError::GenericError(
            "Decrypted PoC sha256 does not match on-chain deliverable".to_string(),
        ));
    }
    runner::verify_poc_spec_hash(&poc_bytes, spec_hash)
        .map_err(|e| EnclaveError::GenericError(e.to_string()))?;

    // Step 4: Build and sign poc_box::add_client(box, clientSuiAddress) with host as gas sponsor.
    let tx = build_add_client_transaction(
        SEAL_CONFIG.package_id,
        file_id,
        request.initial_shared_version,
        client_sui_addr,
        enclave_addr,
        gas_sponsor,
        gas_objects,
        request.gas_price,
        request.gas_budget,
        request.expiration_epoch,
    )?;
    let tx_bytes = bcs::to_bytes(&tx).map_err(|_| {
        EnclaveError::GenericError("Failed to serialize Sui transaction".to_string())
    })?;
    let wallet = Ed25519PrivateKey::new(state.sui_kp_bytes);
    let sig = wallet
        .sign_transaction(&tx)
        .map_err(|_| EnclaveError::GenericError("Failed to sign Sui transaction".to_string()))?;

    Ok(HandoverResponse {
        tx_bytes: Base64::encode(&tx_bytes),
        enclave_signature: sig.to_base64(),
        transaction_digest: tx.digest().to_string(),
        enclave_sui_address: enclave_addr.to_string(),
        client_sui_address: spec.client_sui_address,
        file_id: file_id.to_string(),
    })
}

pub async fn handover(
    State(state): State<Arc<AppState>>,
    Json(request): Json<HandoverRequest>,
) -> Result<Json<HandoverResponse>, EnclaveError> {
    let _permit = state
        .eval_semaphore
        .acquire()
        .await
        .map_err(|_| EnclaveError::GenericError("Evaluator shutting down".to_string()))?;

    let arc_client = HttpArcRpcClient::new(&ARC_CONFIG.rpc_host)?;
    let resp = handover_with_deps(
        &state,
        &ARC_CONFIG,
        &arc_client,
        &LiveSealPocDecryptor,
        &PENDING_SEAL_SESSIONS,
        request,
    )
    .await?;
    Ok(Json(resp))
}
