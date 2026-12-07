// Copyright (c), Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use crate::common::{to_signed_response, IntentMessage, ProcessDataRequest, ProcessedDataResponse};
use crate::{AppState, EnclaveError};
use axum::extract::State;
use axum::Json;
use fastcrypto::encoding::{Encoding, Hex};
use fastcrypto::hash::{HashFunction, Keccak256};
use fastcrypto::secp256k1::{Secp256k1KeyPair, Secp256k1PublicKey};
use fastcrypto::traits::{KeyPair, RecoverableSigner};
use serde::{Deserialize, Serialize};
use serde_repr::{Deserialize_repr, Serialize_repr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_MESSAGE_BYTES: usize = 4096;

/// Intent scope for BlindPoC EVM identity messages signed by the enclave Ed25519 key.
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

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignEvmRequest {
    pub message: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SignEvmResponse {
    pub evm_address: String,
    pub message: String,
    pub digest: String,
    pub signature: String,
}

/// Derive the lowercase 0x-prefixed EVM address from an uncompressed secp256k1 public key.
pub fn evm_address_from_pubkey(pk: &Secp256k1PublicKey) -> String {
    let uncompressed = pk.pubkey.serialize_uncompressed();
    let hash = Keccak256::digest(&uncompressed[1..]);
    format!("0x{}", Hex::encode(&hash.digest[12..32]))
}

pub fn evm_address_from_keypair(kp: &Secp256k1KeyPair) -> String {
    evm_address_from_pubkey(kp.public())
}

/// Build the EIP-191 personal_sign prefixed payload for a UTF-8 message.
pub fn eip191_prefixed_message(message: &str) -> Vec<u8> {
    format!("\x19Ethereum Signed Message:\n{}{}", message.len(), message).into_bytes()
}

pub async fn process_data(
    State(state): State<Arc<AppState>>,
    Json(_request): Json<ProcessDataRequest<EvmIdentityRequest>>,
) -> Result<Json<ProcessedDataResponse<IntentMessage<EvmIdentityResponse>>>, EnclaveError> {
    let timestamp_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| EnclaveError::GenericError(format!("Failed to read system clock: {e}")))?
        .as_millis() as u64;

    let evm_address = evm_address_from_keypair(&state.evm_kp);

    Ok(Json(to_signed_response(
        &state.eph_kp,
        EvmIdentityResponse { evm_address },
        timestamp_ms,
        IntentScope::EvmIdentity as u8,
    )))
}

/// Spike-only EIP-191 signing endpoint; production evaluator must sign only structured verdicts.
pub async fn sign_evm(
    State(state): State<Arc<AppState>>,
    Json(request): Json<ProcessDataRequest<SignEvmRequest>>,
) -> Result<Json<SignEvmResponse>, EnclaveError> {
    let message = request.payload.message;
    if message.is_empty() || message.len() > MAX_MESSAGE_BYTES {
        return Err(EnclaveError::GenericError(format!(
            "Message length must be between 1 and {MAX_MESSAGE_BYTES} bytes"
        )));
    }

    let prefixed = eip191_prefixed_message(&message);
    let digest = Keccak256::digest(&prefixed);
    let sig = state
        .evm_kp
        .sign_recoverable_with_hash::<Keccak256>(&prefixed);

    let mut sig_bytes = [0u8; 65];
    sig_bytes.copy_from_slice(sig.as_ref());
    // Ethereum expects v in {27, 28} while fastcrypto emits recovery_id in {0, 1}.
    sig_bytes[64] += 27;

    Ok(Json(SignEvmResponse {
        evm_address: evm_address_from_keypair(&state.evm_kp),
        message,
        digest: format!("0x{}", Hex::encode(digest.digest)),
        signature: format!("0x{}", Hex::encode(sig_bytes)),
    }))
}

#[cfg(test)]
mod test {
    use super::*;
    use fastcrypto::ed25519::{Ed25519KeyPair, Ed25519Signature};
    use fastcrypto::secp256k1::recoverable::Secp256k1RecoverableSignature;
    use fastcrypto::traits::{RecoverableSignature, ToFromBytes, VerifyingKey};

    fn test_state() -> Arc<AppState> {
        Arc::new(AppState {
            eph_kp: Ed25519KeyPair::generate(&mut rand::thread_rng()),
            evm_kp: Secp256k1KeyPair::generate(&mut rand::thread_rng()),
            api_key: String::new(),
        })
    }

    #[test]
    fn test_serde_matches_move() {
        let payload = EvmIdentityResponse {
            evm_address: "0x000000000000000000000000000000000000dead".to_string(),
        };
        let timestamp = 1_744_038_900_000;
        let intent_msg = IntentMessage::new(payload, timestamp, IntentScope::EvmIdentity as u8);
        let signing_payload = bcs::to_bytes(&intent_msg).expect("bcs serialization should succeed");
        let expected = Hex::decode(
            "0020b1d110960100002a307830303030303030303030303030303030303030303030303030303030303030303030303064656164",
        )
        .expect("valid hex");
        assert_eq!(signing_payload, expected);
    }

    #[tokio::test]
    async fn test_process_data_signed_by_enclave_key() {
        let state = test_state();
        let expected_addr = evm_address_from_keypair(&state.evm_kp);
        let Json(resp) = process_data(
            State(state.clone()),
            Json(ProcessDataRequest {
                payload: EvmIdentityRequest {},
            }),
        )
        .await
        .expect("process_data should succeed");

        assert_eq!(resp.response.intent, IntentScope::EvmIdentity as u8);
        assert_eq!(resp.response.data.evm_address, expected_addr);

        let bcs_bytes = bcs::to_bytes(&resp.response).expect("bcs serialization should succeed");
        let sig_bytes = Hex::decode(&resp.signature).expect("valid hex signature");
        let sig = Ed25519Signature::from_bytes(&sig_bytes).expect("valid ed25519 signature");
        state
            .eph_kp
            .public()
            .verify(&bcs_bytes, &sig)
            .expect("enclave Ed25519 signature must verify");
    }

    #[tokio::test]
    async fn test_sign_evm_recovers_enclave_evm_address() {
        let state = test_state();
        let Json(id_resp) = process_data(
            State(state.clone()),
            Json(ProcessDataRequest {
                payload: EvmIdentityRequest {},
            }),
        )
        .await
        .expect("process_data should succeed");

        let msg = "blindpoc-nautilus-phase2-test".to_string();
        let Json(sign_resp) = sign_evm(
            State(state),
            Json(ProcessDataRequest {
                payload: SignEvmRequest {
                    message: msg.clone(),
                },
            }),
        )
        .await
        .expect("sign_evm should succeed");

        assert_eq!(sign_resp.evm_address, id_resp.response.data.evm_address);
        assert!(sign_resp.signature.starts_with("0x"));

        let mut raw_sig =
            Hex::decode(sign_resp.signature.trim_start_matches("0x")).expect("valid hex sig");
        assert_eq!(raw_sig.len(), 65);
        assert!(raw_sig[64] == 27 || raw_sig[64] == 28);
        raw_sig[64] -= 27;

        let rec_sig = Secp256k1RecoverableSignature::from_bytes(&raw_sig)
            .expect("valid recoverable signature");
        let prefixed = eip191_prefixed_message(&msg);
        let recovered_pk = rec_sig
            .recover_with_hash::<Keccak256>(&prefixed)
            .expect("recovery should succeed");
        let recovered_addr = evm_address_from_pubkey(&recovered_pk);
        assert_eq!(recovered_addr, id_resp.response.data.evm_address);
    }

    #[tokio::test]
    async fn test_sign_evm_boundary_and_rejects_invalid() {
        let state = test_state();

        let max_msg = "a".repeat(MAX_MESSAGE_BYTES);
        let ok_res = sign_evm(
            State(state.clone()),
            Json(ProcessDataRequest {
                payload: SignEvmRequest { message: max_msg },
            }),
        )
        .await;
        assert!(ok_res.is_ok(), "MAX_MESSAGE_BYTES must be accepted");

        let too_long = "a".repeat(MAX_MESSAGE_BYTES + 1);
        let err_long = sign_evm(
            State(state.clone()),
            Json(ProcessDataRequest {
                payload: SignEvmRequest { message: too_long },
            }),
        )
        .await;
        assert!(err_long.is_err(), "MAX_MESSAGE_BYTES + 1 must be rejected");

        let err_empty = sign_evm(
            State(state),
            Json(ProcessDataRequest {
                payload: SignEvmRequest {
                    message: String::new(),
                },
            }),
        )
        .await;
        assert!(err_empty.is_err(), "empty message must be rejected");

        let unknown_field = serde_json::from_str::<ProcessDataRequest<SignEvmRequest>>(
            r#"{"payload":{"message":"hi","extra":1}}"#,
        );
        assert!(
            unknown_field.is_err(),
            "unknown JSON field must be rejected"
        );
    }
}
