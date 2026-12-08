// Copyright (c) 2026 BlindPoC
// SPDX-License-Identifier: Apache-2.0

use crate::EnclaveError;
use fastcrypto::encoding::{Base64, Encoding, Hex};
use fastcrypto::serde_helpers::ToFromByteArray;
use fastcrypto::traits::{KeyPair, Signer};
use rand::thread_rng;
use seal_sdk::types::{FetchKeyRequest, FetchKeyResponse};
use seal_sdk::{
    decrypt_seal_responses, genkey, seal_decrypt_object, signed_message, signed_request,
    Certificate, ElGamalSecretKey, EncryptedObject, IBEPublicKey,
};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashMap;
use std::str::FromStr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use sui_crypto::ed25519::Ed25519PrivateKey;
use sui_crypto::SuiSigner;
use sui_sdk_types::{
    Address, Argument, Command, Identifier, Input, MoveCall, PersonalMessage,
    ProgrammableTransaction,
};
use tokio::sync::RwLock;
use uuid::Uuid;

pub const MAX_PENDING_SESSIONS: usize = 64;
pub const SESSION_TTL: Duration = Duration::from_secs(30 * 60);
pub const POC_BOX_OBJECT_ID_BYTES: usize = 32;
pub const MIN_SEAL_ID_BYTES: usize = 33;
pub const MAX_SEAL_ID_BYTES: usize = 256;
pub const MAX_ENCRYPTED_POC_BYTES: usize = 256 * 1024;
pub const MAX_SEAL_RESPONSES_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct SealConfig {
    pub key_servers: Vec<Address>,
    pub public_keys: Vec<IBEPublicKey>,
    pub package_id: Address,
    pub original_package_id: Address,
    pub server_pk_map: HashMap<Address, IBEPublicKey>,
}

#[derive(Debug, Deserialize)]
struct SealConfigRaw {
    #[serde(deserialize_with = "deserialize_object_ids")]
    key_servers: Vec<Address>,
    #[serde(deserialize_with = "deserialize_ibe_public_keys")]
    public_keys: Vec<IBEPublicKey>,
    #[serde(deserialize_with = "deserialize_object_id")]
    package_id: Address,
    #[serde(deserialize_with = "deserialize_object_id")]
    original_package_id: Address,
}

fn deserialize_object_id<'de, D>(deserializer: D) -> Result<Address, D::Error>
where
    D: Deserializer<'de>,
{
    let s: String = String::deserialize(deserializer)?;
    Address::from_str(&s).map_err(serde::de::Error::custom)
}

fn deserialize_object_ids<'de, D>(deserializer: D) -> Result<Vec<Address>, D::Error>
where
    D: Deserializer<'de>,
{
    let strings: Vec<String> = Vec::deserialize(deserializer)?;
    strings
        .into_iter()
        .map(|s| Address::from_str(&s).map_err(serde::de::Error::custom))
        .collect()
}

fn deserialize_ibe_public_keys<'de, D>(deserializer: D) -> Result<Vec<IBEPublicKey>, D::Error>
where
    D: Deserializer<'de>,
{
    let pk_hexs: Vec<String> = Vec::deserialize(deserializer)?;
    pk_hexs
        .into_iter()
        .map(|pk_hex| {
            let pk_bytes = Hex::decode(&pk_hex).map_err(serde::de::Error::custom)?;
            IBEPublicKey::from_byte_array(
                &pk_bytes
                    .try_into()
                    .map_err(|_| serde::de::Error::custom("Invalid public key length"))?,
            )
            .map_err(serde::de::Error::custom)
        })
        .collect()
}

impl TryFrom<SealConfigRaw> for SealConfig {
    type Error = String;

    fn try_from(raw: SealConfigRaw) -> Result<Self, Self::Error> {
        if raw.key_servers.len() != raw.public_keys.len() {
            return Err(format!(
                "key_servers and public_keys length mismatch: {} vs {}",
                raw.key_servers.len(),
                raw.public_keys.len()
            ));
        }
        let server_pk_map: HashMap<Address, IBEPublicKey> = raw
            .key_servers
            .iter()
            .zip(raw.public_keys.iter())
            .map(|(id, pk)| (*id, *pk))
            .collect();

        Ok(Self {
            key_servers: raw.key_servers,
            public_keys: raw.public_keys,
            package_id: raw.package_id,
            original_package_id: raw.original_package_id,
            server_pk_map,
        })
    }
}

pub struct PendingSealSession {
    pub enc_secret: ElGamalSecretKey,
    pub seal_id: Vec<u8>,
    pub file_id: Address,
    pub initial_shared_version: u64,
    pub created_at: Instant,
}

lazy_static::lazy_static! {
    pub static ref SEAL_CONFIG: SealConfig = {
        let config_str = include_str!("seal_config.yaml");
        let raw: SealConfigRaw = serde_yaml::from_str(config_str)
            .expect("Failed to parse seal_config.yaml");
        SealConfig::try_from(raw).expect("Invalid seal_config.yaml")
    };

    pub static ref PENDING_SEAL_SESSIONS: RwLock<HashMap<String, PendingSealSession>> =
        RwLock::new(HashMap::new());
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "camelCase")]
pub struct InitSealFetchRequest {
    pub file_id: String,
    pub initial_shared_version: u64,
    pub seal_id: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InitSealFetchResponse {
    pub request_id: String,
    pub encoded_request: String,
    pub enclave_sui_address: String,
}

pub fn enclave_sui_address(sui_kp_bytes: &[u8; 32]) -> Address {
    let wallet = Ed25519PrivateKey::new(*sui_kp_bytes);
    wallet.public_key().derive_address()
}

#[allow(clippy::manual_is_multiple_of)]
pub fn decode_hex_bounded(
    input: &str,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, EnclaveError> {
    let clean = input.strip_prefix("0x").unwrap_or(input);
    if clean.is_empty() || clean.len() % 2 != 0 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(EnclaveError::GenericError(format!(
            "{label} must be non-empty even hex"
        )));
    }
    if clean.len() / 2 > max_bytes {
        return Err(EnclaveError::GenericError(format!(
            "{label} exceeds maximum of {max_bytes} bytes"
        )));
    }
    Hex::decode(clean).map_err(|_| EnclaveError::GenericError(format!("Invalid {label} hex")))
}

/// Build the `blindpoc_poc::poc_box::seal_approve(id, poc_box)` PTB.
pub fn build_poc_box_seal_approve_ptb(
    package_id: Address,
    box_id: Address,
    initial_shared_version: u64,
    seal_id: &[u8],
) -> Result<ProgrammableTransaction, EnclaveError> {
    let seal_id_input = Input::Pure {
        value: bcs::to_bytes(&seal_id.to_vec())
            .map_err(|e| EnclaveError::GenericError(format!("Failed to serialize seal_id: {e}")))?,
    };
    let box_input = Input::Shared {
        object_id: box_id,
        initial_shared_version,
        mutable: false,
    };
    let move_call = MoveCall {
        package: package_id,
        module: Identifier::new("poc_box")
            .map_err(|e| EnclaveError::GenericError(format!("Invalid module id: {e}")))?,
        function: Identifier::new("seal_approve")
            .map_err(|e| EnclaveError::GenericError(format!("Invalid function id: {e}")))?,
        type_arguments: vec![],
        arguments: vec![Argument::Input(0), Argument::Input(1)],
    };
    Ok(ProgrammableTransaction {
        inputs: vec![seal_id_input, box_input],
        commands: vec![Command::MoveCall(move_call)],
    })
}

pub async fn init_seal_fetch_inner(
    sui_kp_bytes: &[u8; 32],
    req: InitSealFetchRequest,
) -> Result<InitSealFetchResponse, EnclaveError> {
    init_seal_fetch_with_sessions(sui_kp_bytes, &PENDING_SEAL_SESSIONS, req).await
}

pub async fn init_seal_fetch_with_sessions(
    sui_kp_bytes: &[u8; 32],
    sessions_lock: &RwLock<HashMap<String, PendingSealSession>>,
    req: InitSealFetchRequest,
) -> Result<InitSealFetchResponse, EnclaveError> {
    if SEAL_CONFIG.package_id == Address::ZERO || SEAL_CONFIG.original_package_id == Address::ZERO {
        return Err(EnclaveError::GenericError(
            "Seal package is not configured".to_string(),
        ));
    }

    let file_id = Address::from_str(&req.file_id)
        .map_err(|_| EnclaveError::GenericError("Invalid fileId".to_string()))?;
    let seal_id = decode_hex_bounded(&req.seal_id, MAX_SEAL_ID_BYTES, "sealId")?;
    if seal_id.len() < MIN_SEAL_ID_BYTES {
        return Err(EnclaveError::GenericError(format!(
            "sealId must be at least {MIN_SEAL_ID_BYTES} bytes"
        )));
    }
    if seal_id[..POC_BOX_OBJECT_ID_BYTES] != *file_id.inner() {
        return Err(EnclaveError::GenericError(
            "sealId must start with the 32-byte PocBox object id".to_string(),
        ));
    }

    let wallet = Ed25519PrivateKey::new(*sui_kp_bytes);
    let enclave_addr = wallet.public_key().derive_address();

    let session = fastcrypto::ed25519::Ed25519KeyPair::generate(&mut thread_rng());
    let session_vk = session.public();
    let creation_time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| EnclaveError::GenericError(format!("Clock error: {e}")))?
        .as_millis() as u64;
    let ttl_min: u16 = 30;

    let message = signed_message(
        SEAL_CONFIG.original_package_id.to_string(),
        session_vk,
        creation_time,
        ttl_min,
    );
    let signature = wallet
        .sign_personal_message(&PersonalMessage(message.as_bytes().into()))
        .map_err(|e| EnclaveError::GenericError(format!("Failed to sign certificate: {e}")))?;

    let certificate = Certificate {
        user: enclave_addr,
        session_vk: session_vk.clone(),
        creation_time,
        ttl_min,
        signature,
        mvr_name: None,
    };

    let ptb = build_poc_box_seal_approve_ptb(
        SEAL_CONFIG.package_id,
        file_id,
        req.initial_shared_version,
        &seal_id,
    )?;

    let (enc_secret, enc_key, enc_verification_key) = genkey(&mut thread_rng());
    let request_message = signed_request(&ptb, &enc_key, &enc_verification_key);
    let request_signature = session.sign(&request_message);

    let ptb_bytes = bcs::to_bytes(&ptb)
        .map_err(|e| EnclaveError::GenericError(format!("Failed to serialize PTB: {e}")))?;
    let fetch_request = FetchKeyRequest {
        ptb: Base64::encode(&ptb_bytes),
        enc_key,
        enc_verification_key,
        request_signature,
        certificate,
    };
    let encoded_request = Hex::encode(
        bcs::to_bytes(&fetch_request)
            .map_err(|e| EnclaveError::GenericError(format!("Failed to encode request: {e}")))?,
    );

    let request_id = Uuid::new_v4().to_string();
    {
        let mut sessions = sessions_lock.write().await;
        // one pending session per PocBox: a retry replaces the attempt it follows
        sessions.retain(|_, s| s.created_at.elapsed() <= SESSION_TTL && s.file_id != file_id);
        if sessions.len() >= MAX_PENDING_SESSIONS {
            return Err(EnclaveError::UpstreamError(
                "Too many pending Seal fetch sessions".to_string(),
            ));
        }
        sessions.insert(
            request_id.clone(),
            PendingSealSession {
                enc_secret,
                seal_id,
                file_id,
                initial_shared_version: req.initial_shared_version,
                created_at: Instant::now(),
            },
        );
    }

    Ok(InitSealFetchResponse {
        request_id,
        encoded_request,
        enclave_sui_address: enclave_addr.to_string(),
    })
}

pub fn decrypt_with_session(
    enc_secret: &ElGamalSecretKey,
    expected_seal_id: &[u8],
    encrypted_poc_hex: &str,
    seal_responses_hex: &str,
) -> Result<Vec<u8>, EnclaveError> {
    let enc_bytes = decode_hex_bounded(encrypted_poc_hex, MAX_ENCRYPTED_POC_BYTES, "encryptedPoc")?;
    let resp_bytes = decode_hex_bounded(
        seal_responses_hex,
        MAX_SEAL_RESPONSES_BYTES,
        "sealResponses",
    )?;

    let encrypted_object: EncryptedObject = bcs::from_bytes(&enc_bytes)
        .map_err(|_| EnclaveError::GenericError("Invalid encryptedPoc BCS".to_string()))?;
    let seal_responses: Vec<(Address, FetchKeyResponse)> = bcs::from_bytes(&resp_bytes)
        .map_err(|_| EnclaveError::GenericError("Invalid sealResponses BCS".to_string()))?;

    if encrypted_object.package_id != SEAL_CONFIG.original_package_id {
        return Err(EnclaveError::GenericError(
            "Encrypted object packageId does not match configured Seal package".to_string(),
        ));
    }
    if encrypted_object.id != expected_seal_id {
        return Err(EnclaveError::GenericError(
            "Encrypted object sealId does not match fetch session".to_string(),
        ));
    }

    let keys = decrypt_seal_responses(enc_secret, &seal_responses, &SEAL_CONFIG.server_pk_map)
        .map_err(|_| EnclaveError::GenericError("Failed to decrypt Seal responses".to_string()))?;

    seal_decrypt_object(&encrypted_object, &keys, &SEAL_CONFIG.server_pk_map)
        .map_err(|_| EnclaveError::GenericError("Failed to decrypt PoC object".to_string()))
}

/// Consume the one-time Seal fetch session and decrypt the PoC ciphertext in memory.
pub async fn decrypt_poc_bytes(
    request_id: &str,
    encrypted_poc_hex: &str,
    seal_responses_hex: &str,
) -> Result<Vec<u8>, EnclaveError> {
    decrypt_poc_bytes_inner(
        &PENDING_SEAL_SESSIONS,
        request_id,
        None,
        encrypted_poc_hex,
        seal_responses_hex,
    )
    .await
}

/// Consume the one-time Seal fetch session, verify it is bound to `(file_id, initial_shared_version)`,
/// and decrypt the PoC ciphertext in memory.
pub async fn decrypt_poc_bytes_for_file_with_sessions(
    sessions_lock: &RwLock<HashMap<String, PendingSealSession>>,
    request_id: &str,
    expected_file_id: Address,
    expected_initial_shared_version: u64,
    encrypted_poc_hex: &str,
    seal_responses_hex: &str,
) -> Result<Vec<u8>, EnclaveError> {
    decrypt_poc_bytes_inner(
        sessions_lock,
        request_id,
        Some((expected_file_id, expected_initial_shared_version)),
        encrypted_poc_hex,
        seal_responses_hex,
    )
    .await
}

async fn decrypt_poc_bytes_inner(
    sessions_lock: &RwLock<HashMap<String, PendingSealSession>>,
    request_id: &str,
    expected_file: Option<(Address, u64)>,
    encrypted_poc_hex: &str,
    seal_responses_hex: &str,
) -> Result<Vec<u8>, EnclaveError> {
    let session = {
        let mut sessions = sessions_lock.write().await;
        sessions.remove(request_id)
    };
    let Some(session) = session else {
        return Err(EnclaveError::GenericError(
            "Unknown or already consumed Seal request id".to_string(),
        ));
    };
    if session.created_at.elapsed() > SESSION_TTL {
        return Err(EnclaveError::GenericError(
            "Seal fetch session expired".to_string(),
        ));
    }
    if let Some((expected_file_id, expected_initial_shared_version)) = expected_file {
        if session.file_id != expected_file_id
            || session.initial_shared_version != expected_initial_shared_version
        {
            return Err(EnclaveError::GenericError(
                "Seal session file mismatch".to_string(),
            ));
        }
    }

    decrypt_with_session(
        &session.enc_secret,
        &session.seal_id,
        encrypted_poc_hex,
        seal_responses_hex,
    )
}
