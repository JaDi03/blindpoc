// Copyright (c) 2026 BlindPoC
// SPDX-License-Identifier: Apache-2.0

//! The evaluator's key seed survives a restart sealed with Seal, to an identity that names this
//! image's PCRs and the seed's own key: only a non-debug enclave of this image can recover it
//! (`blindpoc_poc::enclave_seed::seal_approve`), and the enclave accepts only a seed sealed to its
//! own PCRs. Everything the evaluator signs with comes from the seed, so a recovered enclave keeps
//! its Sui and EVM identity.

use crate::apps::blindpoc_evaluator::seal::{decode_hex_bounded, SEAL_CONFIG};
use crate::EnclaveError;
use fastcrypto::ed25519::{Ed25519KeyPair, Ed25519PrivateKey};
use fastcrypto::encoding::{Base64, Encoding, Hex};
use fastcrypto::hash::{HashFunction, Sha256};
use fastcrypto::secp256k1::{Secp256k1KeyPair, Secp256k1PrivateKey};
use fastcrypto::traits::{KeyPair, Signer, ToFromBytes};
use rand::thread_rng;
use seal_crypto::{EncryptionInput, IBEPublicKeys};
use seal_sdk::types::{FetchKeyRequest, FetchKeyResponse};
use seal_sdk::{
    decrypt_seal_responses, genkey, seal_decrypt_object, seal_encrypt, signed_message,
    signed_request, Certificate, ElGamalSecretKey, EncryptedObject,
};
use serde::{Deserialize, Serialize};
use std::str::FromStr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use sui_crypto::ed25519::Ed25519PrivateKey as SuiEd25519PrivateKey;
use sui_crypto::SuiSigner;
use sui_sdk_types::{
    Address, Argument, Command, Identifier, Input, MoveCall, PersonalMessage,
    ProgrammableTransaction,
};

/// Seal identities of sealed seeds: this prefix, PCR0, PCR1 and PCR2 of the image, then the
/// 32-byte ed25519 key of the seed.
pub const SEED_ID_PREFIX: &[u8] = b"blindpoc-enclave-seed";
const ED25519_PK_BYTES: usize = 32;
pub const PCR_BYTES: usize = 48;
const SEED_ID_BYTES: usize = SEED_ID_PREFIX.len() + 3 * PCR_BYTES + ED25519_PK_BYTES;
const MAX_SEALED_SEED_BYTES: usize = 8 * 1024;
const MAX_SEED_RESPONSES_BYTES: usize = 64 * 1024;
const SESSION_TTL: Duration = Duration::from_secs(10 * 60);
const EVM_KEY_DOMAIN: &[u8] = b"blindpoc-evm-key";

/// Every key the evaluator uses, all derived from one 32-byte seed.
pub struct EnclaveKeys {
    pub seed: [u8; 32],
    pub eph_kp: Ed25519KeyPair,
    pub evm_kp: Secp256k1KeyPair,
}

impl EnclaveKeys {
    pub fn from_seed(seed: [u8; 32]) -> Result<Self, EnclaveError> {
        let eph_kp = Ed25519KeyPair::from(
            Ed25519PrivateKey::from_bytes(&seed)
                .map_err(|_| EnclaveError::GenericError("Invalid ed25519 seed".to_string()))?,
        );
        Ok(Self {
            seed,
            eph_kp,
            evm_kp: evm_key_from_seed(&seed)?,
        })
    }

    pub fn random() -> Result<Self, EnclaveError> {
        let mut seed = [0u8; 32];
        rand::RngCore::fill_bytes(&mut thread_rng(), &mut seed);
        Self::from_seed(seed)
    }

    pub fn ed25519_pk(&self) -> [u8; ED25519_PK_BYTES] {
        let mut pk = [0u8; ED25519_PK_BYTES];
        pk.copy_from_slice(self.eph_kp.public().as_bytes());
        pk
    }

    pub fn sui_address(&self) -> Address {
        SuiEd25519PrivateKey::new(self.seed)
            .public_key()
            .derive_address()
    }
}

/// The secp256k1 key is `sha256(domain || seed || counter)`, taking the first counter that gives a
/// valid scalar (the first one does, except with negligible probability).
fn evm_key_from_seed(seed: &[u8; 32]) -> Result<Secp256k1KeyPair, EnclaveError> {
    for counter in 0u8..=255 {
        let mut hasher = Sha256::default();
        hasher.update(EVM_KEY_DOMAIN);
        hasher.update(seed);
        hasher.update([counter]);
        let digest = hasher.finalize();
        if let Ok(sk) = Secp256k1PrivateKey::from_bytes(digest.as_ref()) {
            return Ok(Secp256k1KeyPair::from(sk));
        }
    }
    Err(EnclaveError::GenericError(
        "Could not derive the EVM key".to_string(),
    ))
}

/// PCR0, PCR1 and PCR2 of the running image, which name it in a seed's sealed identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImagePcrs(pub [[u8; PCR_BYTES]; 3]);

impl ImagePcrs {
    /// Reads this enclave's own PCRs from the Nitro Secure Module.
    pub fn read_own() -> Result<Self, EnclaveError> {
        use nsm_api::api::{Request, Response};
        use nsm_api::driver;
        let fd = driver::nsm_init();
        let mut pcrs = [[0u8; PCR_BYTES]; 3];
        let mut result = Ok(());
        for (index, pcr) in pcrs.iter_mut().enumerate() {
            match driver::nsm_process_request(
                fd,
                Request::DescribePCR {
                    index: index as u16,
                },
            ) {
                Response::DescribePCR { data, .. } if data.len() == PCR_BYTES => {
                    pcr.copy_from_slice(&data)
                }
                _ => {
                    result = Err(EnclaveError::GenericError(format!(
                        "Could not read PCR{index}"
                    )));
                    break;
                }
            }
        }
        driver::nsm_exit(fd);
        result.map(|_| Self(pcrs))
    }

    fn append_to(&self, id: &mut Vec<u8>) {
        for pcr in &self.0 {
            id.extend_from_slice(pcr);
        }
    }
}

pub fn seed_id(pcrs: &ImagePcrs, pk: &[u8; ED25519_PK_BYTES]) -> Vec<u8> {
    let mut id = SEED_ID_PREFIX.to_vec();
    pcrs.append_to(&mut id);
    id.extend_from_slice(pk);
    id
}

/// Seals the seed to this image and its own key with every configured Seal key server; returns hex BCS.
pub fn seal_seed(keys: &EnclaveKeys, pcrs: &ImagePcrs) -> Result<String, EnclaveError> {
    if SEAL_CONFIG.original_package_id == Address::ZERO {
        return Err(EnclaveError::GenericError(
            "Seal package is not configured".to_string(),
        ));
    }
    let threshold = u8::try_from(SEAL_CONFIG.key_servers.len())
        .map_err(|_| EnclaveError::GenericError("Too many Seal key servers".to_string()))?;
    let (encrypted, _) = seal_encrypt(
        SEAL_CONFIG.original_package_id,
        seed_id(pcrs, &keys.ed25519_pk()),
        SEAL_CONFIG.key_servers.clone(),
        &IBEPublicKeys::BonehFranklinBLS12381(SEAL_CONFIG.public_keys.clone()),
        threshold,
        EncryptionInput::Aes256Gcm {
            data: keys.seed.to_vec(),
            aad: None,
        },
    )
    .map_err(|_| EnclaveError::GenericError("Failed to seal the key seed".to_string()))?;
    let bytes = bcs::to_bytes(&encrypted)
        .map_err(|_| EnclaveError::GenericError("Failed to encode the sealed seed".to_string()))?;
    Ok(Hex::encode(bytes))
}

/// Reads a sealed seed and checks it is a seed identity of the configured package and this image.
pub fn parse_sealed_seed(hex: &str, pcrs: &ImagePcrs) -> Result<EncryptedObject, EnclaveError> {
    let bytes = decode_hex_bounded(hex, MAX_SEALED_SEED_BYTES, "sealedSeed")?;
    let encrypted: EncryptedObject = bcs::from_bytes(&bytes)
        .map_err(|_| EnclaveError::GenericError("Invalid sealed seed".to_string()))?;
    if encrypted.package_id != SEAL_CONFIG.original_package_id {
        return Err(EnclaveError::GenericError(
            "Sealed seed belongs to another Seal package".to_string(),
        ));
    }
    let mut image_prefix = SEED_ID_PREFIX.to_vec();
    pcrs.append_to(&mut image_prefix);
    if encrypted.id.len() != SEED_ID_BYTES || !encrypted.id.starts_with(&image_prefix) {
        return Err(EnclaveError::GenericError(
            "Sealed seed is not a seed of this image".to_string(),
        ));
    }
    Ok(encrypted)
}

/// A shared Sui object the host names for the Seal request.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "camelCase")]
pub struct SharedRef {
    pub object_id: String,
    pub initial_shared_version: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "camelCase")]
pub struct RestoreInitRequest {
    /// The `AttestedKey` of the key the seed belongs to.
    pub owner: SharedRef,
    /// The `AttestedKey` of this boot's key.
    pub requester: SharedRef,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreInitResponse {
    pub encoded_request: String,
    pub boot_sui_address: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "camelCase")]
pub struct RestoreCompleteRequest {
    pub seal_responses: String,
}

/// Recovery of a sealed seed with this boot's own key, one Seal request at a time.
pub struct SeedRestore {
    sealed: EncryptedObject,
    boot: EnclaveKeys,
    pcrs: ImagePcrs,
    session: std::sync::Mutex<Option<(ElGamalSecretKey, Instant)>>,
}

impl SeedRestore {
    pub fn new(sealed: EncryptedObject, boot: EnclaveKeys, pcrs: ImagePcrs) -> Self {
        Self {
            sealed,
            boot,
            pcrs,
            session: std::sync::Mutex::new(None),
        }
    }

    pub fn boot(&self) -> &EnclaveKeys {
        &self.boot
    }

    /// The key-server request asking for the seed's key as this boot's key; a new call replaces the last.
    pub fn init(&self, req: &RestoreInitRequest) -> Result<RestoreInitResponse, EnclaveError> {
        let owner = Address::from_str(&req.owner.object_id)
            .map_err(|_| EnclaveError::GenericError("Invalid owner object id".to_string()))?;
        let requester = Address::from_str(&req.requester.object_id)
            .map_err(|_| EnclaveError::GenericError("Invalid requester object id".to_string()))?;
        let ptb = seed_seal_approve_ptb(
            SEAL_CONFIG.package_id,
            &self.sealed.id,
            (owner, req.owner.initial_shared_version),
            (requester, req.requester.initial_shared_version),
        )?;

        let wallet = SuiEd25519PrivateKey::new(self.boot.seed);
        let boot_address = wallet.public_key().derive_address();
        let session = Ed25519KeyPair::generate(&mut thread_rng());
        let creation_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| EnclaveError::GenericError(format!("Clock error: {e}")))?
            .as_millis() as u64;
        let ttl_min: u16 = 10;
        let message = signed_message(
            SEAL_CONFIG.original_package_id.to_string(),
            session.public(),
            creation_time,
            ttl_min,
        );
        let signature = wallet
            .sign_personal_message(&PersonalMessage(message.as_bytes().into()))
            .map_err(|e| EnclaveError::GenericError(format!("Failed to sign certificate: {e}")))?;
        let certificate = Certificate {
            user: boot_address,
            session_vk: session.public().clone(),
            creation_time,
            ttl_min,
            signature,
            mvr_name: None,
        };

        let (enc_secret, enc_key, enc_verification_key) = genkey(&mut thread_rng());
        let request_signature =
            session.sign(&signed_request(&ptb, &enc_key, &enc_verification_key));
        let ptb_bytes = bcs::to_bytes(&ptb)
            .map_err(|e| EnclaveError::GenericError(format!("Failed to serialize PTB: {e}")))?;
        let fetch_request = FetchKeyRequest {
            ptb: Base64::encode(&ptb_bytes),
            enc_key,
            enc_verification_key,
            request_signature,
            certificate,
        };
        let encoded_request =
            Hex::encode(bcs::to_bytes(&fetch_request).map_err(|e| {
                EnclaveError::GenericError(format!("Failed to encode request: {e}"))
            })?);
        *self
            .session
            .lock()
            .map_err(|_| EnclaveError::GenericError("Restore session poisoned".to_string()))? =
            Some((enc_secret, Instant::now()));
        Ok(RestoreInitResponse {
            encoded_request,
            boot_sui_address: boot_address.to_string(),
        })
    }

    /// Decrypts the seed from the key servers' answers and accepts it only if the sealed identity
    /// names this image and the seed's own key: Seal releases that identity only for a key this
    /// image attested, so a seed someone else made is refused.
    pub fn complete(&self, req: &RestoreCompleteRequest) -> Result<EnclaveKeys, EnclaveError> {
        let (enc_secret, created) = self
            .session
            .lock()
            .map_err(|_| EnclaveError::GenericError("Restore session poisoned".to_string()))?
            .take()
            .ok_or_else(|| EnclaveError::GenericError("No pending restore request".to_string()))?;
        if created.elapsed() > SESSION_TTL {
            return Err(EnclaveError::GenericError(
                "Restore request expired".to_string(),
            ));
        }
        let resp_bytes = decode_hex_bounded(
            &req.seal_responses,
            MAX_SEED_RESPONSES_BYTES,
            "sealResponses",
        )?;
        let responses: Vec<(Address, FetchKeyResponse)> = bcs::from_bytes(&resp_bytes)
            .map_err(|_| EnclaveError::GenericError("Invalid sealResponses BCS".to_string()))?;
        let keys = decrypt_seal_responses(&enc_secret, &responses, &SEAL_CONFIG.server_pk_map)
            .map_err(|_| {
                EnclaveError::GenericError("Failed to decrypt Seal responses".to_string())
            })?;
        let plaintext = seal_decrypt_object(&self.sealed, &keys, &SEAL_CONFIG.server_pk_map)
            .map_err(|_| {
                EnclaveError::GenericError("Failed to decrypt the sealed seed".to_string())
            })?;
        accept_seed(&self.sealed, &plaintext, &self.pcrs)
    }
}

/// The seed inside `sealed` is accepted only when it was sealed to this image and its own key.
pub fn accept_seed(
    sealed: &EncryptedObject,
    plaintext: &[u8],
    pcrs: &ImagePcrs,
) -> Result<EnclaveKeys, EnclaveError> {
    let seed: [u8; 32] = plaintext
        .try_into()
        .map_err(|_| EnclaveError::GenericError("Sealed seed has the wrong length".to_string()))?;
    let keys = EnclaveKeys::from_seed(seed)?;
    if sealed.id != seed_id(pcrs, &keys.ed25519_pk()) {
        return Err(EnclaveError::GenericError(
            "Sealed seed does not belong to its identity".to_string(),
        ));
    }
    Ok(keys)
}

/// Builds `blindpoc_poc::enclave_seed::seal_approve(id, owner, requester)`.
pub fn seed_seal_approve_ptb(
    package_id: Address,
    seal_id: &[u8],
    owner: (Address, u64),
    requester: (Address, u64),
) -> Result<ProgrammableTransaction, EnclaveError> {
    let id_input = Input::Pure {
        value: bcs::to_bytes(&seal_id.to_vec())
            .map_err(|e| EnclaveError::GenericError(format!("Failed to serialize seal id: {e}")))?,
    };
    let shared = |(object_id, initial_shared_version): (Address, u64)| Input::Shared {
        object_id,
        initial_shared_version,
        mutable: false,
    };
    Ok(ProgrammableTransaction {
        inputs: vec![id_input, shared(owner), shared(requester)],
        commands: vec![Command::MoveCall(MoveCall {
            package: package_id,
            module: Identifier::new("enclave_seed")
                .map_err(|e| EnclaveError::GenericError(format!("Invalid module id: {e}")))?,
            function: Identifier::new("seal_approve")
                .map_err(|e| EnclaveError::GenericError(format!("Invalid function id: {e}")))?,
            type_arguments: vec![],
            arguments: vec![Argument::Input(0), Argument::Input(1), Argument::Input(2)],
        })],
    })
}
