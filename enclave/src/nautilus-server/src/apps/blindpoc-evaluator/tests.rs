// Copyright (c) 2026 BlindPoC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::build_evaluator_router;
use fastcrypto::ed25519::{Ed25519KeyPair, Ed25519PrivateKey, Ed25519Signature};
use fastcrypto::encoding::{Base64, Encoding, Hex};
use fastcrypto::groups::bls12381::G2Element;
use fastcrypto::groups::GroupElement;
use fastcrypto::hash::{Blake2b256, HashFunction, Keccak256, Sha256};
use fastcrypto::secp256k1::recoverable::Secp256k1RecoverableSignature;
use fastcrypto::secp256k1::Secp256k1KeyPair;
use fastcrypto::traits::{KeyPair, RecoverableSignature, ToFromBytes, VerifyingKey};
use seal_sdk::types::FetchKeyRequest;
use seal_sdk::EncryptedObject;
use serde::Deserialize;
use serde_json::Value;
use std::sync::Arc;
use sui_crypto::ed25519::Ed25519PrivateKey as SuiEd25519PrivateKey;
use sui_sdk_types::{Argument, Command, Input, ProgrammableTransaction};

const PARITY_FIXTURES_JSON: &str = include_str!("../../../../../parity/fixtures/cases.json");
const VAULT_SPEC_JSON: &str =
    include_str!("../../../../../parity/fixtures/vulnerable-vault-spec.json");

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ParityTrace {
    index: usize,
    phase: String,
    caller: String,
    ok: bool,
    gas_used: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ParityExpected {
    broken: bool,
    target_balance: String,
    total_claims: String,
    attacker_profit: String,
    trace: Vec<ParityTrace>,
}

#[derive(Deserialize)]
struct ParityCase {
    name: String,
    poc: Value,
    expected: ParityExpected,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ParityInvalidCase {
    name: String,
    known_callers: Vec<String>,
    poc: Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ParityFixtures {
    spec: Value,
    cases: Vec<ParityCase>,
    invalid_cases: Vec<ParityInvalidCase>,
}

fn test_state() -> Arc<AppState> {
    let mut seed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut seed);
    let priv_key = Ed25519PrivateKey::from_bytes(&seed).expect("valid seed");
    Arc::new(AppState {
        eph_kp: Ed25519KeyPair::from(priv_key),
        evm_kp: Secp256k1KeyPair::generate(&mut rand::thread_rng()),
        sui_kp_bytes: seed,
        eval_semaphore: Arc::new(tokio::sync::Semaphore::new(2)),
        api_key: String::new(),
    })
}

fn recover_eip712_signer(domain_sep: [u8; 32], struct_hash: [u8; 32], sig_hex: &str) -> String {
    let mut raw = Hex::decode(sig_hex.trim_start_matches("0x")).expect("valid hex sig");
    assert_eq!(raw.len(), 65);
    assert!(raw[64] == 27 || raw[64] == 28);
    raw[64] -= 27;

    let rec_sig =
        Secp256k1RecoverableSignature::from_bytes(&raw).expect("valid recoverable signature");
    let input = eip712::eip712_signing_input(domain_sep, struct_hash);
    let recovered_pk = rec_sig
        .recover_with_hash::<Keccak256>(&input)
        .expect("recovery should succeed");
    eip712::evm_address_from_pubkey(&recovered_pk)
}

#[test]
fn test_parity_with_ts_fixtures() {
    let fixtures: ParityFixtures =
        serde_json::from_str(PARITY_FIXTURES_JSON).expect("valid parity cases.json");
    let spec_bytes = serde_json::to_vec(&fixtures.spec).expect("serialize spec");
    let spec = runner::parse_spec(&spec_bytes).expect("parse spec");
    let known_callers: Vec<String> = spec.accounts.keys().cloned().collect();

    for case in &fixtures.cases {
        let poc_bytes = serde_json::to_vec(&case.poc).expect("serialize poc");
        let poc = runner::parse_poc(&poc_bytes, &known_callers)
            .unwrap_or_else(|e| panic!("case {} parse failed: {e}", case.name));
        let res = runner::run_poc(&spec, &poc)
            .unwrap_or_else(|e| panic!("case {} run failed: {e}", case.name));

        assert_eq!(
            res.broken, case.expected.broken,
            "case {} broken",
            case.name
        );
        assert_eq!(
            res.target_balance.to_string(),
            case.expected.target_balance,
            "case {} targetBalance",
            case.name
        );
        assert_eq!(
            res.total_claims.to_string(),
            case.expected.total_claims,
            "case {} totalClaims",
            case.name
        );
        assert_eq!(
            res.attacker_profit.to_string(),
            case.expected.attacker_profit,
            "case {} attackerProfit",
            case.name
        );
        assert_eq!(
            res.trace.len(),
            case.expected.trace.len(),
            "case {} trace len",
            case.name
        );

        // First-touch steps match TS @ethereumjs/evm gasUsed identically, while subsequent steps
        // follow standard per-transaction Osaka EIP-2929/EIP-2200 gas accounting in revm.
        let expected_revm_gas: &[u64] = match case.name.as_str() {
            "fake_poc" => &[23_871, 23_871, 29_766, 13_810],
            "real_exploit" => &[23_871, 23_871, 7_866, 7_866, 7_866, 7_866, 13_810],
            "reverted_step" => &[23_871, 2_437],
            "max_steps" => &[
                23_871, 7_066, 7_066, 7_066, 7_066, 7_066, 7_066, 7_066, 7_066, 7_066, 7_066,
                7_066, 7_066, 7_066, 7_066, 7_066, 7_066,
            ],
            other => panic!("unexpected parity fixture case: {other}"),
        };
        assert_eq!(res.trace.len(), expected_revm_gas.len());

        for (step_idx, ((got, exp), &exp_gas)) in res
            .trace
            .iter()
            .zip(case.expected.trace.iter())
            .zip(expected_revm_gas.iter())
            .enumerate()
        {
            assert_eq!(got.index, exp.index, "case {} step index", case.name);
            assert_eq!(
                got.phase.as_str(),
                exp.phase,
                "case {} step phase",
                case.name
            );
            assert_eq!(got.caller, exp.caller, "case {} step caller", case.name);
            assert_eq!(got.ok, exp.ok, "case {} step ok", case.name);
            assert_eq!(
                got.gas_used, exp_gas,
                "case {} step {} ({}) revm gasUsed",
                case.name, exp.index, exp.phase
            );
            // First-touch setup 0 and poc 0 match TS gasUsed identically.
            if step_idx <= 1 {
                assert_eq!(
                    got.gas_used.to_string(),
                    exp.gas_used,
                    "case {} first-touch step {} ({}) must match TS gasUsed",
                    case.name,
                    exp.index,
                    exp.phase
                );
            }
        }
    }

    for invalid in &fixtures.invalid_cases {
        let poc_bytes = serde_json::to_vec(&invalid.poc).expect("serialize invalid poc");
        let res = runner::parse_poc(&poc_bytes, &invalid.known_callers);
        assert!(
            res.is_err(),
            "expected invalid case {} to be rejected",
            invalid.name
        );
    }
}

#[test]
fn test_eip712_vector_matches_interface() {
    let typehash = eip712::verdict_typehash();
    assert_eq!(
        format!("0x{}", Hex::encode(typehash)),
        "0x59fdadb6d19230785b44660fb3bc093be50da27e23c33b97a0e4989b9dcefe65"
    );

    let chain_id = 5_042_002u64;
    let verifying_contract =
        eip712::parse_fixed_hex_20("0x000000000000000000000000000000000000bEEF")
            .expect("valid contract");
    let domain_sep = eip712::domain_separator(chain_id, verifying_contract);
    assert_eq!(
        format!("0x{}", Hex::encode(domain_sep)),
        "0xbdd8ab6814471130391e2276262123c6a1a26a3d6b4beaa863f504d3d4fd120e"
    );

    let struct_hash = eip712::verdict_struct_hash(
        U256::from(7u64),
        [0x11u8; 32],
        [0x22u8; 32],
        true,
        [0x33u8; 32],
    );
    assert_eq!(
        format!("0x{}", Hex::encode(struct_hash)),
        "0x6fed32dcc996ab2f630180078bc31067caa34353c97bddd26ad6854dad0f9ace"
    );

    let digest = eip712::eip712_digest(domain_sep, struct_hash);
    assert_eq!(
        format!("0x{}", Hex::encode(digest)),
        "0x10e93104eb2767e38c65a820fa9b4c03cb7e9b14b94d4b86c78aa13a228f2d54"
    );

    let state = test_state();
    let (signed_digest, sig_bytes) =
        eip712::sign_verdict(&state.evm_kp, domain_sep, struct_hash).expect("sign should succeed");
    assert_eq!(signed_digest, digest);
    assert!(sig_bytes[64] == 27 || sig_bytes[64] == 28);

    let sig_hex = format!("0x{}", Hex::encode(sig_bytes));
    let recovered = recover_eip712_signer(domain_sep, struct_hash, &sig_hex);
    assert_eq!(recovered, eip712::evm_address_from_keypair(&state.evm_kp));
}

#[tokio::test]
async fn test_evaluate_plaintext_and_canonical_verdict() {
    let fixtures: ParityFixtures =
        serde_json::from_str(PARITY_FIXTURES_JSON).expect("valid parity cases.json");
    let real_case = fixtures
        .cases
        .iter()
        .find(|c| c.name == "real_exploit")
        .expect("real_exploit fixture");
    let fake_case = fixtures
        .cases
        .iter()
        .find(|c| c.name == "fake_poc")
        .expect("fake_poc fixture");

    let state = test_state();
    let spec_hash = eip712::keccak256(VAULT_SPEC_JSON.as_bytes());
    let description = format!("blindpoc pool 0 spec 0x{}", Hex::encode(spec_hash));
    let chain_id = 5_042_002u64;
    let verifying_contract = "0x000000000000000000000000000000000000bEEF";
    let contract_bytes = eip712::parse_fixed_hex_20(verifying_contract).unwrap();

    // 1. Valid exploit -> pass = true
    let poc_bytes = serde_json::to_vec(&real_case.poc).unwrap();
    let deliverable = format!("0x{}", Hex::encode(Sha256::digest(&poc_bytes).digest));
    let resp = evaluate_plaintext_bytes(
        &state,
        EvaluatePlaintextInput {
            job_id_str: "7",
            description: &description,
            deliverable_hex: &deliverable,
            spec_json: VAULT_SPEC_JSON,
            chain_id,
            verifying_contract_hex: verifying_contract,
            poc_bytes: &poc_bytes,
        },
    )
    .await
    .expect("real exploit evaluation should succeed");

    assert!(resp.verdict.pass);
    assert_eq!(resp.verdict.target_balance, "0");
    assert_eq!(resp.verdict.total_claims, "15000000000000000000");
    assert_eq!(resp.verdict.attacker_profit, "10000000000000000000");
    assert_eq!(
        resp.evm_address,
        eip712::evm_address_from_keypair(&state.evm_kp)
    );

    // Canonical verdict JSON: compact, no exploit calldata, exact hash.
    assert!(!resp.verdict_json.contains(' '));
    assert!(!resp.verdict_json.contains('\n'));
    assert!(!resp.verdict_json.contains("caller"));
    assert!(!resp.verdict_json.contains("data"));
    assert!(!resp.verdict_json.contains("d0e30db0"));
    assert!(!resp.verdict_json.contains("a9059cbb"));

    let full_resp_json = serde_json::to_string(&resp).unwrap();
    assert!(!full_resp_json.contains("d0e30db0"));
    assert!(!full_resp_json.contains("a9059cbb"));

    let expected_vh = format!(
        "0x{}",
        Hex::encode(eip712::keccak256(resp.verdict_json.as_bytes()))
    );
    assert_eq!(resp.verdict_hash, expected_vh);
    assert_ne!(
        resp.verdict_hash,
        "0x0000000000000000000000000000000000000000000000000000000000000000"
    );

    let domain_sep = eip712::domain_separator(chain_id, contract_bytes);
    let struct_hash = eip712::verdict_struct_hash(
        U256::from(7u64),
        eip712::parse_fixed_hex_32(&deliverable).unwrap(),
        eip712::keccak256(description.as_bytes()),
        true,
        eip712::parse_fixed_hex_32(&resp.verdict_hash).unwrap(),
    );
    assert_eq!(
        resp.digest,
        format!(
            "0x{}",
            Hex::encode(eip712::eip712_digest(domain_sep, struct_hash))
        )
    );
    assert_eq!(
        recover_eip712_signer(domain_sep, struct_hash, &resp.signature),
        resp.evm_address
    );

    // 2. Fake PoC -> pass = false
    let fake_bytes = serde_json::to_vec(&fake_case.poc).unwrap();
    let fake_deliv = format!("0x{}", Hex::encode(Sha256::digest(&fake_bytes).digest));
    let fake_resp = evaluate_plaintext_bytes(
        &state,
        EvaluatePlaintextInput {
            job_id_str: "8",
            description: &description,
            deliverable_hex: &fake_deliv,
            spec_json: VAULT_SPEC_JSON,
            chain_id,
            verifying_contract_hex: verifying_contract,
            poc_bytes: &fake_bytes,
        },
    )
    .await
    .expect("fake poc evaluation should succeed");
    assert!(!fake_resp.verdict.pass);
    assert_eq!(fake_resp.verdict.attacker_profit, "-500000000000000000");

    // 3. Deliverable mismatch -> rejected
    let bad_deliv = "0x0000000000000000000000000000000000000000000000000000000000000001";
    let deliv_err = evaluate_plaintext_bytes(
        &state,
        EvaluatePlaintextInput {
            job_id_str: "7",
            description: &description,
            deliverable_hex: bad_deliv,
            spec_json: VAULT_SPEC_JSON,
            chain_id,
            verifying_contract_hex: verifying_contract,
            poc_bytes: &poc_bytes,
        },
    )
    .await;
    assert!(deliv_err.is_err());
}

#[test]
fn test_description_parser_strictness() {
    let ok_zero =
        "blindpoc pool 0 spec 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    assert_eq!(
        eip712::parse_spec_hash_from_description(ok_zero).unwrap(),
        [0xaa; 32]
    );
    let ok_num =
        "blindpoc pool 123 spec 0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    assert!(eip712::parse_spec_hash_from_description(ok_num).is_ok());

    let bad_cases = [
        "blindpoc pool 01 spec 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "blindpoc pool 0 spec 0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "blindpoc pool 0 spec 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
        "blindpoc pool 0 spec 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ",
        " blindpoc pool 0 spec 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "blindpoc pool -1 spec 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "blindpoc pool 0 spec aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "blindpoc pool 0 spec 0xaaaa",
        "wrong pool 0 spec 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ];
    for bad in bad_cases {
        assert!(
            eip712::parse_spec_hash_from_description(bad).is_err(),
            "expected description to be rejected: {bad:?}"
        );
    }
}

#[test]
fn test_enclave_sui_address_matches_eph_kp() {
    let state = test_state();
    let sui_priv = SuiEd25519PrivateKey::new(state.sui_kp_bytes);
    assert_eq!(
        state.eph_kp.public().as_bytes(),
        sui_priv.public_key().as_bytes()
    );

    let mut hash_input = vec![0x00u8];
    hash_input.extend_from_slice(state.eph_kp.public().as_bytes());
    let expected = Blake2b256::digest(&hash_input).digest;
    assert_eq!(
        seal::enclave_sui_address(&state.sui_kp_bytes).inner(),
        &expected
    );
}

#[tokio::test]
async fn test_seal_init_fetch_and_local_encrypt_binding() {
    let state = test_state();
    let file_id = "0x1111111111111111111111111111111111111111111111111111111111111111";
    let mut seal_id = vec![0xabu8; 32];
    seal_id.push(3u8);
    seal_id.extend_from_slice(&[0xcdu8; 16]);
    let seal_id_hex = format!("0x{}", Hex::encode(&seal_id));

    let resp = seal::init_seal_fetch_inner(
        &state.sui_kp_bytes,
        InitSealFetchRequest {
            file_id: file_id.to_string(),
            initial_shared_version: 42,
            seal_id: seal_id_hex.clone(),
        },
    )
    .await
    .expect("init_seal_fetch should succeed");

    assert_eq!(
        resp.enclave_sui_address,
        seal::enclave_sui_address(&state.sui_kp_bytes).to_string()
    );

    let req_bytes = Hex::decode(&resp.encoded_request).expect("valid encoded request hex");
    let fetch_req: FetchKeyRequest =
        bcs::from_bytes(&req_bytes).expect("valid FetchKeyRequest BCS");
    assert_eq!(
        fetch_req.certificate.user,
        seal::enclave_sui_address(&state.sui_kp_bytes)
    );

    let ptb_bytes = Base64::decode(&fetch_req.ptb).expect("valid base64 ptb");
    let ptb: ProgrammableTransaction = bcs::from_bytes(&ptb_bytes).expect("valid ptb bcs");
    assert_eq!(ptb.commands.len(), 1);
    match &ptb.commands[0] {
        Command::MoveCall(mc) => {
            assert_eq!(mc.package, seal::SEAL_CONFIG.package_id);
            assert_eq!(mc.module.as_str(), "recipient_file");
            assert_eq!(mc.function.as_str(), "seal_approve_with_prefix");
            assert_eq!(mc.arguments, vec![Argument::Input(0), Argument::Input(1)]);
        }
        other => panic!("unexpected command: {other:?}"),
    }
    match &ptb.inputs[0] {
        Input::Pure { value } => {
            assert_eq!(*value, bcs::to_bytes(&seal_id).unwrap());
        }
        other => panic!("unexpected input 0: {other:?}"),
    }
    match &ptb.inputs[1] {
        Input::Shared {
            object_id,
            initial_shared_version,
            mutable,
        } => {
            assert_eq!(object_id.to_string(), file_id);
            assert_eq!(*initial_shared_version, 42);
            assert!(!mutable);
        }
        other => panic!("unexpected input 1: {other:?}"),
    }

    // Construct a BCS EncryptedObject matching Morse original_package_id + seal_id.
    let mut enc_bcs = Vec::new();
    enc_bcs.extend_from_slice(&bcs::to_bytes(&0u8).unwrap());
    enc_bcs.extend_from_slice(&bcs::to_bytes(&seal::SEAL_CONFIG.original_package_id).unwrap());
    enc_bcs.extend_from_slice(&bcs::to_bytes(&seal_id).unwrap());
    let services: Vec<(sui_sdk_types::Address, u8)> = seal::SEAL_CONFIG
        .key_servers
        .iter()
        .enumerate()
        .map(|(i, addr)| (*addr, i as u8))
        .collect();
    enc_bcs.extend_from_slice(&bcs::to_bytes(&services).unwrap());
    enc_bcs.extend_from_slice(&bcs::to_bytes(&2u8).unwrap());
    // IBEEncryptions::BonehFranklinBLS12381 (variant 0)
    enc_bcs.push(0u8);
    enc_bcs.extend_from_slice(&bcs::to_bytes(&G2Element::generator()).unwrap());
    let shares: Vec<[u8; 32]> = vec![[0u8; 32]; services.len()];
    enc_bcs.extend_from_slice(&bcs::to_bytes(&shares).unwrap());
    enc_bcs.extend_from_slice(&bcs::to_bytes(&[0u8; 32]).unwrap());
    // Ciphertext::Aes256Gcm (variant 0)
    enc_bcs.push(0u8);
    enc_bcs.extend_from_slice(&bcs::to_bytes(&vec![1u8, 2, 3, 4]).unwrap());
    enc_bcs.extend_from_slice(&bcs::to_bytes(&Option::<Vec<u8>>::None).unwrap());

    let encrypted_obj: EncryptedObject =
        bcs::from_bytes(&enc_bcs).expect("valid EncryptedObject BCS");
    assert_eq!(
        encrypted_obj.package_id,
        seal::SEAL_CONFIG.original_package_id
    );
    assert_eq!(encrypted_obj.id, seal_id);

    let enc_hex = Hex::encode(&enc_bcs);
    let empty_resp_hex = Hex::encode(
        bcs::to_bytes(&Vec::<(
            sui_sdk_types::Address,
            seal_sdk::types::FetchKeyResponse,
        )>::new())
        .unwrap(),
    );

    // Mismatched seal_id must be rejected even with valid ElGamal secret.
    let (elgamal_sk, _, _): (
        seal_sdk::ElGamalSecretKey,
        seal_sdk::types::ElGamalPublicKey,
        seal_sdk::types::ElgamalVerificationKey,
    ) = seal_sdk::genkey(&mut rand::thread_rng());
    let wrong_id = seal::decrypt_with_session(&elgamal_sk, &[0x99u8; 4], &enc_hex, &empty_resp_hex);
    assert!(wrong_id.is_err());

    // First decrypt consumes the one-time session (fails due to empty key responses).
    let first = seal::decrypt_poc_bytes(&resp.request_id, &enc_hex, &empty_resp_hex).await;
    assert!(first.is_err());

    // Second attempt with same request_id must be rejected as consumed.
    let second = seal::decrypt_poc_bytes(&resp.request_id, &enc_hex, &empty_resp_hex).await;
    assert!(second.is_err());
}

#[tokio::test]
async fn test_seal_session_cap_64() {
    let state = test_state();
    let sessions = tokio::sync::RwLock::new(std::collections::HashMap::new());
    let file_id = "0x1111111111111111111111111111111111111111111111111111111111111111";

    for _ in 0..seal::MAX_PENDING_SESSIONS {
        seal::init_seal_fetch_with_sessions(
            &state.sui_kp_bytes,
            &sessions,
            InitSealFetchRequest {
                file_id: file_id.to_string(),
                initial_shared_version: 1,
                seal_id: "0x010302".to_string(),
            },
        )
        .await
        .expect("session within cap must succeed");
    }

    let overflow = seal::init_seal_fetch_with_sessions(
        &state.sui_kp_bytes,
        &sessions,
        InitSealFetchRequest {
            file_id: file_id.to_string(),
            initial_shared_version: 1,
            seal_id: "0x010302".to_string(),
        },
    )
    .await;
    assert!(
        overflow.is_err(),
        "65th concurrent session must be rejected"
    );
}

#[test]
fn test_boundary_caps_n_and_n_plus_1() {
    let callers = vec!["attacker".to_string()];
    let spec_hash_hex = "0x8ce6b5454b648e2c62b5eab55701386034c790b92bfbb09b1699e25cf264d2d8";

    // N = MAX_STEPS (16), N = MAX_DATA_BYTES (8192) -> accepted
    let max_data = format!("0x{}", "00".repeat(runner::MAX_DATA_BYTES));
    let max_steps_poc = serde_json::json!({
        "specHash": spec_hash_hex,
        "steps": (0..runner::MAX_STEPS)
            .map(|_| serde_json::json!({"caller": "attacker", "data": max_data, "value": "0"}))
            .collect::<Vec<_>>()
    });
    assert!(runner::parse_poc(&serde_json::to_vec(&max_steps_poc).unwrap(), &callers).is_ok());

    // N + 1 steps -> rejected
    let too_many_steps = serde_json::json!({
        "specHash": spec_hash_hex,
        "steps": (0..=runner::MAX_STEPS)
            .map(|_| serde_json::json!({"caller": "attacker", "data": "0x", "value": "0"}))
            .collect::<Vec<_>>()
    });
    assert!(runner::parse_poc(&serde_json::to_vec(&too_many_steps).unwrap(), &callers).is_err());

    // N + 1 data bytes -> rejected
    let over_data = format!("0x{}", "00".repeat(runner::MAX_DATA_BYTES + 1));
    let over_data_poc = serde_json::json!({
        "specHash": spec_hash_hex,
        "steps": [{"caller": "attacker", "data": over_data, "value": "0"}]
    });
    assert!(runner::parse_poc(&serde_json::to_vec(&over_data_poc).unwrap(), &callers).is_err());

    // Spec size cap -> rejected at MAX_SPEC_BYTES + 1
    let oversized_spec = vec![b' '; runner::MAX_SPEC_BYTES + 1];
    assert!(runner::parse_spec(&oversized_spec).is_err());
}

#[tokio::test]
async fn test_t01_recorder_spec_rejected_without_leak() {
    let fixtures: ParityFixtures =
        serde_json::from_str(PARITY_FIXTURES_JSON).expect("valid parity cases.json");
    let real_case = fixtures
        .cases
        .iter()
        .find(|c| c.name == "real_exploit")
        .expect("real_exploit fixture");
    let poc_bytes = serde_json::to_vec(&real_case.poc).unwrap();
    let deliverable = format!("0x{}", Hex::encode(Sha256::digest(&poc_bytes).digest));

    // Recorder contract: fallback runs SSTORE(0, CALLDATALOAD(0)); balanceOf(address) returns SLOAD(0).
    let recorder_code =
        "0x601c600a5f39601c5ff35f3560e01c6370a08231146013575f355f55005b5f545f5260205ff3";
    let recorder_spec_val = serde_json::json!({
        "targetCreationCode": recorder_code,
        "deployer": "0x00000000000000000000000000000000000000d0",
        "accounts": {
            "attacker": {
                "address": "0x2000000000000000000000000000000000000002",
                "balance": "100000000000000000000"
            }
        },
        "setup": [],
        "attacker": "attacker"
    });
    let recorder_spec_json = serde_json::to_string(&recorder_spec_val).unwrap();
    let recorder_spec_hash = eip712::keccak256(recorder_spec_json.as_bytes());
    let recorder_description =
        format!("blindpoc pool 0 spec 0x{}", Hex::encode(recorder_spec_hash));

    // First confirm the recorder spec would leak calldata if executed directly without T-01 check.
    let parsed_recorder_spec = runner::parse_spec(recorder_spec_json.as_bytes()).unwrap();
    let parsed_poc =
        runner::parse_poc(&poc_bytes, &["attacker".to_string()]).expect("valid v2.1 poc");
    let leaked = runner::run_poc(&parsed_recorder_spec, &parsed_poc).expect("recorder runs");
    assert!(
        !leaked.total_claims.is_zero(),
        "recorder balanceOf captures non-zero calldata word"
    );

    // Full evaluator entry point must reject before parsing/running the recorder spec.
    let state = test_state();
    let err = evaluate_plaintext_bytes(
        &state,
        EvaluatePlaintextInput {
            job_id_str: "9",
            description: &recorder_description,
            deliverable_hex: &deliverable,
            spec_json: &recorder_spec_json,
            chain_id: 5_042_002,
            verifying_contract_hex: "0x000000000000000000000000000000000000bEEF",
            poc_bytes: &poc_bytes,
        },
    )
    .await
    .expect_err("T-01 must reject recorder spec with mismatched poc.specHash");

    let msg = format!("{err:?}");
    assert!(msg.contains("PoC specHash does not match description specHash"));
    for leaked_field in [
        "totalClaims",
        "targetBalance",
        "attackerProfit",
        "trace",
        "2e1a7d4d",
        "d0e30db0",
        "a9059cbb",
    ] {
        assert!(!msg.contains(leaked_field), "error leaked {leaked_field}");
    }

    // Even a spec omitting `attacker` must fail with the exact same specHash error (no caller oracle).
    let probe_spec_json = serde_json::to_string(&serde_json::json!({
        "targetCreationCode": recorder_code,
        "deployer": "0x00000000000000000000000000000000000000d0",
        "accounts": {
            "probe": {
                "address": "0x2000000000000000000000000000000000000002",
                "balance": "10"
            }
        },
        "setup": [],
        "attacker": "probe"
    }))
    .unwrap();
    let probe_hash = eip712::keccak256(probe_spec_json.as_bytes());
    let probe_desc = format!("blindpoc pool 0 spec 0x{}", Hex::encode(probe_hash));
    let probe_err = evaluate_plaintext_bytes(
        &state,
        EvaluatePlaintextInput {
            job_id_str: "10",
            description: &probe_desc,
            deliverable_hex: &deliverable,
            spec_json: &probe_spec_json,
            chain_id: 5_042_002,
            verifying_contract_hex: "0x000000000000000000000000000000000000bEEF",
            poc_bytes: &poc_bytes,
        },
    )
    .await
    .expect_err("caller-probing spec must return identical specHash mismatch error");
    assert_eq!(format!("{probe_err:?}"), msg);
}

#[test]
fn test_t01_poc_v21_spec_hash_validation() {
    let callers = vec!["attacker".to_string()];
    let step = serde_json::json!({"caller": "attacker", "data": "0x", "value": "0"});
    let valid_hash = "0x8ce6b5454b648e2c62b5eab55701386034c790b92bfbb09b1699e25cf264d2d8";
    let expected = [
        0x8c, 0xe6, 0xb5, 0x45, 0x4b, 0x64, 0x8e, 0x2c, 0x62, 0xb5, 0xea, 0xb5, 0x57, 0x01, 0x38,
        0x60, 0x34, 0xc7, 0x90, 0xb9, 0x2b, 0xfb, 0xb0, 0x9b, 0x16, 0x99, 0xe2, 0x5c, 0xf2, 0x64,
        0xd2, 0xd8,
    ];

    let ok_poc = serde_json::to_vec(&serde_json::json!({
        "specHash": valid_hash,
        "steps": [step]
    }))
    .unwrap();
    assert!(runner::parse_poc_for_spec(&ok_poc, expected, &callers).is_ok());

    let bad_pocs = [
        // Missing specHash (v1 format)
        serde_json::json!({"steps": [step]}),
        // Uppercase hex
        serde_json::json!({"specHash": valid_hash.to_ascii_uppercase(), "steps": [step]}),
        // Too short (62 hex)
        serde_json::json!({"specHash": &valid_hash[..64], "steps": [step]}),
        // Too long (66 hex)
        serde_json::json!({"specHash": format!("{valid_hash}aa"), "steps": [step]}),
        // Missing 0x prefix
        serde_json::json!({"specHash": &valid_hash[2..], "steps": [step]}),
        // Non-hex
        serde_json::json!({"specHash": format!("0x{}", "z".repeat(64)), "steps": [step]}),
        // Non-string specHash
        serde_json::json!({"specHash": 123, "steps": [step]}),
        // Extra root field alongside specHash and steps
        serde_json::json!({"specHash": valid_hash, "steps": [step], "extra": 1}),
    ];
    for bad in bad_pocs {
        let bytes = serde_json::to_vec(&bad).unwrap();
        assert!(
            runner::parse_poc(&bytes, &callers).is_err(),
            "expected invalid v2.1 PoC to be rejected: {bad}"
        );
    }
}

#[test]
fn test_t09_runner_error_has_no_revm_debug_format() {
    let invalid_bytecode_spec = runner::RunSpec {
        target_creation_code: revm::primitives::Bytes::from_static(&[0xfe]),
        deployer: revm::primitives::Address::ZERO,
        accounts: std::collections::BTreeMap::from([(
            "attacker".to_string(),
            runner::SpecAccount {
                address: revm::primitives::Address::from([0x11; 20]),
                balance: U256::from(10u64),
            },
        )]),
        setup: Vec::new(),
        attacker: "attacker".to_string(),
    };
    let poc = runner::Poc {
        spec_hash: [0x11; 32],
        steps: vec![runner::PocStep {
            caller: "attacker".to_string(),
            data: revm::primitives::Bytes::new(),
            value: U256::ZERO,
        }],
    };
    let err = runner::run_poc(&invalid_bytecode_spec, &poc).unwrap_err();
    assert_eq!(err.to_string(), "target deployment failed");
    assert!(!err.to_string().contains("InvalidFEOpcode"));
    assert!(!err.to_string().contains("EVMError"));
}

#[tokio::test]
async fn test_http_router_security_and_no_sign_evm() {
    let state = test_state();
    let app = build_evaluator_router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local port");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .await
            .unwrap();
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. /sign_evm must NOT exist (H-23)
    let sign_evm_res = client
        .post(format!("{base}/sign_evm"))
        .json(&serde_json::json!({"payload": {"message": "hi"}}))
        .send()
        .await
        .unwrap();
    assert_eq!(sign_evm_res.status(), reqwest::StatusCode::NOT_FOUND);

    // 2. /process_data returns attested EvmIdentityResponse
    let proc_res = client
        .post(format!("{base}/process_data"))
        .json(&serde_json::json!({"payload": {}}))
        .send()
        .await
        .unwrap();
    assert_eq!(proc_res.status(), reqwest::StatusCode::OK);
    let body: ProcessedDataResponse<IntentMessage<EvmIdentityResponse>> =
        proc_res.json().await.unwrap();
    assert_eq!(body.response.intent, IntentScope::EvmIdentity as u8);
    assert_eq!(
        body.response.data.evm_address,
        eip712::evm_address_from_keypair(&state.evm_kp)
    );
    let bcs_bytes = bcs::to_bytes(&body.response).unwrap();
    let sig_bytes = Hex::decode(&body.signature).unwrap();
    let sig = Ed25519Signature::from_bytes(&sig_bytes).unwrap();
    state.eph_kp.public().verify(&bcs_bytes, &sig).unwrap();

    // 3. Unknown field on /evaluate rejected
    let unknown_res = client
        .post(format!("{base}/evaluate"))
        .json(&serde_json::json!({
            "jobId": "1",
            "description": "blindpoc pool 0 spec 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "deliverable": "0x1111111111111111111111111111111111111111111111111111111111111111",
            "specJson": "{}",
            "sealRequestId": "00000000-0000-0000-0000-000000000000",
            "encryptedPoc": "0x00",
            "sealResponses": "0x00",
            "chainId": 5042002,
            "verifyingContract": "0x000000000000000000000000000000000000bEEF",
            "extraField": 123
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        unknown_res.status(),
        reqwest::StatusCode::UNPROCESSABLE_ENTITY
    );

    // 4. Mismatched specJson hash rejected with 400
    let mismatch_res = client
        .post(format!("{base}/evaluate"))
        .json(&serde_json::json!({
            "jobId": "1",
            "description": "blindpoc pool 0 spec 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "deliverable": "0x1111111111111111111111111111111111111111111111111111111111111111",
            "specJson": "{}",
            "sealRequestId": "00000000-0000-0000-0000-000000000000",
            "encryptedPoc": "0x00",
            "sealResponses": "0x00",
            "chainId": 5042002,
            "verifyingContract": "0x000000000000000000000000000000000000bEEF"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(mismatch_res.status(), reqwest::StatusCode::BAD_REQUEST);
}
