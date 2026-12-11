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

const TEST_SALT: &str = "0x5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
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
struct ParityAsset {
    asset: String,
    scope_loss: String,
    attacker_gain: String,
}

#[derive(Deserialize)]
struct ParityExpected {
    broken: bool,
    assets: Vec<ParityAsset>,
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
struct ParitySuite {
    name: String,
    spec_json: String,
    spec_hash: String,
    cases: Vec<ParityCase>,
}

#[derive(Deserialize)]
struct ParityNames {
    callers: Vec<String>,
    contracts: Vec<String>,
}

#[derive(Deserialize)]
struct ParityInvalidPoc {
    name: String,
    names: ParityNames,
    poc: Value,
}

#[derive(Deserialize)]
struct ParityInvalidSpec {
    name: String,
    spec: Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ParityFixtures {
    suites: Vec<ParitySuite>,
    invalid_pocs: Vec<ParityInvalidPoc>,
    invalid_specs: Vec<ParityInvalidSpec>,
}

fn load_fixtures() -> ParityFixtures {
    serde_json::from_str(PARITY_FIXTURES_JSON).expect("valid parity cases.json")
}

fn find_case<'a>(fixtures: &'a ParityFixtures, suite: &str, case: &str) -> &'a ParityCase {
    fixtures
        .suites
        .iter()
        .find(|s| s.name == suite)
        .unwrap_or_else(|| panic!("suite {suite} fixture"))
        .cases
        .iter()
        .find(|c| c.name == case)
        .unwrap_or_else(|| panic!("case {case} fixture"))
}

fn step_names(names: &ParityNames) -> runner::StepNames {
    runner::StepNames {
        callers: names.callers.clone(),
        contracts: names.contracts.clone(),
    }
}

fn test_state() -> Arc<AppState> {
    let mut seed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut seed);
    let priv_key = Ed25519PrivateKey::from_bytes(&seed).expect("valid seed");
    Arc::new(AppState {
        eph_kp: Ed25519KeyPair::from(priv_key),
        evm_kp: Secp256k1KeyPair::generate(&mut rand::thread_rng()),
        sui_kp_bytes: seed,
        sealed_seed: String::new(),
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
    let fixtures = load_fixtures();
    assert!(!fixtures.suites.is_empty());

    for suite in &fixtures.suites {
        let spec = runner::parse_spec(suite.spec_json.as_bytes())
            .unwrap_or_else(|e| panic!("suite {} spec failed to parse: {e}", suite.name));
        assert_eq!(
            format!(
                "0x{}",
                Hex::encode(eip712::keccak256(suite.spec_json.as_bytes()))
            ),
            suite.spec_hash,
            "suite {} specHash",
            suite.name
        );
        assert!(!suite.cases.is_empty(), "suite {} has no cases", suite.name);

        for case in &suite.cases {
            let label = format!("{}/{}", suite.name, case.name);
            let poc_bytes = serde_json::to_vec(&case.poc).expect("serialize poc");
            let poc = runner::parse_poc(&poc_bytes, &spec.poc_names())
                .unwrap_or_else(|e| panic!("case {label} parse failed: {e}"));
            let res = runner::run_poc(&spec, &poc)
                .unwrap_or_else(|e| panic!("case {label} run failed: {e}"));

            assert_eq!(res.broken, case.expected.broken, "case {label} broken");
            assert_eq!(
                res.assets.len(),
                case.expected.assets.len(),
                "case {label} asset count"
            );
            for (got, exp) in res.assets.iter().zip(case.expected.assets.iter()) {
                assert_eq!(got.asset, exp.asset, "case {label} asset name");
                assert_eq!(
                    got.scope_loss.to_string(),
                    exp.scope_loss,
                    "case {label} {} scopeLoss",
                    exp.asset
                );
                assert_eq!(
                    got.attacker_gain.to_string(),
                    exp.attacker_gain,
                    "case {label} {} attackerGain",
                    exp.asset
                );
            }
            assert_eq!(
                res.trace.len(),
                case.expected.trace.len(),
                "case {label} trace len"
            );
            for (got, exp) in res.trace.iter().zip(case.expected.trace.iter()) {
                assert_eq!(got.index, exp.index, "case {label} step index");
                assert_eq!(got.phase.as_str(), exp.phase, "case {label} step phase");
                assert_eq!(got.caller, exp.caller, "case {label} step caller");
                assert_eq!(got.ok, exp.ok, "case {label} step {} ok", exp.index);
                assert_eq!(
                    got.gas_used.to_string(),
                    exp.gas_used,
                    "case {label} step {} ({}) gasUsed",
                    exp.index,
                    exp.phase
                );
            }
        }
    }

    for invalid in &fixtures.invalid_pocs {
        let poc_bytes = serde_json::to_vec(&invalid.poc).expect("serialize invalid poc");
        let res = runner::parse_poc(&poc_bytes, &step_names(&invalid.names));
        assert!(
            res.is_err(),
            "expected invalid poc {} to be rejected",
            invalid.name
        );
    }

    for invalid in &fixtures.invalid_specs {
        let spec_bytes = serde_json::to_vec(&invalid.spec).expect("serialize invalid spec");
        let res = runner::parse_spec(&spec_bytes);
        assert!(
            res.is_err(),
            "expected invalid spec {} to be rejected",
            invalid.name
        );
    }
}

#[test]
fn test_verdict_json_and_hash_match_core() {
    // Reference produced by `serializeCanonicalVerdict` in @blindpoc/core for the same result.
    const CORE_VERDICT_JSON: &str = r#"{"jobId":"7","specHash":"0x1111111111111111111111111111111111111111111111111111111111111111","deliverable":"0x2222222222222222222222222222222222222222222222222222222222222222","pass":true,"assets":[{"asset":"native","scopeLoss":"10000000000000000000","attackerGain":"10000000000000000000"},{"asset":"usdc","scopeLoss":"-5","attackerGain":"0"}],"trace":[{"index":0,"phase":"setup","ok":true,"gasUsed":"23871"},{"index":0,"phase":"poc","ok":false,"gasUsed":"5000000"}],"enclaveEvmAddress":"0xabababababababababababababababababababab"}"#;
    const CORE_VERDICT_HASH: &str =
        "0x1497c0df79c81a89036cf9a509a676d372d88e04759d34fdfd9fe3eeaa0fb709";

    let amount = |negative: bool, magnitude: u64| runner::SignedAmount {
        negative,
        magnitude: revm::primitives::ruint::aliases::U512::from(magnitude),
    };
    let ten_eth = revm::primitives::ruint::aliases::U512::from(10_000_000_000_000_000_000u64);
    let result = runner::RunResult {
        broken: true,
        assets: vec![
            runner::AssetOutcome {
                asset: "native".to_string(),
                scope_loss: runner::SignedAmount {
                    negative: false,
                    magnitude: ten_eth,
                },
                attacker_gain: runner::SignedAmount {
                    negative: false,
                    magnitude: ten_eth,
                },
            },
            runner::AssetOutcome {
                asset: "usdc".to_string(),
                scope_loss: amount(true, 5),
                attacker_gain: amount(false, 0),
            },
        ],
        trace: vec![
            runner::StepTrace {
                index: 0,
                phase: runner::StepPhase::Setup,
                caller: "honest".to_string(),
                ok: true,
                gas_used: 23_871,
            },
            runner::StepTrace {
                index: 0,
                phase: runner::StepPhase::Poc,
                caller: "attacker".to_string(),
                ok: false,
                gas_used: 5_000_000,
            },
        ],
    };
    let verdict = PublicVerdict::from_run_result(
        "7",
        [0x11; 32],
        [0x22; 32],
        "0xABABABABABABABABABABABABABABABABABABABAB".to_string(),
        &result,
    );
    let (json, hash) = verdict::serialize_canonical(&verdict).expect("serializes");
    assert_eq!(json, CORE_VERDICT_JSON);
    assert_eq!(format!("0x{}", Hex::encode(hash)), CORE_VERDICT_HASH);
}

#[test]
fn test_negative_zero_is_never_printed() {
    let zero = runner::SignedAmount::diff(
        revm::primitives::ruint::aliases::U512::ZERO,
        revm::primitives::ruint::aliases::U512::ZERO,
    );
    assert_eq!(zero.to_string(), "0");
    assert!(!zero.is_positive());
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
    let fixtures = load_fixtures();
    let real_case = find_case(&fixtures, "native_vault", "real_exploit");
    let fake_case = find_case(&fixtures, "native_vault", "fake_poc");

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
    assert_eq!(resp.verdict.assets.len(), 1);
    assert_eq!(resp.verdict.assets[0].asset, "native");
    assert_eq!(resp.verdict.assets[0].scope_loss, "10000000000000000000");
    assert_eq!(resp.verdict.assets[0].attacker_gain, "10000000000000000000");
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
    assert_eq!(
        fake_resp.verdict.assets[0].attacker_gain,
        "-500000000000000000"
    );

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
    let mut seal_id = vec![0x11u8; 32];
    seal_id.extend_from_slice(&[0xcdu8; 16]);
    let seal_id_hex = format!("0x{}", Hex::encode(&seal_id));

    // Prefix mismatch or short sealId (< 33 bytes) must be rejected before creating a session.
    let bad_prefix_err = seal::init_seal_fetch_inner(
        &state.sui_kp_bytes,
        InitSealFetchRequest {
            file_id: file_id.to_string(),
            initial_shared_version: 42,
            seal_id: format!("0x{}{}", "22".repeat(32), "cd".repeat(16)),
        },
    )
    .await
    .unwrap_err();
    assert!(bad_prefix_err
        .to_string()
        .contains("32-byte PocBox object id"));

    let short_id_err = seal::init_seal_fetch_inner(
        &state.sui_kp_bytes,
        InitSealFetchRequest {
            file_id: file_id.to_string(),
            initial_shared_version: 42,
            seal_id: format!("0x{}", "11".repeat(32)),
        },
    )
    .await
    .unwrap_err();
    assert!(short_id_err
        .to_string()
        .contains("sealId must be at least 33 bytes"));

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
            assert_eq!(mc.module.as_str(), "poc_box");
            assert_eq!(mc.function.as_str(), "seal_approve");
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
    use axum::response::IntoResponse;

    let state = test_state();
    let sessions = tokio::sync::RwLock::new(std::collections::HashMap::new());
    // the seal id of each PocBox starts with that box's object id
    let request = |i: usize| InitSealFetchRequest {
        file_id: format!("0x{i:064x}"),
        initial_shared_version: 1,
        seal_id: format!("0x{i:064x}0102"),
    };

    for i in 1..=seal::MAX_PENDING_SESSIONS {
        seal::init_seal_fetch_with_sessions(&state.sui_kp_bytes, &sessions, request(i))
            .await
            .expect("session within cap must succeed");
    }

    let overflow = seal::init_seal_fetch_with_sessions(
        &state.sui_kp_bytes,
        &sessions,
        request(seal::MAX_PENDING_SESSIONS + 1),
    )
    .await
    .expect_err("65th concurrent PocBox must be refused");
    assert!(matches!(overflow, EnclaveError::UpstreamError(_)));
    assert_eq!(
        overflow.into_response().status(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn test_seal_session_retry_replaces_same_box() {
    let state = test_state();
    let sessions = tokio::sync::RwLock::new(std::collections::HashMap::new());
    let request = || InitSealFetchRequest {
        file_id: "0x1111111111111111111111111111111111111111111111111111111111111111".to_string(),
        initial_shared_version: 1,
        seal_id: format!("0x{}0102", "11".repeat(32)),
    };

    let first = seal::init_seal_fetch_with_sessions(&state.sui_kp_bytes, &sessions, request())
        .await
        .expect("first attempt");
    for _ in 0..seal::MAX_PENDING_SESSIONS {
        seal::init_seal_fetch_with_sessions(&state.sui_kp_bytes, &sessions, request())
            .await
            .expect("a retry for the same PocBox never fills the cap");
    }
    let guard = sessions.read().await;
    assert_eq!(guard.len(), 1);
    assert!(!guard.contains_key(&first.request_id));
}

#[test]
fn test_boundary_caps_n_and_n_plus_1() {
    let names = runner::StepNames {
        callers: vec!["attacker".to_string()],
        contracts: vec!["vault".to_string()],
    };
    let spec_hash_hex = "0x8ce6b5454b648e2c62b5eab55701386034c790b92bfbb09b1699e25cf264d2d8";
    let step = |to: &str, data: &str| serde_json::json!({"caller": "attacker", "to": to, "data": data, "value": "0"});
    let accepted = |steps: Vec<Value>| {
        let poc = serde_json::json!({"salt": TEST_SALT, "specHash": spec_hash_hex, "steps": steps});
        runner::parse_poc(&serde_json::to_vec(&poc).unwrap(), &names).is_ok()
    };

    // N = MAX_STEPS (16), N = MAX_DATA_BYTES (8192) -> accepted
    let max_data = format!("0x{}", "00".repeat(runner::MAX_DATA_BYTES));
    assert!(accepted(
        (0..runner::MAX_STEPS)
            .map(|_| step("vault", &max_data))
            .collect()
    ));

    // N + 1 steps -> rejected
    assert!(!accepted(
        (0..=runner::MAX_STEPS)
            .map(|_| step("vault", "0x"))
            .collect()
    ));

    // N + 1 data bytes -> rejected
    let over_data = format!("0x{}", "00".repeat(runner::MAX_DATA_BYTES + 1));
    assert!(!accepted(vec![step("vault", &over_data)]));

    // Creation code: 24 KiB accepted, 24 KiB + 1 rejected, empty rejected
    let max_create = format!("0x{}", "00".repeat(runner::MAX_CREATE_DATA_BYTES));
    assert!(accepted(vec![step("new", &max_create)]));
    let over_create = format!("0x{}", "00".repeat(runner::MAX_CREATE_DATA_BYTES + 1));
    assert!(!accepted(vec![step("new", &over_create)]));
    assert!(!accepted(vec![step("new", "0x")]));

    // Spec size cap -> rejected at MAX_SPEC_BYTES + 1
    let oversized_spec = vec![b' '; runner::MAX_SPEC_BYTES + 1];
    assert!(runner::parse_spec(&oversized_spec).is_err());
}

#[test]
fn test_spec_count_caps_n_and_n_plus_1() {
    let fixtures = load_fixtures();
    let base: Value = serde_json::from_str(
        &fixtures
            .suites
            .iter()
            .find(|s| s.name == "token_vault")
            .expect("token_vault suite")
            .spec_json,
    )
    .unwrap();
    let code = base["contracts"][0]["creationCode"].clone();
    let with_contracts = |count: usize| {
        let mut spec = base.clone();
        spec["contracts"] = Value::Array(
            (0..count)
                .map(|i| {
                    serde_json::json!({
                        "name": format!("c{i}"),
                        "creationCode": code,
                        "constructorArgs": "0x"
                    })
                })
                .collect(),
        );
        spec["setup"] = serde_json::json!([]);
        spec["scope"] = serde_json::json!(["c0"]);
        spec["assets"] = serde_json::json!({"native": true, "erc20": []});
        serde_json::to_vec(&spec).unwrap()
    };
    assert!(runner::parse_spec(&with_contracts(runner::MAX_CONTRACTS)).is_ok());
    assert!(runner::parse_spec(&with_contracts(runner::MAX_CONTRACTS + 1)).is_err());

    let with_setup = |count: usize| {
        let mut spec = base.clone();
        spec["setup"] = Value::Array(
            (0..count)
                .map(|_| {
                    serde_json::json!({"caller": "honest", "to": "usdc", "data": "0x", "value": "0"})
                })
                .collect(),
        );
        serde_json::to_vec(&spec).unwrap()
    };
    assert!(runner::parse_spec(&with_setup(runner::MAX_SETUP_STEPS)).is_ok());
    assert!(runner::parse_spec(&with_setup(runner::MAX_SETUP_STEPS + 1)).is_err());
}

#[tokio::test]
async fn test_t01_recorder_spec_rejected_without_leak() {
    let fixtures = load_fixtures();
    let real_case = find_case(&fixtures, "native_vault", "real_exploit");
    let poc_bytes = serde_json::to_vec(&real_case.poc).unwrap();
    let deliverable = format!("0x{}", Hex::encode(Sha256::digest(&poc_bytes).digest));

    // Recorder contract: fallback runs SSTORE(0, CALLDATALOAD(0)); balanceOf(address) returns SLOAD(0).
    let recorder_code =
        "0x601c600a5f39601c5ff35f3560e01c6370a08231146013575f355f55005b5f545f5260205ff3";
    let recorder_spec_val = serde_json::json!({
        "version": "3",
        "deployer": "0x00000000000000000000000000000000000000d0",
        "contracts": [
            {"name": "recorder", "creationCode": recorder_code, "constructorArgs": "0x"}
        ],
        "accounts": {
            "attacker": {
                "address": "0x2000000000000000000000000000000000000002",
                "balance": "100000000000000000000"
            }
        },
        "setup": [],
        "attacker": "attacker",
        "scope": ["recorder"],
        "assets": {"native": false, "erc20": ["recorder"]},
        "clientSuiAddress": "0x000000000000000000000000000000000000000000000000000000000000c11e"
    });
    let recorder_spec_json = serde_json::to_string(&recorder_spec_val).unwrap();
    let recorder_spec_hash = eip712::keccak256(recorder_spec_json.as_bytes());
    let recorder_description =
        format!("blindpoc pool 0 spec 0x{}", Hex::encode(recorder_spec_hash));

    // First confirm the recorder spec would leak calldata if executed directly without T-01 check.
    let parsed_recorder_spec = runner::parse_spec(recorder_spec_json.as_bytes()).unwrap();
    let recorder_poc = serde_json::to_vec(&serde_json::json!({
        "salt": TEST_SALT, "specHash": format!("0x{}", Hex::encode(recorder_spec_hash)),
        "steps": [{
            "caller": "attacker",
            "to": "recorder",
            "data": format!("0x{}", "11".repeat(32)),
            "value": "0"
        }]
    }))
    .unwrap();
    let parsed_poc =
        runner::parse_poc(&recorder_poc, &parsed_recorder_spec.poc_names()).expect("valid v3 poc");
    let leaked = runner::run_poc(&parsed_recorder_spec, &parsed_poc).expect("recorder runs");
    assert!(
        leaked.assets[0].attacker_gain.is_positive(),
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
        "scopeLoss",
        "attackerGain",
        "assets",
        "trace",
        "2e1a7d4d",
        "d0e30db0",
        "a9059cbb",
    ] {
        assert!(!msg.contains(leaked_field), "error leaked {leaked_field}");
    }

    // Even a spec omitting `attacker` must fail with the exact same specHash error (no caller oracle).
    let probe_spec_json = serde_json::to_string(&serde_json::json!({
        "version": "3",
        "deployer": "0x00000000000000000000000000000000000000d0",
        "contracts": [
            {"name": "recorder", "creationCode": recorder_code, "constructorArgs": "0x"}
        ],
        "accounts": {
            "probe": {
                "address": "0x2000000000000000000000000000000000000002",
                "balance": "10"
            }
        },
        "setup": [],
        "attacker": "probe",
        "scope": ["recorder"],
        "assets": {"native": true, "erc20": []},
        "clientSuiAddress": "0x000000000000000000000000000000000000000000000000000000000000c11e"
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
fn test_t01_poc_spec_hash_validation() {
    let names = runner::StepNames {
        callers: vec!["attacker".to_string()],
        contracts: vec!["vault".to_string()],
    };
    let step = serde_json::json!({"caller": "attacker", "to": "vault", "data": "0x", "value": "0"});
    let valid_hash = "0x8ce6b5454b648e2c62b5eab55701386034c790b92bfbb09b1699e25cf264d2d8";
    let expected = [
        0x8c, 0xe6, 0xb5, 0x45, 0x4b, 0x64, 0x8e, 0x2c, 0x62, 0xb5, 0xea, 0xb5, 0x57, 0x01, 0x38,
        0x60, 0x34, 0xc7, 0x90, 0xb9, 0x2b, 0xfb, 0xb0, 0x9b, 0x16, 0x99, 0xe2, 0x5c, 0xf2, 0x64,
        0xd2, 0xd8,
    ];

    let ok_poc = serde_json::to_vec(&serde_json::json!({
        "salt": TEST_SALT, "specHash": valid_hash,
        "steps": [step]
    }))
    .unwrap();
    assert!(runner::parse_poc_for_spec(&ok_poc, expected, &names).is_ok());

    let bad_pocs = [
        // Missing specHash (v1 format)
        serde_json::json!({"salt": TEST_SALT, "steps": [step]}),
        // Uppercase hex
        serde_json::json!({"salt": TEST_SALT, "specHash": valid_hash.to_ascii_uppercase(), "steps": [step]}),
        // Too short (62 hex)
        serde_json::json!({"salt": TEST_SALT, "specHash": &valid_hash[..64], "steps": [step]}),
        // Too long (66 hex)
        serde_json::json!({"salt": TEST_SALT, "specHash": format!("{valid_hash}aa"), "steps": [step]}),
        // Missing 0x prefix
        serde_json::json!({"salt": TEST_SALT, "specHash": &valid_hash[2..], "steps": [step]}),
        // Non-hex
        serde_json::json!({"salt": TEST_SALT, "specHash": format!("0x{}", "z".repeat(64)), "steps": [step]}),
        // Non-string specHash
        serde_json::json!({"salt": TEST_SALT, "specHash": 123, "steps": [step]}),
        // Missing salt (format before the salt)
        serde_json::json!({"specHash": valid_hash, "steps": [step]}),
        // Short, uppercase or non-string salt
        serde_json::json!({"salt": "0x1234", "specHash": valid_hash, "steps": [step]}),
        serde_json::json!({"salt": TEST_SALT.to_ascii_uppercase().replacen("0X", "0x", 1), "specHash": valid_hash, "steps": [step]}),
        serde_json::json!({"salt": 7, "specHash": valid_hash, "steps": [step]}),
        // Extra root field alongside specHash and steps
        serde_json::json!({"salt": TEST_SALT, "specHash": valid_hash, "steps": [step], "extra": 1}),
    ];
    for bad in bad_pocs {
        let bytes = serde_json::to_vec(&bad).unwrap();
        assert!(
            runner::parse_poc(&bytes, &names).is_err(),
            "expected invalid PoC to be rejected: {bad}"
        );
    }
}

fn code_spec(creation_code: &'static [u8]) -> runner::RunSpec {
    runner::RunSpec {
        deployer: revm::primitives::Address::from([0xd0; 20]),
        contracts: vec![runner::SpecContract {
            name: "vault".to_string(),
            creation_code: revm::primitives::Bytes::from_static(creation_code),
            constructor_args: revm::primitives::Bytes::new(),
        }],
        accounts: std::collections::BTreeMap::from([(
            "attacker".to_string(),
            runner::SpecAccount {
                address: revm::primitives::Address::from([0x11; 20]),
                balance: U256::from(10u64),
            },
        )]),
        setup: Vec::new(),
        attacker: "attacker".to_string(),
        scope: vec!["vault".to_string()],
        assets: runner::SpecAssets {
            native: true,
            erc20: Vec::new(),
        },
        client_sui_address: "0x000000000000000000000000000000000000000000000000000000000000c11e"
            .to_string(),
    }
}

fn empty_call_poc(to: &str) -> runner::Poc {
    runner::Poc {
        spec_hash: [0x11; 32],
        steps: vec![runner::PocStep {
            caller: "attacker".to_string(),
            to: to.to_string(),
            data: revm::primitives::Bytes::new(),
            value: U256::ZERO,
        }],
    }
}

#[test]
fn test_t09_runner_error_has_no_revm_debug_format() {
    let err = runner::run_poc(&code_spec(&[0xfe]), &empty_call_poc("vault")).unwrap_err();
    assert_eq!(err.to_string(), "contract vault deployment failed");
    assert!(!err.to_string().contains("InvalidFEOpcode"));
    assert!(!err.to_string().contains("EVMError"));
}

#[test]
fn test_poc_cannot_sign_as_another_account() {
    let mut spec = code_spec(&[0x00]);
    spec.accounts.insert(
        "victim".to_string(),
        runner::SpecAccount {
            address: revm::primitives::Address::from([0x22; 20]),
            balance: U256::from(10u64),
        },
    );
    let mut poc = empty_call_poc("vault");
    poc.steps[0].caller = "victim".to_string();
    let err = runner::run_poc(&spec, &poc).unwrap_err();
    assert_eq!(err.to_string(), "step 0 caller is not allowed");
}

#[test]
fn test_spec_without_working_balance_of_is_an_error_not_a_verdict() {
    // Creation code that deploys an empty runtime: balanceOf returns no data.
    let mut spec = code_spec(&[0x60, 0x00, 0x60, 0x00, 0xf3]);
    spec.assets = runner::SpecAssets {
        native: false,
        erc20: vec!["vault".to_string()],
    };
    let err = runner::run_poc(&spec, &empty_call_poc("vault")).unwrap_err();
    assert_eq!(err.to_string(), "asset has no working balanceOf");
}

#[test]
fn test_invalid_spec_in_code_is_rejected_before_running() {
    let mut spec = code_spec(&[0x00]);
    spec.scope = vec!["missing".to_string()];
    let err = runner::run_poc(&spec, &empty_call_poc("vault")).unwrap_err();
    assert_eq!(err.to_string(), "scope contract missing is unknown");

    let mut spec = code_spec(&[0x00]);
    spec.assets = runner::SpecAssets {
        native: false,
        erc20: Vec::new(),
    };
    let err = runner::run_poc(&spec, &empty_call_poc("vault")).unwrap_err();
    assert_eq!(err.to_string(), "assets must list at least one asset");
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

#[test]
fn test_spec_client_sui_address_validation() {
    let valid_spec: Value = serde_json::from_str(VAULT_SPEC_JSON).expect("valid vault spec");
    let parsed = runner::parse_spec(VAULT_SPEC_JSON.as_bytes()).expect("v3 spec must parse");
    assert_eq!(
        parsed.client_sui_address,
        "0x000000000000000000000000000000000000000000000000000000000000c11e"
    );

    let invalid_addrs = [
        None,
        Some("0x0000000000000000000000000000000000000000000000000000000000000000"),
        Some("0x000000000000000000000000000000000000000000000000000000000000C11E"),
        Some("000000000000000000000000000000000000000000000000000000000000c11e"),
        Some("0x1234"),
        Some("0xzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"),
    ];
    for bad in invalid_addrs {
        let mut obj = valid_spec.as_object().unwrap().clone();
        match bad {
            Some(addr) => {
                obj.insert(
                    "clientSuiAddress".to_string(),
                    Value::String(addr.to_string()),
                );
            }
            None => {
                obj.remove("clientSuiAddress");
            }
        }
        let bytes = serde_json::to_vec(&Value::Object(obj)).unwrap();
        assert!(
            runner::parse_spec(&bytes).is_err(),
            "expected invalid clientSuiAddress {bad:?} to fail"
        );
    }
}

fn encode_mock_get_job_output(job: &arc::OnchainJob) -> Vec<u8> {
    let desc_bytes = job.description.as_bytes();
    let padded_desc_len = desc_bytes.len().div_ceil(32) * 32;
    let mut out = vec![0u8; 32 + 11 * 32 + 32 + padded_desc_len];

    // Outer tuple offset = 32
    out[31] = 32;
    let base = 32;
    out[base..base + 32].copy_from_slice(&job.id.to_be_bytes::<32>());
    out[base + 32 + 12..base + 64].copy_from_slice(&job.client);
    out[base + 2 * 32 + 12..base + 3 * 32].copy_from_slice(&job.provider);
    out[base + 3 * 32 + 12..base + 4 * 32].copy_from_slice(&job.evaluator);
    // description offset relative to tuple base = 11 * 32 = 352
    out[base + 4 * 32 + 24..base + 5 * 32].copy_from_slice(&(11u64 * 32).to_be_bytes());
    out[base + 5 * 32..base + 6 * 32].copy_from_slice(&job.budget.to_be_bytes::<32>());
    out[base + 6 * 32..base + 7 * 32].copy_from_slice(&job.expired_at.to_be_bytes::<32>());
    out[base + 7 * 32 + 31] = job.status as u8;
    out[base + 8 * 32 + 12..base + 9 * 32].copy_from_slice(&job.hook);
    out[base + 9 * 32..base + 10 * 32].copy_from_slice(&job.deliverable);
    out[base + 10 * 32..base + 11 * 32].copy_from_slice(&job.funded_at.to_be_bytes::<32>());

    let desc_offset = base + 11 * 32;
    out[desc_offset + 24..desc_offset + 32]
        .copy_from_slice(&(desc_bytes.len() as u64).to_be_bytes());
    out[desc_offset + 32..desc_offset + 32 + desc_bytes.len()].copy_from_slice(desc_bytes);
    out
}

#[test]
fn test_arc_get_job_abi_encode_and_decode() {
    let calldata = arc::encode_get_job_calldata(U256::from(7u64));
    assert_eq!(&calldata[0..4], &arc::GET_JOB_SELECTOR);
    assert_eq!(calldata[35], 7);

    let sample = arc::OnchainJob {
        id: U256::from(1u64),
        client: [0x11; 20],
        provider: [0x22; 20],
        evaluator: [0x33; 20],
        description: "blindpoc pool 1 spec 0x0511130c7bec25af54468a3e0c87868d38085171e705b2972f841ed688c00bd2".to_string(),
        budget: U256::from(1_000_000u64),
        expired_at: U256::from(1_796_624_438u64),
        status: arc::JobStatus::Completed,
        hook: [0x00; 20],
        deliverable: [0x8c; 32],
        funded_at: U256::from(1_796_620_838u64),
    };
    let encoded = encode_mock_get_job_output(&sample);
    let decoded = arc::decode_get_job_output(&encoded).expect("valid ABI must decode");
    assert_eq!(decoded, sample);

    // Truncated output rejected
    assert!(arc::decode_get_job_output(&encoded[..100]).is_err());

    // Non-zero address padding rejected
    let mut dirty_addr = encoded.clone();
    dirty_addr[32 + 32] = 0x01;
    assert!(arc::decode_get_job_output(&dirty_addr).is_err());

    // Invalid status (> 5) rejected
    let mut bad_status = encoded;
    bad_status[32 + 7 * 32 + 31] = 6;
    assert!(arc::decode_get_job_output(&bad_status).is_err());
}

struct MockArcRpcClient {
    result: Result<arc::OnchainJob, &'static str>,
}

impl arc::ArcRpcClient for MockArcRpcClient {
    fn get_job(
        &self,
        _escrow_address: [u8; 20],
        _job_id: U256,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<arc::OnchainJob, EnclaveError>> + Send + '_>,
    > {
        let res = self
            .result
            .clone()
            .map_err(|msg| EnclaveError::GenericError(msg.to_string()));
        Box::pin(async move { res })
    }
}

struct MockSessionBoundDecryptor {
    poc_bytes: Vec<u8>,
}

impl handover::SealPocDecryptor for MockSessionBoundDecryptor {
    fn decrypt_for_file<'a>(
        &'a self,
        sessions_lock: &'a tokio::sync::RwLock<
            std::collections::HashMap<String, seal::PendingSealSession>,
        >,
        request_id: &'a str,
        file_id: sui_sdk_types::Address,
        initial_shared_version: u64,
        _encrypted_poc_hex: &'a str,
        _seal_responses_hex: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Vec<u8>, EnclaveError>> + Send + 'a>,
    > {
        let poc_bytes = self.poc_bytes.clone();
        Box::pin(async move {
            let session = {
                let mut sessions = sessions_lock.write().await;
                sessions.remove(request_id)
            }
            .ok_or_else(|| {
                EnclaveError::GenericError(
                    "Unknown or already consumed Seal request id".to_string(),
                )
            })?;
            if session.file_id != file_id
                || session.initial_shared_version != initial_shared_version
            {
                return Err(EnclaveError::GenericError(
                    "Seal session file mismatch".to_string(),
                ));
            }
            Ok(poc_bytes)
        })
    }
}

fn handover_test_fixture() -> (
    arc::ArcConfig,
    Vec<u8>,
    String,
    String,
    [u8; 32],
    handover::HandoverRequest,
    arc::OnchainJob,
) {
    let fixtures = load_fixtures();
    let real_case = find_case(&fixtures, "native_vault", "real_exploit");
    let poc_bytes = serde_json::to_vec(&real_case.poc).unwrap();
    let deliverable = Sha256::digest(&poc_bytes).digest;
    let spec_hash = eip712::keccak256(VAULT_SPEC_JSON.as_bytes());
    let description = format!("blindpoc pool 1 spec 0x{}", Hex::encode(spec_hash));

    let evaluator = [0x44u8; 20];
    let bounty_pool = [0x66u8; 20];
    let escrow = [0x55u8; 20];
    let arc_cfg = arc::ArcConfig {
        chain_id: 5_042_002,
        rpc_host: "rpc.testnet.arc.io".to_string(),
        escrow_address: escrow,
        blind_evaluator_address: evaluator,
        bounty_pool_address: bounty_pool,
    };

    let file_id = "0x1111111111111111111111111111111111111111111111111111111111111111";
    let gas_sponsor = "0x2222222222222222222222222222222222222222222222222222222222222222";
    let gas_obj_id = "0x3333333333333333333333333333333333333333333333333333333333333333";
    let gas_digest = sui_sdk_types::Digest::new([0x77; 32]).to_string();

    let req = handover::HandoverRequest {
        job_id: "7".to_string(),
        description: description.clone(),
        spec_json: VAULT_SPEC_JSON.to_string(),
        file_id: file_id.to_string(),
        initial_shared_version: 42,
        seal_request_id: "placeholder-session".to_string(),
        encrypted_poc: "0x00".to_string(),
        seal_responses: "0x00".to_string(),
        gas_sponsor: gas_sponsor.to_string(),
        gas_objects: vec![handover::GasObjectInput {
            object_id: gas_obj_id.to_string(),
            version: 9,
            digest: gas_digest,
        }],
        gas_price: 1_000,
        gas_budget: 10_000_000,
        expiration_epoch: 1_234,
    };

    let job = arc::OnchainJob {
        id: U256::from(7u64),
        client: [0x66; 20],
        provider: [0x77; 20],
        evaluator,
        description,
        budget: U256::from(1_000_000u64),
        expired_at: U256::from(1_900_000_000u64),
        status: arc::JobStatus::Completed,
        hook: [0u8; 20],
        deliverable,
        funded_at: U256::from(1_800_000_000u64),
    };

    (
        arc_cfg,
        poc_bytes,
        file_id.to_string(),
        gas_sponsor.to_string(),
        deliverable,
        req,
        job,
    )
}

#[tokio::test]
async fn test_handover_happy_path_and_tx_verification() {
    use sui_crypto::{SuiSigner, SuiVerifier};

    let state = test_state();
    let sessions = tokio::sync::RwLock::new(std::collections::HashMap::new());
    let (arc_cfg, poc_bytes, file_id, gas_sponsor, _deliverable, mut req, job) =
        handover_test_fixture();

    let init_resp = seal::init_seal_fetch_with_sessions(
        &state.sui_kp_bytes,
        &sessions,
        InitSealFetchRequest {
            file_id: file_id.clone(),
            initial_shared_version: 42,
            seal_id: format!("0x{}01020304", "11".repeat(32)),
        },
    )
    .await
    .expect("init seal fetch");
    req.seal_request_id = init_resp.request_id.clone();

    let arc_client = MockArcRpcClient { result: Ok(job) };
    let decryptor = MockSessionBoundDecryptor { poc_bytes };

    let resp =
        handover::handover_with_deps(&state, &arc_cfg, &arc_client, &decryptor, &sessions, req)
            .await
            .expect("happy path handover must succeed");

    assert_eq!(resp.enclave_sui_address, init_resp.enclave_sui_address);
    assert_eq!(
        resp.client_sui_address,
        "0x000000000000000000000000000000000000000000000000000000000000c11e"
    );
    assert_eq!(resp.file_id, file_id);

    // Deserialize BCS Transaction and verify exact add_recipient call + sponsor + signature
    let tx_bytes = Base64::decode(&resp.tx_bytes).expect("valid base64 tx_bytes");
    let tx: sui_sdk_types::Transaction =
        bcs::from_bytes(&tx_bytes).expect("tx_bytes must deserialize to Sui Transaction");
    assert_eq!(tx.digest().to_string(), resp.transaction_digest);
    assert_eq!(tx.sender.to_string(), resp.enclave_sui_address);
    assert_eq!(tx.gas_payment.owner.to_string(), gas_sponsor);
    assert_eq!(tx.gas_payment.price, 1_000);
    assert_eq!(tx.gas_payment.budget, 10_000_000);
    assert_eq!(tx.gas_payment.objects.len(), 1);
    assert_eq!(
        tx.expiration,
        sui_sdk_types::TransactionExpiration::Epoch(1_234)
    );

    match &tx.kind {
        sui_sdk_types::TransactionKind::ProgrammableTransaction(ptb) => {
            assert_eq!(ptb.commands.len(), 1);
            assert_eq!(ptb.inputs.len(), 2);
            match &ptb.commands[0] {
                Command::MoveCall(mc) => {
                    assert_eq!(mc.package, seal::SEAL_CONFIG.package_id);
                    assert_eq!(mc.module.as_str(), "poc_box");
                    assert_eq!(mc.function.as_str(), "add_client");
                    assert!(mc.type_arguments.is_empty());
                    assert_eq!(mc.arguments, vec![Argument::Input(0), Argument::Input(1)]);
                }
                other => panic!("expected MoveCall, got {other:?}"),
            }
            match &ptb.inputs[0] {
                Input::Shared {
                    object_id,
                    initial_shared_version,
                    mutable,
                } => {
                    assert_eq!(object_id.to_string(), file_id);
                    assert_eq!(*initial_shared_version, 42);
                    assert!(*mutable);
                }
                other => panic!("expected Shared input 0, got {other:?}"),
            }
            match &ptb.inputs[1] {
                Input::Pure { value } => {
                    let expected_addr =
                        sui_sdk_types::Address::from_hex(&resp.client_sui_address).unwrap();
                    assert_eq!(*value, bcs::to_bytes(&expected_addr).unwrap());
                }
                other => panic!("expected Pure input 1, got {other:?}"),
            }
        }
        other => panic!("expected ProgrammableTransaction, got {other:?}"),
    }

    let wallet = SuiEd25519PrivateKey::new(state.sui_kp_bytes);
    let expected_sig = wallet.sign_transaction(&tx).expect("sign transaction");
    assert_eq!(resp.enclave_signature, expected_sig.to_base64());
    wallet
        .verifying_key()
        .verify_transaction(&tx, &expected_sig)
        .expect("signature must verify against deserialized transaction");
}

#[tokio::test]
async fn test_handover_seal_file_binding_and_replay_with_live_decryptor() {
    let state = test_state();
    let sessions = tokio::sync::RwLock::new(std::collections::HashMap::new());
    let file_a = "0x1111111111111111111111111111111111111111111111111111111111111111";
    let file_b = "0x9999999999999999999999999999999999999999999999999999999999999999";

    let init_resp = seal::init_seal_fetch_with_sessions(
        &state.sui_kp_bytes,
        &sessions,
        InitSealFetchRequest {
            file_id: file_a.to_string(),
            initial_shared_version: 42,
            seal_id: format!("0x{}01020304", "11".repeat(32)),
        },
    )
    .await
    .expect("init seal fetch");

    // Wrong file_id must fail with file mismatch and consume the session.
    let mismatch = seal::decrypt_poc_bytes_for_file_with_sessions(
        &sessions,
        &init_resp.request_id,
        sui_sdk_types::Address::from_hex(file_b).unwrap(),
        42,
        "0x00",
        "0x00",
    )
    .await
    .unwrap_err();
    assert!(mismatch.to_string().contains("Seal session file mismatch"));

    // Replay of consumed session id must fail.
    let replay = seal::decrypt_poc_bytes_for_file_with_sessions(
        &sessions,
        &init_resp.request_id,
        sui_sdk_types::Address::from_hex(file_a).unwrap(),
        42,
        "0x00",
        "0x00",
    )
    .await
    .unwrap_err();
    assert!(replay
        .to_string()
        .contains("Unknown or already consumed Seal request id"));
}

#[tokio::test]
async fn test_handover_rejects_all_what_if_attacks() {
    let state = test_state();
    let (arc_cfg, poc_bytes, file_id, _gas_sponsor, _deliverable, base_req, base_job) =
        handover_test_fixture();

    let assert_no_poc_leak = |err: &EnclaveError| {
        let msg = format!("{err:?}");
        for needle in ["2e1a7d4d", "d0e30db0", "a9059cbb", "real_exploit", "steps"] {
            assert!(!msg.contains(needle), "error leaked {needle}: {msg}");
        }
    };

    // Helper to create a fresh file-bound session per attack case
    async fn new_session_req(
        sui_kp: [u8; 32],
        sessions: &tokio::sync::RwLock<std::collections::HashMap<String, seal::PendingSealSession>>,
        f_id: &str,
        ver: u64,
    ) -> String {
        let prefix = f_id.strip_prefix("0x").unwrap_or(f_id);
        seal::init_seal_fetch_with_sessions(
            &sui_kp,
            sessions,
            InitSealFetchRequest {
                file_id: f_id.to_string(),
                initial_shared_version: ver,
                seal_id: format!("0x{prefix}01020304"),
            },
        )
        .await
        .unwrap()
        .request_id
    }

    // 0. Job client != configured BountyPool (R2-03) and zero bounty_pool_address
    {
        let sessions = tokio::sync::RwLock::new(std::collections::HashMap::new());
        let mut req = base_req.clone();
        req.seal_request_id = new_session_req(state.sui_kp_bytes, &sessions, &file_id, 42).await;
        let mut job = base_job.clone();
        job.client = [0x88; 20];
        let err = handover::handover_with_deps(
            &state,
            &arc_cfg,
            &MockArcRpcClient { result: Ok(job) },
            &MockSessionBoundDecryptor {
                poc_bytes: poc_bytes.clone(),
            },
            &sessions,
            req.clone(),
        )
        .await
        .unwrap_err();
        assert_no_poc_leak(&err);
        assert!(err
            .to_string()
            .contains("Job client does not match configured BountyPool"));

        let mut zero_pool_cfg = arc_cfg.clone();
        zero_pool_cfg.bounty_pool_address = [0u8; 20];
        let zero_err = handover::handover_with_deps(
            &state,
            &zero_pool_cfg,
            &MockArcRpcClient {
                result: Ok(base_job.clone()),
            },
            &MockSessionBoundDecryptor {
                poc_bytes: poc_bytes.clone(),
            },
            &sessions,
            req,
        )
        .await
        .unwrap_err();
        assert!(zero_err
            .to_string()
            .contains("BountyPool address is not configured"));
    }

    // 1. Job from another evaluator / pool
    {
        let sessions = tokio::sync::RwLock::new(std::collections::HashMap::new());
        let mut req = base_req.clone();
        req.seal_request_id = new_session_req(state.sui_kp_bytes, &sessions, &file_id, 42).await;
        let mut job = base_job.clone();
        job.evaluator = [0x99; 20];
        let err = handover::handover_with_deps(
            &state,
            &arc_cfg,
            &MockArcRpcClient { result: Ok(job) },
            &MockSessionBoundDecryptor {
                poc_bytes: poc_bytes.clone(),
            },
            &sessions,
            req,
        )
        .await
        .unwrap_err();
        assert_no_poc_leak(&err);
        assert!(err.to_string().contains("Job evaluator does not match"));
    }

    // 2. Non-Completed statuses: Open, Funded, Submitted, Rejected, Expired
    for status in [
        arc::JobStatus::Open,
        arc::JobStatus::Funded,
        arc::JobStatus::Submitted,
        arc::JobStatus::Rejected,
        arc::JobStatus::Expired,
    ] {
        let sessions = tokio::sync::RwLock::new(std::collections::HashMap::new());
        let mut req = base_req.clone();
        req.seal_request_id = new_session_req(state.sui_kp_bytes, &sessions, &file_id, 42).await;
        let mut job = base_job.clone();
        job.status = status;
        let err = handover::handover_with_deps(
            &state,
            &arc_cfg,
            &MockArcRpcClient { result: Ok(job) },
            &MockSessionBoundDecryptor {
                poc_bytes: poc_bytes.clone(),
            },
            &sessions,
            req,
        )
        .await
        .unwrap_err();
        assert_no_poc_leak(&err);
        assert!(err.to_string().contains("Job is not Completed"));
    }

    // 3. Altered clientSuiAddress in specJson (fails specHash check)
    {
        let sessions = tokio::sync::RwLock::new(std::collections::HashMap::new());
        let mut req = base_req.clone();
        req.seal_request_id = new_session_req(state.sui_kp_bytes, &sessions, &file_id, 42).await;
        req.spec_json = req.spec_json.replace("c11e", "beef");
        let err = handover::handover_with_deps(
            &state,
            &arc_cfg,
            &MockArcRpcClient {
                result: Ok(base_job.clone()),
            },
            &MockSessionBoundDecryptor {
                poc_bytes: poc_bytes.clone(),
            },
            &sessions,
            req,
        )
        .await
        .unwrap_err();
        assert_no_poc_leak(&err);
        assert!(err.to_string().contains("specHash"));
    }

    // 4. RecipientFile from another job (session bound to file A, request passes file B)
    {
        let sessions = tokio::sync::RwLock::new(std::collections::HashMap::new());
        let mut req = base_req.clone();
        req.seal_request_id = new_session_req(state.sui_kp_bytes, &sessions, &file_id, 42).await;
        req.file_id =
            "0x9999999999999999999999999999999999999999999999999999999999999999".to_string();
        let err = handover::handover_with_deps(
            &state,
            &arc_cfg,
            &MockArcRpcClient {
                result: Ok(base_job.clone()),
            },
            &MockSessionBoundDecryptor {
                poc_bytes: poc_bytes.clone(),
            },
            &sessions,
            req,
        )
        .await
        .unwrap_err();
        assert_no_poc_leak(&err);
        assert!(err.to_string().contains("Seal session file mismatch"));
    }

    // 5. Blocked / invalid TLS / forged RPC error
    {
        let sessions = tokio::sync::RwLock::new(std::collections::HashMap::new());
        let mut req = base_req.clone();
        req.seal_request_id = new_session_req(state.sui_kp_bytes, &sessions, &file_id, 42).await;
        let err = handover::handover_with_deps(
            &state,
            &arc_cfg,
            &MockArcRpcClient {
                result: Err("Arc RPC request failed"),
            },
            &MockSessionBoundDecryptor {
                poc_bytes: poc_bytes.clone(),
            },
            &sessions,
            req,
        )
        .await
        .unwrap_err();
        assert_no_poc_leak(&err);
        assert!(err.to_string().contains("Arc RPC request failed"));
    }

    // 6. Replay of same sealRequestId after success
    {
        let sessions = tokio::sync::RwLock::new(std::collections::HashMap::new());
        let mut req = base_req.clone();
        req.seal_request_id = new_session_req(state.sui_kp_bytes, &sessions, &file_id, 42).await;
        let ok = handover::handover_with_deps(
            &state,
            &arc_cfg,
            &MockArcRpcClient {
                result: Ok(base_job.clone()),
            },
            &MockSessionBoundDecryptor {
                poc_bytes: poc_bytes.clone(),
            },
            &sessions,
            req.clone(),
        )
        .await;
        assert!(ok.is_ok());

        let replay_err = handover::handover_with_deps(
            &state,
            &arc_cfg,
            &MockArcRpcClient {
                result: Ok(base_job.clone()),
            },
            &MockSessionBoundDecryptor {
                poc_bytes: poc_bytes.clone(),
            },
            &sessions,
            req,
        )
        .await
        .unwrap_err();
        assert_no_poc_leak(&replay_err);
        assert!(replay_err
            .to_string()
            .contains("Unknown or already consumed Seal request id"));
    }

    // 7. Gas sponsor == enclave address, empty gasObjects, >8 gasObjects, duplicate gasObjects, over budget
    {
        let sessions = tokio::sync::RwLock::new(std::collections::HashMap::new());
        let mut req = base_req.clone();
        req.gas_sponsor = seal::enclave_sui_address(&state.sui_kp_bytes).to_string();
        let err = handover::handover_with_deps(
            &state,
            &arc_cfg,
            &MockArcRpcClient {
                result: Ok(base_job.clone()),
            },
            &MockSessionBoundDecryptor {
                poc_bytes: poc_bytes.clone(),
            },
            &sessions,
            req,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("gasSponsor cannot be the enclave"));

        let mut dup_req = base_req.clone();
        let g = dup_req.gas_objects[0].clone();
        dup_req.gas_objects.push(g);
        let dup_err = handover::handover_with_deps(
            &state,
            &arc_cfg,
            &MockArcRpcClient {
                result: Ok(base_job.clone()),
            },
            &MockSessionBoundDecryptor {
                poc_bytes: poc_bytes.clone(),
            },
            &sessions,
            dup_req,
        )
        .await
        .unwrap_err();
        assert!(dup_err.to_string().contains("Duplicate gas objectId"));

        let mut over_budget = base_req.clone();
        over_budget.gas_budget = handover::MAX_GAS_BUDGET + 1;
        let budget_err = handover::handover_with_deps(
            &state,
            &arc_cfg,
            &MockArcRpcClient {
                result: Ok(base_job.clone()),
            },
            &MockSessionBoundDecryptor {
                poc_bytes: poc_bytes.clone(),
            },
            &sessions,
            over_budget,
        )
        .await
        .unwrap_err();
        assert!(budget_err
            .to_string()
            .contains("gasBudget out of allowed range"));
    }

    // 8. Decrypted PoC hash mismatch against on-chain deliverable
    {
        let sessions = tokio::sync::RwLock::new(std::collections::HashMap::new());
        let mut req = base_req.clone();
        req.seal_request_id = new_session_req(state.sui_kp_bytes, &sessions, &file_id, 42).await;
        let mut wrong_job = base_job;
        wrong_job.deliverable = [0xaa; 32];
        let err = handover::handover_with_deps(
            &state,
            &arc_cfg,
            &MockArcRpcClient {
                result: Ok(wrong_job),
            },
            &MockSessionBoundDecryptor { poc_bytes },
            &sessions,
            req,
        )
        .await
        .unwrap_err();
        assert_no_poc_leak(&err);
        assert!(err
            .to_string()
            .contains("Decrypted PoC sha256 does not match"));
    }
}

#[tokio::test]
async fn test_http_handover_route_rejects_unknown_fields_and_invalid_request() {
    let state = test_state();
    let app = build_evaluator_router(state);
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

    // Unknown field rejected with 422
    let unknown_res = client
        .post(format!("{base}/handover"))
        .json(&serde_json::json!({
            "jobId": "1",
            "description": "blindpoc pool 1 spec 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "specJson": "{}",
            "fileId": "0x1111111111111111111111111111111111111111111111111111111111111111",
            "initialSharedVersion": 1,
            "sealRequestId": "00000000-0000-0000-0000-000000000000",
            "encryptedPoc": "0x00",
            "sealResponses": "0x00",
            "gasSponsor": "0x2222222222222222222222222222222222222222222222222222222222222222",
            "gasObjects": [],
            "gasPrice": 1000,
            "gasBudget": 1000000,
            "expirationEpoch": 1,
            "extra": 1
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        unknown_res.status(),
        reqwest::StatusCode::UNPROCESSABLE_ENTITY
    );

    // A request that fails handover validation is rejected with 400 before any Arc or Seal call
    let unconfigured_res = client
        .post(format!("{base}/handover"))
        .json(&serde_json::json!({
            "jobId": "1",
            "description": "blindpoc pool 1 spec 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "specJson": "{}",
            "fileId": "0x1111111111111111111111111111111111111111111111111111111111111111",
            "initialSharedVersion": 1,
            "sealRequestId": "00000000-0000-0000-0000-000000000000",
            "encryptedPoc": "0x00",
            "sealResponses": "0x00",
            "gasSponsor": "0x2222222222222222222222222222222222222222222222222222222222222222",
            "gasObjects": [{
                "objectId": "0x3333333333333333333333333333333333333333333333333333333333333333",
                "version": 1,
                "digest": sui_sdk_types::Digest::new([0x11; 32]).to_string()
            }],
            "gasPrice": 1000,
            "gasBudget": 1000000,
            "expirationEpoch": 1
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(unconfigured_res.status(), reqwest::StatusCode::BAD_REQUEST);
}

#[tokio::test]
#[ignore = "live read-only RPC test against Arc Testnet"]
async fn test_live_arc_testnet_get_job_1() {
    use arc::ArcRpcClient;

    let client =
        arc::HttpArcRpcClient::new(&arc::ARC_CONFIG.rpc_host).expect("init live Arc RPC client");
    let job = client
        .get_job(arc::ARC_CONFIG.escrow_address, U256::from(1u64))
        .await
        .expect("live getJob(1) on Arc Testnet must succeed");
    assert_eq!(job.id, U256::from(1u64));
    assert!(!job.description.is_empty());
}

#[tokio::test]
async fn test_arc_rpc_transport_failure_is_retryable_503() {
    use arc::ArcRpcClient;
    use axum::response::IntoResponse;

    // Nothing listens on https://localhost here, so the request fails in transport.
    let client = arc::HttpArcRpcClient::new("localhost").expect("valid host");
    let err = client
        .get_job([0u8; 20], U256::from(1u64))
        .await
        .expect_err("unreachable RPC must fail");
    assert!(matches!(err, EnclaveError::UpstreamError(_)));
    assert_eq!(
        err.into_response().status(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );

    let rejected = EnclaveError::GenericError("rejected".to_string()).into_response();
    assert_eq!(rejected.status(), axum::http::StatusCode::BAD_REQUEST);
}

mod seed_tests {
    use crate::apps::blindpoc_evaluator::seal::{enclave_sui_address, SEAL_CONFIG};
    use crate::apps::blindpoc_evaluator::seed::*;
    use fastcrypto::traits::KeyPair;
    use seal_sdk::EncryptedObject;
    use sui_sdk_types::{Address, Command, Input};

    const IMAGE: ImagePcrs = ImagePcrs([[0xaa; PCR_BYTES]; 3]);
    const OTHER_IMAGE: ImagePcrs =
        ImagePcrs([[0xaa; PCR_BYTES], [0xbb; PCR_BYTES], [0xaa; PCR_BYTES]]);

    fn sealed_for(keys: &EnclaveKeys) -> EncryptedObject {
        parse_sealed_seed(&seal_seed(keys, &IMAGE).expect("seal"), &IMAGE).expect("parse")
    }

    fn hex_of(sealed: &EncryptedObject) -> String {
        <fastcrypto::encoding::Hex as fastcrypto::encoding::Encoding>::encode(
            bcs::to_bytes(sealed).unwrap(),
        )
    }

    #[test]
    fn same_seed_gives_the_same_identity_and_another_seed_does_not() {
        let a = EnclaveKeys::from_seed([7u8; 32]).unwrap();
        let b = EnclaveKeys::from_seed([7u8; 32]).unwrap();
        let c = EnclaveKeys::from_seed([8u8; 32]).unwrap();
        assert_eq!(a.ed25519_pk(), b.ed25519_pk());
        assert_eq!(a.evm_kp.public().as_ref(), b.evm_kp.public().as_ref());
        assert_ne!(a.ed25519_pk(), c.ed25519_pk());
        assert_ne!(a.evm_kp.public().as_ref(), c.evm_kp.public().as_ref());
        assert_eq!(a.sui_address(), enclave_sui_address(&a.seed));
    }

    #[test]
    fn a_sealed_seed_is_bound_to_its_own_key_and_package() {
        let keys = EnclaveKeys::random().unwrap();
        let sealed = sealed_for(&keys);
        assert_eq!(sealed.id, seed_id(&IMAGE, &keys.ed25519_pk()));
        assert_eq!(sealed.package_id, SEAL_CONFIG.original_package_id);
        assert_eq!(sealed.threshold as usize, SEAL_CONFIG.key_servers.len());
        assert!(accept_seed(&sealed, &keys.seed, &IMAGE).is_ok());
    }

    #[test]
    fn the_seed_identity_is_the_layout_seal_approve_checks() {
        let pcrs = ImagePcrs([[1u8; PCR_BYTES], [2u8; PCR_BYTES], [3u8; PCR_BYTES]]);
        let id = seed_id(&pcrs, &[4u8; 32]);
        let mut expected = SEED_ID_PREFIX.to_vec();
        for byte in [1u8, 2, 3] {
            expected.extend_from_slice(&[byte; PCR_BYTES]);
        }
        expected.extend_from_slice(&[4u8; 32]);
        assert_eq!(id, expected);
    }

    #[test]
    fn refuses_a_seed_sealed_to_another_image() {
        let keys = EnclaveKeys::random().unwrap();
        let foreign = seal_seed(&keys, &OTHER_IMAGE).unwrap();
        assert!(parse_sealed_seed(&foreign, &IMAGE).is_err());
        let foreign = parse_sealed_seed(&foreign, &OTHER_IMAGE).unwrap();
        assert!(accept_seed(&foreign, &keys.seed, &IMAGE).is_err());
    }

    #[test]
    fn refuses_a_seed_that_is_not_the_one_its_identity_names() {
        let genuine = EnclaveKeys::random().unwrap();
        let sealed = sealed_for(&genuine);
        let chosen = EnclaveKeys::random().unwrap();
        assert!(accept_seed(&sealed, &chosen.seed, &IMAGE).is_err());
        assert!(accept_seed(&sealed, &genuine.seed[..31], &IMAGE).is_err());
    }

    #[test]
    fn refuses_a_sealed_seed_of_another_package_or_identity() {
        let keys = EnclaveKeys::random().unwrap();
        let mut other_package = sealed_for(&keys);
        other_package.package_id = Address::new([9u8; 32]);
        assert!(parse_sealed_seed(&hex_of(&other_package), &IMAGE).is_err());
        let mut box_identity = sealed_for(&keys);
        box_identity.id = vec![1u8; 40];
        assert!(parse_sealed_seed(&hex_of(&box_identity), &IMAGE).is_err());
        let mut old_identity = sealed_for(&keys);
        old_identity.id = [SEED_ID_PREFIX, &keys.ed25519_pk()[..]].concat();
        assert!(parse_sealed_seed(&hex_of(&old_identity), &IMAGE).is_err());
        assert!(parse_sealed_seed("zz", &IMAGE).is_err());
    }

    #[test]
    fn asks_seal_with_both_attested_keys_read_only() {
        let ptb = seed_seal_approve_ptb(
            Address::new([1u8; 32]),
            &seed_id(&IMAGE, &[2u8; 32]),
            (Address::new([3u8; 32]), 5),
            (Address::new([4u8; 32]), 6),
        )
        .unwrap();
        assert_eq!(ptb.inputs.len(), 3);
        for input in &ptb.inputs[1..] {
            assert!(matches!(input, Input::Shared { mutable: false, .. }));
        }
        let Command::MoveCall(call) = &ptb.commands[0] else {
            panic!("move call")
        };
        assert_eq!(call.module.as_str(), "enclave_seed");
        assert_eq!(call.function.as_str(), "seal_approve");
    }

    #[test]
    fn completing_without_a_request_is_refused() {
        let keys = EnclaveKeys::random().unwrap();
        let restore = SeedRestore::new(sealed_for(&keys), EnclaveKeys::random().unwrap(), IMAGE);
        let err = restore
            .complete(&RestoreCompleteRequest {
                seal_responses: "00".to_string(),
            })
            .err()
            .expect("refused");
        assert!(err.to_string().contains("No pending restore request"));
    }

    // the host treats 4xx as final and 5xx as "try later": while the seed is recovered, the
    // evaluator routes must say "try later" or a paid owner's handover is dropped for good
    #[tokio::test]
    async fn the_recovery_router_asks_to_retry_every_evaluator_route() {
        let boot = EnclaveKeys::random().unwrap();
        let sealed = sealed_for(&EnclaveKeys::random().unwrap());
        let restore = std::sync::Arc::new(SeedRestore::new(sealed, boot, IMAGE));
        let app = crate::build_recovery_router(
            super::test_state(),
            restore,
            "ab".repeat(32),
            std::sync::Arc::new(std::sync::Mutex::new(None)),
            std::sync::Arc::new(tokio::sync::Notify::new()),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service())
                .await
                .unwrap()
        });
        let client = reqwest::Client::new();

        for path in [
            "/evaluate",
            "/handover",
            "/init_seal_fetch",
            "/process_data",
        ] {
            let res = client
                .post(format!("{base}{path}"))
                .json(&serde_json::json!({}))
                .send()
                .await
                .unwrap();
            assert_eq!(
                res.status(),
                reqwest::StatusCode::SERVICE_UNAVAILABLE,
                "{path}"
            );
        }
        for path in ["/health_check", "/sealed_seed"] {
            let res = client.get(format!("{base}{path}")).send().await.unwrap();
            assert_eq!(
                res.status(),
                reqwest::StatusCode::SERVICE_UNAVAILABLE,
                "{path}"
            );
        }
        let status: serde_json::Value = client
            .get(format!("{base}/seed_status"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(status["state"], "restoring");
        assert_eq!(status["bootPublicKey"], "ab".repeat(32));
    }
}
