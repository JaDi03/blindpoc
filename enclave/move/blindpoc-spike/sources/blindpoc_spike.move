// Copyright (c), Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

module blindpoc_spike::blindpoc_spike;

use enclave::enclave::{Self, Enclave};
use std::bcs;
use std::string::String;
use sui::event;

const EVM_IDENTITY_INTENT: u8 = 0;
const EInvalidSignature: u64 = 1;

public struct EvmIdentity has copy, drop {
    evm_address: String,
}

public struct AttestedEvmIdentity has key, store {
    id: UID,
    evm_address: String,
    timestamp_ms: u64,
    enclave_id: ID,
}

public struct EvmIdentityVerified has copy, drop {
    evm_address: String,
    timestamp_ms: u64,
    enclave_id: ID,
}

public struct BLINDPOC_SPIKE has drop {}

fun init(otw: BLINDPOC_SPIKE, ctx: &mut TxContext) {
    let cap = enclave::new_cap(otw, ctx);

    cap.create_enclave_config(
        b"blindpoc spike enclave".to_string(),
        x"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        x"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        x"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        ctx,
    );

    transfer::public_transfer(cap, ctx.sender())
}

public fun verify_evm_identity<T>(
    evm_address: String,
    timestamp_ms: u64,
    sig: &vector<u8>,
    enclave: &Enclave<T>,
    ctx: &mut TxContext,
): AttestedEvmIdentity {
    let valid = enclave.verify_signature(
        EVM_IDENTITY_INTENT,
        timestamp_ms,
        EvmIdentity { evm_address },
        sig,
    );
    assert!(valid, EInvalidSignature);

    let enclave_id = object::id(enclave);
    event::emit(EvmIdentityVerified {
        evm_address,
        timestamp_ms,
        enclave_id,
    });

    AttestedEvmIdentity {
        id: object::new(ctx),
        evm_address,
        timestamp_ms,
        enclave_id,
    }
}

#[test_only]
const TEST_PK: vector<u8> =
    x"ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";

#[test_only]
const TEST_SIG: vector<u8> =
    x"494b56a1de0fc4a66a9e74892d18b65da377168c4c07c8efcbb7fe826b57a77d83a9dfab886084b7e2749251a29e636c2b6399bfedcc12a225260e24d598e405";

#[test]
fun test_serde() {
    let intent_msg = enclave::create_intent_message(
        EVM_IDENTITY_INTENT,
        1744038900000,
        EvmIdentity {
            evm_address: b"0x000000000000000000000000000000000000dead".to_string(),
        },
    );
    let bytes = bcs::to_bytes(&intent_msg);
    assert!(
        bytes ==
            x"0020b1d110960100002a307830303030303030303030303030303030303030303030303030303030303030303030303064656164",
        0,
    );
}

#[test]
fun test_verify_evm_identity() {
    let mut ctx = tx_context::dummy();
    let enclave = enclave::new_enclave_for_testing<BLINDPOC_SPIKE>(TEST_PK, &mut ctx);
    let sig = TEST_SIG;
    let attested = verify_evm_identity(
        b"0x000000000000000000000000000000000000dead".to_string(),
        1744038900000,
        &sig,
        &enclave,
        &mut ctx,
    );
    assert!(attested.evm_address == b"0x000000000000000000000000000000000000dead".to_string(), 0);
    assert!(attested.timestamp_ms == 1744038900000, 1);
    let AttestedEvmIdentity { id, .. } = attested;
    id.delete();
    enclave.destroy();
}

#[test, expected_failure(abort_code = EInvalidSignature)]
fun test_verify_evm_identity_rejects_bad_sig() {
    let mut ctx = tx_context::dummy();
    let enclave = enclave::new_enclave_for_testing<BLINDPOC_SPIKE>(TEST_PK, &mut ctx);
    let sig = TEST_SIG;
    let attested = verify_evm_identity(
        b"0x000000000000000000000000000000000000beef".to_string(),
        1744038900000,
        &sig,
        &enclave,
        &mut ctx,
    );
    let AttestedEvmIdentity { id, .. } = attested;
    id.delete();
    enclave.destroy();
}
