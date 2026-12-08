// Copyright (c) 2026 BlindPoC
// SPDX-License-Identifier: Apache-2.0

/// Seal access policy binding each encrypted PoC to a single shared `PocBox` object ID.
module blindpoc_poc::poc_box;

use sui::event;

const OBJECT_ID_BYTES: u64 = 32;
const BLOB_ID_BYTES: u64 = 32;
const MIN_SEAL_ID_BYTES: u64 = 33;

const ENoAccess: u64 = 0;
const EInvalidSealId: u64 = 1;
const EAlreadyFinalized: u64 = 2;
const EInvalidBlobId: u64 = 3;
const ENotCreator: u64 = 4;
const ENotEnclave: u64 = 5;
const EClientAlreadySet: u64 = 6;
const EZeroAddress: u64 = 7;

public struct PocBox has key {
    id: UID,
    creator: address,
    enclave: address,
    job_id: Option<u256>,
    blob_id: Option<vector<u8>>,
    client: Option<address>,
}

public struct PocBoxCreated has copy, drop {
    box_id: ID,
    creator: address,
    enclave: address,
}

public struct PocBoxFinalized has copy, drop {
    box_id: ID,
    job_id: u256,
    blob_id: vector<u8>,
    enclave: address,
}

public struct PocBoxClientAdded has copy, drop {
    box_id: ID,
    client: address,
}

/// Creates and shares a `PocBox` bound to `enclave` without granting read access to `creator`.
public fun create(enclave: address, ctx: &mut TxContext) {
    assert!(enclave != @0x0, EZeroAddress);
    let uid = object::new(ctx);
    let box_id = uid.to_inner();
    let creator = ctx.sender();
    let poc_box = PocBox {
        id: uid,
        creator,
        enclave,
        job_id: option::none(),
        blob_id: option::none(),
        client: option::none(),
    };
    event::emit(PocBoxCreated { box_id, creator, enclave });
    transfer::share_object(poc_box);
}

/// Binds `job_id` and `blob_id` (32 bytes) to the box once, callable only by `creator`.
public fun finalize(
    poc_box: &mut PocBox,
    job_id: u256,
    blob_id: vector<u8>,
    ctx: &TxContext,
) {
    assert!(ctx.sender() == poc_box.creator, ENotCreator);
    assert!(poc_box.job_id.is_none() && poc_box.blob_id.is_none(), EAlreadyFinalized);
    assert!(blob_id.length() == BLOB_ID_BYTES, EInvalidBlobId);

    let box_id = object::id(poc_box);
    poc_box.job_id = option::some(job_id);
    poc_box.blob_id = option::some(blob_id);
    event::emit(PocBoxFinalized {
        box_id,
        job_id,
        blob_id,
        enclave: poc_box.enclave,
    });
}

/// Grants Seal read access to `client` once, callable only by `enclave`.
public fun add_client(poc_box: &mut PocBox, client: address, ctx: &TxContext) {
    assert!(ctx.sender() == poc_box.enclave, ENotEnclave);
    assert!(client != @0x0, EZeroAddress);
    assert!(poc_box.client.is_none(), EClientAlreadySet);

    poc_box.client = option::some(client);
    event::emit(PocBoxClientAdded {
        box_id: object::id(poc_box),
        client,
    });
}

/// Seal approval policy: `id` must start with the 32-byte object ID of `poc_box` plus a non-empty nonce,
/// and the sender must be `enclave` or `client` (`creator` is never authorized).
entry fun seal_approve(id: vector<u8>, poc_box: &PocBox, ctx: &TxContext) {
    assert!(id.length() >= MIN_SEAL_ID_BYTES, EInvalidSealId);
    let box_bytes = object::id_to_bytes(&object::id(poc_box));
    let mut i = 0;
    while (i < OBJECT_ID_BYTES) {
        assert!(id[i] == box_bytes[i], EInvalidSealId);
        i = i + 1;
    };

    let sender = ctx.sender();
    let authorized =
        sender == poc_box.enclave || (poc_box.client.is_some() && sender == *poc_box.client.borrow());
    assert!(authorized, ENoAccess);
}

public fun creator(poc_box: &PocBox): address {
    poc_box.creator
}

public fun enclave(poc_box: &PocBox): address {
    poc_box.enclave
}

public fun job_id(poc_box: &PocBox): Option<u256> {
    poc_box.job_id
}

public fun blob_id(poc_box: &PocBox): Option<vector<u8>> {
    poc_box.blob_id
}

public fun client(poc_box: &PocBox): Option<address> {
    poc_box.client
}

#[test_only]
use sui::test_scenario;

#[test_only]
fun make_seal_id(poc_box: &PocBox, nonce: vector<u8>): vector<u8> {
    let mut out = object::id_to_bytes(&object::id(poc_box));
    out.append(nonce);
    out
}

#[test_only]
fun valid_blob_id(): vector<u8> {
    let mut out = vector[];
    let mut i = 0u64;
    while (i < 32) {
        out.push_back(0xab);
        i = i + 1;
    };
    out
}

#[test]
fun test_happy_path_create_finalize_approve_and_add_client() {
    let creator = @0xA1;
    let enclave = @0xE1;
    let client = @0xC1;

    let mut scenario = test_scenario::begin(creator);
    create(enclave, scenario.ctx());

    scenario.next_tx(creator);
    {
        let mut poc_box = scenario.take_shared<PocBox>();
        assert!(poc_box.creator() == creator);
        assert!(poc_box.enclave() == enclave);
        assert!(poc_box.job_id().is_none());
        assert!(poc_box.blob_id().is_none());
        assert!(poc_box.client().is_none());

        poc_box.finalize(42, valid_blob_id(), scenario.ctx());
        assert!(*poc_box.job_id().borrow() == 42);
        assert!(*poc_box.blob_id().borrow() == valid_blob_id());
        test_scenario::return_shared(poc_box);
    };

    scenario.next_tx(enclave);
    {
        let mut poc_box = scenario.take_shared<PocBox>();
        let seal_id = make_seal_id(&poc_box, b"nonce-1");
        seal_approve(seal_id, &poc_box, scenario.ctx());
        poc_box.add_client(client, scenario.ctx());
        assert!(*poc_box.client().borrow() == client);
        test_scenario::return_shared(poc_box);
    };

    scenario.next_tx(client);
    {
        let poc_box = scenario.take_shared<PocBox>();
        let seal_id = make_seal_id(&poc_box, b"nonce-1");
        seal_approve(seal_id, &poc_box, scenario.ctx());
        test_scenario::return_shared(poc_box);
    };

    scenario.end();
}

#[test, expected_failure(abort_code = EInvalidSealId)]
fun test_rejects_foreign_box_prefix_in_seal_approve() {
    let creator = @0xA1;
    let attacker = @0xB2;
    let enclave = @0xE1;

    let mut scenario = test_scenario::begin(creator);
    create(enclave, scenario.ctx());

    scenario.next_tx(attacker);
    create(attacker, scenario.ctx());

    scenario.next_tx(attacker);
    {
        let victim_box = scenario.take_shared<PocBox>();
        let attacker_box = scenario.take_shared<PocBox>();
        // Ensure attacker_box uses victim_box's prefix when calling seal_approve on attacker_box.
        let (box_a, box_b) = if (object::id(&victim_box) != object::id(&attacker_box)) {
            (victim_box, attacker_box)
        } else {
            (attacker_box, victim_box)
        };
        let victim_seal_id = make_seal_id(&box_a, b"nonce");
        seal_approve(victim_seal_id, &box_b, scenario.ctx());
        test_scenario::return_shared(box_a);
        test_scenario::return_shared(box_b);
    };

    scenario.end();
}

#[test, expected_failure(abort_code = EInvalidSealId)]
fun test_rejects_short_seal_id_without_nonce() {
    let creator = @0xA1;
    let enclave = @0xE1;

    let mut scenario = test_scenario::begin(creator);
    create(enclave, scenario.ctx());

    scenario.next_tx(enclave);
    {
        let poc_box = scenario.take_shared<PocBox>();
        let short_id = object::id_to_bytes(&object::id(&poc_box));
        seal_approve(short_id, &poc_box, scenario.ctx());
        test_scenario::return_shared(poc_box);
    };

    scenario.end();
}

#[test, expected_failure(abort_code = ENoAccess)]
fun test_rejects_creator_on_seal_approve() {
    let creator = @0xA1;
    let enclave = @0xE1;

    let mut scenario = test_scenario::begin(creator);
    create(enclave, scenario.ctx());

    scenario.next_tx(creator);
    {
        let poc_box = scenario.take_shared<PocBox>();
        let seal_id = make_seal_id(&poc_box, b"nonce");
        seal_approve(seal_id, &poc_box, scenario.ctx());
        test_scenario::return_shared(poc_box);
    };

    scenario.end();
}

#[test, expected_failure(abort_code = ENoAccess)]
fun test_rejects_stranger_on_seal_approve() {
    let creator = @0xA1;
    let enclave = @0xE1;
    let stranger = @0xD4;

    let mut scenario = test_scenario::begin(creator);
    create(enclave, scenario.ctx());

    scenario.next_tx(stranger);
    {
        let poc_box = scenario.take_shared<PocBox>();
        let seal_id = make_seal_id(&poc_box, b"nonce");
        seal_approve(seal_id, &poc_box, scenario.ctx());
        test_scenario::return_shared(poc_box);
    };

    scenario.end();
}

#[test, expected_failure(abort_code = ENotEnclave)]
fun test_rejects_add_client_by_non_enclave() {
    let creator = @0xA1;
    let enclave = @0xE1;
    let client = @0xC1;

    let mut scenario = test_scenario::begin(creator);
    create(enclave, scenario.ctx());

    scenario.next_tx(creator);
    {
        let mut poc_box = scenario.take_shared<PocBox>();
        poc_box.add_client(client, scenario.ctx());
        test_scenario::return_shared(poc_box);
    };

    scenario.end();
}

#[test, expected_failure(abort_code = EClientAlreadySet)]
fun test_rejects_second_add_client() {
    let creator = @0xA1;
    let enclave = @0xE1;
    let client_a = @0xC1;
    let client_b = @0xC2;

    let mut scenario = test_scenario::begin(creator);
    create(enclave, scenario.ctx());

    scenario.next_tx(enclave);
    {
        let mut poc_box = scenario.take_shared<PocBox>();
        poc_box.add_client(client_a, scenario.ctx());
        poc_box.add_client(client_b, scenario.ctx());
        test_scenario::return_shared(poc_box);
    };

    scenario.end();
}

#[test, expected_failure(abort_code = EAlreadyFinalized)]
fun test_rejects_second_finalize() {
    let creator = @0xA1;
    let enclave = @0xE1;

    let mut scenario = test_scenario::begin(creator);
    create(enclave, scenario.ctx());

    scenario.next_tx(creator);
    {
        let mut poc_box = scenario.take_shared<PocBox>();
        poc_box.finalize(1, valid_blob_id(), scenario.ctx());
        poc_box.finalize(2, valid_blob_id(), scenario.ctx());
        test_scenario::return_shared(poc_box);
    };

    scenario.end();
}

#[test, expected_failure(abort_code = ENotCreator)]
fun test_rejects_finalize_by_non_creator() {
    let creator = @0xA1;
    let enclave = @0xE1;

    let mut scenario = test_scenario::begin(creator);
    create(enclave, scenario.ctx());

    scenario.next_tx(enclave);
    {
        let mut poc_box = scenario.take_shared<PocBox>();
        poc_box.finalize(1, valid_blob_id(), scenario.ctx());
        test_scenario::return_shared(poc_box);
    };

    scenario.end();
}

#[test, expected_failure(abort_code = EInvalidBlobId)]
fun test_rejects_invalid_blob_id_length() {
    let creator = @0xA1;
    let enclave = @0xE1;

    let mut scenario = test_scenario::begin(creator);
    create(enclave, scenario.ctx());

    scenario.next_tx(creator);
    {
        let mut poc_box = scenario.take_shared<PocBox>();
        poc_box.finalize(1, b"too-short", scenario.ctx());
        test_scenario::return_shared(poc_box);
    };

    scenario.end();
}

#[test, expected_failure(abort_code = EZeroAddress)]
fun test_rejects_zero_enclave_on_create() {
    let creator = @0xA1;
    let mut scenario = test_scenario::begin(creator);
    create(@0x0, scenario.ctx());
    scenario.end();
}

#[test, expected_failure(abort_code = EZeroAddress)]
fun test_rejects_zero_client_on_add_client() {
    let creator = @0xA1;
    let enclave = @0xE1;

    let mut scenario = test_scenario::begin(creator);
    create(enclave, scenario.ctx());

    scenario.next_tx(enclave);
    {
        let mut poc_box = scenario.take_shared<PocBox>();
        poc_box.add_client(@0x0, scenario.ctx());
        test_scenario::return_shared(poc_box);
    };

    scenario.end();
}
