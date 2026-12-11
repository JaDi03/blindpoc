// Copyright (c) 2026 BlindPoC
// SPDX-License-Identifier: Apache-2.0

/// Seal access policy that lets a restarted evaluator recover the key seed it sealed earlier.
/// The sealed identity names the image (PCR0-2) and the key of the seed; only a key attested by a
/// non-debug enclave of that image may recover it, for a key that same image attested.
module blindpoc_poc::enclave_seed;

use sui::event;
use sui::hash::blake2b256;
use sui::nitro_attestation::NitroAttestationDocument;

/// Seal identities of sealed seeds: this prefix, PCR0, PCR1 and PCR2 of the image, then the
/// 32-byte ed25519 key the seed belongs to.
const SEED_ID_PREFIX: vector<u8> = b"blindpoc-enclave-seed";
const ED25519_PK_BYTES: u64 = 32;
const PCR_BYTES: u64 = 48;
const ED25519_FLAG: u8 = 0;

const ENoAccess: u64 = 0;
const EInvalidSealId: u64 = 1;
const ENoPublicKey: u64 = 2;
const EInvalidPublicKey: u64 = 3;
const EMissingPcr: u64 = 4;
const EDebugImage: u64 = 5;

/// An ed25519 key that an enclave put in a genuine Nitro attestation, with the image it ran.
public struct AttestedKey has key {
    id: UID,
    pk: vector<u8>,
    pcr0: vector<u8>,
    pcr1: vector<u8>,
    pcr2: vector<u8>,
}

public struct KeyAttested has copy, drop {
    attested_key: ID,
    pk: vector<u8>,
    pcr0: vector<u8>,
}

/// Records the key and image of a verified Nitro attestation document. Anyone may call it: the
/// document can only come from `sui::nitro_attestation::load_nitro_attestation`, which checks it.
public fun attest(document: &NitroAttestationDocument, ctx: &mut TxContext) {
    let public_key = document.public_key();
    assert!(public_key.is_some(), ENoPublicKey);
    let pk = *public_key.borrow();
    assert!(pk.length() == ED25519_PK_BYTES, EInvalidPublicKey);
    let (pcr0, pcr1, pcr2) = image_pcrs(document);
    share(pk, pcr0, pcr1, pcr2, ctx);
}

fun share(pk: vector<u8>, pcr0: vector<u8>, pcr1: vector<u8>, pcr2: vector<u8>, ctx: &mut TxContext) {
    let attested = AttestedKey { id: object::new(ctx), pk, pcr0, pcr1, pcr2 };
    event::emit(KeyAttested { attested_key: object::id(&attested), pk: attested.pk, pcr0: attested.pcr0 });
    transfer::share_object(attested);
}

fun image_pcrs(document: &NitroAttestationDocument): (vector<u8>, vector<u8>, vector<u8>) {
    let pcrs = document.pcrs();
    let mut found = vector[option::none(), option::none(), option::none()];
    let mut i = 0;
    while (i < pcrs.length()) {
        let index = pcrs[i].index() as u64;
        if (index < 3) {
            *found.borrow_mut(index) = option::some(*pcrs[i].value());
        };
        i = i + 1;
    };
    assert!(found[0].is_some() && found[1].is_some() && found[2].is_some(), EMissingPcr);
    let pcr2 = found.pop_back().destroy_some();
    let pcr1 = found.pop_back().destroy_some();
    let pcr0 = found.pop_back().destroy_some();
    assert!(pcr0.length() == PCR_BYTES && pcr1.length() == PCR_BYTES && pcr2.length() == PCR_BYTES, EMissingPcr);
    (pcr0, pcr1, pcr2)
}

/// Seal approval policy: `id` must name `owner`'s image and key, `requester` must run that same
/// image, the image must not be a debug run (all-zero PCRs), and the request must be signed by
/// `requester`'s key.
entry fun seal_approve(id: vector<u8>, owner: &AttestedKey, requester: &AttestedKey, ctx: &TxContext) {
    assert!(id == seed_id(owner), EInvalidSealId);
    assert!(
        owner.pcr0 == requester.pcr0 && owner.pcr1 == requester.pcr1 && owner.pcr2 == requester.pcr2,
        ENoAccess,
    );
    assert!(!is_zero(&owner.pcr0) && !is_zero(&owner.pcr1) && !is_zero(&owner.pcr2), EDebugImage);
    assert!(ctx.sender().to_bytes() == sui_address(&requester.pk), ENoAccess);
}

/// The Seal identity of the seed whose key and image `attested` holds.
fun seed_id(attested: &AttestedKey): vector<u8> {
    let mut id = SEED_ID_PREFIX;
    id.append(attested.pcr0);
    id.append(attested.pcr1);
    id.append(attested.pcr2);
    id.append(attested.pk);
    id
}

fun is_zero(bytes: &vector<u8>): bool {
    let mut i = 0;
    while (i < bytes.length()) {
        if (bytes[i] != 0) return false;
        i = i + 1;
    };
    true
}

/// The Sui address of an ed25519 key: blake2b256 of the scheme flag followed by the key.
fun sui_address(pk: &vector<u8>): vector<u8> {
    let mut bytes = vector[ED25519_FLAG];
    bytes.append(*pk);
    blake2b256(&bytes)
}

public fun pk(attested: &AttestedKey): &vector<u8> {
    &attested.pk
}

public fun pcr0(attested: &AttestedKey): &vector<u8> {
    &attested.pcr0
}

#[test_only]
use sui::test_scenario;

#[test_only]
/// A key from the Sui ed25519 address test vector; its address is `TEST_ADDRESS`.
const TEST_PK: vector<u8> = x"5c38d3668c45ff891766ee99bd3522ae48d9771dc77e8a6ac9f0bde6c3a2ca48";
#[test_only]
const TEST_ADDRESS: address = @0x29287d8584fb5b71b8d62e7224b867207d205fb61d42b7cce0deef95bf4e8202;
#[test_only]
const OWNER_PK: vector<u8> = x"1111111111111111111111111111111111111111111111111111111111111111";
#[test_only]
const IMAGE: vector<u8> = x"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
#[test_only]
const OTHER_IMAGE: vector<u8> = x"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
#[test_only]
const DEBUG_PCR: vector<u8> = x"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

#[test_only]
/// The identity a genuine enclave of `IMAGE` seals its seed to.
fun genuine_id(pk: vector<u8>): vector<u8> {
    let mut id = SEED_ID_PREFIX;
    id.append(IMAGE);
    id.append(IMAGE);
    id.append(IMAGE);
    id.append(pk);
    id
}

#[test_only]
/// Shares `owner` with key `OWNER_PK` and `requester` with key `TEST_PK`, each with its own PCRs.
fun share_pair(
    scenario: &mut test_scenario::Scenario,
    owner: vector<vector<u8>>,
    requester: vector<vector<u8>>,
) {
    share(OWNER_PK, owner[0], owner[1], owner[2], scenario.ctx());
    share(TEST_PK, requester[0], requester[1], requester[2], scenario.ctx());
}

#[test_only]
/// Runs `seal_approve(id, owner, requester)` as `sender`, after sharing the pair.
fun approve_as(sender: address, id: vector<u8>, owner: vector<vector<u8>>, requester: vector<vector<u8>>) {
    let mut scenario = test_scenario::begin(TEST_ADDRESS);
    share_pair(&mut scenario, owner, requester);
    scenario.next_tx(sender);
    {
        let a = scenario.take_shared<AttestedKey>();
        let b = scenario.take_shared<AttestedKey>();
        let (o, r) = if (a.pk == OWNER_PK) (a, b) else (b, a);
        seal_approve(id, &o, &r, scenario.ctx());
        test_scenario::return_shared(o);
        test_scenario::return_shared(r);
    };
    scenario.end();
}

#[test_only]
fun image(): vector<vector<u8>> { vector[IMAGE, IMAGE, IMAGE] }

#[test]
fun test_sui_address_matches_test_vector() {
    let pk = TEST_PK;
    assert!(sui_address(&pk) == TEST_ADDRESS.to_bytes(), 0);
}

#[test]
fun test_same_image_recovers_the_seed() {
    approve_as(TEST_ADDRESS, genuine_id(OWNER_PK), image(), image());
}

#[test]
#[expected_failure(abort_code = EInvalidSealId)]
/// A stranger attests, from an enclave of another image, an owner holding the genuine key and a
/// requester of their own: the seed's identity names the genuine image, so the owner does not fit.
fun test_rejects_the_genuine_key_attested_by_another_image() {
    let other = vector[OTHER_IMAGE, OTHER_IMAGE, OTHER_IMAGE];
    approve_as(TEST_ADDRESS, genuine_id(OWNER_PK), other, other);
}

#[test]
#[expected_failure(abort_code = EInvalidSealId)]
/// The same, from an enclave started in debug mode, whose PCRs are all zero.
fun test_rejects_the_genuine_key_attested_in_debug_mode() {
    let debug = vector[DEBUG_PCR, DEBUG_PCR, DEBUG_PCR];
    approve_as(TEST_ADDRESS, genuine_id(OWNER_PK), debug, debug);
}

#[test]
#[expected_failure(abort_code = EDebugImage)]
/// A debug enclave cannot recover even a seed sealed to its own all-zero image.
fun test_rejects_a_debug_image_altogether() {
    let debug = vector[DEBUG_PCR, DEBUG_PCR, DEBUG_PCR];
    let mut id = SEED_ID_PREFIX;
    id.append(DEBUG_PCR);
    id.append(DEBUG_PCR);
    id.append(DEBUG_PCR);
    id.append(OWNER_PK);
    approve_as(TEST_ADDRESS, id, debug, debug);
}

#[test]
#[expected_failure(abort_code = ENoAccess)]
fun test_rejects_a_requester_of_another_image() {
    approve_as(TEST_ADDRESS, genuine_id(OWNER_PK), image(), vector[OTHER_IMAGE, OTHER_IMAGE, OTHER_IMAGE]);
}

#[test]
#[expected_failure(abort_code = ENoAccess)]
fun test_rejects_a_requester_whose_pcr1_alone_differs() {
    approve_as(TEST_ADDRESS, genuine_id(OWNER_PK), image(), vector[IMAGE, OTHER_IMAGE, IMAGE]);
}

#[test]
#[expected_failure(abort_code = ENoAccess)]
fun test_rejects_a_requester_whose_pcr2_alone_differs() {
    approve_as(TEST_ADDRESS, genuine_id(OWNER_PK), image(), vector[IMAGE, IMAGE, OTHER_IMAGE]);
}

#[test]
#[expected_failure(abort_code = ENoAccess)]
fun test_rejects_a_sender_without_the_requester_key() {
    approve_as(@0xbad, genuine_id(OWNER_PK), image(), image());
}

#[test]
#[expected_failure(abort_code = EInvalidSealId)]
/// The host seals a seed of its own to the genuine image and its own key: no genuine enclave ever
/// attested that key, so no owner can name it.
fun test_rejects_a_seed_of_a_key_the_owner_does_not_hold() {
    approve_as(TEST_ADDRESS, genuine_id(TEST_PK), image(), image());
}

#[test]
#[expected_failure(abort_code = EInvalidSealId)]
fun test_rejects_a_truncated_identity() {
    let mut id = genuine_id(OWNER_PK);
    id.pop_back();
    approve_as(TEST_ADDRESS, id, image(), image());
}

#[test]
#[expected_failure(abort_code = EInvalidSealId)]
fun test_rejects_the_old_identity_without_pcrs() {
    let mut id = SEED_ID_PREFIX;
    id.append(OWNER_PK);
    approve_as(TEST_ADDRESS, id, image(), image());
}
