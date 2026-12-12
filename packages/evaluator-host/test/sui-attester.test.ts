import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { Transaction } from "@mysten/sui/transactions";
import { normalizeSuiAddress } from "@mysten/sui/utils";
import { AttestError, SuiKeyAttester, type AttesterSui } from "../src/sui-attester.ts";

const PKG = `0x${"12".repeat(32)}`;
const KEY_ID = `0x${"34".repeat(32)}`;
const PK = new Uint8Array(32).fill(5);

function fakeSui(opts: { success?: boolean; type?: string; pk?: unknown } = {}) {
  const sent: Transaction[] = [];
  const sui: AttesterSui = {
    execute: (tx) => {
      sent.push(tx);
      return Promise.resolve({
        success: opts.success ?? true,
        created: [{ id: KEY_ID, type: opts.type ?? `${PKG}::enclave_seed::AttestedKey` }],
      });
    },
    readShared: () =>
      Promise.resolve({ initialSharedVersion: 11, json: { pk: opts.pk ?? Buffer.from(PK).toString("base64") } }),
  };
  return { sui, sent };
}

void describe("SuiKeyAttester", () => {
  void it("loads the document through Sui's Nitro verifier, then records it", async () => {
    const { sui, sent } = fakeSui();
    const ref = await new SuiKeyAttester(sui, PKG).attest("ab".repeat(16));
    assert.deepEqual(ref, { objectId: normalizeSuiAddress(KEY_ID), initialSharedVersion: 11, publicKey: "05".repeat(32) });
    const calls = sent[0]?.getData().commands.map((c) => c.MoveCall && `${c.MoveCall.module}::${c.MoveCall.function}`);
    assert.deepEqual(calls, ["nitro_attestation::load_nitro_attestation", "enclave_seed::attest"]);
  });

  void it("reads the key whether Sui returns its bytes as base64 or as a list", async () => {
    const { sui } = fakeSui({ pk: Array.from(PK) });
    assert.equal((await new SuiKeyAttester(sui, PKG).attest("abcd")).publicKey, "05".repeat(32));
  });

  void it("sends nothing for a document that is not hex", async () => {
    const { sui, sent } = fakeSui();
    await assert.rejects(new SuiKeyAttester(sui, PKG).attest("not hex"), AttestError);
    await assert.rejects(new SuiKeyAttester(sui, PKG).attest(""), AttestError);
    assert.equal(sent.length, 0);
  });

  void it("refuses a failed transaction, a missing AttestedKey and a key of the wrong size", async () => {
    await assert.rejects(new SuiKeyAttester(fakeSui({ success: false }).sui, PKG).attest("abcd"), /refused/);
    await assert.rejects(new SuiKeyAttester(fakeSui({ type: `${PKG}::poc_box::PocBox` }).sui, PKG).attest("abcd"), /no AttestedKey/);
    await assert.rejects(new SuiKeyAttester(fakeSui({ pk: [1, 2, 3] }).sui, PKG).attest("abcd"), /no ed25519 key/);
  });
});
