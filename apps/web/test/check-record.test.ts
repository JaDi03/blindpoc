import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  BLIND_EVALUATOR_VERDICT_TYPES,
  EIP712_DOMAIN_NAME,
  EIP712_DOMAIN_VERSION,
  buildPublicVerdict,
  buildVerdictArtifact,
  serializeVerdictArtifact,
} from "@blindpoc/core";
import { keccak256, stringToBytes, type Hex } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { changeOneByte, checkRecord, type ArcSettlement } from "../src/app/verify/check-record.ts";

const CHAIN_ID = 5042002;
const CONTRACT = "0x00000000000000000000000000000000000000b1" as Hex;
const DELIVERABLE = `0x${"d1".repeat(32)}` as const;
const DESCRIPTION_HASH = keccak256(stringToBytes("blindpoc:v1:pool=1:spec=x"));

async function record(): Promise<{ text: string; arc: ArcSettlement; enclave: Hex }> {
  const key = generatePrivateKey();
  const enclave = privateKeyToAccount(key).address.toLowerCase() as Hex;
  const verdict = buildPublicVerdict({
    jobId: "3",
    specHash: `0x${"5e".repeat(32)}`,
    deliverable: DELIVERABLE,
    enclaveEvmAddress: enclave,
    result: {
      broken: true,
      assets: [{ asset: "native", scopeLoss: 5n, attackerGain: 5n }],
      trace: [{ index: 0, phase: "poc", caller: "attacker", ok: true, gasUsed: 21000n }],
    },
  });
  const unsigned = buildVerdictArtifact({
    chainId: CHAIN_ID,
    verifyingContract: CONTRACT,
    verdict,
    descriptionHash: DESCRIPTION_HASH,
    signature: `0x${"00".repeat(65)}`,
  });
  const signature = await privateKeyToAccount(key).signTypedData({
    domain: { name: EIP712_DOMAIN_NAME, version: EIP712_DOMAIN_VERSION, chainId: CHAIN_ID, verifyingContract: CONTRACT },
    types: BLIND_EVALUATOR_VERDICT_TYPES,
    primaryType: "Verdict",
    message: { jobId: 3n, deliverable: DELIVERABLE, descriptionHash: DESCRIPTION_HASH, pass: true, verdictHash: unsigned.verdictHash },
  });
  const artifact = { ...unsigned, signature: signature.toLowerCase() as Hex };
  return {
    text: new TextDecoder().decode(serializeVerdictArtifact(artifact)),
    arc: { pass: true, verdictHash: artifact.verdictHash, chainId: CHAIN_ID, verifyingContract: CONTRACT },
    enclave,
  };
}

void describe("verdict check in the browser", () => {
  void it("passes every check on the record as stored", async () => {
    const { text, arc, enclave } = await record();
    assert.deepEqual(await checkRecord(text, arc), { wellFormed: "pass", matchesArc: "pass", signed: "pass", signer: enclave, reason: null });
  });

  void it("fails the hash check when one byte of the verdict changes", async () => {
    const { text, arc } = await record();
    const changed = changeOneByte(text);
    assert.equal(changed.length, text.length);
    let differences = 0;
    for (let i = 0; i < text.length; i++) if (changed[i] !== text[i]) differences++;
    assert.equal(differences, 1);
    assert.doesNotThrow(() => JSON.parse(changed));
    const checks = await checkRecord(changed, arc);
    assert.equal(checks.wellFormed, "pass");
    assert.equal(checks.matchesArc, "fail");
    assert.equal(checks.signed, "skipped");
    assert.match(checks.reason ?? "", /verdict/);
  });

  void it("fails when Arc settled another result, and when the text is not a record", async () => {
    const { text, arc } = await record();
    assert.equal((await checkRecord(text, { ...arc, pass: false })).matchesArc, "fail");
    const broken = await checkRecord("not json", arc);
    assert.deepEqual([broken.wellFormed, broken.matchesArc, broken.signed], ["fail", "skipped", "skipped"]);
  });
});
