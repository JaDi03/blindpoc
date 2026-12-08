import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { keccak256, stringToBytes, type Hex } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import {
  BLIND_EVALUATOR_VERDICT_TYPES,
  EIP712_DOMAIN_NAME,
  EIP712_DOMAIN_VERSION,
  VERDICT_ARTIFACT_FIELDS,
  VerdictArtifactError,
  buildPublicVerdict,
  buildVerdictArtifact,
  serializeVerdictArtifact,
  settledKeyFor,
  verifyVerdictArtifact,
  type VerdictArtifact,
} from "../src/index.ts";

const CHAIN_ID = 5042002;
const CONTRACT = "0x00000000000000000000000000000000000000b1" as Hex;
const DELIVERABLE = `0x${"d1".repeat(32)}` as const;
const SPEC_HASH = `0x${"5e".repeat(32)}` as const;
const DESCRIPTION_HASH = keccak256(stringToBytes("blindpoc:v1:pool=1:spec=x"));

async function makeSigned(opts: { pass?: boolean; signerKey?: Hex } = {}) {
  const key = generatePrivateKey();
  const enclave = privateKeyToAccount(key).address.toLowerCase() as Hex;
  const pass = opts.pass ?? true;
  const verdict = buildPublicVerdict({
    jobId: "3",
    specHash: SPEC_HASH,
    deliverable: DELIVERABLE,
    enclaveEvmAddress: enclave,
    result: {
      broken: pass,
      targetBalance: 0n,
      totalClaims: 2n,
      attackerProfit: pass ? 5n : 0n,
      trace: [{ index: 0, phase: "poc", caller: "caller-not-public", ok: true, gasUsed: 21000n }],
    },
  });
  const unsigned = buildVerdictArtifact({
    chainId: CHAIN_ID,
    verifyingContract: CONTRACT,
    verdict,
    descriptionHash: DESCRIPTION_HASH,
    signature: `0x${"00".repeat(65)}`,
  });
  const signature = await privateKeyToAccount(opts.signerKey ?? key).signTypedData({
    domain: { name: EIP712_DOMAIN_NAME, version: EIP712_DOMAIN_VERSION, chainId: CHAIN_ID, verifyingContract: CONTRACT },
    types: BLIND_EVALUATOR_VERDICT_TYPES,
    primaryType: "Verdict",
    message: {
      jobId: 3n,
      deliverable: DELIVERABLE,
      descriptionHash: DESCRIPTION_HASH,
      pass,
      verdictHash: unsigned.verdictHash,
    },
  });
  const artifact = buildVerdictArtifact({
    chainId: CHAIN_ID,
    verifyingContract: CONTRACT,
    verdict,
    descriptionHash: DESCRIPTION_HASH,
    signature,
  });
  return { artifact, settledKey: settledKeyFor(pass, artifact.verdictHash), enclave };
}

const bytesOf = (value: unknown) => stringToBytes(JSON.stringify(value));
const expectedFor = (settledKey: Hex) => ({ settledKey, chainId: CHAIN_ID, verifyingContract: CONTRACT });

void describe("public verdict artifact", () => {
  void it("carries exactly the public fields and nothing else", async () => {
    const { artifact } = await makeSigned();
    const parsed = JSON.parse(new TextDecoder().decode(serializeVerdictArtifact(artifact))) as Record<string, unknown>;
    assert.deepEqual(Object.keys(parsed), [...VERDICT_ARTIFACT_FIELDS]);
    const verdict = JSON.parse(artifact.verdictJson) as Record<string, unknown>;
    assert.deepEqual(Object.keys(verdict), [
      "jobId",
      "specHash",
      "deliverable",
      "pass",
      "targetBalance",
      "totalClaims",
      "attackerProfit",
      "trace",
      "enclaveEvmAddress",
    ]);
    // the runner's internal trace names the caller of each step; the public one never does
    assert.deepEqual(verdict.trace, [{ index: 0, phase: "poc", ok: true, gasUsed: "21000" }]);
    assert.equal(artifact.verdictJson.includes("caller-not-public"), false);
  });

  void it("verifies an artifact that matches Arc's settled key and the enclave signature", async () => {
    const { artifact, settledKey, enclave } = await makeSigned();
    const res = await verifyVerdictArtifact(serializeVerdictArtifact(artifact), expectedFor(settledKey));
    assert.equal(res.verdict.pass, true);
    assert.equal(res.verdict.enclaveEvmAddress, enclave);
  });

  void it("refuses a verdict that is not the one settled on Arc", async () => {
    const { artifact } = await makeSigned();
    const other = settledKeyFor(false, artifact.verdictHash);
    await assert.rejects(
      verifyVerdictArtifact(serializeVerdictArtifact(artifact), expectedFor(other)),
      /not the one settled on Arc/,
    );
  });

  void it("refuses an edited verdict, an extra field, another chain and a foreign signature", async () => {
    const { artifact, settledKey } = await makeSigned();
    const edited: VerdictArtifact = {
      ...artifact,
      verdictJson: artifact.verdictJson.replace('"attackerProfit":"5"', '"attackerProfit":"9"'),
    };
    await assert.rejects(verifyVerdictArtifact(serializeVerdictArtifact(edited), expectedFor(settledKey)), VerdictArtifactError);
    await assert.rejects(
      verifyVerdictArtifact(bytesOf({ ...artifact, encryptedPoc: "0x00" }), expectedFor(settledKey)),
      /unknown field: encryptedPoc/,
    );
    await assert.rejects(
      verifyVerdictArtifact(serializeVerdictArtifact(artifact), { ...expectedFor(settledKey), chainId: 1 }),
      /another chain/,
    );
    const foreign = await makeSigned({ signerKey: generatePrivateKey() });
    await assert.rejects(
      verifyVerdictArtifact(serializeVerdictArtifact(foreign.artifact), expectedFor(foreign.settledKey)),
      /not from the enclave/,
    );
  });

  void it("refuses garbage, empty and oversized input", async () => {
    const { settledKey } = await makeSigned();
    for (const bytes of [new Uint8Array(0), stringToBytes("not json"), stringToBytes("[]"), new Uint8Array(70_000)]) {
      await assert.rejects(verifyVerdictArtifact(bytes, expectedFor(settledKey)), VerdictArtifactError);
    }
  });
});
