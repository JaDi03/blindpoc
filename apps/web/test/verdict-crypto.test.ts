import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { keccak256, stringToBytes, type Hex } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import {
  BLIND_EVALUATOR_DOMAIN_DEFAULTS,
  VERDICT_TYPES,
  canonicalizeVerdict,
  computeDescriptionHash,
  computeDomainSeparator,
  computeVerdictDigest,
  computeVerdictHash,
  computeVerdictStructHash,
  computeVerdictTypehash,
  tamperOneByte,
  verifyVerdictBundle,
} from "../src/data/verdict-crypto.ts";
import type { PublicVerdict, SignedVerdictBundle } from "../src/data/types.ts";

void describe("verdict-crypto EIP-712 vectors", () => {
  void it("matches the 4 exact EIP-712 vector values from interfaz-veredicto.md", () => {
    const typehash = computeVerdictTypehash();
    assert.equal(
      typehash,
      "0x59fdadb6d19230785b44660fb3bc093be50da27e23c33b97a0e4989b9dcefe65",
    );

    const verifyingContract =
      "0x000000000000000000000000000000000000bEEF" as Hex;
    const domain = {
      ...BLIND_EVALUATOR_DOMAIN_DEFAULTS,
      verifyingContract,
    };
    const domainSep = computeDomainSeparator(domain);
    assert.equal(
      domainSep,
      "0xbdd8ab6814471130391e2276262123c6a1a26a3d6b4beaa863f504d3d4fd120e",
    );

    const deliverable: Hex = `0x${"11".repeat(32)}`;
    const descriptionHash: Hex = `0x${"22".repeat(32)}`;
    const verdictHash: Hex = `0x${"33".repeat(32)}`;

    const structHash = computeVerdictStructHash({
      jobId: 7n,
      deliverable,
      descriptionHash,
      pass: true,
      verdictHash,
    });
    assert.equal(
      structHash,
      "0x6fed32dcc996ab2f630180078bc31067caa34353c97bddd26ad6854dad0f9ace",
    );

    const digest = computeVerdictDigest({
      domain,
      description: "",
      verdict: {
        jobId: "7",
        specHash: `0x${"00".repeat(32)}`,
        deliverable,
        pass: true,
        targetBalance: "0",
        totalClaims: "0",
        attackerProfit: "0",
        trace: [],
        enclaveAddress: "0x0000000000000000000000000000000000000001",
      },
      verdictJson: "{}",
      verdictHash,
      descriptionHash,
      signature: `0x${"00".repeat(65)}`,
    });
    assert.equal(
      digest,
      "0x10e93104eb2767e38c65a820fa9b4c03cb7e9b14b94d4b86c78aa13a228f2d54",
    );
  });

  void it("verifies a freshly signed bundle and fails after 1-byte tamper", async () => {
    const account = privateKeyToAccount(generatePrivateKey());
    const verifyingContract =
      "0x111111111111111111111111111111111111BEeF" as Hex;
    const domain = {
      ...BLIND_EVALUATOR_DOMAIN_DEFAULTS,
      verifyingContract,
    };
    const specHash: Hex = `0x${"cd".repeat(32)}`;
    const description = `blindpoc pool 2 spec ${specHash}`;
    const descriptionHash = computeDescriptionHash(description);

    const verdict: PublicVerdict = {
      jobId: "42",
      specHash,
      deliverable: keccak256(stringToBytes("fresh-poc")),
      pass: true,
      targetBalance: "0",
      totalClaims: "1000000",
      attackerProfit: "1000000",
      trace: [{ index: 0, phase: "exploit", ok: true, gasUsed: 50000 }],
      enclaveAddress: account.address,
    };
    const verdictJson = canonicalizeVerdict(verdict);
    const verdictHash = computeVerdictHash(verdictJson);
    const signature = await account.signTypedData({
      domain,
      types: VERDICT_TYPES,
      primaryType: "Verdict",
      message: {
        jobId: 42n,
        deliverable: verdict.deliverable,
        descriptionHash,
        pass: verdict.pass,
        verdictHash,
      },
    });

    const bundle: SignedVerdictBundle = {
      domain,
      description,
      verdict,
      verdictJson,
      verdictHash,
      descriptionHash,
      signature,
    };

    const okReport = await verifyVerdictBundle(bundle);
    assert.equal(okReport.valid, true);
    assert.equal(okReport.verdictHashMatches, true);
    assert.equal(okReport.descriptionHashMatches, true);
    assert.equal(okReport.signerMatches, true);

    const tamperedJson = tamperOneByte(bundle, "verdictJson");
    const failJsonReport = await verifyVerdictBundle(tamperedJson.tampered);
    assert.equal(failJsonReport.valid, false);
    assert.equal(failJsonReport.verdictHashMatches, false);
    assert.equal(failJsonReport.signerMatches, false);

    const tamperedSig = tamperOneByte(bundle, "signature");
    const failSigReport = await verifyVerdictBundle(tamperedSig.tampered);
    assert.equal(failSigReport.valid, false);
    assert.equal(failSigReport.signerMatches, false);
  });
});
