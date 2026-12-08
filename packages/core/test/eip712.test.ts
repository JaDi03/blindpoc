import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { Hex } from "viem";
import {
  Eip712SignatureError,
  VERDICT_TYPEHASH,
  computeDomainSeparator,
  computeHandoverDigest,
  computeVerdictDigest,
  computeVerdictStructHash,
  recoverVerdictSigner,
} from "../src/index.ts";

const TEST_DOMAIN = {
  chainId: 5042002,
  verifyingContract: "0x000000000000000000000000000000000000bEEF",
} as const;

const E3_SIGNATURE =
  "0x142b600882c8387dcd899375802280d495b946c981ffd8fd56e0fcd1bf08838e024dd5b6a6722f5d883c73581039516c80de02b7d4cfcdc8fae7e2babac7f5c21c";

void describe("EIP-712 verdict and handover", () => {
  void it("reproduces all 4 test vector values from interfaz-veredicto.md", () => {
    assert.equal(
      VERDICT_TYPEHASH,
      "0x59fdadb6d19230785b44660fb3bc093be50da27e23c33b97a0e4989b9dcefe65",
    );
    assert.equal(
      computeDomainSeparator(TEST_DOMAIN),
      "0xbdd8ab6814471130391e2276262123c6a1a26a3d6b4beaa863f504d3d4fd120e",
    );
    const vectorVerdict = {
      jobId: 7n,
      deliverable: `0x${"11".repeat(32)}`,
      descriptionHash: `0x${"22".repeat(32)}`,
      pass: true,
      verdictHash: `0x${"33".repeat(32)}`,
    } as const;
    assert.equal(
      computeVerdictStructHash(vectorVerdict),
      "0x6fed32dcc996ab2f630180078bc31067caa34353c97bddd26ad6854dad0f9ace",
    );
    assert.equal(
      computeVerdictDigest(TEST_DOMAIN, vectorVerdict),
      "0x10e93104eb2767e38c65a820fa9b4c03cb7e9b14b94d4b86c78aa13a228f2d54",
    );
  });

  void it("recovers 0x68527873a6f8ccb7285894fbb6b4de1272cf1ca2 from the real E3 signature", async () => {
    const e3Verdict = {
      jobId: 7n,
      deliverable: "0x99ad13306110706432597a93d0684daa8d5fed2007257b8947bfd6b7f4968bac",
      descriptionHash: "0x4e26e79d9448ab3b37330af42b451e31f1dcec9d8eef86dc7c728e621ad363d4",
      pass: true,
      verdictHash: "0x8614a42dfa7204174a7f2962483aa06b51205ccf1451b959d5d97571922b3f3c",
    } as const;

    assert.equal(
      computeVerdictDigest(TEST_DOMAIN, e3Verdict),
      "0x645ce57d78fce9f107fad9501478368ee41a75ae573140478eabd5a02e8c7044",
    );

    const signer = await recoverVerdictSigner(TEST_DOMAIN, e3Verdict, E3_SIGNATURE);
    assert.equal(signer, "0x68527873a6f8ccb7285894fbb6b4de1272cf1ca2");
  });

  void it("rejects high-s, invalid v, and wrong-length signatures", async () => {
    const vectorVerdict = {
      jobId: 7n,
      deliverable: `0x${"11".repeat(32)}`,
      descriptionHash: `0x${"22".repeat(32)}`,
      pass: true,
      verdictHash: `0x${"33".repeat(32)}`,
    } as const;
    const highSSig = `0x${"11".repeat(32)}${"ff".repeat(32)}1b` as const;
    const badVSig = `${E3_SIGNATURE.slice(0, 130)}00` as Hex;

    await assert.rejects(
      () => recoverVerdictSigner(TEST_DOMAIN, vectorVerdict, highSSig),
      Eip712SignatureError,
    );
    await assert.rejects(
      () => recoverVerdictSigner(TEST_DOMAIN, vectorVerdict, badVSig),
      Eip712SignatureError,
    );
    await assert.rejects(
      () => recoverVerdictSigner(TEST_DOMAIN, vectorVerdict, "0x1234"),
      Eip712SignatureError,
    );

    const handoverDigest = computeHandoverDigest(TEST_DOMAIN, {
      jobId: 7n,
      suiDigest: `0x${"44".repeat(32)}`,
    });
    assert.match(handoverDigest, /^0x[0-9a-f]{64}$/);
  });
});
