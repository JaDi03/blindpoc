import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import type { Hex } from "viem";
import {
  VerdictValidationError,
  buildPublicVerdict,
  parsePoc,
  runPoc,
  serializeCanonicalVerdict,
  type PublicVerdict,
  type RunSpec,
} from "../src/index.ts";

const E3_VERDICT: PublicVerdict = {
  jobId: "7",
  specHash: "0x8ce6b5454b648e2c62b5eab55701386034c790b92bfbb09b1699e25cf264d2d8",
  deliverable: "0x99ad13306110706432597a93d0684daa8d5fed2007257b8947bfd6b7f4968bac",
  pass: true,
  targetBalance: "0",
  totalClaims: "15000000000000000000",
  attackerProfit: "10000000000000000000",
  trace: [
    { index: 0, phase: "setup", ok: true, gasUsed: "23871" },
    { index: 0, phase: "poc", ok: true, gasUsed: "23871" },
    { index: 1, phase: "poc", ok: true, gasUsed: "7866" },
    { index: 2, phase: "poc", ok: true, gasUsed: "7866" },
    { index: 3, phase: "poc", ok: true, gasUsed: "7866" },
    { index: 4, phase: "poc", ok: true, gasUsed: "7866" },
    { index: 5, phase: "poc", ok: true, gasUsed: "13810" },
  ],
  enclaveEvmAddress: "0x68527873a6f8ccb7285894fbb6b4de1272cf1ca2",
};

const E3_VERDICT_HASH = "0x8614a42dfa7204174a7f2962483aa06b51205ccf1451b959d5d97571922b3f3c";

const parityFixturesUrl = new URL("../../../enclave/parity/fixtures/cases.json", import.meta.url);
const parityFixtures = JSON.parse(readFileSync(parityFixturesUrl, "utf8")) as {
  readonly spec: {
    readonly targetCreationCode: Hex;
    readonly deployer: Hex;
    readonly accounts: Readonly<Record<string, { readonly address: Hex; readonly balance: string }>>;
    readonly setup: readonly { readonly caller: string; readonly data: Hex; readonly value: string }[];
    readonly attacker: string;
  };
  readonly cases: readonly {
    readonly name: string;
    readonly poc: {
      readonly specHash: Hex;
      readonly steps: readonly { readonly caller: string; readonly data: Hex; readonly value: string }[];
    };
  }[];
};

void describe("canonical public verdict", () => {
  void it("reproduces the exact E3 verdictHash from enclave-evaluator-resultado.md", () => {
    const serialized = serializeCanonicalVerdict(E3_VERDICT);
    assert.equal(serialized.verdictHash, E3_VERDICT_HASH);
    assert.ok(!serialized.verdictJson.includes(" "));
    assert.ok(!serialized.verdictJson.includes("\n"));
  });

  void it("produces the identical E3 verdict and hash when running real_exploit in TS", async () => {
    const realCase = parityFixtures.cases.find((c) => c.name === "real_exploit");
    assert.ok(realCase !== undefined);

    const spec: RunSpec = {
      targetCreationCode: parityFixtures.spec.targetCreationCode,
      deployer: parityFixtures.spec.deployer,
      accounts: Object.fromEntries(
        Object.entries(parityFixtures.spec.accounts).map(([k, v]) => [
          k,
          { address: v.address, balance: BigInt(v.balance) },
        ]),
      ),
      setup: parityFixtures.spec.setup.map((s) => ({
        caller: s.caller,
        data: s.data,
        value: BigInt(s.value),
      })),
      attacker: parityFixtures.spec.attacker,
      clientSuiAddress: `0x${"ab".repeat(32)}`,
    };

    // the fixture's spec now carries clientSuiAddress, so its PoC has a newer specHash; the steps are the ones E3 ran
    const parsedPoc = parsePoc(realCase.poc, Object.keys(spec.accounts), realCase.poc.specHash);
    const runResult = await runPoc(spec, parsedPoc);

    const verdict = buildPublicVerdict({
      jobId: "7",
      specHash: E3_VERDICT.specHash,
      deliverable: E3_VERDICT.deliverable,
      enclaveEvmAddress: E3_VERDICT.enclaveEvmAddress,
      result: runResult,
    });
    const serialized = serializeCanonicalVerdict(verdict);

    assert.deepEqual(serialized.verdict, E3_VERDICT);
    assert.equal(serialized.verdictHash, E3_VERDICT_HASH);
    assert.ok(!serialized.verdictJson.includes("caller"));
    assert.ok(!serialized.verdictJson.includes("d0e30db0"));
  });

  void it("rejects malformed jobId or addresses", () => {
    assert.throws(
      () => serializeCanonicalVerdict({ ...E3_VERDICT, jobId: "07" }),
      VerdictValidationError,
    );
    assert.throws(
      () => serializeCanonicalVerdict({ ...E3_VERDICT, enclaveEvmAddress: "0x1234" }),
      VerdictValidationError,
    );
  });
});
