import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { encodeFunctionData, keccak256, parseEther, sha256, type Hex } from "viem";
import {
  MAX_STEPS,
  PocValidationError,
  buildPoc,
  buildSpec,
  formatDescription,
  parseDescription,
  parsePoc,
  parseSpec,
  parseSpecJson,
  runPoc,
  type RunSpec,
} from "../src/index.ts";

const artifactUrl = new URL(
  "../../../contracts/out/VulnerableVault.sol/VulnerableVault.json",
  import.meta.url,
);
const artifact = JSON.parse(readFileSync(artifactUrl, "utf8")) as { bytecode: { object: Hex } };

const parityFixturesUrl = new URL(
  "../../../enclave/parity/fixtures/cases.json",
  import.meta.url,
);

interface ParityFixtureCase {
  readonly name: string;
  readonly poc: {
    readonly specHash: Hex;
    readonly steps: readonly { readonly caller: string; readonly data: Hex; readonly value: string }[];
  };
  readonly expected: {
    readonly broken: boolean;
    readonly targetBalance: string;
    readonly totalClaims: string;
    readonly attackerProfit: string;
    readonly trace: readonly {
      readonly index: number;
      readonly phase: "setup" | "poc";
      readonly caller: string;
      readonly ok: boolean;
      readonly gasUsed: string;
    }[];
  };
}

interface ParityFixtures {
  readonly spec: {
    readonly targetCreationCode: Hex;
    readonly deployer: Hex;
    readonly accounts: Readonly<Record<string, { readonly address: Hex; readonly balance: string }>>;
    readonly setup: readonly { readonly caller: string; readonly data: Hex; readonly value: string }[];
    readonly attacker: string;
  };
  readonly cases: readonly ParityFixtureCase[];
  readonly invalidCases: readonly {
    readonly name: string;
    readonly knownCallers: readonly string[];
    readonly poc: unknown;
  }[];
}

const parityFixtures = JSON.parse(readFileSync(parityFixturesUrl, "utf8")) as ParityFixtures;

const vaultAbi = [
  { type: "function", name: "deposit", stateMutability: "payable", inputs: [], outputs: [] },
  {
    type: "function",
    name: "withdraw",
    stateMutability: "nonpayable",
    inputs: [{ name: "amount", type: "uint256" }],
    outputs: [],
  },
  {
    type: "function",
    name: "transfer",
    stateMutability: "nonpayable",
    inputs: [
      { name: "to", type: "address" },
      { name: "amount", type: "uint256" },
    ],
    outputs: [],
  },
] as const;

const honest = "0x1000000000000000000000000000000000000001";
const attacker = "0x2000000000000000000000000000000000000002";
const other = "0x3000000000000000000000000000000000000003";
const TEST_CLIENT_SUI: Hex = `0x${"ab".repeat(32)}`;
const TEST_SPEC_HASH: Hex = `0x${"cd".repeat(32)}`;

const deposit = encodeFunctionData({ abi: vaultAbi, functionName: "deposit" });
const transferTo = (to: Hex, amount: bigint): Hex =>
  encodeFunctionData({ abi: vaultAbi, functionName: "transfer", args: [to, amount] });
const withdraw = (amount: bigint): Hex =>
  encodeFunctionData({ abi: vaultAbi, functionName: "withdraw", args: [amount] });

const spec: RunSpec = {
  targetCreationCode: artifact.bytecode.object,
  deployer: "0x00000000000000000000000000000000000000d0",
  accounts: {
    honest: { address: honest, balance: parseEther("10") },
    attacker: { address: attacker, balance: parseEther("1") },
    other: { address: other, balance: 0n },
  },
  setup: [{ caller: "honest", data: deposit, value: parseEther("10") }],
  attacker: "attacker",
  clientSuiAddress: TEST_CLIENT_SUI,
};

const fakePoc = {
  specHash: TEST_SPEC_HASH,
  steps: [
    { caller: "attacker", data: deposit, value: parseEther("1") },
    { caller: "attacker", data: transferTo(other, parseEther("0.5")), value: 0n },
    { caller: "attacker", data: withdraw(parseEther("0.5")), value: 0n },
  ],
};

const realExploit = {
  specHash: TEST_SPEC_HASH,
  steps: [
    { caller: "attacker", data: deposit, value: parseEther("1") },
    { caller: "attacker", data: transferTo(attacker, parseEther("1")), value: 0n },
    { caller: "attacker", data: transferTo(attacker, parseEther("2")), value: 0n },
    { caller: "attacker", data: transferTo(attacker, parseEther("4")), value: 0n },
    { caller: "attacker", data: transferTo(attacker, parseEther("8")), value: 0n },
    { caller: "attacker", data: withdraw(parseEther("11")), value: 0n },
  ],
};

const EXPECTED_RUST_GAS: Record<string, readonly string[]> = {
  fake_poc: ["23871", "23871", "29766", "13810"],
  real_exploit: ["23871", "23871", "7866", "7866", "7866", "7866", "13810"],
  reverted_step: ["23871", "2437"],
  max_steps: ["23871", ...Array.from({ length: 16 }, () => "7066")],
};

void describe("runPoc", () => {
  void it("keeps the rule for a PoC that does not break it", async () => {
    const start = performance.now();
    const result = await runPoc(spec, fakePoc);
    const ms = performance.now() - start;
    assert.equal(result.broken, false);
    assert.equal(result.attackerProfit, -parseEther("0.5"));
    assert.ok(result.trace.every((s) => s.ok));
    console.log(`fake PoC: ${ms.toFixed(1)} ms`);
  });

  void it("reports the rule broken for the real exploit", async () => {
    const start = performance.now();
    const result = await runPoc(spec, realExploit);
    const ms = performance.now() - start;
    assert.equal(result.broken, true);
    assert.equal(result.targetBalance, 0n);
    assert.equal(result.attackerProfit, parseEther("10"));
    console.log(`real exploit: ${ms.toFixed(1)} ms`);
  });

  void it("gives the same result on every run", async () => {
    const a = await runPoc(spec, realExploit);
    const b = await runPoc(spec, realExploit);
    assert.deepEqual(a, b);
  });

  void it("matches exact revm Osaka gas across all parity fixture cases (E-01)", async () => {
    const fixtureSpec: RunSpec = {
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
      clientSuiAddress: TEST_CLIENT_SUI,
    };

    for (const c of parityFixtures.cases) {
      const parsed = parsePoc(c.poc, Object.keys(fixtureSpec.accounts), c.poc.specHash);
      const res = await runPoc(fixtureSpec, parsed);
      assert.equal(res.broken, c.expected.broken, `${c.name} broken`);
      assert.equal(res.targetBalance.toString(), c.expected.targetBalance, `${c.name} targetBalance`);
      assert.equal(res.totalClaims.toString(), c.expected.totalClaims, `${c.name} totalClaims`);
      assert.equal(res.attackerProfit.toString(), c.expected.attackerProfit, `${c.name} attackerProfit`);
      const expectedGas = EXPECTED_RUST_GAS[c.name];
      assert.ok(expectedGas !== undefined, `missing expected gas for ${c.name}`);
      assert.equal(res.trace.length, expectedGas.length, `${c.name} trace length`);
      res.trace.forEach((step, idx) => {
        const expectedStep = c.expected.trace[idx];
        assert.ok(expectedStep !== undefined);
        assert.equal(step.ok, expectedStep.ok, `${c.name} step ${String(idx)} ok`);
        assert.equal(
          step.gasUsed.toString(),
          expectedGas[idx],
          `${c.name} step ${String(idx)} gasUsed`,
        );
      });
    }
  });

  void it("rejects balanceOf return values that are not exactly 32 bytes (T-10)", async () => {
    const makeInitCode = (runtimeHex: string): Hex => {
      const byteLen = runtimeHex.length / 2;
      const pushLen = byteLen.toString(16).padStart(2, "0");
      return `0x60${pushLen}80600b5f395ff3${runtimeHex}` as Hex;
    };
    const zeroBytesRuntime = "5f5ff3";
    const thirtyOneBytesRuntime = "5f5f52601f5ff3";
    const sixtyFourBytesRuntime = "5f5f525f60205260405ff3";

    for (const runtime of [zeroBytesRuntime, thirtyOneBytesRuntime, sixtyFourBytesRuntime]) {
      const badSpec: RunSpec = {
        ...spec,
        targetCreationCode: makeInitCode(runtime),
        setup: [],
      };
      await assert.rejects(
        () =>
          runPoc(badSpec, {
            specHash: TEST_SPEC_HASH,
            steps: [{ caller: "attacker", data: "0x", value: 0n }],
          }),
        PocValidationError,
      );
    }
  });
});

void describe("parsePoc & buildPoc (v2.1)", () => {
  const callers = ["honest", "attacker", "other"];
  const step = { caller: "attacker", data: "0x", value: "0" };
  const refuses = (input: unknown, expectedSpecHash?: Hex) => {
    assert.throws(() => parsePoc(input, callers, expectedSpecHash), PocValidationError);
  };

  void it("accepts a valid PoC v2.1 and rejects all parity invalid cases", () => {
    const parsed = parsePoc({ specHash: TEST_SPEC_HASH, steps: [step] }, callers, TEST_SPEC_HASH);
    assert.equal(parsed.steps.length, 1);
    assert.equal(parsed.specHash, TEST_SPEC_HASH);

    for (const bad of parityFixtures.invalidCases) {
      assert.throws(() => parsePoc(bad.poc, bad.knownCallers), PocValidationError, bad.name);
    }
  });

  void it("refuses missing/uppercase/mismatched specHash before reading steps", () => {
    refuses({ steps: [step] });
    refuses({ specHash: TEST_SPEC_HASH.toUpperCase(), steps: [step] });
    refuses(
      { specHash: `0x${"11".repeat(32)}`, steps: [{ caller: "unknown", data: "0x", value: "0" }] },
      TEST_SPEC_HASH,
    );
  });

  void it("refuses more than the maximum steps, bad fields, values and size", () => {
    refuses({ specHash: TEST_SPEC_HASH, steps: Array.from({ length: MAX_STEPS + 1 }, () => step) });
    refuses({ specHash: TEST_SPEC_HASH, steps: [{ ...step, caller: "deployer" }] });
    refuses({ specHash: TEST_SPEC_HASH, steps: [{ ...step, to: "0x00" }] });
    refuses({ specHash: TEST_SPEC_HASH, steps: [step], owner: "x" });
    refuses({ specHash: TEST_SPEC_HASH, steps: [{ ...step, value: "-1" }] });
    refuses({ specHash: TEST_SPEC_HASH, steps: [{ ...step, value: "1e18" }] });
    refuses({ specHash: TEST_SPEC_HASH, steps: [{ ...step, data: "0x0" }] });
    refuses({ specHash: TEST_SPEC_HASH, steps: [{ ...step, data: "0xzz" }] });
    refuses({ specHash: TEST_SPEC_HASH, steps: [{ ...step, data: `0x${"00".repeat(8 * 1024 + 1)}` }] });
  });

  void it("builds PoC v2.1 and computes sha256 deliverable", () => {
    const built = buildPoc(TEST_SPEC_HASH, [{ caller: "attacker", data: "0xd0e30db0", value: 10n }]);
    assert.equal(built.deliverable, sha256(built.pocBytes).toLowerCase());
    const pocData = {
      specHash: TEST_SPEC_HASH,
      steps: [
        { caller: "attacker", data: "0xd0e30db0" as Hex, value: 1n },
      ],
    };
    const roundtrip = parsePoc(JSON.parse(built.pocJson) as unknown, callers, TEST_SPEC_HASH);
    assert.deepEqual(roundtrip, built.poc);
    assert.equal(pocData.steps.length, 1);
  });
});

void describe("parseSpec, buildSpec (v2.2) & description", () => {
  void it("builds and parses RunSpec v2.2 with clientSuiAddress", () => {
    const built = buildSpec(spec);
    assert.equal(built.specHash, keccak256(built.specBytes).toLowerCase());
    const parsed = parseSpecJson(built.specJson);
    assert.equal(parsed.clientSuiAddress, TEST_CLIENT_SUI);
    assert.equal(parsed.attacker, "attacker");
    assert.equal(parsed.accounts.honest?.balance, parseEther("10"));
  });

  void it("rejects specs missing clientSuiAddress or with unknown fields", () => {
    const built = JSON.parse(buildSpec(spec).specJson) as Record<string, unknown>;
    const withoutClient = { ...built };
    delete withoutClient.clientSuiAddress;
    assert.throws(() => parseSpec(withoutClient), PocValidationError);
    assert.throws(() => parseSpec({ ...built, extra: true }), PocValidationError);
    assert.throws(
      () => parseSpec({ ...built, clientSuiAddress: TEST_CLIENT_SUI.toUpperCase() }),
      PocValidationError,
    );
  });

  void it("formats and parses canonical BountyPool descriptions", () => {
    const desc = formatDescription(7n, TEST_SPEC_HASH);
    assert.equal(desc, `blindpoc pool 7 spec ${TEST_SPEC_HASH}`);
    assert.deepEqual(parseDescription(desc), { poolId: 7n, specHash: TEST_SPEC_HASH });
    assert.throws(
      () => parseDescription(`blindpoc pool 07 spec ${TEST_SPEC_HASH}`),
      PocValidationError,
    );
    assert.throws(
      () => parseDescription(`blindpoc pool 7 spec ${TEST_SPEC_HASH.toUpperCase()}`),
      PocValidationError,
    );
  });
});
