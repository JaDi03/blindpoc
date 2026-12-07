import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { encodeFunctionData, parseEther, type Hex } from "viem";
import { MAX_STEPS, PocValidationError, parsePoc, runPoc, type RunSpec } from "../src/index.ts";

const artifactUrl = new URL(
  "../../../contracts/out/VulnerableVault.sol/VulnerableVault.json",
  import.meta.url,
);
const artifact = JSON.parse(readFileSync(artifactUrl, "utf8")) as { bytecode: { object: Hex } };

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
};

const fakePoc = {
  steps: [
    { caller: "attacker", data: deposit, value: parseEther("1") },
    { caller: "attacker", data: transferTo(other, parseEther("0.5")), value: 0n },
    { caller: "attacker", data: withdraw(parseEther("0.5")), value: 0n },
  ],
};

const realExploit = {
  steps: [
    { caller: "attacker", data: deposit, value: parseEther("1") },
    { caller: "attacker", data: transferTo(attacker, parseEther("1")), value: 0n },
    { caller: "attacker", data: transferTo(attacker, parseEther("2")), value: 0n },
    { caller: "attacker", data: transferTo(attacker, parseEther("4")), value: 0n },
    { caller: "attacker", data: transferTo(attacker, parseEther("8")), value: 0n },
    { caller: "attacker", data: withdraw(parseEther("11")), value: 0n },
  ],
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

  void it("runs the largest allowed PoC", async () => {
    const steps = Array.from({ length: MAX_STEPS }, () => ({
      caller: "attacker",
      data: transferTo(other, 0n),
      value: 0n,
    }));
    const result = await runPoc(spec, { steps });
    assert.equal(result.trace.filter((s) => s.phase === "poc").length, MAX_STEPS);
  });
});

void describe("parsePoc", () => {
  const callers = ["honest", "attacker", "other"];
  const step = { caller: "attacker", data: "0x", value: "0" };
  const refuses = (input: unknown) => {
    assert.throws(() => parsePoc(input, callers), PocValidationError);
  };

  void it("accepts a valid PoC", () => {
    assert.equal(parsePoc({ steps: [step] }, callers).steps.length, 1);
  });

  void it("refuses more than the maximum steps", () => {
    refuses({ steps: Array.from({ length: MAX_STEPS + 1 }, () => step) });
  });

  void it("refuses unknown callers, extra fields and bad values", () => {
    refuses({ steps: [{ ...step, caller: "deployer" }] });
    refuses({ steps: [{ ...step, to: "0x00" }] });
    refuses({ steps: [step], owner: "x" });
    refuses({ steps: [{ ...step, value: "-1" }] });
    refuses({ steps: [{ ...step, value: "1e18" }] });
    refuses({ steps: [{ ...step, data: "0x0" }] });
    refuses({ steps: [{ ...step, data: "0xzz" }] });
  });

  void it("refuses data over the size cap", () => {
    refuses({ steps: [{ ...step, data: `0x${"00".repeat(8 * 1024 + 1)}` }] });
  });
});
