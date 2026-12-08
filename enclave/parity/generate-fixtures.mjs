/* global URL, console */
import assert from "node:assert/strict";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  MAX_DATA_BYTES,
  MAX_STEPS,
  PocValidationError,
  parsePoc,
  runPoc,
} from "../../packages/core/src/index.ts";

const require = createRequire(new URL("../../packages/core/package.json", import.meta.url));
const { encodeFunctionData, keccak256, parseEther, stringToBytes } = require("viem");

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../..");
const artifactPath = resolve(repoRoot, "contracts/out/VulnerableVault.sol/VulnerableVault.json");
const artifact = JSON.parse(readFileSync(artifactPath, "utf8"));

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
];

const honest = "0x1000000000000000000000000000000000000001";
const attacker = "0x2000000000000000000000000000000000000002";
const other = "0x3000000000000000000000000000000000000003";

const deposit = encodeFunctionData({ abi: vaultAbi, functionName: "deposit" });
const transferTo = (to, amount) =>
  encodeFunctionData({ abi: vaultAbi, functionName: "transfer", args: [to, amount] });
const withdraw = (amount) =>
  encodeFunctionData({ abi: vaultAbi, functionName: "withdraw", args: [amount] });

const spec = {
  targetCreationCode: artifact.bytecode.object,
  deployer: "0x00000000000000000000000000000000000000d0",
  accounts: {
    honest: { address: honest, balance: parseEther("10") },
    attacker: { address: attacker, balance: parseEther("1") },
    other: { address: other, balance: 0n },
  },
  setup: [{ caller: "honest", data: deposit, value: parseEther("10") }],
  attacker: "attacker",
  clientSuiAddress: "0x000000000000000000000000000000000000000000000000000000000000c11e",
};

function serializeSpec(s) {
  return {
    targetCreationCode: s.targetCreationCode,
    deployer: s.deployer,
    accounts: Object.fromEntries(
      Object.entries(s.accounts).map(([k, v]) => [
        k,
        { address: v.address, balance: v.balance.toString() },
      ]),
    ),
    setup: s.setup.map((step) => ({
      caller: step.caller,
      data: step.data,
      value: step.value.toString(),
    })),
    attacker: s.attacker,
    clientSuiAddress: s.clientSuiAddress,
  };
}

function serializePoc(poc, specHash) {
  return {
    specHash,
    steps: poc.steps.map((step) => ({
      caller: step.caller,
      data: step.data,
      value: step.value.toString(),
    })),
  };
}

function serializeResult(res) {
  return {
    broken: res.broken,
    targetBalance: res.targetBalance.toString(),
    totalClaims: res.totalClaims.toString(),
    attackerProfit: res.attackerProfit.toString(),
    trace: res.trace.map((step) => ({
      index: step.index,
      phase: step.phase,
      caller: step.caller,
      ok: step.ok,
      gasUsed: step.gasUsed.toString(),
    })),
  };
}

const executionCases = [
  {
    name: "fake_poc",
    poc: {
      steps: [
        { caller: "attacker", data: deposit, value: parseEther("1") },
        { caller: "attacker", data: transferTo(other, parseEther("0.5")), value: 0n },
        { caller: "attacker", data: withdraw(parseEther("0.5")), value: 0n },
      ],
    },
  },
  {
    name: "real_exploit",
    poc: {
      steps: [
        { caller: "attacker", data: deposit, value: parseEther("1") },
        { caller: "attacker", data: transferTo(attacker, parseEther("1")), value: 0n },
        { caller: "attacker", data: transferTo(attacker, parseEther("2")), value: 0n },
        { caller: "attacker", data: transferTo(attacker, parseEther("4")), value: 0n },
        { caller: "attacker", data: transferTo(attacker, parseEther("8")), value: 0n },
        { caller: "attacker", data: withdraw(parseEther("11")), value: 0n },
      ],
    },
  },
  {
    name: "reverted_step",
    poc: {
      steps: [{ caller: "attacker", data: withdraw(parseEther("5")), value: 0n }],
    },
  },
  {
    name: "max_steps",
    poc: {
      steps: Array.from({ length: MAX_STEPS }, () => ({
        caller: "attacker",
        data: transferTo(other, 0n),
        value: 0n,
      })),
    },
  },
];

const serializedSpec = serializeSpec(spec);
const serializedSpecText = `${JSON.stringify(serializedSpec, null, 2)}\n`;
const specHash = keccak256(stringToBytes(serializedSpecText)).toLowerCase();

const cases = [];
for (const entry of executionCases) {
  const result = await runPoc(spec, entry.poc);
  cases.push({
    name: entry.name,
    poc: serializePoc(entry.poc, specHash),
    expected: serializeResult(result),
  });
}

const knownCallers = ["honest", "attacker", "other"];
const validStep = { caller: "attacker", data: "0x", value: "0" };

const invalidCases = [
  { name: "empty_steps", knownCallers, poc: { steps: [] } },
  {
    name: "too_many_steps",
    knownCallers,
    poc: { steps: Array.from({ length: MAX_STEPS + 1 }, () => validStep) },
  },
  {
    name: "unknown_caller",
    knownCallers,
    poc: { steps: [{ ...validStep, caller: "deployer" }] },
  },
  {
    name: "extra_step_field",
    knownCallers,
    poc: { steps: [{ ...validStep, to: "0x00" }] },
  },
  {
    name: "extra_root_field",
    knownCallers,
    poc: { steps: [validStep], owner: "x" },
  },
  {
    name: "negative_value",
    knownCallers,
    poc: { steps: [{ ...validStep, value: "-1" }] },
  },
  {
    name: "leading_zero_value",
    knownCallers,
    poc: { steps: [{ ...validStep, value: "01" }] },
  },
  {
    name: "scientific_value",
    knownCallers,
    poc: { steps: [{ ...validStep, value: "1e18" }] },
  },
  {
    name: "odd_hex_data",
    knownCallers,
    poc: { steps: [{ ...validStep, data: "0x0" }] },
  },
  {
    name: "non_hex_data",
    knownCallers,
    poc: { steps: [{ ...validStep, data: "0xzz" }] },
  },
  {
    name: "data_over_cap",
    knownCallers,
    poc: { steps: [{ ...validStep, data: `0x${"00".repeat(MAX_DATA_BYTES + 1)}` }] },
  },
  { name: "non_object_root", knownCallers, poc: ["steps"] },
  { name: "non_array_steps", knownCallers, poc: { steps: "bad" } },
];

for (const bad of invalidCases) {
  assert.throws(
    () => parsePoc(bad.poc, bad.knownCallers),
    PocValidationError,
    `Expected TS parsePoc to reject ${bad.name}`,
  );
}

const serializedInvalidCases = invalidCases.map((entry) => {
  if (entry.poc && typeof entry.poc === "object" && !Array.isArray(entry.poc)) {
    return { ...entry, poc: { specHash, ...entry.poc } };
  }
  return entry;
});

const fixturesDir = resolve(here, "fixtures");
mkdirSync(fixturesDir, { recursive: true });

writeFileSync(
  resolve(fixturesDir, "vulnerable-vault-spec.json"),
  serializedSpecText,
);
writeFileSync(
  resolve(fixturesDir, "cases.json"),
  `${JSON.stringify({ spec: serializedSpec, cases, invalidCases: serializedInvalidCases }, null, 2)}\n`,
);

console.log(`Generated ${cases.length} execution fixtures and ${invalidCases.length} invalid cases.`);
for (const c of cases) {
  console.log(
    `  ${c.name}: broken=${String(c.expected.broken)} targetBalance=${c.expected.targetBalance} totalClaims=${c.expected.totalClaims} attackerProfit=${c.expected.attackerProfit} steps=${String(c.expected.trace.length)}`,
  );
}
