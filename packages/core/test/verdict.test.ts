import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { encodeFunctionData, keccak256, parseAbi, parseEther, stringToBytes, type Hex } from "viem";
import {
  VerdictValidationError,
  buildPublicVerdict,
  parsePublicAssets,
  runPoc,
  serializeCanonicalVerdict,
  type RunSpec,
} from "../src/index.ts";

const vaultUrl = new URL("../../../contracts/out/VulnerableVault.sol/VulnerableVault.json", import.meta.url);
const VAULT_CODE = (JSON.parse(readFileSync(vaultUrl, "utf8")) as { bytecode: { object: Hex } }).bytecode.object;
const vaultAbi = parseAbi([
  "function deposit() payable",
  "function withdraw(uint256 amount)",
  "function transfer(address to, uint256 amount)",
]);

const ATTACKER: Hex = "0x2000000000000000000000000000000000000002";
const SPEC_HASH: Hex = `0x${"cd".repeat(32)}`;
const DELIVERABLE: Hex = `0x${"ef".repeat(32)}`;
const ENCLAVE: Hex = "0x68527873a6f8ccb7285894fbb6b4de1272cf1ca2";

const spec: RunSpec = {
  deployer: "0x00000000000000000000000000000000000000d0",
  contracts: [{ name: "vault", creationCode: VAULT_CODE, constructorArgs: "0x" }],
  accounts: {
    honest: { address: "0x1000000000000000000000000000000000000001", balance: parseEther("10") },
    attacker: { address: ATTACKER, balance: parseEther("1") },
  },
  setup: [
    {
      caller: "honest",
      to: "vault",
      data: encodeFunctionData({ abi: vaultAbi, functionName: "deposit" }),
      value: parseEther("10"),
    },
  ],
  attacker: "attacker",
  scope: ["vault"],
  assets: { native: true, erc20: [] },
  clientSuiAddress: `0x${"ab".repeat(32)}`,
};

const transfer = (amount: bigint): Hex =>
  encodeFunctionData({ abi: vaultAbi, functionName: "transfer", args: [ATTACKER, amount] });
const exploitSteps = [
  {
    caller: "attacker",
    to: "vault",
    data: encodeFunctionData({ abi: vaultAbi, functionName: "deposit" }),
    value: parseEther("1"),
  },
  { caller: "attacker", to: "vault", data: transfer(parseEther("1")), value: 0n },
  { caller: "attacker", to: "vault", data: transfer(parseEther("2")), value: 0n },
  { caller: "attacker", to: "vault", data: transfer(parseEther("4")), value: 0n },
  { caller: "attacker", to: "vault", data: transfer(parseEther("8")), value: 0n },
  {
    caller: "attacker",
    to: "vault",
    data: encodeFunctionData({ abi: vaultAbi, functionName: "withdraw", args: [parseEther("11")] }),
    value: 0n,
  },
];

async function exploitVerdict() {
  const result = await runPoc(spec, { specHash: SPEC_HASH, steps: exploitSteps });
  return buildPublicVerdict({
    jobId: "7",
    specHash: SPEC_HASH,
    deliverable: DELIVERABLE,
    enclaveEvmAddress: ENCLAVE,
    result,
  });
}

void describe("canonical public verdict (v3)", () => {
  void it("serializes in a fixed key order without spaces and hashes the exact bytes", async () => {
    const serialized = serializeCanonicalVerdict(await exploitVerdict());
    const keys = Object.keys(JSON.parse(serialized.verdictJson) as Record<string, unknown>);
    assert.deepEqual(keys, ["jobId", "specHash", "deliverable", "pass", "assets", "trace", "enclaveEvmAddress"]);
    assert.ok(!/\s/.test(serialized.verdictJson));
    assert.equal(serialized.verdictHash, keccak256(stringToBytes(serialized.verdictJson)).toLowerCase());
  });

  void it("reports the outcome per asset and never the exploit steps", async () => {
    const serialized = serializeCanonicalVerdict(await exploitVerdict());
    assert.equal(serialized.verdict.pass, true);
    assert.deepEqual(serialized.verdict.assets, [
      { asset: "native", scopeLoss: parseEther("10").toString(), attackerGain: parseEther("10").toString() },
    ]);
    for (const step of exploitSteps) {
      assert.ok(!serialized.verdictJson.includes(step.data.slice(2, 10)), "no calldata selector");
    }
    assert.ok(!serialized.verdictJson.includes("caller"));
    assert.ok(!serialized.verdictJson.includes(ATTACKER.slice(2)));
  });

  void it("gives the same hash for the same run", async () => {
    const a = serializeCanonicalVerdict(await exploitVerdict());
    const b = serializeCanonicalVerdict(await exploitVerdict());
    assert.equal(a.verdictHash, b.verdictHash);
  });

  void it("rejects malformed jobId or addresses", async () => {
    const verdict = await exploitVerdict();
    assert.throws(() => serializeCanonicalVerdict({ ...verdict, jobId: "07" }), VerdictValidationError);
    assert.throws(
      () => serializeCanonicalVerdict({ ...verdict, enclaveEvmAddress: "0x1234" }),
      VerdictValidationError,
    );
  });

  void it("reads only well-formed asset lists from untrusted JSON", () => {
    const good = [{ asset: "native", scopeLoss: "-5", attackerGain: "7" }];
    assert.deepEqual(parsePublicAssets(good), good);
    for (const bad of [
      [],
      "x",
      [{ asset: "native", scopeLoss: "5" }],
      [{ asset: "Native", scopeLoss: "5", attackerGain: "1" }],
      [{ asset: "native", scopeLoss: "05", attackerGain: "1" }],
      [{ asset: "native", scopeLoss: "-0", attackerGain: "1" }],
      [{ asset: "native", scopeLoss: "5", attackerGain: "1", extra: "1" }],
    ]) {
      assert.equal(parsePublicAssets(bad), null, JSON.stringify(bad));
    }
  });
});
