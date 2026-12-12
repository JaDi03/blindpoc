import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { parseSpecJson, runPoc } from "@blindpoc/core";
import { encodeFunctionData, parseAbi, type Hex } from "viem";
import {
  SpecDraftError,
  buildSpecFromDraft,
  parseAbiValue,
  readArtifact,
  simulatedAddress,
  type SpecDraft,
} from "../src/app/pools/new/spec-builder.ts";

const artifactJson = (path: string) =>
  readFileSync(new URL(`../../../contracts/out/${path}`, import.meta.url), "utf8");
const usdc = readArtifact(artifactJson("MockUSDC.sol/MockUSDC.json"));
const tokenVault = readArtifact(artifactJson("TokenVault.sol/TokenVault.json"));
const CLIENT_SUI: Hex = `0x${"ab".repeat(32)}`;
const sig = (name: string) => {
  const fn = [...usdc.functions, ...tokenVault.functions].find((f) => f.name === name);
  assert.ok(fn, `${name} is in the ABI`);
  return `${fn.name}(${fn.inputs.map((i) => i.type).join(",")})`;
};

const draft: SpecDraft = {
  contracts: [
    { name: "usdc", artifact: usdc, args: [] },
    { name: "tvault", artifact: tokenVault, args: ["@usdc"] },
  ],
  accounts: [
    { name: "honest", balance: "0" },
    { name: "attacker", balance: "1000000000000000000" },
  ],
  attacker: "attacker",
  setup: [
    { caller: "honest", contract: "usdc", signature: sig("mint"), args: ["@honest", "1000000"], value: "0" },
    { caller: "honest", contract: "usdc", signature: sig("approve"), args: ["@tvault", "1000000"], value: "0" },
    { caller: "honest", contract: "tvault", signature: sig("deposit"), args: ["1000000"], value: "0" },
  ],
  scope: ["tvault"],
  assets: { native: true, erc20: ["usdc"] },
};

void describe("spec builder", () => {
  void it("reads Foundry and Hardhat artifacts and refuses ones that cannot deploy", () => {
    const foundry = JSON.parse(artifactJson("MockUSDC.sol/MockUSDC.json")) as { abi: unknown; bytecode: { object: string } };
    const hardhat = JSON.stringify({ abi: foundry.abi, bytecode: foundry.bytecode.object });
    assert.equal(readArtifact(hardhat).creationCode, usdc.creationCode);
    assert.throws(() => readArtifact("not json"), SpecDraftError);
    assert.throws(() => readArtifact(JSON.stringify({ abi: [], bytecode: { object: "0x" } })), SpecDraftError);
    assert.throws(() => readArtifact(JSON.stringify({ abi: [], bytecode: "0x60__$abc$__00" })), SpecDraftError);
    assert.throws(() => readArtifact(JSON.stringify({ bytecode: "0x6000" })), SpecDraftError);
  });

  void it("builds a spec the evaluator runs: setup works and a real drain passes", async () => {
    const built = buildSpecFromDraft(draft, CLIENT_SUI);
    const spec = parseSpecJson(built.specJson);
    assert.equal(spec.clientSuiAddress, CLIENT_SUI);
    assert.deepEqual(spec.assets, { native: true, erc20: ["usdc"] });

    const sweep = encodeFunctionData({
      abi: parseAbi(["function sweep(address to)"]),
      functionName: "sweep",
      args: [simulatedAddress("account:attacker")],
    });
    const drained = await runPoc(spec, {
      specHash: built.specHash,
      steps: [{ caller: "attacker", to: "tvault", data: sweep, value: 0n }],
    });
    assert.ok(drained.trace.every((s) => s.ok), "setup and PoC steps succeed");
    assert.equal(drained.broken, true);

    const idle = await runPoc(spec, {
      specHash: built.specHash,
      steps: [{ caller: "attacker", to: simulatedAddress("deployer"), data: "0x", value: 0n }],
    });
    assert.equal(idle.broken, false);
  });

  void it("gives the same spec hash for the same draft", () => {
    assert.equal(buildSpecFromDraft(draft, CLIENT_SUI).specHash, buildSpecFromDraft(draft, CLIENT_SUI).specHash);
  });

  void it("refuses value sent to a function that is not payable", () => {
    const bad: SpecDraft = {
      ...draft,
      setup: [{ caller: "honest", contract: "tvault", signature: sig("deposit"), args: ["1"], value: "1" }],
    };
    assert.throws(() => buildSpecFromDraft(bad, CLIENT_SUI), /does not accept native value/);
  });

  void it("refuses unknown references, bad numbers and missing values with a readable message", () => {
    const withArgs = (args: string[]): SpecDraft => ({
      ...draft,
      setup: [{ caller: "honest", contract: "usdc", signature: sig("mint"), args, value: "0" }],
    });
    assert.throws(() => buildSpecFromDraft(withArgs(["@nobody", "1"]), CLIENT_SUI), /no contract or account named nobody/);
    assert.throws(() => buildSpecFromDraft(withArgs(["@honest", "1.5"]), CLIENT_SUI), SpecDraftError);
    assert.throws(() => buildSpecFromDraft(withArgs(["@honest"]), CLIENT_SUI), /needs 2 values/);
    assert.throws(
      () => buildSpecFromDraft({ ...draft, accounts: [{ name: "attacker", balance: "-1" }] }, CLIENT_SUI),
      SpecDraftError,
    );
  });

  void it("parses lists, tuples, booleans and bytes", () => {
    const addresses = { usdc: simulatedAddress("x") };
    assert.deepEqual(parseAbiValue({ type: "uint256[]", name: "n" }, '["1","2"]', addresses), [1n, 2n]);
    assert.deepEqual(parseAbiValue({ type: "address[]", name: "a" }, '["@usdc"]', addresses), [addresses.usdc]);
    assert.deepEqual(
      parseAbiValue(
        { type: "tuple", name: "t", components: [{ type: "bool", name: "on" }, { type: "bytes32", name: "id" }] },
        `["true","0x${"11".repeat(32)}"]`,
        addresses,
      ),
      [true, `0x${"11".repeat(32)}`],
    );
    assert.throws(() => parseAbiValue({ type: "bool", name: "on" }, "yes", addresses), SpecDraftError);
  });
});
