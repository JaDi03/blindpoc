import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { buildPoc, parseSpecJson, runPoc } from "@blindpoc/core";
import { toFunctionSignature, type Hex } from "viem";
import { buildSpecFromDraft, readArtifact, type Artifact, type SpecDraft } from "../src/app/pools/new/spec-builder.ts";
import { buildPocSteps, callableFunctions, type BountyContract, type PocStepDraft } from "../src/app/submit/poc-builder.ts";

const artifact = (path: string) => readArtifact(readFileSync(new URL(`../../../contracts/out/${path}`, import.meta.url), "utf8"));
const vault = artifact("VulnerableVault.sol/VulnerableVault.json");
const drainer = artifact("VaultDrainer.sol/VaultDrainer.json");
const usdc = artifact("MockUSDC.sol/MockUSDC.json");
const tokenVault = artifact("TokenVault.sol/TokenVault.json");
const CLIENT_SUI: Hex = `0x${"ab".repeat(32)}`;

const sig = (a: Artifact, name: string) => {
  const fn = callableFunctions(a.abi).find((f) => f.name === name);
  assert.ok(fn, `${name} is callable`);
  return toFunctionSignature(fn);
};

const vaultDraft: SpecDraft = {
  contracts: [{ name: "vault", artifact: vault, args: [] }],
  accounts: [
    { name: "honest", balance: "5000000000000000000" },
    { name: "attacker", balance: "1000000000000000000" },
  ],
  attacker: "attacker",
  setup: [{ caller: "honest", contract: "vault", signature: sig(vault, "deposit"), args: [], value: "5000000000000000000" }],
  scope: ["vault"],
  assets: { native: true, erc20: [] },
};
const vaultSpec = buildSpecFromDraft(vaultDraft, CLIENT_SUI);
const vaultContracts: BountyContract[] = [{ name: "vault", abi: vault.abi }];

async function run(specJson: string, specHash: Hex, steps: ReturnType<typeof buildPocSteps>) {
  // the same check the submit page runs before encrypting
  buildPoc(specHash, steps);
  return runPoc(parseSpecJson(specJson), { specHash, steps });
}

void describe("PoC form", () => {
  void it("deploys an attacker contract and calls it, and the evaluator's runner counts it as broken", async () => {
    const drafts: PocStepDraft[] = [
      { kind: "deploy", name: "drainer", artifact: drainer, args: ["@vault"], value: "0" },
      { kind: "call", target: "drainer", signature: sig(drainer, "attack"), args: [], value: "1" },
    ];
    const steps = buildPocSteps(vaultSpec.spec, vaultContracts, drafts);
    assert.equal(steps[0]?.to, "new");
    assert.match(steps[1]?.to ?? "", /^0x[0-9a-f]{40}$/);
    assert.ok(steps.every((s) => s.caller === "attacker"));
    const result = await run(vaultSpec.specJson, vaultSpec.specHash, steps);
    assert.ok(result.trace.every((s) => s.ok), "every step succeeds");
    assert.equal(result.broken, true);
  });

  void it("calls a bounty contract by name with @references", async () => {
    const draft: SpecDraft = {
      contracts: [
        { name: "usdc", artifact: usdc, args: [] },
        { name: "tvault", artifact: tokenVault, args: ["@usdc"] },
      ],
      accounts: [
        { name: "honest", balance: "0" },
        { name: "attacker", balance: "0" },
      ],
      attacker: "attacker",
      setup: [
        { caller: "honest", contract: "usdc", signature: sig(usdc, "mint"), args: ["@honest", "1000000"], value: "0" },
        { caller: "honest", contract: "usdc", signature: sig(usdc, "approve"), args: ["@tvault", "1000000"], value: "0" },
        { caller: "honest", contract: "tvault", signature: sig(tokenVault, "deposit"), args: ["1000000"], value: "0" },
      ],
      scope: ["tvault"],
      assets: { native: false, erc20: ["usdc"] },
    };
    const built = buildSpecFromDraft(draft, CLIENT_SUI);
    const steps = buildPocSteps(built.spec, [{ name: "usdc", abi: usdc.abi }, { name: "tvault", abi: tokenVault.abi }], [
      { kind: "call", target: "tvault", signature: sig(tokenVault, "sweep"), args: ["@attacker"], value: "0" },
    ]);
    assert.equal(steps[0]?.to, "tvault");
    assert.equal((await run(built.specJson, built.specHash, steps)).broken, true);
  });

  void it("a PoC that changes nothing is not broken", async () => {
    const steps = buildPocSteps(vaultSpec.spec, vaultContracts, [
      { kind: "call", target: "vault", signature: sig(vault, "deposit"), args: [], value: "0.5" },
    ]);
    assert.equal((await run(vaultSpec.specJson, vaultSpec.specHash, steps)).broken, false);
  });

  void it("refuses a call before its deploy, a taken name, value to a function that is not payable and no steps", () => {
    const deploy: PocStepDraft = { kind: "deploy", name: "drainer", artifact: drainer, args: ["@vault"], value: "0" };
    const attack: PocStepDraft = { kind: "call", target: "drainer", signature: sig(drainer, "attack"), args: [], value: "1" };
    assert.throws(() => buildPocSteps(vaultSpec.spec, vaultContracts, [attack, deploy]), /earlier step/);
    assert.throws(() => buildPocSteps(vaultSpec.spec, vaultContracts, [{ ...deploy, name: "vault" }]), /cannot name/);
    assert.throws(
      () =>
        buildPocSteps(vaultSpec.spec, vaultContracts, [
          { kind: "call", target: "vault", signature: sig(vault, "withdraw"), args: ["1"], value: "1" },
        ]),
      /does not accept native value/,
    );
    assert.throws(() => buildPocSteps(vaultSpec.spec, vaultContracts, []), /1 to 16 steps/);
    assert.throws(() => buildPocSteps(vaultSpec.spec, vaultContracts, [{ ...attack, target: "nothing" }]), /choose a contract/);
  });
});
