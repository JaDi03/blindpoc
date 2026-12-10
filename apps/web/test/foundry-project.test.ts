import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { parseSpecJson, runPoc } from "@blindpoc/core";
import { unzipSync, strFromU8 } from "fflate";
import { toFunctionSignature } from "viem";
import { buildSpecFromDraft, readArtifact, type Artifact, type SpecDraft } from "../src/app/pools/new/spec-builder.ts";
import { buildFoundryProject, zipProject } from "../src/app/submit/foundry-project.ts";
import { buildPocSteps, callableFunctions } from "../src/app/submit/poc-builder.ts";
import { parseStepsJson } from "../src/app/submit/submit-flow.ts";

const artifact = (path: string) => readArtifact(readFileSync(new URL(`../../../contracts/out/${path}`, import.meta.url), "utf8"));
const vault = artifact("VulnerableVault.sol/VulnerableVault.json");
const drainer = artifact("VaultDrainer.sol/VaultDrainer.json");
const sig = (a: Artifact, name: string) => {
  const fn = callableFunctions(a.abi).find((f) => f.name === name);
  assert.ok(fn);
  return toFunctionSignature(fn);
};

const draft: SpecDraft = {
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
const built = buildSpecFromDraft(draft, `0x${"ab".repeat(32)}`);
const contracts = [{ name: "vault", abi: vault.abi }];
const drain = buildPocSteps(built.spec, contracts, [
  { kind: "deploy", name: "drainer", artifact: drainer, args: ["@vault"], value: "0" },
  { kind: "call", target: "drainer", signature: sig(drainer, "attack"), args: [], value: "1" },
]);
const idle = buildPocSteps(built.spec, contracts, [
  { kind: "call", target: "vault", signature: sig(vault, "deposit"), args: [], value: "0.5" },
]);

const forge = join(process.env.USERPROFILE ?? process.env.HOME ?? "", ".foundry", "bin", process.platform === "win32" ? "forge.exe" : "forge");
const hasForge = spawnSync(forge, ["--version"]).status === 0;

function forgeTest(files: Record<string, string>): { ok: boolean; output: string } {
  const root = mkdtempSync(join(tmpdir(), "blindpoc-forge-"));
  try {
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, path)), { recursive: true });
      writeFileSync(join(root, path), text);
    }
    const run = spawnSync(forge, ["test", "-vv", "--offline"], { cwd: root, encoding: "utf8", timeout: 240_000 });
    return { ok: run.status === 0, output: `${run.stdout}\n${run.stderr}` };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

void describe("Foundry project download", () => {
  void it("zips the rules, the PoC the submit page reads back, the test and the bounty source", () => {
    const files = buildFoundryProject("9", built.specJson, built.spec, drain, [
      { path: "src/VulnerableVault.sol", content: "// source" },
      { path: "../../etc/passwd", content: "x" },
    ]);
    const zip = unzipSync(zipProject(files, "blindpoc-bounty-9"));
    assert.deepEqual(Object.keys(zip).sort(), [
      "blindpoc-bounty-9/README.md",
      "blindpoc-bounty-9/bounty-source/etc/passwd",
      "blindpoc-bounty-9/bounty-source/src/VulnerableVault.sol",
      "blindpoc-bounty-9/foundry.toml",
      "blindpoc-bounty-9/poc.json",
      "blindpoc-bounty-9/rules.json",
      "blindpoc-bounty-9/test/BlindPoc.t.sol",
    ]);
    const poc = zip["blindpoc-bounty-9/poc.json"];
    assert.ok(poc);
    assert.deepEqual(parseStepsJson(strFromU8(poc)), drain);
  });

  void it("agrees with the evaluator's runner under forge test", { skip: hasForge ? false : "forge is not installed" }, async () => {
    const spec = parseSpecJson(built.specJson);
    for (const [steps, broken] of [
      [drain, true],
      [idle, false],
    ] as const) {
      assert.equal((await runPoc(spec, { specHash: built.specHash, steps })).broken, broken);
      const run = forgeTest(buildFoundryProject("9", built.specJson, built.spec, steps, []));
      assert.equal(run.ok, broken, run.output);
      if (!broken) assert.match(run.output, /not broken: the evaluator would reject this PoC/);
    }
  });
});
