import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { BOUNTY_POOL_ABI } from "@blindpoc/core/browser";
import { encodeAbiParameters, encodeEventTopics, getAbiItem, type Hex } from "viem";
import { checkTerms, createdPoolId, type TermsInput } from "../src/app/pools/new/pool-terms.ts";
import { hasTokenBalances, nameFromFile, readArtifact } from "../src/app/pools/new/spec-builder.ts";

const DECIMALS = 6;
const base: TermsInput = { payout: "100", winners: "2", days: "7", jobHours: "24", evaluationFee: "0.5", bond: "1" };
const check = (change: Partial<TermsInput>, balance: bigint | null = null) => checkTerms({ ...base, ...change }, DECIMALS, balance);
const failsOn = (change: Partial<TermsInput>, field: string, balance: bigint | null = null) => {
  const result = check(change, balance);
  if (result.ok) assert.fail(`accepted ${JSON.stringify(change)}`);
  assert.equal(result.field, field);
};

void describe("pool terms", () => {
  void it("computes the exact total: payouts plus one evaluation fee per winner", () => {
    const result = check({});
    assert.ok(result.ok);
    assert.equal(result.terms.payout, 100_000_000n);
    assert.equal(result.terms.feeBudget, 1_000_000n);
    assert.equal(result.terms.total, 201_000_000n);
    assert.equal(result.terms.openFor, 7n * 86_400n);
    assert.equal(result.terms.jobDuration, 24n * 3_600n);
  });

  void it("keeps the contract's limits", () => {
    failsOn({ payout: "0" }, "payout");
    failsOn({ payout: "1.0000001" }, "payout");
    failsOn({ winners: "0" }, "winners");
    failsOn({ winners: "101" }, "winners");
    failsOn({ winners: "1.5" }, "winners");
    failsOn({ jobHours: "0" }, "jobHours");
    failsOn({ jobHours: "721" }, "jobHours");
    assert.ok(check({ winners: "100" }).ok);
    assert.ok(check({ jobHours: "1" }).ok);
  });

  void it("ends the pool and its last job inside the time Walrus keeps the rules", () => {
    assert.ok(check({ days: "49", jobHours: "24" }).ok);
    failsOn({ days: "49", jobHours: "25" }, "jobHours");
    failsOn({ days: "50" }, "days");
    failsOn({ days: "0" }, "days");
  });

  void it("asks for a bond of at least the fee, and allows no fee and no bond", () => {
    failsOn({ bond: "0.4" }, "bond");
    assert.ok(check({ bond: "0.5" }).ok);
    const free = check({ evaluationFee: "0", bond: "0" });
    assert.ok(free.ok);
    assert.equal(free.terms.feeBudget, 0n);
    assert.equal(free.terms.total, 200_000_000n);
  });

  void it("refuses a total above the wallet balance", () => {
    failsOn({}, "total", 200_999_999n);
    assert.ok(check({}, 201_000_000n).ok);
  });

  void it("reads the pool id only from the BountyPool's PoolCreated log", () => {
    const pool = "0x00000000000000000000000000000000000000aa";
    const other = "0x00000000000000000000000000000000000000bb";
    const owner = "0x00000000000000000000000000000000000000cc";
    const event = getAbiItem({ abi: BOUNTY_POOL_ABI, name: "PoolCreated" });
    const topics = encodeEventTopics({ abi: BOUNTY_POOL_ABI, eventName: "PoolCreated", args: { poolId: 7n, owner } }) as Hex[];
    const nonIndexed = event.inputs.filter((input) => !input.indexed);
    const data = encodeAbiParameters(nonIndexed, [`0x${"11".repeat(32)}`, "walrus://x", 1n, 1n, 2n, 3600n, 0n, 0n, 0n]);
    assert.equal(createdPoolId([{ address: pool.toUpperCase().replace("0X", "0x"), topics, data }], pool, BOUNTY_POOL_ABI), 7n);
    assert.equal(createdPoolId([{ address: other, topics, data }], pool, BOUNTY_POOL_ABI), null);
    assert.equal(createdPoolId([], pool, BOUNTY_POOL_ABI), null);
  });
});

void describe("contract defaults", () => {
  const artifactJson = (path: string) => readFileSync(new URL(`../../../contracts/out/${path}`, import.meta.url), "utf8");

  void it("names a contract after its file, valid and unique", () => {
    assert.equal(nameFromFile("TokenVault.json", []), "tokenvault");
    assert.equal(nameFromFile("TokenVault.json", ["tokenvault"]), "tokenvault2");
    assert.equal(nameFromFile("TokenVault.json", ["tokenvault", "tokenvault2"]), "tokenvault3");
    assert.equal(nameFromFile("123.json", []), "contract");
    assert.equal(nameFromFile("New.json", []), "new2");
    assert.equal(nameFromFile("Mock USDC (v2).JSON", []), "mockusdcv2");
    assert.match(nameFromFile(`${"A".repeat(60)}.json`, []), /^[a-z][a-z0-9_-]{0,31}$/);
  });

  void it("marks contracts with ERC-20 balances as assets", () => {
    assert.equal(hasTokenBalances(readArtifact(artifactJson("MockUSDC.sol/MockUSDC.json"))), true);
    assert.equal(hasTokenBalances(readArtifact(artifactJson("TokenVault.sol/TokenVault.json"))), false);
  });
});
