import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import type { Hex } from "viem";
import { buildSpecFromDraft, readArtifact, type SpecDraft } from "../src/app/pools/new/spec-builder.ts";
import { buildSourceBundle, checkMetadata, indexSourceFile } from "../src/lib/source-bundle.ts";
import { SourceBundles, type SourceBundleSource } from "../src/server/chain/source-bundles.ts";

const contractsRoot = new URL("../../../contracts/", import.meta.url);
const tokenVault = readArtifact(readFileSync(new URL("out/TokenVault.sol/TokenVault.json", contractsRoot), "utf8"));
const CLIENT_SUI: Hex = `0x${"ab".repeat(32)}`;
const draft: SpecDraft = {
  contracts: [{ name: "tvault", artifact: tokenVault, args: [`0x${"11".repeat(20)}`] }],
  accounts: [{ name: "attacker", balance: "1" }],
  attacker: "attacker",
  setup: [],
  scope: ["tvault"],
  assets: { native: true, erc20: [] },
};
const built = buildSpecFromDraft(draft, CLIENT_SUI);
const other = buildSpecFromDraft({ ...draft, accounts: [{ name: "attacker", balance: "2" }] }, CLIENT_SUI);

function bundleFor(specHash: Hex): string {
  const contract = { name: "tvault", creationCode: tokenVault.creationCode, metadata: tokenVault.metadata ?? "" };
  const files = new Map<Hex, string>();
  for (const path of checkMetadata(contract.creationCode, contract.metadata).sources.keys()) {
    for (const entry of indexSourceFile(readFileSync(new URL(path, contractsRoot)))) files.set(entry.hash, entry.content);
  }
  return buildSourceBundle(specHash, [contract], files);
}

function fakeSource(blobs: Record<string, string | null>) {
  const reads: string[] = [];
  const source: SourceBundleSource = {
    listSponsorBlobIds: () => Promise.resolve(Object.keys(blobs)),
    readBlob(blobId) {
      reads.push(blobId);
      const text = blobs[blobId];
      return Promise.resolve(text === null || text === undefined ? null : new TextEncoder().encode(text));
    },
  };
  return { source, reads };
}

void describe("source bundles on Walrus", () => {
  void it("finds the bundle that verifies and skips forged and unrelated blobs", async () => {
    const good = bundleFor(built.specHash);
    const forged = JSON.parse(good) as { sources: Record<string, string> };
    for (const hash of Object.keys(forged.sources)) forged.sources[hash] = "contract Fake {}";
    const { source } = fakeSource({
      forged: JSON.stringify(forged),
      spec: built.specJson,
      good,
      otherSpec: bundleFor(other.specHash),
    });
    let now = 0;
    const finder = new SourceBundles(source, 15_000, () => now);
    const found = await finder.forSpec(built.spec, built.specHash);
    assert.ok(found !== null);
    assert.ok(found[0]?.files.some((f) => f.path === "test/fixtures/TokenVault.sol"));
    now += 1;
    assert.equal((await finder.forSpec(other.spec, other.specHash))?.length, 1);
  });

  void it("returns null when no bundle belongs to the spec", async () => {
    const finder = new SourceBundles(fakeSource({ spec: built.specJson }).source, 15_000, () => 0);
    assert.equal(await finder.forSpec(built.spec, built.specHash), null);
  });

  void it("reads each blob once and retries a failed read on a later scan", async () => {
    const blobs: Record<string, string | null> = { a: built.specJson, b: null };
    const { source, reads } = fakeSource(blobs);
    let now = 0;
    const finder = new SourceBundles(source, 15_000, () => now);
    assert.equal(await finder.forSpec(built.spec, built.specHash), null);
    blobs.b = bundleFor(built.specHash);
    now += 1_000;
    assert.equal(await finder.forSpec(built.spec, built.specHash), null, "no new scan before the refresh interval");
    now += 15_000;
    assert.ok((await finder.forSpec(built.spec, built.specHash)) !== null);
    assert.deepEqual(reads, ["a", "b", "b"]);
  });
});
