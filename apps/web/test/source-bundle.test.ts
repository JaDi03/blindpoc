import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import type { Hex } from "viem";
import { buildSpecFromDraft, readArtifact, type Artifact, type SpecDraft } from "../src/app/pools/new/spec-builder.ts";
import {
  SourceBundleError,
  buildSourceBundle,
  bundleSpecHash,
  checkMetadata,
  indexSourceFile,
  metadataDigestInCode,
  missingSources,
  verifySourceBundle,
  type BundleContract,
} from "../src/lib/source-bundle.ts";

const contractsRoot = new URL("../../../contracts/", import.meta.url);
const artifact = (path: string) => readArtifact(readFileSync(new URL(`out/${path}`, contractsRoot), "utf8"));
const usdc = artifact("MockUSDC.sol/MockUSDC.json");
const tokenVault = artifact("TokenVault.sol/TokenVault.json");
const CLIENT_SUI: Hex = `0x${"ab".repeat(32)}`;

const draft: SpecDraft = {
  contracts: [
    { name: "usdc", artifact: usdc, args: [] },
    { name: "tvault", artifact: tokenVault, args: ["@usdc"] },
  ],
  accounts: [{ name: "attacker", balance: "0" }],
  attacker: "attacker",
  setup: [],
  scope: ["tvault"],
  assets: { native: false, erc20: ["usdc"] },
};
const built = buildSpecFromDraft(draft, CLIENT_SUI);

const bundleContract = (name: string, a: Artifact): BundleContract => {
  assert.ok(a.metadata !== null, `${name} has metadata`);
  return { name, creationCode: a.creationCode, metadata: a.metadata };
};
const contracts = [bundleContract("usdc", usdc), bundleContract("tvault", tokenVault)];

/** Every source file the two contracts list, read from the repo the way the owner's browser reads them. */
function filesOnDisk(): Map<Hex, string> {
  const files = new Map<Hex, string>();
  for (const c of contracts) {
    for (const path of checkMetadata(c.creationCode, c.metadata).sources.keys()) {
      const indexed = indexSourceFile(readFileSync(new URL(path, contractsRoot)));
      assert.ok(indexed.length > 0);
      for (const entry of indexed) files.set(entry.hash, entry.content);
    }
  }
  return files;
}

void describe("source bundle", () => {
  void it("reads the metadata hash solc appended to real Foundry bytecode", () => {
    assert.match(metadataDigestInCode(tokenVault.creationCode) ?? "", /^0x[0-9a-f]{64}$/);
    assert.equal(checkMetadata(tokenVault.creationCode, tokenVault.metadata ?? "").abi.length > 0, true);
  });

  void it("rejects metadata that is not what the bytecode was compiled with", () => {
    assert.throws(() => checkMetadata(tokenVault.creationCode, usdc.metadata ?? ""), SourceBundleError);
    assert.throws(() => checkMetadata(tokenVault.creationCode, `${tokenVault.metadata ?? ""} `), SourceBundleError);
  });

  void it("rejects bytecode without a metadata hash", () => {
    assert.equal(metadataDigestInCode("0x6080604052"), null);
    assert.throws(() => checkMetadata("0x6080604052", tokenVault.metadata ?? ""), SourceBundleError);
  });

  void it("builds from the repo's own files and verifies against the spec", () => {
    const files = filesOnDisk();
    assert.deepEqual(missingSources(contracts, files).map((m) => m.paths), [[], []]);
    const json = buildSourceBundle(built.specHash, contracts, files);
    assert.equal(bundleSpecHash(json), built.specHash.toLowerCase());
    const verified = verifySourceBundle(json, built.spec, built.specHash);
    assert.deepEqual(verified.map((c) => c.name), ["usdc", "tvault"]);
    const vault = verified[1];
    assert.ok(vault !== undefined);
    const own = vault.files.at(0);
    assert.ok(own !== undefined);
    assert.equal(own.path, "test/fixtures/TokenVault.sol", "the contract's own file comes first");
    assert.ok(own.content.includes("contract TokenVault"));
    assert.ok(vault.abi.some((item) => item.type === "function" && item.name === "deposit"));
  });

  void it("names the files that are missing", () => {
    const files = filesOnDisk();
    const vaultHash = checkMetadata(tokenVault.creationCode, tokenVault.metadata ?? "").sources.get("test/fixtures/TokenVault.sol");
    assert.ok(vaultHash !== undefined);
    files.delete(vaultHash);
    assert.deepEqual(missingSources(contracts, files).at(1)?.paths, ["test/fixtures/TokenVault.sol"]);
    assert.throws(() => buildSourceBundle(built.specHash, contracts, files), SourceBundleError);
  });

  void it("refuses a changed file, another spec, extra files or swapped contracts", () => {
    const json = buildSourceBundle(built.specHash, contracts, filesOnDisk());
    const raw = JSON.parse(json) as { sources: Record<string, string>; contracts: unknown[] };
    const firstHash = Object.keys(raw.sources)[0] ?? "";

    const edited = structuredClone(raw);
    edited.sources[firstHash] = `${edited.sources[firstHash] ?? ""}\n// added`;
    assert.throws(() => verifySourceBundle(JSON.stringify(edited), built.spec, built.specHash), SourceBundleError);

    assert.throws(() => verifySourceBundle(json, built.spec, `0x${"11".repeat(32)}`), SourceBundleError);

    const extra = structuredClone(raw);
    extra.sources[`0x${"22".repeat(32)}`] = "pragma solidity 0;";
    assert.throws(() => verifySourceBundle(JSON.stringify(extra), built.spec, built.specHash), SourceBundleError);

    const swapped = structuredClone(raw);
    swapped.contracts.reverse();
    assert.throws(() => verifySourceBundle(JSON.stringify(swapped), built.spec, built.specHash), SourceBundleError);

    assert.throws(() => verifySourceBundle("not json", built.spec, built.specHash), SourceBundleError);
    assert.equal(bundleSpecHash("{}"), null);
  });

  void it("keeps a byte order mark and skips files that are not UTF-8", () => {
    const withBom = indexSourceFile(new Uint8Array([0xef, 0xbb, 0xbf, 0x61]));
    assert.deepEqual(withBom.map((e) => e.content), ["﻿a"]);
    assert.deepEqual(indexSourceFile(new Uint8Array([0xff, 0xfe, 0x00])), []);
  });

  void it("also offers a CRLF file with LF line ends, as Foundry compiles it", () => {
    const entries = indexSourceFile(new TextEncoder().encode("a\r\nb\r\n"));
    assert.deepEqual(entries.map((e) => e.content), ["a\r\nb\r\n", "a\nb\n"]);
  });

  void it("reads no metadata from a Hardhat artifact", () => {
    const hardhat = JSON.stringify({ abi: usdc.abi, bytecode: usdc.creationCode });
    assert.equal(readArtifact(hardhat).metadata, null);
  });
});
