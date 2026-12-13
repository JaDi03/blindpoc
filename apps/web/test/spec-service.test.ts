import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { MAX_SPEC_BYTES, buildSpec } from "@blindpoc/core";
import { keccak256, type Hex } from "viem";
import { buildSpecFromDraft, readArtifact, type SpecDraft } from "../src/app/pools/new/spec-builder.ts";
import { buildSourceBundle, checkMetadata, indexSourceFile } from "../src/lib/source-bundle.ts";
import { SpecPublishService, type SpecPublisher } from "../src/server/pools/spec-service.ts";
import { MemorySpecPublishStateStore } from "../src/server/pools/state.ts";
import { sponsorWalrusLock } from "../src/server/sponsor-lock.ts";
import { SubmitError } from "../src/server/submit/errors.ts";
import { Mutex } from "../src/server/submit/mutex.ts";
import type { WalrusWriteHealth } from "../src/server/walrus-health.ts";

const keccak256Bytes = (bytes: Uint8Array) => keccak256(bytes);

const artifact = (path: string) =>
  readArtifact(readFileSync(new URL(`../../../contracts/out/${path}`, import.meta.url), "utf8"));
const usdc = artifact("MockUSDC.sol/MockUSDC.json");
const tokenVault = artifact("TokenVault.sol/TokenVault.json");
const CLIENT_SUI: Hex = `0x${"ab".repeat(32)}`;

const draft = (withApprove: boolean): SpecDraft => ({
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
    { caller: "honest", contract: "usdc", signature: "mint(address,uint256)", args: ["@honest", "100"], value: "0" },
    ...(withApprove
      ? [{ caller: "honest", contract: "usdc", signature: "approve(address,uint256)", args: ["@tvault", "100"], value: "0" }]
      : []),
    { caller: "honest", contract: "tvault", signature: "deposit(uint256)", args: ["100"], value: "0" },
  ],
  scope: ["tvault"],
  assets: { native: true, erc20: ["usdc"] },
});
const goodSpec = buildSpecFromDraft(draft(true), CLIENT_SUI);

function fakeWalrus(fail = false) {
  const uploads: Uint8Array[] = [];
  const publisher: SpecPublisher = {
    publish(bytes) {
      if (fail) return Promise.reject(new Error("relay down"));
      uploads.push(bytes);
      return Promise.resolve({ blobId: `blob${String(uploads.length)}`.padEnd(43, "A") });
    },
  };
  return { publisher, uploads };
}

const service = (publisher: SpecPublisher, limits = { dailyTotal: 100, dailyPerClient: 10 }, store = new MemorySpecPublishStateStore()) =>
  new SpecPublishService(publisher, store, limits, undefined, () => Date.parse("2026-12-09T12:00:00Z"));

async function refusal(promise: Promise<unknown>): Promise<SubmitError> {
  try {
    await promise;
  } catch (err) {
    assert.ok(err instanceof SubmitError, "a SubmitError");
    return err;
  }
  assert.fail("expected a refusal");
}

void describe("pool spec publishing", () => {
  void it("dry-runs and stores a spec that works, returning its hash and Walrus URI", async () => {
    const walrus = fakeWalrus();
    const out = await service(walrus.publisher).publish({ specJson: goodSpec.specJson }, "client-a");
    assert.equal(out.specHash, goodSpec.specHash);
    assert.equal(keccak256Bytes(walrus.uploads[0] ?? new Uint8Array()), goodSpec.specHash, "the stored bytes hash to specHash");
    assert.match(out.specUri, /^walrus:\/\//);
    assert.equal(out.epochs, 53);
  });

  void it("refuses a spec whose setup reverts, naming the step, and uploads nothing", async () => {
    const walrus = fakeWalrus();
    const bad = buildSpecFromDraft(draft(false), CLIENT_SUI);
    const err = await refusal(service(walrus.publisher).publish({ specJson: bad.specJson }, "client-a"));
    assert.equal(err.status, 422);
    assert.match(err.message, /setup step 2 reverts/);
    assert.equal(walrus.uploads.length, 0);
  });

  void it("refuses extra fields, invalid specs, non-canonical JSON and oversized specs", async () => {
    const svc = service(fakeWalrus().publisher);
    assert.equal((await refusal(svc.publish({ specJson: goodSpec.specJson, owner: "x" }, "c"))).status, 400);
    assert.equal((await refusal(svc.publish({ specJson: "{}" }, "c"))).status, 400);
    assert.equal((await refusal(svc.publish({ specJson: ` ${goodSpec.specJson}` }, "c"))).status, 400);
    assert.equal((await refusal(svc.publish({ specJson: "x".repeat(MAX_SPEC_BYTES + 1) }, "c"))).status, 413);
  });

  void it("accepts a spec of the largest allowed size", async () => {
    const base = goodSpec.spec;
    const sized = (codeBytes: number) =>
      buildSpec({ ...base, contracts: [...base.contracts, { name: "big", creationCode: `0x${"00".repeat(codeBytes)}`, constructorArgs: "0x" }] });
    const overhead = sized(1).specBytes.byteLength - 2;
    const largest = sized(Math.floor((MAX_SPEC_BYTES - overhead) / 2));
    assert.ok(largest.specBytes.byteLength <= MAX_SPEC_BYTES && largest.specBytes.byteLength > MAX_SPEC_BYTES - 4);
    const walrus = fakeWalrus();
    const svc = new SpecPublishService(walrus.publisher, new MemorySpecPublishStateStore(), { dailyTotal: 1, dailyPerClient: 1 }, () =>
      Promise.resolve(null),
    );
    await svc.publish({ specJson: largest.specJson }, "c");
    assert.equal(walrus.uploads.length, 1);
  });

  void it("stores the same spec once a day and does not count the repeat", async () => {
    const walrus = fakeWalrus();
    const svc = service(walrus.publisher, { dailyTotal: 100, dailyPerClient: 1 });
    const [a, b] = await Promise.all([
      svc.publish({ specJson: goodSpec.specJson }, "client-a"),
      svc.publish({ specJson: goodSpec.specJson }, "client-a"),
    ]);
    assert.deepEqual(a, b);
    assert.equal(walrus.uploads.length, 1);
  });

  void it("limits attempts per client and per day, counting failed ones", async () => {
    const svc = service(fakeWalrus().publisher, { dailyTotal: 3, dailyPerClient: 2 });
    const bad = buildSpecFromDraft(draft(false), CLIENT_SUI).specJson;
    assert.equal((await refusal(svc.publish({ specJson: bad }, "client-a"))).status, 422);
    assert.equal((await refusal(svc.publish({ specJson: bad }, "client-a"))).status, 422);
    assert.equal((await refusal(svc.publish({ specJson: goodSpec.specJson }, "client-a"))).status, 429);
    assert.equal((await refusal(svc.publish({ specJson: bad }, "client-b"))).status, 422);
    assert.equal((await refusal(svc.publish({ specJson: goodSpec.specJson }, "client-c"))).status, 429);
  });

  void it("applies only the daily total when no client header is configured", async () => {
    const svc = service(fakeWalrus().publisher, { dailyTotal: 3, dailyPerClient: 1 });
    const bad = buildSpecFromDraft(draft(false), CLIENT_SUI).specJson;
    for (let i = 0; i < 3; i += 1) assert.equal((await refusal(svc.publish({ specJson: bad }, "shared"))).status, 422);
    assert.equal((await refusal(svc.publish({ specJson: goodSpec.specJson }, "shared"))).status, 429);
  });

  void it("uploads only while holding the sponsor's Walrus lock, shared across the process", async () => {
    const lock = sponsorWalrusLock();
    assert.equal(sponsorWalrusLock(), lock);
    const walrus = fakeWalrus();
    const svc = new SpecPublishService(
      walrus.publisher,
      new MemorySpecPublishStateStore(),
      { dailyTotal: 10, dailyPerClient: 10 },
      undefined,
      () => Date.parse("2026-12-09T12:00:00Z"),
      lock,
    );
    let release: () => void = () => undefined;
    const held = lock.run(() => new Promise<void>((resolve) => (release = resolve)));
    const publishing = svc.publish({ specJson: goodSpec.specJson }, "client-a");
    await new Promise((resolve) => setTimeout(resolve, 300));
    assert.equal(walrus.uploads.length, 0, "no upload while another sponsor write holds the lock");
    release();
    await held;
    await publishing;
    assert.equal(walrus.uploads.length, 1);
  });

  void it("tells the owner Walrus is not storing before counting the attempt or dry-running", async () => {
    const store = new MemorySpecPublishStateStore();
    const walrus = fakeWalrus();
    let dryRuns = 0;
    const svc = new SpecPublishService(
      walrus.publisher,
      store,
      { dailyTotal: 100, dailyPerClient: 10 },
      () => { dryRuns += 1; return Promise.resolve(null); },
      () => Date.parse("2026-12-09T12:00:00Z"),
      new Mutex(),
      { check: () => Promise.resolve("not_storing") },
    );
    const err = await refusal(svc.publish({ specJson: goodSpec.specJson }, "client-a"));
    assert.equal(err.status, 503);
    assert.equal(err.code, "walrus_not_storing");
    assert.match(err.message, /not storing new files/);
    assert.equal(dryRuns, 0);
    assert.equal(walrus.uploads.length, 0);
    assert.equal(store.load().perClient["client-a"], undefined);
  });

  void it("names the network on an upload failure only when Walrus stopped storing", async () => {
    for (const [state, code] of [["not_storing", "walrus_not_storing"], ["storing", "walrus_unavailable"]] as const) {
      let current: WalrusWriteHealth = "storing";
      const failing = { publish: () => { current = state; return Promise.reject(new Error("relay down")); } };
      const svc = new SpecPublishService(failing, new MemorySpecPublishStateStore(), { dailyTotal: 100, dailyPerClient: 10 }, undefined,
        () => Date.parse("2026-12-09T12:00:00Z"), new Mutex(), { check: () => Promise.resolve(current) });
      const err = await refusal(svc.publish({ specJson: goodSpec.specJson }, "client-a"));
      assert.equal(err.code, code);
    }
  });

  void it("reports Walrus being down as retryable and keeps the attempt counted", async () => {
    const store = new MemorySpecPublishStateStore();
    const err = await refusal(service(fakeWalrus(true).publisher, undefined, store).publish({ specJson: goodSpec.specJson }, "client-a"));
    assert.equal(err.status, 503);
    assert.equal(store.load().perClient["client-a"], 1);
    assert.deepEqual(store.load().published, {});
  });
});

/** The source bundle of `goodSpec`, from the repo's own files as the owner's browser reads them. */
function goodSources(): string {
  const contracts = [
    { name: "usdc", creationCode: usdc.creationCode, metadata: usdc.metadata ?? "" },
    { name: "tvault", creationCode: tokenVault.creationCode, metadata: tokenVault.metadata ?? "" },
  ];
  const files = new Map<Hex, string>();
  for (const c of contracts) {
    for (const path of checkMetadata(c.creationCode, c.metadata).sources.keys()) {
      for (const entry of indexSourceFile(readFileSync(new URL(`../../../contracts/${path}`, import.meta.url)))) {
        files.set(entry.hash, entry.content);
      }
    }
  }
  return buildSourceBundle(goodSpec.specHash, contracts, files);
}

void describe("pool source code publishing", () => {
  void it("stores verified source code once, only for rules published today", async () => {
    const walrus = fakeWalrus();
    const svc = service(walrus.publisher);
    const sourcesJson = goodSources();
    const early = await refusal(svc.publishSources({ specJson: goodSpec.specJson, sourcesJson }, "client-a"));
    assert.equal(early.status, 409);
    await svc.publish({ specJson: goodSpec.specJson }, "client-a");
    const [a, b] = await Promise.all([
      svc.publishSources({ specJson: goodSpec.specJson, sourcesJson }, "client-a"),
      svc.publishSources({ specJson: goodSpec.specJson, sourcesJson }, "client-a"),
    ]);
    assert.deepEqual(a, b);
    assert.equal(a.specHash, goodSpec.specHash);
    assert.equal(walrus.uploads.length, 2, "the spec and one copy of the sources");
    assert.equal(new TextDecoder().decode(walrus.uploads[1]), sourcesJson);
  });

  void it("refuses source code that does not match the bytecode and uploads nothing", async () => {
    const walrus = fakeWalrus();
    const svc = service(walrus.publisher);
    await svc.publish({ specJson: goodSpec.specJson }, "client-a");
    const raw = JSON.parse(goodSources()) as { sources: Record<string, string> };
    const first = Object.keys(raw.sources)[0] ?? "";
    raw.sources[first] = "contract Changed {}";
    const err = await refusal(svc.publishSources({ specJson: goodSpec.specJson, sourcesJson: JSON.stringify(raw) }, "client-a"));
    assert.equal(err.status, 400);
    assert.equal(walrus.uploads.length, 1, "only the spec");
  });

  void it("refuses extra fields and non-canonical rules", async () => {
    const svc = service(fakeWalrus().publisher);
    const sourcesJson = goodSources();
    assert.equal((await refusal(svc.publishSources({ specJson: goodSpec.specJson, sourcesJson, owner: "x" }, "client-a"))).status, 400);
    // rules not written exactly as buildSpec writes them hash to nothing published: refused before parsing
    assert.equal((await refusal(svc.publishSources({ specJson: ` ${goodSpec.specJson}`, sourcesJson }, "client-a"))).status, 409);
    assert.equal((await refusal(svc.publishSources({ specJson: goodSpec.specJson, sourcesJson: 1 }, "client-a"))).status, 400);
  });

  void it("checks the published rules before parsing anything", async () => {
    const svc = service(fakeWalrus().publisher);
    const err = await refusal(svc.publishSources({ specJson: "{".repeat(200_000), sourcesJson: "[".repeat(1_000_000) }, "client-a"));
    assert.equal(err.status, 409);
    assert.equal(err.code, "spec_not_published");
  });

  void it("returns stored source code without verifying it again", async () => {
    const walrus = fakeWalrus();
    const svc = service(walrus.publisher);
    await svc.publish({ specJson: goodSpec.specJson }, "client-a");
    const first = await svc.publishSources({ specJson: goodSpec.specJson, sourcesJson: goodSources() }, "client-a");
    const again = await svc.publishSources({ specJson: goodSpec.specJson, sourcesJson: "not json" }, "client-a");
    assert.deepEqual(again, first);
    assert.equal(walrus.uploads.length, 2);
  });

  void it("caps source uploads per client per minute and lets other clients through", async () => {
    const svc = service(fakeWalrus().publisher);
    for (let i = 0; i < 10; i += 1) {
      assert.equal((await refusal(svc.publishSources({ specJson: "x", sourcesJson: "y" }, "192.0.2.1"))).status, 409);
    }
    assert.equal((await refusal(svc.publishSources({ specJson: "x", sourcesJson: "y" }, "192.0.2.1"))).status, 429);
    assert.equal((await refusal(svc.publishSources({ specJson: "x", sourcesJson: "y" }, "192.0.2.2"))).status, 409);
  });

  void it("reports Walrus being down as retryable and stores nothing", async () => {
    let fail = false;
    const uploads: Uint8Array[] = [];
    const publisher: SpecPublisher = {
      publish(bytes) {
        if (fail) return Promise.reject(new Error("relay down"));
        uploads.push(bytes);
        return Promise.resolve({ blobId: "spec".padEnd(43, "A") });
      },
    };
    const store = new MemorySpecPublishStateStore();
    const svc = service(publisher, undefined, store);
    await svc.publish({ specJson: goodSpec.specJson }, "client-a");
    fail = true;
    assert.equal((await refusal(svc.publishSources({ specJson: goodSpec.specJson, sourcesJson: goodSources() }, "client-a"))).status, 503);
    assert.deepEqual(store.load().sources, {});
  });
});
