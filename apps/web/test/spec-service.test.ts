import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { MAX_SPEC_BYTES, buildSpec } from "@blindpoc/core";
import { keccak256, type Hex } from "viem";
import { buildSpecFromDraft, readArtifact, type SpecDraft } from "../src/app/pools/new/spec-builder.ts";
import { SpecPublishService, type SpecPublisher } from "../src/server/pools/spec-service.ts";
import { MemorySpecPublishStateStore } from "../src/server/pools/state.ts";
import { sponsorWalrusLock } from "../src/server/sponsor-lock.ts";
import { SubmitError } from "../src/server/submit/errors.ts";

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

  void it("reports Walrus being down as retryable and keeps the attempt counted", async () => {
    const store = new MemorySpecPublishStateStore();
    const err = await refusal(service(fakeWalrus(true).publisher, undefined, store).publish({ specJson: goodSpec.specJson }, "client-a"));
    assert.equal(err.status, 503);
    assert.equal(store.load().perClient["client-a"], 1);
    assert.deepEqual(store.load().published, {});
  });
});
