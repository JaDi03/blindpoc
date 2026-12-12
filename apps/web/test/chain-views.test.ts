import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { ArcJob, ArcPool } from "@blindpoc/core";
import { keccak256, type Hex } from "viem";
import type { ArcIndexSnapshot, IndexedEntry, IndexedJobEvents, IndexedPool } from "../src/server/chain/arc-index.ts";
import { ChainViews, SPEC_LIFETIME_RECHECK_MS, type BlobLifetime, type BoxState, type ChainReads } from "../src/server/chain/views.ts";

const OWNER: Hex = "0x00000000000000000000000000000000000000d4";
const HACKER: Hex = "0x00000000000000000000000000000000000000e5";
const TX: Hex = `0x${"01".repeat(32)}`;
const BOX: Hex = `0x${"0b".repeat(32)}`;

function pool(overrides: Partial<ArcPool> = {}): ArcPool {
  return {
    owner: OWNER,
    specHash: `0x${"aa".repeat(32)}`,
    payout: 100n,
    bond: 1n,
    evaluationFee: 2n,
    funds: 100n,
    feeFunds: 10n,
    endTime: 2_000n,
    jobDuration: 60,
    maxWinners: 1,
    winners: 0,
    active: 0,
    ...overrides,
  };
}

function job(status: number): ArcJob {
  return {
    id: 7n,
    client: OWNER,
    provider: HACKER,
    evaluator: OWNER,
    description: "",
    budget: 0n,
    expiredAt: 3_000n,
    status: status as ArcJob["status"],
    hook: OWNER,
    deliverable: `0x${"cc".repeat(32)}`,
    fundedAt: 1n,
  };
}

function setup(jobEvents: IndexedJobEvents = {}) {
  const indexedPool: IndexedPool = {
    poolId: 1n,
    owner: OWNER,
    specHash: `0x${"aa".repeat(32)}`,
    specUri: "walrus://spec",
    bond: 5_000_000n,
    txHash: TX,
    blockNumber: 10n,
  };
  const entry: IndexedEntry = { poolId: 1n, jobId: 7n, whitehat: HACKER, txHash: TX, blockNumber: 11n };
  const counts = { getPool: 0, getJob: 0, boxId: 0, readBox: 0, readBlob: 0, enclave: 0, lifetime: 0 };
  const state = {
    refreshedAt: 1 as number | null,
    pool: pool(),
    jobStatus: 2,
    nowMs: 1_000_000,
    box: { boxId: BOX, creator: "0xc", enclave: "0xe", client: null, blobId: "b" } as BoxState | null,
    blob: SPEC_BYTES as Uint8Array | null,
    enclaveOk: true,
    lifetime: { permanent: true, endEpoch: 100, currentEpoch: 50, epochMs: DAY_MS } as BlobLifetime | null,
  };
  const reads: ChainReads = {
    refreshIndex: () =>
      Promise.resolve<ArcIndexSnapshot>({
        scannedTo: 20n,
        refreshedAt: state.refreshedAt,
        pools: new Map([["1", indexedPool]]),
        entries: new Map([["7", entry]]),
        jobs: new Map([["7", jobEvents]]),
      }),
    getPool: () => {
      counts.getPool += 1;
      return Promise.resolve(state.pool);
    },
    getJob: () => {
      counts.getJob += 1;
      return Promise.resolve(job(state.jobStatus));
    },
    getSubmittedBoxId: () => {
      counts.boxId += 1;
      return Promise.resolve(BOX);
    },
    readBox: () => {
      counts.readBox += 1;
      return Promise.resolve(state.box);
    },
    getUsdcDecimals: () => Promise.resolve(6),
    verifyEnclave: () => {
      counts.enclave += 1;
      return state.enclaveOk
        ? Promise.resolve({
            enclaveId: BOX,
            enclaveConfigId: BOX,
            configVersion: 1n,
            publicKeyHex: "00",
            enclaveSuiAddress: BOX,
            enclaveEvmAddress: OWNER,
            attestedTimestampMs: 1n,
          })
        : Promise.reject(new Error("pcr mismatch"));
    },
    blobLifetime: () => {
      counts.lifetime += 1;
      return Promise.resolve(state.lifetime);
    },
    readBlob: () => {
      counts.readBlob += 1;
      return Promise.resolve(state.blob);
    },
    now: () => state.nowMs,
  };
  return { views: new ChainViews(reads), counts, state };
}

const SPEC_BYTES = new TextEncoder().encode('{"version":"3"}');
const SPEC_HASH = keccak256(SPEC_BYTES);
const DAY_MS = 86_400_000;
/** A bounty whose last job ends ten days after the fake clock's now (1_000 s). */
const rules = (over: Partial<{ specUri: string; specHash: Hex; lastJobEnd: bigint }> = {}) => ({
  specUri: SPEC_URI,
  specHash: SPEC_HASH,
  lastJobEnd: 1_000n + 10n * 86_400n,
  ...over,
});
const SPEC_URI = `walrus://${"A".repeat(43)}`;

const submitted = { submitted: { txHash: TX, blockNumber: 12n, provider: HACKER } };

void describe("ChainViews", () => {
  void it("lists a pool with live funds and says whether it accepts submissions", async () => {
    const { views, state } = setup();
    const [summary] = await views.listPools();
    assert.equal(summary?.poolId, "1");
    assert.equal(summary.entries, 1);
    assert.equal(summary.acceptsSubmissions, true);

    state.refreshedAt = 2;
    state.pool = pool({ feeFunds: 1n });
    assert.equal((await views.listPools())[0]?.acceptsSubmissions, false, "fee money below one fee");

    state.refreshedAt = 3;
    state.pool = pool({ active: 1 });
    assert.equal((await views.listPools())[0]?.acceptsSubmissions, false, "no free slot");

    state.refreshedAt = 4;
    state.pool = pool();
    state.nowMs = 2_000_000;
    assert.equal((await views.listPools())[0]?.acceptsSubmissions, false, "pool ended");
  });

  void it("reads a pool once per index refresh", async () => {
    const { views, counts, state } = setup();
    await views.listPools();
    await views.getPool(1n);
    assert.equal(counts.getPool, 1);
    state.refreshedAt = 2;
    await views.getPool(1n);
    assert.equal(counts.getPool, 2);
  });

  void it("returns null for pools and jobs that are not ours", async () => {
    const { views } = setup();
    assert.equal(await views.getPool(9n), null);
    assert.equal(await views.getJob(9n), null);
  });

  void it("stops reading a job once it reached a final status", async () => {
    const { views, counts, state } = setup();
    state.jobStatus = 3;
    await views.getJob(7n);
    state.refreshedAt = 2;
    const detail = await views.getJob(7n);
    assert.equal(detail?.status, "Completed");
    assert.equal(counts.getJob, 1);
  });

  void it("shows no box before the PoC is submitted", async () => {
    const { views, counts } = setup();
    const detail = await views.getJob(7n);
    assert.equal(detail?.box, null);
    assert.equal(counts.boxId, 0);
  });

  void it("resolves the submitted box once and reads who can decrypt it on every visit", async () => {
    const { views, counts, state } = setup(submitted);
    assert.equal((await views.getJob(7n))?.box?.client, null);
    state.box = { boxId: BOX, creator: "0xc", enclave: "0xe", client: "0x0wner", blobId: "b" };
    assert.equal((await views.getJob(7n))?.box?.client, "0x0wner");
    assert.equal(counts.boxId, 1);
    assert.equal(counts.readBox, 2);
  });

  void it("shows the spec only when its bytes hash to the pool's specHash, and caches it", async () => {
    const { views, counts } = setup();
    const view = await views.getSpec(rules());
    assert.equal(view.status, "verified");
    assert.equal(view.text, '{"version":"3"}');
    await views.getSpec(rules());
    assert.equal(counts.readBlob, 1);

    const other = await views.getSpec(rules({ specHash: `0x${"00".repeat(32)}` }));
    assert.deepEqual(other, { blobId: "A".repeat(43), status: "mismatch", text: null });
  });

  void it("tries an unreadable spec again on the next visit", async () => {
    const { views, counts, state } = setup();
    state.blob = null;
    assert.equal((await views.getSpec(rules())).status, "unavailable");
    state.blob = SPEC_BYTES;
    assert.equal((await views.getSpec(rules())).status, "verified");
    assert.equal(counts.readBlob, 2);
  });

  void it("never reads a spec whose URI is not a Walrus blob id", async () => {
    const { views, counts } = setup();
    assert.equal((await views.getSpec(rules({ specUri: "https://example.com/spec.json" }))).status, "invalid-uri");
    assert.equal(counts.readBlob, 0);
  });

  void it("verifies rules only while an undeletable copy outlasts the bounty's last job", async () => {
    const { views, state } = setup();
    // 10 whole epochs after the running one cover exactly the 10 days left
    state.lifetime = { permanent: true, endEpoch: 61, currentEpoch: 50, epochMs: DAY_MS };
    assert.equal((await views.getSpec(rules())).status, "verified");

    const short = setup();
    short.state.lifetime = { permanent: true, endEpoch: 60, currentEpoch: 50, epochMs: DAY_MS };
    const view = await short.views.getSpec(rules());
    assert.equal(view.status, "short-lived");
    assert.equal(view.text, '{"version":"3"}', "the rules stay readable");

    const deletable = setup();
    deletable.state.lifetime = { permanent: false, endEpoch: 0, currentEpoch: 0, epochMs: 0 };
    assert.equal((await deletable.views.getSpec(rules())).status, "short-lived");
  });

  void it("checks lasting rules once, rechecks others after a minute, and shares one check", async () => {
    const { views, state, counts } = setup();
    await Promise.all([views.getSpec(rules()), views.getSpec(rules())]);
    assert.equal(counts.lifetime, 1, "simultaneous visits share one Walrus check");
    state.nowMs += 10 * SPEC_LIFETIME_RECHECK_MS;
    assert.equal((await views.getSpec(rules())).status, "verified");
    assert.equal(counts.lifetime, 1, "a lasting copy is never checked again");

    const down = setup();
    down.state.lifetime = null;
    assert.equal((await down.views.getSpec(rules())).status, "unavailable");
    down.state.lifetime = { permanent: true, endEpoch: 100, currentEpoch: 50, epochMs: DAY_MS };
    assert.equal((await down.views.getSpec(rules())).status, "unavailable", "Walrus is asked again only after a minute");
    down.state.nowMs += SPEC_LIFETIME_RECHECK_MS;
    assert.equal((await down.views.getSpec(rules())).status, "verified");
    assert.equal(down.counts.lifetime, 2);
  });

  void it("never asks Walrus how long rules last when they do not match", async () => {
    const { views, counts } = setup();
    assert.equal((await views.getSpec(rules({ specHash: `0x${"00".repeat(32)}` }))).status, "mismatch");
    assert.equal(counts.lifetime, 0);
  });

  void it("rechecks the enclave on Sui at most once a minute and reports a failed check", async () => {
    const { views, counts, state } = setup();
    assert.equal((await views.enclave()).status, "verified");
    state.enclaveOk = false;
    assert.equal((await views.enclave()).status, "verified", "cached inside the minute");
    assert.equal(counts.enclave, 1);
    state.nowMs += 60_000;
    assert.equal((await views.enclave()).status, "unverified");
  });
});

void describe("ChainViews.listJobsBy", () => {
  void it("lists a whitehat's jobs whatever the address case, and nobody else's", async () => {
    const { views } = setup(submitted);
    const mine = await views.listJobsBy(HACKER.toUpperCase().replace("0X", "0x") as Hex);
    assert.deepEqual(
      mine.map((j) => j.jobId),
      ["7"],
    );
    assert.deepEqual(await views.listJobsBy(OWNER), []);
  });
});

void describe("ChainViews.verdictsFor", () => {
  const verdict = (pass: boolean) => ({ txHash: TX, blockNumber: 30n, pass, verdictHash: TX });
  const entry = (jobId: bigint, poolId: bigint): IndexedEntry => ({ poolId, jobId, whitehat: HACKER, txHash: TX, blockNumber: 11n });

  // only the index may be read: a list of examples must not cost one chain call per job
  function onlyIndex(entries: IndexedEntry[], jobs: [string, IndexedJobEvents][]): ChainViews {
    const fail = () => Promise.reject(new Error("no chain read expected"));
    return new ChainViews({
      refreshIndex: () =>
        Promise.resolve<ArcIndexSnapshot>({
          scannedTo: 20n,
          refreshedAt: 1,
          pools: new Map(),
          entries: new Map(entries.map((e) => [e.jobId.toString(), e])),
          jobs: new Map(jobs),
        }),
      getPool: fail,
      getJob: fail,
      getSubmittedBoxId: fail,
      readBox: fail,
      getUsdcDecimals: fail,
      verifyEnclave: fail,
      readBlob: fail,
      blobLifetime: fail,
      now: () => 0,
    });
  }

  void it("gives each chosen job its result, in the given order, and skips jobs without a verdict", async () => {
    const views = onlyIndex(
      [entry(8n, 4n), entry(9n, 5n), entry(10n, 5n), entry(11n, 5n)],
      [
        ["8", { verdict: verdict(true) }],
        ["9", { verdict: verdict(false) }],
        ["10", { verdict: verdict(true) }],
        ["11", { submitted: { txHash: TX, blockNumber: 12n, provider: HACKER } }],
      ],
    );
    assert.deepEqual(await views.verdictsFor(["10", "9", "11", "99"]), [
      { jobId: "10", poolId: "5", pass: true },
      { jobId: "9", poolId: "5", pass: false },
    ]);
  });

  void it("is empty when no job is chosen", async () => {
    assert.deepEqual(await onlyIndex([entry(7n, 1n)], []).verdictsFor([]), []);
  });
});
