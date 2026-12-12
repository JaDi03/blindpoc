import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { encodeAbiParameters, encodeEventTopics, type Hex, type Log } from "viem";
import { ArcIndex, INDEXED_EVENTS, type ArcIndexStore, type ArcLogSource } from "../src/server/chain/arc-index.ts";

const POOL: Hex = "0x00000000000000000000000000000000000000a1";
const EVALUATOR: Hex = "0x00000000000000000000000000000000000000b2";
const ESCROW: Hex = "0x00000000000000000000000000000000000000c3";
const OWNER: Hex = "0x00000000000000000000000000000000000000d4";
const HACKER: Hex = "0x00000000000000000000000000000000000000e5";

let logIndex = 0;
function log(
  address: Hex,
  block: bigint,
  eventName: (typeof INDEXED_EVENTS)[number]["name"],
  args: Record<string, unknown>,
): Log {
  const event = INDEXED_EVENTS.find((e) => e.name === eventName);
  assert.ok(event !== undefined);
  const topics = encodeEventTopics({ abi: [event], eventName, args });
  const inputs: readonly { name: string; type: string; indexed?: boolean }[] = event.inputs;
  const nonIndexed = inputs.filter((i) => i.indexed !== true);
  const data = encodeAbiParameters(nonIndexed, nonIndexed.map((i) => args[i.name]));
  logIndex += 1;
  return {
    address,
    blockNumber: block,
    blockHash: `0x${"11".repeat(32)}`,
    data,
    logIndex,
    removed: false,
    topics,
    transactionHash: `0x${block.toString(16).padStart(64, "0")}`,
    transactionIndex: 0,
  } as Log;
}

function poolCreated(block: bigint, poolId: bigint): Log {
  return log(POOL, block, "PoolCreated", {
    poolId,
    owner: OWNER,
    specHash: `0x${"aa".repeat(32)}`,
    specUri: "walrus://spec",
    payout: 1n,
    maxWinners: 1n,
    endTime: 1n,
    jobDuration: 1n,
    bond: 1n,
    evaluationFee: 0n,
    feeBudget: 0n,
  });
}

/** In-memory chain: logs by block, a head, and a count of RPC calls. */
function fakeSource(logs: Log[], head: bigint) {
  const state = { head, calls: 0, failAt: null as bigint | null, ranges: [] as [bigint, bigint][] };
  const source: ArcLogSource = {
    getBlockNumber: () => {
      state.calls += 1;
      return Promise.resolve(state.head);
    },
    getLogs: ({ fromBlock, toBlock }) => {
      state.calls += 1;
      state.ranges.push([fromBlock, toBlock]);
      if (state.failAt !== null && fromBlock <= state.failAt && state.failAt <= toBlock) {
        return Promise.reject(new Error("rpc down"));
      }
      return Promise.resolve(
        logs.filter((l) => (l.blockNumber ?? 0n) >= fromBlock && (l.blockNumber ?? 0n) <= toBlock),
      );
    },
  };
  return { source, state };
}

const config = {
  bountyPoolAddress: POOL,
  blindEvaluatorAddress: EVALUATOR,
  escrowAddress: ESCROW,
  startBlock: 100n,
  maxLogBlockRange: 10n,
  minRefreshMs: 15_000,
};

void describe("ArcIndex", () => {
  void it("indexes pools, entries and job events in chunks from the start block", async () => {
    const { source, state } = fakeSource(
      [
        poolCreated(101n, 1n),
        log(POOL, 105n, "EntryOpened", { poolId: 1n, jobId: 7n, whitehat: HACKER }),
        log(ESCROW, 105n, "JobSubmitted", { jobId: 7n, provider: HACKER, deliverable: `0x${"bb".repeat(32)}` }),
        log(EVALUATOR, 112n, "Verdict", { jobId: 7n, pass: true, verdictHash: `0x${"cc".repeat(32)}` }),
        log(POOL, 113n, "EntryReleased", { poolId: 1n, jobId: 7n, status: 3 }),
        log(EVALUATOR, 120n, "AccessHandedOver", { jobId: 7n, signer: OWNER, suiDigest: `0x${"dd".repeat(32)}` }),
      ],
      125n,
    );
    const snapshot = await new ArcIndex(source, config).refresh();
    assert.deepEqual(state.ranges, [
      [100n, 109n],
      [110n, 119n],
      [120n, 125n],
    ]);
    assert.equal(snapshot.scannedTo, 125n);
    assert.equal(snapshot.pools.get("1")?.owner, OWNER);
    assert.equal(snapshot.entries.get("7")?.whitehat, HACKER);
    const job = snapshot.jobs.get("7");
    assert.ok(job !== undefined);
    assert.equal(job.submitted?.provider, HACKER);
    assert.equal(job.verdict?.pass, true);
    assert.equal(job.released?.blockNumber, 113n);
    assert.equal(job.handover?.suiDigest, `0x${"dd".repeat(32)}`);
  });

  void it("ignores escrow jobs that none of our pools opened, and events from other contracts", async () => {
    const { source } = fakeSource(
      [
        log(ESCROW, 101n, "JobSubmitted", { jobId: 9n, provider: HACKER, deliverable: `0x${"bb".repeat(32)}` }),
        poolCreated(102n, 2n),
        { ...poolCreated(103n, 3n), address: ESCROW },
      ],
      105n,
    );
    const snapshot = await new ArcIndex(source, config).refresh();
    assert.equal(snapshot.jobs.has("9"), false);
    assert.deepEqual([...snapshot.pools.keys()], ["2"]);
  });

  void it("refreshes at most once per interval and shares a refresh between callers", async () => {
    let clock = 0;
    const { source, state } = fakeSource([poolCreated(101n, 1n)], 105n);
    const index = new ArcIndex(source, config, { now: () => clock });
    await Promise.all([index.refresh(), index.refresh(), index.refresh()]);
    assert.equal(state.calls, 2, "one head read and one chunk for three callers");
    clock = 10_000;
    await index.refresh();
    assert.equal(state.calls, 2, "no network inside the interval");
    clock = 15_000;
    state.head = 108n;
    await index.refresh();
    assert.deepEqual(state.ranges.at(-1), [106n, 108n], "only the new blocks");
  });

  void it("keeps what it read and retries a failed chunk on the next refresh", async () => {
    let clock = 0;
    const { source, state } = fakeSource([poolCreated(101n, 1n), poolCreated(115n, 2n)], 119n);
    const index = new ArcIndex(source, config, { now: () => clock });
    state.failAt = 115n;
    await assert.rejects(index.refresh(), /rpc down/);
    assert.equal(index.snapshot().scannedTo, 109n);
    assert.deepEqual([...index.snapshot().pools.keys()], ["1"]);
    state.failAt = null;
    clock = 1;
    const snapshot = await index.refresh();
    assert.deepEqual([...snapshot.pools.keys()], ["1", "2"]);
    assert.deepEqual(state.ranges.at(-1), [110n, 119n]);
  });
});

function memoryStore(initial: string | null = null) {
  const store = { text: initial, saves: 0, failWrites: false };
  const api: ArcIndexStore = {
    load: () => store.text,
    save: (text) => {
      if (store.failWrites) throw new Error("disk full");
      store.saves += 1;
      store.text = text;
    },
  };
  return { api, store };
}

void describe("ArcIndex saved between restarts", () => {
  const events = (): Log[] => [
    poolCreated(101n, 1n),
    log(POOL, 105n, "EntryOpened", { poolId: 1n, jobId: 7n, whitehat: HACKER }),
    log(EVALUATOR, 112n, "Verdict", { jobId: 7n, pass: true, verdictHash: `0x${"cc".repeat(32)}` }),
  ];

  void it("saves after each chunk and a restart reads only the blocks after the saved one", async () => {
    const { api, store } = memoryStore();
    const first = fakeSource(events(), 125n);
    await new ArcIndex(first.source, config, { store: api }).refresh();
    assert.equal(store.saves, 3, "one save per chunk");

    const second = fakeSource(events(), 130n);
    const snapshot = await new ArcIndex(second.source, config, { store: api }).refresh();
    assert.deepEqual(second.state.ranges, [[126n, 130n]], "no re-read of saved blocks");
    assert.equal(snapshot.pools.get("1")?.owner, OWNER);
    assert.equal(snapshot.pools.get("1")?.bond, 1n, "bigints survive the file");
    assert.equal(snapshot.entries.get("7")?.jobId, 7n);
    assert.equal(snapshot.jobs.get("7")?.verdict?.pass, true);
    assert.equal(snapshot.jobs.get("7")?.verdict?.blockNumber, 112n);
  });

  void it("starts from scratch when the saved index is of other contracts or another start block", async () => {
    const { api } = memoryStore();
    await new ArcIndex(fakeSource(events(), 125n).source, config, { store: api }).refresh();

    const otherPool = fakeSource(events(), 125n);
    await new ArcIndex(otherPool.source, { ...config, bountyPoolAddress: HACKER }, { store: api }).refresh();
    assert.deepEqual(otherPool.state.ranges[0], [100n, 109n]);

    const { api: api2 } = memoryStore();
    await new ArcIndex(fakeSource(events(), 125n).source, config, { store: api2 }).refresh();
    const otherStart = fakeSource(events(), 125n);
    await new ArcIndex(otherStart.source, { ...config, startBlock: 90n }, { store: api2 }).refresh();
    assert.deepEqual(otherStart.state.ranges[0], [90n, 99n]);
  });

  void it("ignores a corrupt or malformed file and never turns event text into numbers", async () => {
    for (const text of ["{not json", "null", '{"key":"x"}', "[]"]) {
      const { source, state } = fakeSource(events(), 105n);
      const snapshot = await new ArcIndex(source, config, { store: memoryStore(text).api }).refresh();
      assert.deepEqual(state.ranges[0], [100n, 105n], `rebuilt from the start for ${text}`);
      assert.equal(snapshot.pools.get("1")?.owner, OWNER);
    }

    const { api } = memoryStore();
    const tricky = log(POOL, 101n, "PoolCreated", {
      poolId: 1n,
      owner: OWNER,
      specHash: `0x${"aa".repeat(32)}`,
      specUri: '{"$bigint":"5"}',
      payout: 1n,
      maxWinners: 1n,
      endTime: 1n,
      jobDuration: 1n,
      bond: 1n,
      evaluationFee: 0n,
      feeBudget: 0n,
    });
    await new ArcIndex(fakeSource([tricky], 105n).source, config, { store: api }).refresh();
    const restored = await new ArcIndex(fakeSource([], 105n).source, config, { store: api }).refresh();
    assert.equal(restored.pools.get("1")?.specUri, '{"$bigint":"5"}');
  });

  void it("waits between chunks of one refresh, never before the first", async () => {
    const waits: number[] = [];
    const sleep = (ms: number) => {
      waits.push(ms);
      return Promise.resolve();
    };
    await new ArcIndex(fakeSource(events(), 125n).source, { ...config, rangePauseMs: 250 }, { sleep }).refresh();
    assert.deepEqual(waits, [250, 250], "three chunks, two pauses");
  });

  void it("keeps working in memory when the file cannot be written", async () => {
    const { api, store } = memoryStore();
    store.failWrites = true;
    const snapshot = await new ArcIndex(fakeSource(events(), 125n).source, config, { store: api }).refresh();
    assert.equal(snapshot.scannedTo, 125n);
    assert.equal(snapshot.pools.get("1")?.owner, OWNER);
  });
});
