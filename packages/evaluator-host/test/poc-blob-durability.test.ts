import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { blobIdFromInt } from "@mysten/walrus";
import {
  SuiWalrusPocSource,
  checkPocBlobDurability,
  type BlobDurabilityDeps,
  type HostLogger,
} from "../src/index.ts";

const WALRUS_PKG = `0x${"ab".repeat(32)}`;
const BLOB_TYPE = `${WALRUS_PKG}::blob::Blob`;
const BLOB_OBJ = `0x${"0b".repeat(32)}`;
const OTHER_OBJ = `0x${"0c".repeat(32)}`;
const BLOB_INT = "7456519074863457986621069740150126054923222488840293340509368438533723641157";
const BLOB_ID = blobIdFromInt(BLOB_INT);
const CURRENT_EPOCH = 605;
const MIN_LEFT = 2;

interface BlobJson {
  blob_id?: unknown;
  certified_epoch?: unknown;
  deletable?: unknown;
  storage?: unknown;
}

function durableBlob(overrides: BlobJson = {}): BlobJson {
  return {
    blob_id: BLOB_INT,
    certified_epoch: 605,
    deletable: false,
    storage: { start_epoch: 605, end_epoch: CURRENT_EPOCH + MIN_LEFT },
    ...overrides,
  };
}

function makeDeps(
  blobs: Record<string, BlobJson | null>,
  opts: { kind?: string; failTx?: boolean } = {},
): BlobDurabilityDeps {
  return {
    minEpochsLeft: MIN_LEFT,
    walrus: {
      getBlobType: () => BLOB_TYPE,
      stakingState: async () => Promise.resolve({ epoch: CURRENT_EPOCH }),
    },
    sui: {
      async getTransaction() {
        await Promise.resolve();
        if (opts.failTx === true) throw new Error("sui unavailable");
        const objectTypes: Record<string, string> = { [`0x${"0d".repeat(32)}`]: "0x2::other::Thing" };
        for (const id of Object.keys(blobs)) objectTypes[id] = BLOB_TYPE;
        return {
          $kind: opts.kind ?? "Transaction",
          Transaction: {
            effects: { changedObjects: Object.keys(objectTypes).map((objectId) => ({ objectId })) },
            objectTypes,
          },
        };
      },
      async getObject({ objectId }) {
        await Promise.resolve();
        const json = blobs[objectId];
        return { object: json === undefined ? null : { json: json as Record<string, unknown> | null } };
      },
    },
  };
}

const check = async (deps: BlobDurabilityDeps, blobId = BLOB_ID) =>
  checkPocBlobDurability(deps, { finalizeTransaction: "FinalizeDigest", blobId });

void describe("PoC blob durability", () => {
  void it("accepts a certified, non-deletable blob with exactly the minimum epochs left", async () => {
    const res = await check(makeDeps({ [BLOB_OBJ]: durableBlob() }));
    assert.deepEqual(res, { durable: true, blobObjectId: BLOB_OBJ, endEpoch: CURRENT_EPOCH + MIN_LEFT });
  });

  void it("refuses a blob with one epoch less than the minimum", async () => {
    const res = await check(
      makeDeps({ [BLOB_OBJ]: durableBlob({ storage: { end_epoch: CURRENT_EPOCH + MIN_LEFT - 1 } }) }),
    );
    assert.deepEqual(res, { durable: false, reason: "blob storage ends too soon" });
  });

  void it("refuses an uncertified blob", async () => {
    const res = await check(makeDeps({ [BLOB_OBJ]: durableBlob({ certified_epoch: null }) }));
    assert.deepEqual(res, { durable: false, reason: "blob is not certified" });
  });

  void it("refuses a deletable blob, and a deletable flag that is not a boolean", async () => {
    for (const deletable of [true, "false", undefined]) {
      const res = await check(makeDeps({ [BLOB_OBJ]: durableBlob({ deletable }) }));
      assert.deepEqual(res, { durable: false, reason: "blob is deletable" });
    }
  });

  void it("refuses when the certified blob is not the box's blob", async () => {
    const res = await check(makeDeps({ [BLOB_OBJ]: durableBlob({ blob_id: "12345" }) }));
    assert.deepEqual(res, { durable: false, reason: "blob id does not match the box" });
  });

  void it("refuses when the finalize transaction certified no blob", async () => {
    const res = await check(makeDeps({}));
    assert.deepEqual(res, { durable: false, reason: "no Walrus blob certified with the box" });
  });

  void it("refuses a failed or missing transaction", async () => {
    const res = await check(makeDeps({ [BLOB_OBJ]: durableBlob() }, { kind: "FailedTransaction" }));
    assert.equal(res.durable, false);
  });

  void it("treats garbage blob data as not durable and still finds a good blob next to it", async () => {
    const garbage = makeDeps({
      [OTHER_OBJ]: { blob_id: { nested: true }, storage: "x" },
      [BLOB_OBJ]: null,
    });
    assert.equal((await check(garbage)).durable, false);
    const mixed = await check(
      makeDeps({ [OTHER_OBJ]: { blob_id: "not-a-number", storage: {} }, [BLOB_OBJ]: durableBlob() }),
    );
    assert.equal(mixed.durable, true);
  });

  void it("matches a box blob id written in standard base64", async () => {
    const standard = Buffer.from(BLOB_ID, "base64url").toString("base64");
    assert.equal((await check(makeDeps({ [BLOB_OBJ]: durableBlob() }), standard)).durable, true);
  });

  void it("lets a Sui failure propagate so the job is retried, not marked", async () => {
    await assert.rejects(check(makeDeps({ [BLOB_OBJ]: durableBlob() }, { failTx: true })), /sui unavailable/);
  });

  void it("skips a box whose blob is not durable without reading Walrus, and logs why", async () => {
    const pkg = `0x${"ee".repeat(32)}`;
    const enclave = `0x${"ff".repeat(32)}`;
    const box = `0x${"f1".repeat(32)}`;
    const warnings: string[] = [];
    let walrusReads = 0;
    const checked: { finalizeTransaction: string; blobId: string }[] = [];
    const creator = `0x${"c7".repeat(32)}`;
    const eventQueries: unknown[] = [];
    const logger: HostLogger = {
      info: () => undefined,
      warn: (e) => warnings.push(`${e.event}:${e.message ?? ""}`),
      error: () => undefined,
    };
    const source = new SuiWalrusPocSource({
      suiClient: {
        async getObject() {
          await Promise.resolve();
          return {
            object: {
              type: `${pkg}::poc_box::PocBox`,
              owner: { $kind: "Shared" as const, Shared: { initialSharedVersion: "1" } },
              json: { creator, enclave, job_id: "7", blob_id: Buffer.from(BLOB_ID, "base64url").toString("base64") },
            },
          };
        },
        async listEvents(q) {
          await Promise.resolve();
          eventQueries.push(q.filter);
          return {
            events: [
              // another box of the same creator, and an unrelated event: neither is this box's finalize
              { eventType: `${pkg}::poc_box::PocBoxFinalized`, transactionDigest: "OtherBox", json: { box_id: `0x${"f2".repeat(32)}` } },
              { eventType: "0x2::other::Event", transactionDigest: "Unrelated", json: { box_id: box } },
              { eventType: `${pkg}::poc_box::PocBoxFinalized`, transactionDigest: "FinalizeDigest", json: { box_id: box } },
            ],
            hasNextPage: false,
            endCursor: null,
          };
        },
      },
      walrusReader: {
        async readBlob() {
          walrusReads += 1;
          return Promise.resolve(new Uint8Array(1));
        },
      },
      pocBoxPackageId: pkg,
      checkBlobDurability: async (params) => {
        checked.push({ ...params });
        return Promise.resolve({ durable: false, reason: "blob is deletable" });
      },
      logger,
    });
    const candidates = await source.findCandidatesForJob({
      jobId: 7n,
      boxId: box,
      enclaveSuiAddress: enclave,
      usedFileIds: {},
      requireDurableBlob: true,
    });
    assert.deepEqual(candidates, []);
    assert.equal(walrusReads, 0);
    assert.deepEqual(checked, [{ finalizeTransaction: "FinalizeDigest", blobId: BLOB_ID }]);
    // the finalize is looked up among the creator's own events, never the box's last mutation
    assert.deepEqual(eventQueries, [{ sender: creator }]);
    assert.deepEqual(warnings, ["poc_blob_not_durable:blob is deletable"]);

    // after payment the check is skipped: the box reaches the Walrus read whatever its blob has left
    await source.findCandidatesForJob({
      jobId: 7n,
      boxId: box,
      enclaveSuiAddress: enclave,
      usedFileIds: {},
      requireDurableBlob: false,
    });
    assert.equal(checked.length, 1);
    assert.equal(walrusReads, 1);
  });

  void it("re-reads the Walrus epoch on every check instead of keeping the first one", async () => {
    let chainEpoch = CURRENT_EPOCH;
    let cached: number | null = null;
    const deps = makeDeps({ [BLOB_OBJ]: durableBlob() });
    // behaves like WalrusClient: stakingState() is cached until reset()
    const walrus = {
      getBlobType: () => BLOB_TYPE,
      stakingState: async () => {
        cached ??= chainEpoch;
        return Promise.resolve({ epoch: cached });
      },
      reset: () => {
        cached = null;
      },
    };
    const withCache: BlobDurabilityDeps = { ...deps, walrus };
    assert.equal((await check(withCache)).durable, true);
    chainEpoch = CURRENT_EPOCH + 1;
    assert.deepEqual(await check(withCache), { durable: false, reason: "blob storage ends too soon" });
  });

  void it("does not check a box whose finalize event by its creator is missing", async () => {
    const pkg = `0x${"ee".repeat(32)}`;
    const enclave = `0x${"ff".repeat(32)}`;
    const box = `0x${"f1".repeat(32)}`;
    let checks = 0;
    const warnings: string[] = [];
    const source = new SuiWalrusPocSource({
      suiClient: {
        getObject: async () =>
          Promise.resolve({
            object: {
              type: `${pkg}::poc_box::PocBox`,
              owner: { $kind: "Shared" as const, Shared: { initialSharedVersion: "1" } },
              json: { creator: `0x${"c7".repeat(32)}`, enclave, job_id: "7", blob_id: Buffer.alloc(32, 1).toString("base64") },
            },
          }),
        listEvents: async () => Promise.resolve({ events: [], hasNextPage: false, endCursor: null }),
      },
      walrusReader: { readBlob: async () => Promise.resolve(new Uint8Array(1)) },
      pocBoxPackageId: pkg,
      checkBlobDurability: async () => {
        checks += 1;
        return Promise.resolve({ durable: true, blobObjectId: "0x1", endEpoch: 9 });
      },
      logger: { info: () => undefined, warn: (e) => warnings.push(e.message ?? ""), error: () => undefined },
    });
    const candidates = await source.findCandidatesForJob({
      jobId: 7n,
      boxId: box,
      enclaveSuiAddress: enclave,
      usedFileIds: {},
      requireDurableBlob: true,
    });
    assert.deepEqual(candidates, []);
    assert.equal(checks, 0);
    assert.deepEqual(warnings, ["finalize event of the box not found"]);
  });
});
