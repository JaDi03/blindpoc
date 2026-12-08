import assert from "node:assert/strict";
import { it } from "node:test";
import { EncryptedObject } from "@mysten/seal";
import { SUI_TESTNET_DEFAULTS, buildPocBoxSealId } from "@blindpoc/core";
import type { Hex } from "viem";
import { SuiWalrusPocSource } from "../src/index.ts";

const ENCLAVE_SUI: Hex = `0x${"aa".repeat(32)}`;
const PKG = SUI_TESTNET_DEFAULTS.pocBoxPackageId;

const boxId = (byte: string): Hex => `0x${byte.repeat(32)}`;

function sealedFor(box: Hex): Uint8Array {
  return EncryptedObject.serialize({
    version: 0,
    packageId: PKG,
    id: Buffer.from(buildPocBoxSealId(box, new Uint8Array(16).fill(9))).toString("hex"),
    services: [[`0x${"73".repeat(32)}`, 1]],
    threshold: 1,
    encryptedShares: {
      BonehFranklinBLS12381: {
        nonce: new Uint8Array(96).fill(1),
        encryptedShares: [new Uint8Array(32).fill(2)],
        encryptedRandomness: new Uint8Array(32).fill(3),
      },
    },
    ciphertext: { Aes256Gcm: { blob: new Uint8Array([1, 2, 3, 4]), aad: null } },
  }).toBytes();
}

void it("R2-08: junk boxes finalized for a job are never read; only the box the provider named", async () => {
  const junk = ["01", "02", "03", "04", "05"].map(boxId);
  const real = boxId("f1");
  const ordered = [...junk, real];
  // Each box gets its own 32-byte blob id; the blob's first byte says which box it belongs to.
  const blobBytesOf = (box: Hex): Buffer => Buffer.alloc(32, Number.parseInt(box.slice(2, 4), 16));

  const read: string[] = [];
  const source = new SuiWalrusPocSource({
    suiClient: {
      async listEvents() {
        await Promise.resolve();
        return {
          events: ordered.map((b) => ({
            eventType: `${PKG}::poc_box::PocBoxFinalized`,
            transactionDigest: "FinalizeDigest",
            json: { box_id: b, job_id: "7", blob_id: [...blobBytesOf(b)], enclave: ENCLAVE_SUI },
          })),
          hasNextPage: false,
          endCursor: null,
        };
      },
      async getObject({ objectId }) {
        await Promise.resolve();
        read.push(objectId);
        return {
          object: {
            type: `${PKG}::poc_box::PocBox`,
            owner: { $kind: "Shared" as const, Shared: { initialSharedVersion: "1" } },
            json: {
              creator: `0x${"c7".repeat(32)}`,
              enclave: ENCLAVE_SUI,
              job_id: "7",
              blob_id: blobBytesOf(objectId as Hex).toString("base64"),
            },
          },
        };
      },
    },
    walrusReader: {
      async readBlob(walrusId: string) {
        await Promise.resolve();
        const first = Buffer.from(walrusId, "base64url")[0] ?? 0;
        return sealedFor(boxId(first.toString(16).padStart(2, "0")));
      },
    },
    pocBoxPackageId: PKG,
    checkBlobDurability: async () => Promise.resolve({ durable: true, blobObjectId: "0x1", endEpoch: 9 }),
  });

  const candidates = await source.findCandidatesForJob({
    jobId: 7n,
    boxId: real,
    enclaveSuiAddress: ENCLAVE_SUI,
    usedFileIds: {},
    requireDurableBlob: true,
  });
  assert.deepEqual(
    candidates.map((c) => c.fileId),
    [real],
  );
  assert.deepEqual(read, [real]);
});
