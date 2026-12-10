import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  BLIND_EVALUATOR_VERDICT_TYPES,
  EIP712_DOMAIN_NAME,
  EIP712_DOMAIN_VERSION,
  buildPublicVerdict,
  buildVerdictArtifact,
  serializeVerdictArtifact,
} from "@blindpoc/core";
import { keccak256, stringToBytes, type Hex } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import {
  MAX_BLOB_READ_ATTEMPTS,
  MAX_BLOB_READS_PER_SCAN,
  VerdictRecords,
  type SettledVerdict,
  type VerdictRecordSource,
} from "../src/server/chain/verdict-records.ts";

const CHAIN_ID = 5042002;
const CONTRACT = "0x00000000000000000000000000000000000000b1" as Hex;
const DELIVERABLE = `0x${"d1".repeat(32)}` as const;
const SPEC_HASH = `0x${"5e".repeat(32)}` as const;
const DESCRIPTION_HASH = keccak256(stringToBytes("blindpoc:v1:pool=1:spec=x"));
const CONFIG = { chainId: CHAIN_ID, verifyingContract: CONTRACT, minRefreshMs: 15_000 };

async function signedRecord(jobId: bigint, pass: boolean) {
  const key = generatePrivateKey();
  const enclave = privateKeyToAccount(key).address.toLowerCase() as Hex;
  const verdict = buildPublicVerdict({
    jobId: jobId.toString(),
    specHash: SPEC_HASH,
    deliverable: DELIVERABLE,
    enclaveEvmAddress: enclave,
    result: {
      broken: pass,
      assets: [{ asset: "native", scopeLoss: pass ? 5n : 0n, attackerGain: pass ? 5n : 0n }],
      trace: [{ index: 0, phase: "poc", caller: "attacker", ok: true, gasUsed: 21000n }],
    },
  });
  const unsigned = buildVerdictArtifact({
    chainId: CHAIN_ID,
    verifyingContract: CONTRACT,
    verdict,
    descriptionHash: DESCRIPTION_HASH,
    signature: `0x${"00".repeat(65)}`,
  });
  const signature = await privateKeyToAccount(key).signTypedData({
    domain: { name: EIP712_DOMAIN_NAME, version: EIP712_DOMAIN_VERSION, chainId: CHAIN_ID, verifyingContract: CONTRACT },
    types: BLIND_EVALUATOR_VERDICT_TYPES,
    primaryType: "Verdict",
    message: { jobId, deliverable: DELIVERABLE, descriptionHash: DESCRIPTION_HASH, pass, verdictHash: unsigned.verdictHash },
  });
  const artifact = { ...unsigned, signature: signature.toLowerCase() as Hex };
  return { bytes: serializeVerdictArtifact(artifact), settled: { pass, verdictHash: artifact.verdictHash } };
}

class FakeSource implements VerdictRecordSource {
  blobs = new Map<string, Uint8Array | "too-large" | null>();
  lists = 0;
  reads: string[] = [];
  listPublisherBlobIds(): Promise<readonly string[]> {
    this.lists++;
    return Promise.resolve([...this.blobs.keys()]);
  }
  readBlob(blobId: string): Promise<Uint8Array | "too-large" | null> {
    this.reads.push(blobId);
    return Promise.resolve(this.blobs.get(blobId) ?? null);
  }
}

function clock(start = 1_000_000) {
  let t = start;
  return { now: () => t, advance: (ms: number) => (t += ms) };
}

void describe("VerdictRecords", () => {
  void it("returns the record that verifies against the settled verdict", async () => {
    const { bytes, settled } = await signedRecord(3n, true);
    const source = new FakeSource();
    source.blobs.set("blob-a", bytes);
    const records = new VerdictRecords(source, CONFIG);
    const found = await records.forJob(3n, settled);
    assert.equal(found?.blobId, "blob-a");
    assert.equal(found.verdict.pass, true);
    assert.equal(found.text, new TextDecoder().decode(bytes));
  });

  void it("ignores a record for the job that Arc did not settle", async () => {
    const real = await signedRecord(3n, true);
    const other = await signedRecord(3n, false);
    const source = new FakeSource();
    source.blobs.set("forged", other.bytes);
    const records = new VerdictRecords(source, CONFIG);
    assert.equal(await records.forJob(3n, real.settled), null);
    source.blobs.set("real", real.bytes);
    const clk = clock();
    const fresh = new VerdictRecords(source, CONFIG, clk.now);
    assert.equal((await fresh.forJob(3n, real.settled))?.blobId, "real");
  });

  void it("ignores records of other jobs and blobs that are not records", async () => {
    const job4 = await signedRecord(4n, true);
    const source = new FakeSource();
    source.blobs.set("job4", job4.bytes);
    source.blobs.set("text", stringToBytes("not json"));
    source.blobs.set("big", "too-large");
    const records = new VerdictRecords(source, CONFIG);
    assert.equal(await records.forJob(3n, job4.settled), null);
    assert.equal((await records.forJob(4n, job4.settled))?.blobId, "job4");
  });

  void it("reads each blob once and lists at most once per interval", async () => {
    const { bytes, settled } = await signedRecord(3n, true);
    const source = new FakeSource();
    source.blobs.set("blob-a", bytes);
    const clk = clock();
    const records = new VerdictRecords(source, CONFIG, clk.now);
    await Promise.all([records.forJob(3n, settled), records.forJob(3n, settled)]);
    await records.forJob(3n, settled);
    assert.equal(source.lists, 1);
    clk.advance(15_000);
    await records.forJob(3n, settled);
    assert.equal(source.lists, 2);
    assert.deepEqual(source.reads, ["blob-a"]);
  });

  void it("retries an unreadable blob, then gives up on it", async () => {
    const source = new FakeSource();
    source.blobs.set("gone", null);
    const clk = clock();
    const records = new VerdictRecords(source, CONFIG, clk.now);
    const settled: SettledVerdict = { pass: true, verdictHash: `0x${"ab".repeat(32)}` };
    for (let i = 0; i < MAX_BLOB_READ_ATTEMPTS + 2; i++) {
      await records.forJob(3n, settled);
      clk.advance(15_000);
    }
    assert.equal(source.reads.length, MAX_BLOB_READ_ATTEMPTS);
  });

  void it("reads a bounded number of new blobs per scan", async () => {
    const source = new FakeSource();
    for (let i = 0; i < MAX_BLOB_READS_PER_SCAN + 5; i++) source.blobs.set(`b${String(i)}`, stringToBytes("{}"));
    const clk = clock();
    const records = new VerdictRecords(source, CONFIG, clk.now);
    const settled: SettledVerdict = { pass: true, verdictHash: `0x${"ab".repeat(32)}` };
    await records.forJob(3n, settled);
    assert.equal(source.reads.length, MAX_BLOB_READS_PER_SCAN);
    clk.advance(15_000);
    await records.forJob(3n, settled);
    assert.equal(source.reads.length, MAX_BLOB_READS_PER_SCAN + 5);
  });
});
