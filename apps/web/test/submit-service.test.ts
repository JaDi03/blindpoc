import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { describe, it } from "node:test";
import { EncryptedObject } from "@mysten/seal";
import { Ed25519Keypair } from "@mysten/sui/keypairs/ed25519";
import { normalizeSuiAddress, toBase64 } from "@mysten/sui/utils";
import { blobRequestMessage, MAX_CIPHERTEXT_BYTES } from "../src/lib/submit-protocol.ts";
import { SubmitError } from "../src/server/submit/errors.ts";
import { clientKey } from "../src/server/submit/http.ts";
import {
  DEFAULT_SUBMIT_LIMITS,
  SubmitService,
  type ExecutedTx,
  type PocBoxView,
  type SubmitChain,
  type SubmitLimits,
  type SubmittedJob,
} from "../src/server/submit/service.ts";
import { MemorySubmitStateStore, type StoredBlobStep } from "../src/server/submit/state.ts";

const PACKAGE = normalizeSuiAddress("0xb0c5");
const ENCLAVE = normalizeSuiAddress("0xe1c1a5e");
const KEY_SERVERS = [normalizeSuiAddress("0x5e1"), normalizeSuiAddress("0x5e2")];
const BOX = normalizeSuiAddress("0xb0b0");
const ARC_TX = `0x${"ab".repeat(32)}`;
const JOB = "7";

type Uploaded = Extract<StoredBlobStep, { step: "uploaded" }>;

class FakeChain implements SubmitChain {
  readonly enclaveSuiAddress = ENCLAVE;
  readonly pocBoxPackageId = PACKAGE;
  readonly sealKeyServerIds = KEY_SERVERS;
  readonly sealThreshold = 2;
  hasGas = true;
  arcDown = false;
  job: SubmittedJob = { submitted: true, boxId: BOX };
  box: PocBoxView | null;
  walrusFailAfterRegister = false;
  storeCalls: { resume: StoredBlobStep | undefined }[] = [];
  registrations = 0;
  activeStores = 0;
  maxActiveStores = 0;
  built = 0;
  executeThrows = false;
  executeResult: ExecutedTx = { digest: "D1", success: true, createdBoxId: BOX };
  private counter = 0;

  constructor(creator: string) {
    this.box = { creator, enclave: ENCLAVE, finalized: false };
  }

  sponsorHasGas(): Promise<boolean> {
    return Promise.resolve(this.hasGas);
  }

  buildCreateBoxTx(sender: string): Promise<Uint8Array> {
    this.built += 1;
    this.counter += 1;
    return Promise.resolve(new TextEncoder().encode(`create:${sender}:${String(this.counter)}`));
  }

  readSubmittedJob(): Promise<SubmittedJob> {
    if (this.arcDown) return Promise.reject(new Error("arc rpc down"));
    return Promise.resolve(this.job);
  }

  readPocBox(): Promise<PocBoxView | null> {
    return Promise.resolve(this.box);
  }

  async storeBlob(params: Parameters<SubmitChain["storeBlob"]>[0]): Promise<Uploaded> {
    this.storeCalls.push({ resume: params.resume });
    this.activeStores += 1;
    this.maxActiveStores = Math.max(this.maxActiveStores, this.activeStores);
    try {
      await new Promise((resolve) => setTimeout(resolve, 5));
      if (params.resume?.step === "uploaded") return params.resume;
      if (params.resume === undefined) {
        this.registrations += 1;
        params.onStep({ step: "registered", blobId: "B".repeat(43), blobObjectId: "0x1", txDigest: "R1" });
      }
      if (this.walrusFailAfterRegister) throw new Error("relay timeout");
      const uploaded: Uploaded = {
        step: "uploaded",
        blobId: "B".repeat(43),
        blobObjectId: "0x1",
        txDigest: "R1",
        certificate: "Y2VydA==",
      };
      params.onStep(uploaded);
      return uploaded;
    } finally {
      this.activeStores -= 1;
    }
  }

  buildFinalizeTx(params: Parameters<SubmitChain["buildFinalizeTx"]>[0]): Promise<Uint8Array> {
    this.built += 1;
    this.counter += 1;
    return Promise.resolve(new TextEncoder().encode(`finalize:${String(params.jobId)}:${String(this.counter)}`));
  }

  executeSponsored(): Promise<ExecutedTx> {
    if (this.executeThrows) return Promise.reject(new Error("invalid signature"));
    return Promise.resolve(this.executeResult);
  }
}

function sealCiphertext(opts: { packageId?: string; boxId?: string; servers?: string[]; threshold?: number; size?: number } = {}): Uint8Array {
  const servers = opts.servers ?? KEY_SERVERS;
  return EncryptedObject.serialize({
    version: 0,
    packageId: opts.packageId ?? PACKAGE,
    id: `${(opts.boxId ?? BOX).slice(2)}01`,
    services: servers.map((id) => [id, 0] as [string, number]),
    threshold: opts.threshold ?? 2,
    encryptedShares: {
      BonehFranklinBLS12381: {
        nonce: new Uint8Array(96),
        encryptedShares: servers.map(() => new Uint8Array(32)),
        encryptedRandomness: new Uint8Array(32),
      },
    },
    ciphertext: { Aes256Gcm: { blob: new Uint8Array(opts.size ?? 64), aad: null } },
  }).toBytes();
}

async function blobBody(
  key: Ed25519Keypair,
  ciphertext: Uint8Array,
  overrides: { signer?: Ed25519Keypair; jobId?: string } = {},
): Promise<Record<string, unknown>> {
  const jobId = overrides.jobId ?? JOB;
  const digest = createHash("sha256").update(ciphertext).digest("hex");
  const message = new TextEncoder().encode(blobRequestMessage(jobId, ARC_TX, digest));
  const { signature } = await (overrides.signer ?? key).signPersonalMessage(message);
  return {
    jobId,
    arcTxHash: ARC_TX,
    sender: key.toSuiAddress(),
    ciphertext: toBase64(ciphertext),
    signature,
  };
}

function setup(limits: Partial<SubmitLimits> = {}, now: () => number = () => Date.parse("2026-12-08T12:00:00Z")) {
  const key = Ed25519Keypair.generate();
  const chain = new FakeChain(key.toSuiAddress());
  const store = new MemorySubmitStateStore();
  const service = new SubmitService(chain, store, { ...DEFAULT_SUBMIT_LIMITS, ...limits }, now);
  return { key, chain, store, service };
}

async function rejectsWith(promise: Promise<unknown>, status: number, code: string): Promise<void> {
  await assert.rejects(promise, (err: unknown) => {
    assert.ok(err instanceof SubmitError, `expected SubmitError, got ${String(err)}`);
    assert.equal(err.status, status);
    assert.equal(err.code, code);
    return true;
  });
}

void describe("sponsored submit service", () => {
  void it("caps /box per client and per day, building only the create transaction", async () => {
    const { key, chain, service } = setup({ dailyPerClient: 2, dailyTotal: 3 });
    const body = { sender: key.toSuiAddress() };
    await service.prepareBox(body, "1.1.1.1");
    await service.prepareBox(body, "1.1.1.1");
    await rejectsWith(service.prepareBox(body, "1.1.1.1"), 429, "limit_reached");
    await service.prepareBox(body, "2.2.2.2");
    await rejectsWith(service.prepareBox(body, "3.3.3.3"), 429, "limit_reached");
    assert.equal(chain.built, 3);
  });

  void it("refuses /execute bytes it did not issue, and issued bytes twice", async () => {
    const { key, service } = setup();
    await rejectsWith(
      service.execute({ txBytes: toBase64(new Uint8Array([1, 2, 3])), senderSignature: "AAAA" }),
      400,
      "unknown_tx",
    );
    const { txBytes } = await service.prepareBox({ sender: key.toSuiAddress() }, "c");
    const done = await service.execute({ txBytes, senderSignature: "AAAA" });
    assert.equal(done.boxId, BOX);
    await rejectsWith(service.execute({ txBytes, senderSignature: "AAAA" }), 400, "unknown_tx");
  });

  void it("forgets issued bytes after their time to live", async () => {
    let now = Date.parse("2026-12-08T12:00:00Z");
    const { key, service } = setup({ pendingTtlMs: 1000 }, () => now);
    const { txBytes } = await service.prepareBox({ sender: key.toSuiAddress() }, "c");
    now += 1001;
    await rejectsWith(service.execute({ txBytes, senderSignature: "AAAA" }), 400, "unknown_tx");
  });

  void it("keeps the bytes when Sui refuses them before execution, and drops them after a failed execution", async () => {
    const { key, chain, service } = setup();
    const { txBytes } = await service.prepareBox({ sender: key.toSuiAddress() }, "c");
    chain.executeThrows = true;
    await rejectsWith(service.execute({ txBytes, senderSignature: "AAAA" }), 502, "not_executed");
    chain.executeThrows = false;
    chain.executeResult = { digest: "DX", success: false, createdBoxId: null };
    await rejectsWith(service.execute({ txBytes, senderSignature: "AAAA" }), 422, "tx_failed");
    await rejectsWith(service.execute({ txBytes, senderSignature: "AAAA" }), 400, "unknown_tx");
  });

  void it("refuses a blob for a job that is not submitted on Arc, before paying", async () => {
    const { key, chain, service } = setup();
    chain.job = { submitted: false, boxId: null };
    await rejectsWith(service.prepareBlob(await blobBody(key, sealCiphertext()), "c"), 409, "job_not_submitted");
    assert.equal(chain.storeCalls.length, 0);
  });

  void it("pays one blob per job: a retry resumes, a finalized job is refused", async () => {
    const { key, chain, service } = setup({ dailyTotal: 1 });
    const ciphertext = sealCiphertext();
    chain.walrusFailAfterRegister = true;
    await rejectsWith(service.prepareBlob(await blobBody(key, ciphertext), "c"), 503, "walrus_unavailable");
    chain.walrusFailAfterRegister = false;
    // the retry fits even with the daily total used: it pays nothing new
    const prepared = await service.prepareBlob(await blobBody(key, ciphertext), "c");
    assert.equal(chain.registrations, 1);
    assert.equal(chain.storeCalls[1]?.resume?.step, "registered");

    chain.executeResult = { digest: "F1", success: true, createdBoxId: null };
    await service.execute({ txBytes: prepared.txBytes, senderSignature: "AAAA" });
    await rejectsWith(service.prepareBlob(await blobBody(key, ciphertext), "c"), 409, "already_finalized");
    assert.equal(chain.registrations, 1);
  });

  void it("refuses a box made by another key or not of our package", async () => {
    const { key, chain, service } = setup();
    chain.box = { creator: Ed25519Keypair.generate().toSuiAddress(), enclave: ENCLAVE, finalized: false };
    await rejectsWith(service.prepareBlob(await blobBody(key, sealCiphertext()), "c"), 403, "not_creator");
    chain.box = null;
    await rejectsWith(service.prepareBlob(await blobBody(key, sealCiphertext()), "c"), 409, "box_not_found");
    chain.box = { creator: key.toSuiAddress(), enclave: normalizeSuiAddress("0x99"), finalized: false };
    await rejectsWith(service.prepareBlob(await blobBody(key, sealCiphertext()), "c"), 409, "wrong_enclave");
    assert.equal(chain.storeCalls.length, 0);
  });

  void it("refuses a PoC over 256 KiB before any network call", async () => {
    const { key, chain, service } = setup();
    chain.arcDown = true;
    const big = sealCiphertext({ size: MAX_CIPHERTEXT_BYTES });
    await rejectsWith(service.prepareBlob(await blobBody(key, big), "c"), 413, "too_large");
  });

  void it("refuses a ciphertext not bound to this box, package or key servers", async () => {
    const { key, chain, service } = setup();
    const cases = [
      sealCiphertext({ packageId: normalizeSuiAddress("0x1234") }),
      sealCiphertext({ boxId: normalizeSuiAddress("0xdead") }),
      sealCiphertext({ servers: [normalizeSuiAddress("0x666"), KEY_SERVERS[1] ?? ""] }),
      sealCiphertext({ threshold: 1 }),
      new Uint8Array([1, 2, 3]),
    ];
    for (const ciphertext of cases) {
      await rejectsWith(service.prepareBlob(await blobBody(key, ciphertext), "c"), 400, "bad_ciphertext");
    }
    assert.equal(chain.storeCalls.length, 0);
  });

  void it("refuses a blob request not signed by the temporary key", async () => {
    const { key, chain, service } = setup();
    const ciphertext = sealCiphertext();
    const forged = await blobBody(key, ciphertext, { signer: Ed25519Keypair.generate() });
    await rejectsWith(service.prepareBlob(forged, "c"), 401, "bad_signature");
    // a valid signature over another file does not carry over
    const other = await blobBody(key, sealCiphertext({ size: 65 }));
    await rejectsWith(service.prepareBlob({ ...other, ciphertext: toBase64(ciphertext) }, "c"), 401, "bad_signature");
    assert.equal(chain.storeCalls.length, 0);
  });

  void it("stores Walrus blobs one at a time", async () => {
    const { key, chain, service } = setup();
    const first = await blobBody(key, sealCiphertext());
    const second = await blobBody(key, sealCiphertext(), { jobId: "8" });
    await Promise.all([service.prepareBlob(first, "c"), service.prepareBlob(second, "c")]);
    assert.equal(chain.storeCalls.length, 2);
    assert.equal(chain.maxActiveStores, 1);
  });

  void it("answers 503 and spends nothing when Arc is down or the sponsor is empty", async () => {
    const { key, chain, service } = setup();
    chain.arcDown = true;
    await rejectsWith(service.prepareBlob(await blobBody(key, sealCiphertext()), "c"), 503, "arc_unavailable");
    chain.arcDown = false;
    chain.hasGas = false;
    await rejectsWith(service.prepareBox({ sender: key.toSuiAddress() }, "c"), 503, "sponsor_empty");
    await rejectsWith(service.prepareBlob(await blobBody(key, sealCiphertext()), "c"), 503, "sponsor_empty");
    assert.equal(chain.built, 0);
    assert.equal(chain.storeCalls.length, 0);
  });

  void it("keeps counters and registered blobs across a restart", async () => {
    const { key, chain, store, service } = setup({ dailyPerClient: 2 });
    await service.prepareBox({ sender: key.toSuiAddress() }, "c");
    chain.walrusFailAfterRegister = true;
    await rejectsWith(service.prepareBlob(await blobBody(key, sealCiphertext()), "c"), 503, "walrus_unavailable");

    chain.walrusFailAfterRegister = false;
    const restarted = new SubmitService(chain, store, { ...DEFAULT_SUBMIT_LIMITS, dailyPerClient: 2 }, () =>
      Date.parse("2026-12-08T13:00:00Z"),
    );
    await rejectsWith(restarted.prepareBox({ sender: key.toSuiAddress() }, "c"), 429, "limit_reached");
    await restarted.prepareBlob(await blobBody(key, sealCiphertext()), "c");
    assert.equal(chain.registrations, 1);
    assert.equal(chain.storeCalls.at(-1)?.resume?.step, "registered");
  });

  void it("resets the daily counters on a new UTC day", async () => {
    let now = Date.parse("2026-12-08T23:59:00Z");
    const { key, service } = setup({ dailyPerClient: 1 }, () => now);
    await service.prepareBox({ sender: key.toSuiAddress() }, "c");
    await rejectsWith(service.prepareBox({ sender: key.toSuiAddress() }, "c"), 429, "limit_reached");
    now = Date.parse("2026-12-09T00:01:00Z");
    await service.prepareBox({ sender: key.toSuiAddress() }, "c");
  });

  void it("reads the client only from the configured proxy header", () => {
    const headers = new Headers({ "x-forwarded-for": "6.6.6.6", "x-real-ip": "1.2.3.4" });
    assert.equal(clientKey(headers, undefined), "shared");
    assert.equal(clientKey(headers, "x-real-ip"), "1.2.3.4");
    assert.equal(clientKey(new Headers(), "x-real-ip"), "unknown");
  });
});
