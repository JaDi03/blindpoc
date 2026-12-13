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
import { Mutex } from "../src/server/submit/mutex.ts";
import type { WalrusHealth, WalrusWriteHealth } from "../src/server/walrus-health.ts";

const PACKAGE = normalizeSuiAddress("0xb0c5");
const ENCLAVE = normalizeSuiAddress("0xe1c1a5e");
const KEY_SERVERS = [normalizeSuiAddress("0x5e1"), normalizeSuiAddress("0x5e2")];
const BOX = normalizeSuiAddress("0xb0b0");
const ARC_TX = `0x${"ab".repeat(32)}`;
const JOB = "7";

type Uploaded = Extract<StoredBlobStep, { step: "uploaded" }>;

class FakeChain implements SubmitChain {
  executed = 0;
  readonly enclaveId = `0x${"e7".repeat(32)}`;
  readonly enclaveSuiAddress = ENCLAVE;
  readonly pocBoxPackageId = PACKAGE;
  readonly sealKeyServerIds = KEY_SERVERS;
  readonly sealThreshold = 2;
  readonly arc = {
    chainId: 5042002,
    usdcAddress: "0x3600000000000000000000000000000000000000",
    bountyPoolAddress: "0x0000000000000000000000000000000000000001",
    escrowAddress: "0x0000000000000000000000000000000000000002",
    multicall3FromAddress: "0x0000000000000000000000000000000000000003",
  };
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
    this.executed += 1;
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

async function createBox(service: SubmitService, sender: string, client: string) {
  const { txBytes, ticket } = await service.prepareBox({ sender }, client);
  return service.execute({ txBytes, ticket, senderSignature: "AAAA" }, client);
}

function randomSender(): string {
  return Ed25519Keypair.generate().toSuiAddress();
}

void describe("sponsored submit service", () => {
  void it("caps created boxes per client and per day, counting only executed ones", async () => {
    const { chain, service } = setup({ dailyPerClient: 2, dailyTotal: 3 });
    await createBox(service, randomSender(), "1.1.1.1");
    await createBox(service, randomSender(), "1.1.1.1");
    await rejectsWith(createBox(service, randomSender(), "1.1.1.1"), 429, "limit_reached");
    await createBox(service, randomSender(), "2.2.2.2");
    await rejectsWith(createBox(service, randomSender(), "3.3.3.3"), 429, "limit_reached");
    assert.equal(chain.built, 5);
  });

  void it("does not count a box that was prepared but never executed", async () => {
    const { key, service } = setup({ dailyPerClient: 1, dailyTotal: 1, boxPerMinutePerClient: 50 });
    for (let i = 0; i < 20; i += 1) await service.prepareBox({ sender: randomSender() }, "c");
    const done = await createBox(service, key.toSuiAddress(), "c");
    assert.equal(done.boxId, BOX);
  });

  void it("applies only the daily total when no client header is configured", async () => {
    const { service } = setup({ dailyPerClient: 1, dailyTotal: 3 });
    await createBox(service, randomSender(), "shared");
    await createBox(service, randomSender(), "shared");
    await createBox(service, randomSender(), "shared");
    await rejectsWith(createBox(service, randomSender(), "shared"), 429, "limit_reached");
  });

  void it("gives the daily slot back when Sui refuses a box before executing it", async () => {
    const { key, chain, service } = setup({ dailyTotal: 1 });
    const { txBytes, ticket } = await service.prepareBox({ sender: key.toSuiAddress() }, "c");
    chain.executeThrows = true;
    await rejectsWith(service.execute({ txBytes, ticket, senderSignature: "AAAA" }, "c"), 502, "not_executed");
    chain.executeThrows = false;
    const done = await service.execute({ txBytes, ticket, senderSignature: "AAAA" }, "c");
    assert.equal(done.boxId, BOX);
  });

  void it("stores the PoC of a submitted job even when the daily limit is used up", async () => {
    const { key, service } = setup({ dailyPerClient: 1, dailyTotal: 1 });
    await createBox(service, key.toSuiAddress(), "c");
    await rejectsWith(createBox(service, randomSender(), "c"), 429, "limit_reached");
    const prepared = await service.prepareBlob(await blobBody(key, sealCiphertext()));
    assert.ok(prepared.txBytes.length > 0);
  });

  void it("runs one finalize per job: once one runs, other tickets for the job are refused", async () => {
    const { key, chain, service } = setup();
    const body = await blobBody(key, sealCiphertext());
    const first = await service.prepareBlob(body);
    const last = await service.prepareBlob(body);
    chain.executeResult = { digest: "F1", success: true, createdBoxId: null };
    await service.execute({ txBytes: last.txBytes, ticket: last.ticket, senderSignature: "AAAA" }, "c");
    await rejectsWith(service.execute({ txBytes: first.txBytes, ticket: first.ticket, senderSignature: "AAAA" }, "c"), 400, "unknown_tx");
  });

  void it("creates one box per sender: once one runs, the sender's other ticket is refused", async () => {
    const { service } = setup();
    const sender = randomSender();
    const first = await service.prepareBox({ sender }, "c");
    const second = await service.prepareBox({ sender }, "c");
    await service.execute({ txBytes: second.txBytes, ticket: second.ticket, senderSignature: "AAAA" }, "c");
    await rejectsWith(service.execute({ txBytes: first.txBytes, ticket: first.ticket, senderSignature: "AAAA" }, "c"), 400, "unknown_tx");
  });

  void it("keeps no memory per prepared box: thousands of requests from many clients fill nothing", async () => {
    const { key, service } = setup({ boxPerMinuteTotal: 100_000 });
    for (let i = 0; i < 2000; i += 1) await service.prepareBox({ sender: randomSender() }, `10.0.${String(i >> 8)}.${String(i & 255)}`);
    const prepared = await service.prepareBlob(await blobBody(key, sealCiphertext()));
    assert.ok(prepared.ticket.length > 0);
    const done = await createBox(service, randomSender(), "c");
    assert.equal(done.boxId, BOX);
  });

  void it("caps box requests per client per minute before touching Sui, and lets others through", async () => {
    let now = Date.parse("2026-12-08T12:00:00Z");
    const { chain, service } = setup({ boxPerMinutePerClient: 10, boxPerMinuteTotal: 120 }, () => now);
    for (let i = 0; i < 10; i += 1) await service.prepareBox({ sender: randomSender() }, "192.0.2.1");
    const built = chain.built;
    await rejectsWith(service.prepareBox({ sender: randomSender() }, "192.0.2.1"), 429, "rate_limited");
    assert.equal(chain.built, built);
    await service.prepareBox({ sender: randomSender() }, "192.0.2.2");
    now += 60_000;
    await service.prepareBox({ sender: randomSender() }, "192.0.2.1");
  });

  void it("caps box requests for everyone per minute; with no client header only that cap applies", async () => {
    const { service } = setup({ boxPerMinutePerClient: 1, boxPerMinuteTotal: 3 });
    await service.prepareBox({ sender: randomSender() }, "shared");
    await service.prepareBox({ sender: randomSender() }, "shared");
    await service.prepareBox({ sender: randomSender() }, "shared");
    await rejectsWith(service.prepareBox({ sender: randomSender() }, "192.0.2.9"), 429, "rate_limited");
  });

  void it("refuses a forged ticket, a ticket for other bytes and a ticket from before a restart", async () => {
    const { key, chain, store, service } = setup();
    const a = await service.prepareBox({ sender: key.toSuiAddress() }, "c");
    const b = await service.prepareBox({ sender: randomSender() }, "c");
    const [payload, mac] = a.ticket.split(".");
    const forged = `${payload ?? ""}x.${mac ?? ""}`;
    await rejectsWith(service.execute({ txBytes: a.txBytes, ticket: forged, senderSignature: "AAAA" }, "c"), 400, "unknown_tx");
    await rejectsWith(service.execute({ txBytes: a.txBytes, ticket: b.ticket, senderSignature: "AAAA" }, "c"), 400, "unknown_tx");
    await rejectsWith(service.execute({ txBytes: a.txBytes, ticket: "", senderSignature: "AAAA" }, "c"), 400, "unknown_tx");
    await rejectsWith(service.execute({ txBytes: a.txBytes, ticket: "a".repeat(5000), senderSignature: "AAAA" }, "c"), 400, "unknown_tx");
    const restarted = new SubmitService(chain, store, DEFAULT_SUBMIT_LIMITS);
    await rejectsWith(restarted.execute({ txBytes: a.txBytes, ticket: a.ticket, senderSignature: "AAAA" }, "c"), 400, "unknown_tx");
  });

  void it("sends one ticket to Sui once even when two requests race", async () => {
    const { key, chain, service } = setup();
    const { txBytes, ticket } = await service.prepareBox({ sender: key.toSuiAddress() }, "c");
    const results = await Promise.allSettled([
      service.execute({ txBytes, ticket, senderSignature: "AAAA" }, "c"),
      service.execute({ txBytes, ticket, senderSignature: "AAAA" }, "c"),
    ]);
    assert.equal(results.filter((r) => r.status === "fulfilled").length, 1);
    assert.equal(chain.executed, 1);
  });

  void it("refuses /execute bytes it did not issue, and issued bytes twice", async () => {
    const { key, service } = setup();
    await rejectsWith(
      service.execute({ txBytes: toBase64(new Uint8Array([1, 2, 3])), senderSignature: "AAAA" }, "c"),
      400,
      "unknown_tx",
    );
    const { txBytes, ticket } = await service.prepareBox({ sender: key.toSuiAddress() }, "c");
    const done = await service.execute({ txBytes, ticket, senderSignature: "AAAA" }, "c");
    assert.equal(done.boxId, BOX);
    await rejectsWith(service.execute({ txBytes, ticket, senderSignature: "AAAA" }, "c"), 400, "unknown_tx");
  });

  void it("forgets issued bytes after their time to live", async () => {
    let now = Date.parse("2026-12-08T12:00:00Z");
    const { key, service } = setup({ ticketTtlMs: 1000 }, () => now);
    const { txBytes, ticket } = await service.prepareBox({ sender: key.toSuiAddress() }, "c");
    now += 1001;
    await rejectsWith(service.execute({ txBytes, ticket, senderSignature: "AAAA" }, "c"), 400, "unknown_tx");
  });

  void it("keeps the bytes when Sui refuses them before execution, and drops them after a failed execution", async () => {
    const { key, chain, service } = setup();
    const { txBytes, ticket } = await service.prepareBox({ sender: key.toSuiAddress() }, "c");
    chain.executeThrows = true;
    await rejectsWith(service.execute({ txBytes, ticket, senderSignature: "AAAA" }, "c"), 502, "not_executed");
    chain.executeThrows = false;
    chain.executeResult = { digest: "DX", success: false, createdBoxId: null };
    await rejectsWith(service.execute({ txBytes, ticket, senderSignature: "AAAA" }, "c"), 422, "tx_failed");
    await rejectsWith(service.execute({ txBytes, ticket, senderSignature: "AAAA" }, "c"), 400, "unknown_tx");
  });

  void it("refuses a blob for a job that is not submitted on Arc, before paying", async () => {
    const { key, chain, service } = setup();
    chain.job = { submitted: false, boxId: null };
    await rejectsWith(service.prepareBlob(await blobBody(key, sealCiphertext())), 409, "job_not_submitted");
    assert.equal(chain.storeCalls.length, 0);
  });

  void it("tells the researcher Walrus is not storing before the sponsor registers anything", async () => {
    const key = Ed25519Keypair.generate();
    const chain = new FakeChain(key.toSuiAddress());
    const health: WalrusHealth = { check: () => Promise.resolve("not_storing") };
    const service = new SubmitService(chain, new MemorySubmitStateStore(), DEFAULT_SUBMIT_LIMITS, Date.now, new Mutex(), health);
    await rejectsWith(service.prepareBlob(await blobBody(key, sealCiphertext())), 503, "walrus_not_storing");
    assert.equal(chain.storeCalls.length, 0);
    assert.equal(chain.registrations, 0);
  });

  void it("names the network only when Walrus really stopped storing during the upload", async () => {
    for (const [state, code] of [["not_storing", "walrus_not_storing"], ["storing", "walrus_unavailable"], ["unknown", "walrus_unavailable"]] as const) {
      const key = Ed25519Keypair.generate();
      const chain = new FakeChain(key.toSuiAddress());
      chain.walrusFailAfterRegister = true;
      // storing before the upload; `state` once the upload has failed
      let checks = 0;
      const service = new SubmitService(chain, new MemorySubmitStateStore(), DEFAULT_SUBMIT_LIMITS, Date.now, new Mutex(), {
        check: () => Promise.resolve<WalrusWriteHealth>((checks += 1) === 1 ? "storing" : state),
      });
      await rejectsWith(service.prepareBlob(await blobBody(key, sealCiphertext())), 503, code);
      assert.equal(chain.registrations, 1);
    }
  });

  void it("lets a researcher whose blob is already uploaded bind it while Walrus is down", async () => {
    const key = Ed25519Keypair.generate();
    const chain = new FakeChain(key.toSuiAddress());
    let health: WalrusWriteHealth = "storing";
    const service = new SubmitService(chain, new MemorySubmitStateStore(), DEFAULT_SUBMIT_LIMITS, Date.now, new Mutex(), {
      check: () => Promise.resolve(health),
    });
    const ciphertext = sealCiphertext();
    await service.prepareBlob(await blobBody(key, ciphertext));
    // the finalize was refused and the browser asks again, now with Walrus not storing
    health = "not_storing";
    const again = await service.prepareBlob(await blobBody(key, ciphertext));
    assert.equal(typeof again.txBytes, "string");
    assert.equal(chain.registrations, 1);
  });

  void it("waits at most 45 s for Walrus, about 3.5 times a healthy store", () => {
    assert.equal(DEFAULT_SUBMIT_LIMITS.walrusTimeoutMs, 45_000);
  });

  void it("pays one blob per job: a retry resumes, a finalized job is refused", async () => {
    const { key, chain, service } = setup({ dailyTotal: 1 });
    const ciphertext = sealCiphertext();
    chain.walrusFailAfterRegister = true;
    await rejectsWith(service.prepareBlob(await blobBody(key, ciphertext)), 503, "walrus_unavailable");
    chain.walrusFailAfterRegister = false;
    // the retry fits even with the daily total used: it pays nothing new
    const prepared = await service.prepareBlob(await blobBody(key, ciphertext));
    assert.equal(chain.registrations, 1);
    assert.equal(chain.storeCalls[1]?.resume?.step, "registered");

    chain.executeResult = { digest: "F1", success: true, createdBoxId: null };
    await service.execute({ txBytes: prepared.txBytes, ticket: prepared.ticket, senderSignature: "AAAA" }, "c");
    await rejectsWith(service.prepareBlob(await blobBody(key, ciphertext)), 409, "already_finalized");
    assert.equal(chain.registrations, 1);
  });

  void it("refuses a box made by another key or not of our package", async () => {
    const { key, chain, service } = setup();
    chain.box = { creator: Ed25519Keypair.generate().toSuiAddress(), enclave: ENCLAVE, finalized: false };
    await rejectsWith(service.prepareBlob(await blobBody(key, sealCiphertext())), 403, "not_creator");
    chain.box = null;
    await rejectsWith(service.prepareBlob(await blobBody(key, sealCiphertext())), 409, "box_not_found");
    chain.box = { creator: key.toSuiAddress(), enclave: normalizeSuiAddress("0x99"), finalized: false };
    await rejectsWith(service.prepareBlob(await blobBody(key, sealCiphertext())), 409, "wrong_enclave");
    assert.equal(chain.storeCalls.length, 0);
  });

  void it("refuses a PoC over 256 KiB before any network call", async () => {
    const { key, chain, service } = setup();
    chain.arcDown = true;
    const big = sealCiphertext({ size: MAX_CIPHERTEXT_BYTES });
    await rejectsWith(service.prepareBlob(await blobBody(key, big)), 413, "too_large");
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
      await rejectsWith(service.prepareBlob(await blobBody(key, ciphertext)), 400, "bad_ciphertext");
    }
    assert.equal(chain.storeCalls.length, 0);
  });

  void it("refuses a blob request not signed by the temporary key", async () => {
    const { key, chain, service } = setup();
    const ciphertext = sealCiphertext();
    const forged = await blobBody(key, ciphertext, { signer: Ed25519Keypair.generate() });
    await rejectsWith(service.prepareBlob(forged), 401, "bad_signature");
    // a valid signature over another file does not carry over
    const other = await blobBody(key, sealCiphertext({ size: 65 }));
    await rejectsWith(service.prepareBlob({ ...other, ciphertext: toBase64(ciphertext) }), 401, "bad_signature");
    assert.equal(chain.storeCalls.length, 0);
  });

  void it("stores Walrus blobs one at a time", async () => {
    const { key, chain, service } = setup();
    const first = await blobBody(key, sealCiphertext());
    const second = await blobBody(key, sealCiphertext(), { jobId: "8" });
    await Promise.all([service.prepareBlob(first), service.prepareBlob(second)]);
    assert.equal(chain.storeCalls.length, 2);
    assert.equal(chain.maxActiveStores, 1);
  });

  void it("answers 503 and spends nothing when Arc is down or the sponsor is empty", async () => {
    const { key, chain, service } = setup();
    chain.arcDown = true;
    await rejectsWith(service.prepareBlob(await blobBody(key, sealCiphertext())), 503, "arc_unavailable");
    chain.arcDown = false;
    chain.hasGas = false;
    await rejectsWith(service.prepareBox({ sender: key.toSuiAddress() }, "c"), 503, "sponsor_empty");
    await rejectsWith(service.prepareBlob(await blobBody(key, sealCiphertext())), 503, "sponsor_empty");
    assert.equal(chain.built, 0);
    assert.equal(chain.storeCalls.length, 0);
  });

  void it("keeps counters and registered blobs across a restart", async () => {
    const { key, chain, store, service } = setup({ dailyPerClient: 2 });
    await createBox(service, key.toSuiAddress(), "c");
    await createBox(service, randomSender(), "c");
    chain.walrusFailAfterRegister = true;
    await rejectsWith(service.prepareBlob(await blobBody(key, sealCiphertext())), 503, "walrus_unavailable");

    chain.walrusFailAfterRegister = false;
    const restarted = new SubmitService(chain, store, { ...DEFAULT_SUBMIT_LIMITS, dailyPerClient: 2 }, () =>
      Date.parse("2026-12-08T13:00:00Z"),
    );
    await rejectsWith(createBox(restarted, randomSender(), "c"), 429, "limit_reached");
    await restarted.prepareBlob(await blobBody(key, sealCiphertext()));
    assert.equal(chain.registrations, 1);
    assert.equal(chain.storeCalls.at(-1)?.resume?.step, "registered");
  });

  void it("resets the daily counters on a new UTC day", async () => {
    let now = Date.parse("2026-12-08T23:59:00Z");
    const { service } = setup({ dailyPerClient: 1 }, () => now);
    await createBox(service, randomSender(), "c");
    await rejectsWith(createBox(service, randomSender(), "c"), 429, "limit_reached");
    now = Date.parse("2026-12-09T00:01:00Z");
    await createBox(service, randomSender(), "c");
  });

  void it("gives the browser only the enclave id, which the browser checks on Sui", () => {
    const { chain, service } = setup();
    assert.deepEqual(service.publicConfig(), { enclaveId: chain.enclaveId });
  });

  void it("reads the client only from the configured proxy header", () => {
    const headers = new Headers({ "x-forwarded-for": "6.6.6.6", "x-real-ip": "1.2.3.4" });
    assert.equal(clientKey(headers, undefined), "shared");
    assert.equal(clientKey(headers, "x-real-ip"), "1.2.3.4");
    assert.equal(clientKey(new Headers(), "x-real-ip"), "unknown");
  });
});
