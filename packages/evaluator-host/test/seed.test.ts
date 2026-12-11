import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { SealClockSkewError } from "../src/seal-fetcher.ts";
import { FileSeedStore, SeedError, prepareEnclaveSeed, type SeedRecord, type SeedStore } from "../src/seed.ts";

const PK_A = "aa".repeat(32);
const PK_B = "bb".repeat(32);
const REF_A = { objectId: `0x${"0a".repeat(32)}`, initialSharedVersion: 7 };
const REF_BOOT = { objectId: `0x${"0b".repeat(32)}`, initialSharedVersion: 9 };

function memoryStore(initial: SeedRecord | null) {
  const saved: SeedRecord[] = [];
  let current = initial;
  const store: SeedStore = {
    load: () => current,
    save: (record) => {
      saved.push(record);
      current = record;
    },
  };
  return { store, saved };
}

function fakes(opts: {
  status: ("ready" | "restoring" | "down")[];
  sealedPk: string;
  attestedPk: string;
  bootPk?: string;
  sealFailures?: number;
}) {
  let sealFailures = opts.sealFailures ?? 0;
  const calls: string[] = [];
  const statuses = [...opts.status];
  const enclave = {
    seedStatus: () => {
      calls.push("status");
      const next = statuses.length > 1 ? statuses.shift() : statuses[0];
      return next === "down" ? Promise.reject(new Error("connection refused")) : Promise.resolve(next ?? "ready");
    },
    bootPublicKey: () => {
      calls.push("boot");
      return Promise.resolve(opts.bootPk ?? opts.attestedPk);
    },
    sealedSeed: () => {
      calls.push("sealed");
      return Promise.resolve({ sealedSeed: "c0ffee", publicKey: opts.sealedPk });
    },
    attestation: () => {
      calls.push("attestation");
      return Promise.resolve("ab".repeat(10));
    },
    restoreSeedInit: (payload: unknown) => {
      calls.push(`init ${JSON.stringify(payload)}`);
      return Promise.resolve("encoded-request");
    },
    restoreSeedComplete: (responses: string) => {
      calls.push(`complete ${responses}`);
      return Promise.resolve("0xsui");
    },
  };
  const attester = {
    attest: () => {
      calls.push("attest");
      return Promise.resolve({ ...REF_BOOT, publicKey: opts.attestedPk });
    },
  };
  const fetcher = {
    fetchKeys: (req: string) => {
      calls.push(`fetch ${req}`);
      if (sealFailures > 0) {
        sealFailures -= 1;
        return Promise.reject(new SealClockSkewError("clock skew"));
      }
      return Promise.resolve("responses");
    },
  };
  const logs: string[] = [];
  const logger = { info: (e: { event: string }) => logs.push(e.event), warn: (e: { event: string }) => logs.push(e.event) };
  return { enclave, attester, fetcher, logger, calls, logs, sleep: () => Promise.resolve() };
}

void describe("prepareEnclaveSeed on a new identity", () => {
  void it("attests the key and stores its sealed seed for the next boot", async () => {
    const f = fakes({ status: ["ready"], sealedPk: PK_A, attestedPk: PK_A });
    const { store, saved } = memoryStore(null);
    await prepareEnclaveSeed({ ...f, store });
    assert.deepEqual(saved, [{ sealedSeed: "c0ffee", publicKey: PK_A, attestedKey: REF_BOOT, previous: [] }]);
    assert.deepEqual(f.logs, ["enclave_seed_stored"]);
  });

  void it("does nothing more when the stored seed is already this identity's", async () => {
    const f = fakes({ status: ["ready"], sealedPk: PK_A, attestedPk: PK_A });
    const { store, saved } = memoryStore({ sealedSeed: "old", publicKey: PK_A, attestedKey: REF_A });
    await prepareEnclaveSeed({ ...f, store });
    assert.deepEqual(saved, []);
    assert.ok(!f.calls.includes("attest"));
  });

  void it("keeps the previous identity's record when the enclave starts fresh by mistake", async () => {
    const f = fakes({ status: ["ready"], sealedPk: PK_B, attestedPk: PK_B });
    const old = { sealedSeed: "old", publicKey: PK_A, attestedKey: REF_A };
    const { store, saved } = memoryStore(old);
    await prepareEnclaveSeed({ ...f, store });
    assert.equal(saved[0]?.publicKey, PK_B);
    assert.deepEqual(saved[0].previous, [old]);
    assert.ok(f.logs.includes("enclave_new_identity"));
  });

  void it("stores nothing when the attested key is not the one the seed opens", async () => {
    const f = fakes({ status: ["ready"], sealedPk: PK_A, attestedPk: PK_B });
    const { store, saved } = memoryStore(null);
    await assert.rejects(prepareEnclaveSeed({ ...f, store }), SeedError);
    assert.deepEqual(saved, []);
  });
});

void describe("prepareEnclaveSeed after a restart", () => {
  void it("attests the boot key, relays the key servers' answers and waits for the evaluator", async () => {
    const f = fakes({ status: ["restoring", "down", "ready"], sealedPk: PK_A, attestedPk: PK_B });
    const { store, saved } = memoryStore({ sealedSeed: "old", publicKey: PK_A, attestedKey: REF_A });
    await prepareEnclaveSeed({ ...f, store });
    assert.deepEqual(
      f.calls.filter((c) => !c.startsWith("status")),
      [
        "boot",
        "attestation",
        "attest",
        `init ${JSON.stringify({ owner: REF_A, requester: REF_BOOT })}`,
        "fetch encoded-request",
        "complete responses",
        "sealed",
      ],
    );
    assert.deepEqual(saved, [
      {
        sealedSeed: "old",
        publicKey: PK_A,
        attestedKey: REF_A,
        restoreRequester: { bootPublicKey: PK_B, ref: REF_BOOT },
      },
    ]);
    assert.deepEqual(f.logs, ["enclave_seed_recovered"]);
  });

  void it("pays for one attestation per enclave start, however often the host restarts", async () => {
    const { store } = memoryStore({ sealedSeed: "old", publicKey: PK_A, attestedKey: REF_A });
    const failing = fakes({ status: ["restoring"], sealedPk: PK_A, attestedPk: PK_B });
    failing.fetcher.fetchKeys = () => Promise.reject(new Error("key server down"));
    await assert.rejects(prepareEnclaveSeed({ ...failing, store }), /key server down/);
    const again = fakes({ status: ["restoring", "ready"], sealedPk: PK_A, attestedPk: PK_B });
    await prepareEnclaveSeed({ ...again, store });
    assert.equal(failing.calls.filter((c) => c === "attest").length, 1);
    assert.ok(!again.calls.includes("attest"), "the second host start reuses the attested boot key");
    assert.ok(again.calls.includes(`init ${JSON.stringify({ owner: REF_A, requester: REF_BOOT })}`));
  });

  void it("attests again when the enclave restarted with a new boot key", async () => {
    const stale = { bootPublicKey: PK_A, ref: REF_A };
    const { store } = memoryStore({ sealedSeed: "old", publicKey: PK_A, attestedKey: REF_A, restoreRequester: stale });
    const f = fakes({ status: ["restoring", "ready"], sealedPk: PK_A, attestedPk: PK_B });
    await prepareEnclaveSeed({ ...f, store });
    assert.equal(f.calls.filter((c) => c === "attest").length, 1);
    assert.deepEqual(store.load()?.restoreRequester, { bootPublicKey: PK_B, ref: REF_BOOT });
  });

  void it("refuses an attestation of a key other than the boot key and stores nothing", async () => {
    const f = fakes({ status: ["restoring"], sealedPk: PK_A, attestedPk: PK_B, bootPk: PK_A });
    const { store, saved } = memoryStore({ sealedSeed: "old", publicKey: PK_A, attestedKey: REF_A });
    await assert.rejects(prepareEnclaveSeed({ ...f, store }), /boot key/);
    assert.deepEqual(saved, []);
  });

  void it("retries the key servers after a clock skew instead of restarting", async () => {
    const f = fakes({ status: ["restoring", "ready"], sealedPk: PK_A, attestedPk: PK_B, sealFailures: 1 });
    const { store } = memoryStore({ sealedSeed: "old", publicKey: PK_A, attestedKey: REF_A });
    await prepareEnclaveSeed({ ...f, store });
    assert.equal(f.calls.filter((c) => c.startsWith("fetch")).length, 2);
    assert.deepEqual(f.logs, ["enclave_seed_recovered"]);
  });

  void it("refuses to go on when the host keeps no sealed seed", async () => {
    const f = fakes({ status: ["restoring"], sealedPk: PK_A, attestedPk: PK_B });
    const { store } = memoryStore(null);
    await assert.rejects(prepareEnclaveSeed({ ...f, store }), /keeps none/);
    assert.ok(!f.calls.includes("attest"));
  });

  void it("refuses an enclave that comes back with another key", async () => {
    const f = fakes({ status: ["restoring", "ready"], sealedPk: PK_B, attestedPk: PK_B });
    const { store } = memoryStore({ sealedSeed: "old", publicKey: PK_A, attestedKey: REF_A });
    await assert.rejects(prepareEnclaveSeed({ ...f, store }), /another than|other than/);
  });

  void it("gives up when the evaluator never comes back", async () => {
    const f = fakes({ status: ["restoring", "down"], sealedPk: PK_A, attestedPk: PK_B });
    const { store } = memoryStore({ sealedSeed: "old", publicKey: PK_A, attestedKey: REF_A });
    await assert.rejects(prepareEnclaveSeed({ ...f, store, readyTimeoutMs: 0 }), /did not come back/);
  });
});

void describe("FileSeedStore", () => {
  void it("round-trips a record and refuses a file that is not one", () => {
    const dir = mkdtempSync(join(tmpdir(), "seed-"));
    const path = join(dir, "enclave-seed.json");
    const store = new FileSeedStore(path);
    assert.equal(store.load(), null);
    const record = { sealedSeed: "c0ffee", publicKey: PK_A, attestedKey: REF_A };
    store.save(record);
    assert.deepEqual(store.load(), record);
    assert.deepEqual(JSON.parse(readFileSync(path, "utf8")), record);
    writeFileSync(path, '{"sealedSeed":1}');
    assert.throws(() => store.load(), SeedError);
  });
});
