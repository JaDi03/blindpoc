import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import type { SealedSeed, SharedObjectRef } from "./enclave-client.ts";
import type { HostLogger } from "./logger.ts";
import { fetchKeysWithRetry, type SealKeyFetcher } from "./seal-fetcher.ts";

/** The enclave calls the host makes to keep its identity across restarts. */
export interface SeedEnclave {
  seedStatus(): Promise<"ready" | "restoring">;
  /** The key this boot of a restoring enclave attests; a new one on every enclave start. */
  bootPublicKey(): Promise<string>;
  sealedSeed(): Promise<SealedSeed>;
  attestation(): Promise<string>;
  restoreSeedInit(payload: { owner: SharedObjectRef; requester: SharedObjectRef }): Promise<string>;
  restoreSeedComplete(sealResponses: string): Promise<string>;
}

/** Records an attestation on Sui as an `enclave_seed::AttestedKey`; returns it and the key it holds. */
export interface KeyAttester {
  attest(attestationHex: string): Promise<SharedObjectRef & { readonly publicKey: string }>;
}

export interface SeedRecord {
  readonly sealedSeed: string;
  readonly publicKey: string;
  readonly attestedKey: SharedObjectRef;
  /** Records of earlier identities, kept so a mistaken fresh start never loses one. */
  readonly previous?: readonly Omit<SeedRecord, "previous" | "restoreRequester">[];
  /** The boot key already attested for a recovery, so a host restart does not pay for it again. */
  readonly restoreRequester?: { readonly bootPublicKey: string; readonly ref: SharedObjectRef };
}

export interface SeedStore {
  load(): SeedRecord | null;
  save(record: SeedRecord): void;
}

export interface PrepareSeedDeps {
  readonly enclave: SeedEnclave;
  readonly attester: KeyAttester;
  /** Must ask every key server the enclave sealed to: the seed needs all their shares. */
  readonly fetcher: SealKeyFetcher;
  readonly store: SeedStore;
  readonly logger: Pick<HostLogger, "info" | "warn">;
  readonly sleep?: (ms: number) => Promise<void>;
  readonly readyTimeoutMs?: number;
}

export class SeedError extends Error {
  override readonly name = "SeedError";
}

/** Keeps the seed file next to the host state; written whole, then renamed, readable only by its owner. */
export class FileSeedStore implements SeedStore {
  readonly path: string;

  constructor(path: string) {
    this.path = path;
  }

  load(): SeedRecord | null {
    if (!existsSync(this.path)) return null;
    const raw: unknown = JSON.parse(readFileSync(this.path, "utf8"));
    if (!isSeedRecord(raw)) throw new SeedError(`${this.path} is not a sealed seed record`);
    return raw;
  }

  save(record: SeedRecord): void {
    const tmp = `${this.path}.tmp`;
    writeFileSync(tmp, `${JSON.stringify(record, null, 2)}\n`, { mode: 0o600 });
    renameSync(tmp, this.path);
  }
}

function isSharedRef(value: unknown): value is SharedObjectRef {
  if (typeof value !== "object" || value === null) return false;
  const v = value as Record<string, unknown>;
  return typeof v.objectId === "string" && Number.isSafeInteger(v.initialSharedVersion);
}

function isSeedRecord(value: unknown): value is SeedRecord {
  if (typeof value !== "object" || value === null) return false;
  const v = value as Record<string, unknown>;
  if (v.restoreRequester !== undefined) {
    const r = v.restoreRequester as Record<string, unknown> | null;
    if (typeof r !== "object" || r === null || typeof r.bootPublicKey !== "string" || !isSharedRef(r.ref)) return false;
  }
  return typeof v.sealedSeed === "string" && typeof v.publicKey === "string" && isSharedRef(v.attestedKey);
}

/**
 * Before the host serves anything: a restarted enclave recovers the identity it sealed (the host
 * attests this boot's key on Sui and relays the key servers' encrypted answers, which it cannot
 * read); a new enclave identity is attested and its sealed seed stored for the next boot.
 */
export async function prepareEnclaveSeed(deps: PrepareSeedDeps): Promise<void> {
  const { enclave, attester, store, logger } = deps;
  const status = await enclave.seedStatus();

  if (status === "restoring") {
    const record = store.load();
    if (record === null) {
      throw new SeedError("The enclave waits for a sealed seed but the host keeps none: start it without SEALED_SEED");
    }
    const requester = await attestBootKey(deps, record);
    const encodedRequest = await enclave.restoreSeedInit({
      owner: { objectId: record.attestedKey.objectId, initialSharedVersion: record.attestedKey.initialSharedVersion },
      requester,
    });
    const responses = await fetchKeysWithRetry(deps.fetcher, encodedRequest, deps.sleep ? { sleep: deps.sleep } : {});
    await enclave.restoreSeedComplete(responses);
    await waitUntilReady(deps);
    const sealed = await enclave.sealedSeed();
    if (sealed.publicKey !== record.publicKey) {
      throw new SeedError("The enclave recovered a key other than the one the host recorded");
    }
    logger.info({ event: "enclave_seed_recovered", message: `same identity, key ${sealed.publicKey}` });
    return;
  }

  const sealed = await enclave.sealedSeed();
  const record = store.load();
  if (record?.publicKey === sealed.publicKey) return;
  if (record !== null) {
    logger.warn({ event: "enclave_new_identity", message: `key ${sealed.publicKey} replaces ${record.publicKey}, kept in the seed file` });
  }
  const attested = await attester.attest(await enclave.attestation());
  if (attested.publicKey !== sealed.publicKey) {
    throw new SeedError("The attested key is not the key the sealed seed opens");
  }
  store.save({
    sealedSeed: sealed.sealedSeed,
    publicKey: sealed.publicKey,
    attestedKey: { objectId: attested.objectId, initialSharedVersion: attested.initialSharedVersion },
    previous:
      record === null
        ? []
        : [
            ...(record.previous ?? []),
            { sealedSeed: record.sealedSeed, publicKey: record.publicKey, attestedKey: record.attestedKey },
          ],
  });
  logger.info({ event: "enclave_seed_stored", message: `key ${sealed.publicKey}, AttestedKey ${attested.objectId}` });
}

/**
 * Attests the restoring enclave's boot key on Sui once per enclave start: the sponsor pays one
 * transaction, however many times the host restarts while the key servers are unreachable.
 */
async function attestBootKey(deps: PrepareSeedDeps, record: SeedRecord): Promise<SharedObjectRef> {
  const bootPublicKey = (await deps.enclave.bootPublicKey()).toLowerCase();
  if (record.restoreRequester?.bootPublicKey === bootPublicKey) return record.restoreRequester.ref;
  const attested = await deps.attester.attest(await deps.enclave.attestation());
  if (attested.publicKey.toLowerCase() !== bootPublicKey) {
    throw new SeedError("The attested key is not the restoring enclave's boot key");
  }
  const ref = { objectId: attested.objectId, initialSharedVersion: attested.initialSharedVersion };
  deps.store.save({ ...record, restoreRequester: { bootPublicKey, ref } });
  return ref;
}

/** The enclave restarts its server once it has the seed; wait for the evaluator to answer. */
async function waitUntilReady(deps: PrepareSeedDeps): Promise<void> {
  const sleep = deps.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const deadline = Date.now() + (deps.readyTimeoutMs ?? 30_000);
  while (Date.now() < deadline) {
    try {
      if ((await deps.enclave.seedStatus()) === "ready") return;
    } catch {
      // the recovery server has stopped and the evaluator is not listening yet
    }
    await sleep(500);
  }
  throw new SeedError("The enclave did not come back after recovering its seed");
}
