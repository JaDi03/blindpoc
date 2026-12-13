import { MAX_SPEC_BYTES, buildSpec, formatWalrusSpecUri, parseSpecJson, runPoc, type RunSpec } from "@blindpoc/core";
import { keccak256, stringToBytes, type Hex } from "viem";
import { SourceBundleError, verifySourceBundle } from "../../lib/source-bundle.ts";
import { SubmitError } from "../submit/errors.ts";
import { SHARED_CLIENT } from "../submit/http.ts";
import { Mutex } from "../submit/mutex.ts";
import { WALRUS_HEALTH_UNKNOWN, WALRUS_NOT_STORING, type WalrusHealth } from "../walrus-health.ts";

/** Walrus keeps a blob for at most this many epochs from now (testnet `future_accounting`, 1 day each). */
export const SPEC_BLOB_EPOCHS = 53;

export interface SpecPublisher {
  publish(bytes: Uint8Array): Promise<{ readonly blobId: string }>;
}

export interface PublishedSpec {
  readonly specUri: string;
  readonly specHash: Hex;
  readonly blobId: string;
  readonly epochs: number;
}

export interface PublishedSources {
  readonly specHash: Hex;
  readonly blobId: string;
  readonly epochs: number;
}

export interface SpecPublishState {
  /** UTC day (YYYY-MM-DD) the counters below belong to. */
  day: string;
  total: number;
  perClient: Record<string, number>;
  published: Record<string, PublishedSpec>;
  /** Source code stored for a spec published the same day, by spec hash. */
  sources: Record<string, PublishedSources>;
}

export interface SpecPublishStateStore {
  load(): SpecPublishState;
  save(state: SpecPublishState): void;
}

export interface SpecPublishLimits {
  readonly dailyTotal: number;
  readonly dailyPerClient: number;
  /** Source code uploads per minute for one client; each one parses and hashes every file. */
  readonly sourcesPerMinutePerClient?: number;
  /** Source code uploads per minute for everyone. */
  readonly sourcesPerMinuteTotal?: number;
}

export const DEFAULT_SPEC_PUBLISH_LIMITS = {
  dailyTotal: 100,
  dailyPerClient: 10,
  sourcesPerMinutePerClient: 10,
  sourcesPerMinuteTotal: 60,
} as const satisfies SpecPublishLimits;

/** What the dry run reports: why the spec cannot run, or nothing when it runs cleanly. */
export type DryRun = (spec: RunSpec, specHash: Hex) => Promise<string | null>;

/**
 * Runs the spec with a PoC that does nothing: every deploy, setup step and balance read must work
 * and nothing may count as broken, or every submission to the pool would fail.
 */
export const dryRunSpec: DryRun = async (spec, specHash) => {
  const result = await runPoc(spec, {
    specHash,
    steps: [{ caller: spec.attacker, to: spec.deployer.toLowerCase(), data: "0x", value: 0n }],
  });
  const failed = result.trace.find((step) => step.phase === "setup" && !step.ok);
  if (failed !== undefined) return `setup step ${String(failed.index + 1)} reverts`;
  if (result.broken) return "a PoC that does nothing already counts as a valid PoC; check the scope and assets";
  return null;
};

function utcDay(nowMs: number): string {
  return new Date(nowMs).toISOString().slice(0, 10);
}

export function emptySpecPublishState(day: string): SpecPublishState {
  return { day, total: 0, perClient: {}, published: {}, sources: {} };
}

/** Checks, dry-runs and stores pool specs on Walrus with the sponsor's WAL, within daily limits. */
export class SpecPublishService {
  private readonly publisher: SpecPublisher;
  private readonly store: SpecPublishStateStore;
  private readonly limits: SpecPublishLimits;
  private readonly dryRun: DryRun;
  private readonly now: () => number;
  // dry runs use the CPU: one publish at a time
  private readonly lock = new Mutex();
  // shared with every other Walrus write the sponsor signs
  private readonly walrusLock: Mutex;
  private readonly walrusHealth: WalrusHealth;
  private sourcesMinute = { minute: -1, total: 0, perClient: new Map<string, number>() };

  constructor(
    publisher: SpecPublisher,
    store: SpecPublishStateStore,
    limits: SpecPublishLimits,
    dryRun: DryRun = dryRunSpec,
    now: () => number = Date.now,
    walrusLock: Mutex = new Mutex(),
    walrusHealth: WalrusHealth = WALRUS_HEALTH_UNKNOWN,
  ) {
    this.walrusHealth = walrusHealth;
    this.publisher = publisher;
    this.store = store;
    this.limits = limits;
    this.dryRun = dryRun;
    this.now = now;
    this.walrusLock = walrusLock;
  }

  private async requireWalrusStoring(): Promise<void> {
    if ((await this.walrusHealth.check()) === "not_storing") {
      throw new SubmitError(503, "walrus_not_storing", `${WALRUS_NOT_STORING}; try again later`);
    }
  }

  async publish(body: Record<string, unknown>, client: string): Promise<PublishedSpec> {
    if (Object.keys(body).some((key) => key !== "specJson")) {
      throw new SubmitError(400, "bad_request", "only specJson is accepted");
    }
    const { specJson } = body;
    if (typeof specJson !== "string") throw new SubmitError(400, "bad_request", "specJson must be a string");
    if (new TextEncoder().encode(specJson).byteLength > MAX_SPEC_BYTES) {
      throw new SubmitError(413, "too_large", "the spec is larger than 256 KiB");
    }
    let spec: RunSpec;
    try {
      spec = parseSpecJson(specJson);
    } catch (err) {
      throw new SubmitError(400, "bad_spec", err instanceof Error ? err.message : "the spec is not valid");
    }
    const built = buildSpec(spec);
    if (built.specJson !== specJson) {
      throw new SubmitError(400, "bad_spec", "send the spec exactly as buildSpec writes it");
    }

    return this.lock.run(async () => {
      const state = this.today();
      const done = state.published[built.specHash];
      if (done !== undefined) return done;
      // before the daily count and the dry run: a network that stores nothing costs the owner nothing
      await this.requireWalrusStoring();

      const used = state.perClient[client] ?? 0;
      const overClient = client !== SHARED_CLIENT && used >= this.limits.dailyPerClient;
      if (state.total >= this.limits.dailyTotal || overClient) {
        throw new SubmitError(429, "rate_limited", "the daily limit for new bounties is reached; try again tomorrow");
      }
      state.total += 1;
      state.perClient[client] = used + 1;
      this.store.save(state);

      let problem: string | null;
      try {
        problem = await this.dryRun(built.spec, built.specHash);
      } catch (err) {
        problem = err instanceof Error ? err.message : "the spec could not run";
      }
      if (problem !== null) throw new SubmitError(422, "spec_does_not_run", problem);

      let blobId: string;
      try {
        ({ blobId } = await this.walrusLock.run(() => this.publisher.publish(built.specBytes)));
      } catch (err) {
        console.error("pool spec upload failed:", err instanceof Error ? err.message : "unknown error");
        await this.requireWalrusStoring();
        throw new SubmitError(503, "walrus_unavailable", "Walrus did not store the spec; try again in a moment");
      }
      const published: PublishedSpec = {
        specUri: formatWalrusSpecUri(blobId),
        specHash: built.specHash,
        blobId,
        epochs: SPEC_BLOB_EPOCHS,
      };
      state.published[built.specHash] = published;
      this.store.save(state);
      return published;
    });
  }

  /**
   * Stores the source code of a spec this server published today, once per spec. The code must
   * verify against the spec's bytecode, so the sponsor never pays to store anything else.
   */
  async publishSources(body: Record<string, unknown>, client: string): Promise<PublishedSources> {
    if (Object.keys(body).some((key) => key !== "specJson" && key !== "sourcesJson")) {
      throw new SubmitError(400, "bad_request", "only specJson and sourcesJson are accepted");
    }
    const { specJson, sourcesJson } = body;
    if (typeof specJson !== "string" || typeof sourcesJson !== "string") {
      throw new SubmitError(400, "bad_request", "specJson and sourcesJson must be strings");
    }
    const specBytes = stringToBytes(specJson);
    if (specBytes.byteLength > MAX_SPEC_BYTES) {
      throw new SubmitError(413, "too_large", "the spec is larger than 256 KiB");
    }
    this.countSourcesRequest(client);
    // cheap checks first: rules sent exactly as buildSpec writes them hash to their published specHash
    const specHash = keccak256(specBytes).toLowerCase();
    const today = this.today();
    if (today.published[specHash] === undefined) {
      throw new SubmitError(409, "spec_not_published", "publish these rules first, then their source code");
    }
    const stored = today.sources[specHash];
    if (stored !== undefined) return stored;

    let built: ReturnType<typeof buildSpec>;
    try {
      built = buildSpec(parseSpecJson(specJson));
    } catch (err) {
      throw new SubmitError(400, "bad_spec", err instanceof Error ? err.message : "the spec is not valid");
    }
    if (built.specJson !== specJson) throw new SubmitError(400, "bad_spec", "send the spec exactly as buildSpec writes it");
    try {
      verifySourceBundle(sourcesJson, built.spec, built.specHash);
    } catch (err) {
      if (err instanceof SourceBundleError) throw new SubmitError(400, "bad_sources", err.message);
      throw err;
    }

    return this.lock.run(async () => {
      const state = this.today();
      if (state.published[built.specHash] === undefined) {
        throw new SubmitError(409, "spec_not_published", "publish these rules first, then their source code");
      }
      const done = state.sources[built.specHash];
      if (done !== undefined) return done;

      let blobId: string;
      try {
        ({ blobId } = await this.walrusLock.run(() => this.publisher.publish(new TextEncoder().encode(sourcesJson))));
      } catch (err) {
        console.error("pool sources upload failed:", err instanceof Error ? err.message : "unknown error");
        await this.requireWalrusStoring();
        throw new SubmitError(503, "walrus_unavailable", "Walrus did not store the source code; try again in a moment");
      }
      const published: PublishedSources = { specHash: built.specHash, blobId, epochs: SPEC_BLOB_EPOCHS };
      state.sources[built.specHash] = published;
      this.store.save(state);
      return published;
    });
  }

  private countSourcesRequest(client: string): void {
    const minute = Math.floor(this.now() / 60_000);
    if (this.sourcesMinute.minute !== minute) this.sourcesMinute = { minute, total: 0, perClient: new Map() };
    const used = this.sourcesMinute.perClient.get(client) ?? 0;
    const perClient = this.limits.sourcesPerMinutePerClient ?? DEFAULT_SPEC_PUBLISH_LIMITS.sourcesPerMinutePerClient;
    const total = this.limits.sourcesPerMinuteTotal ?? DEFAULT_SPEC_PUBLISH_LIMITS.sourcesPerMinuteTotal;
    if (this.sourcesMinute.total >= total || (client !== SHARED_CLIENT && used >= perClient)) {
      throw new SubmitError(429, "rate_limited", "too many requests; wait a minute and retry");
    }
    this.sourcesMinute.total += 1;
    this.sourcesMinute.perClient.set(client, used + 1);
  }

  private today(): SpecPublishState {
    const day = utcDay(this.now());
    const state = this.store.load();
    return state.day === day ? state : emptySpecPublishState(day);
  }
}
