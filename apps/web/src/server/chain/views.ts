import { parseWalrusSpecUri, type ArcJob, type ArcPool, type VerifiedEnclaveIdentity } from "@blindpoc/core";
import { keccak256, type Hex } from "viem";
import type { ArcIndexSnapshot, ChainRef, IndexedPool } from "./arc-index.ts";

export const JOB_STATUS_NAMES = ["Open", "Funded", "Submitted", "Completed", "Rejected", "Expired"] as const;
export type JobStatusName = (typeof JOB_STATUS_NAMES)[number];
const FINAL_STATUSES = new Set<JobStatusName>(["Completed", "Rejected", "Expired"]);

/** Who may decrypt a PoC box, as recorded on Sui. */
export interface BoxState {
  readonly boxId: Hex;
  readonly creator: string;
  readonly enclave: string;
  /** The pool owner's Sui address once the enclave handed over access; null before. */
  readonly client: string | null;
  readonly blobId: string | null;
}

/** Chain reads the views need; the instance wires the real clients, tests pass fakes. */
export interface ChainReads {
  refreshIndex(): Promise<ArcIndexSnapshot>;
  getPool(poolId: bigint): Promise<ArcPool>;
  getJob(jobId: bigint): Promise<ArcJob>;
  getSubmittedBoxId(ev: { jobId: bigint; provider: Hex; transactionHash: Hex; blockNumber: bigint }): Promise<Hex | null>;
  readBox(boxId: Hex): Promise<BoxState | null>;
  /** The blob's bytes from a Walrus aggregator, or null when it cannot be read now. */
  readBlob(blobId: string): Promise<Uint8Array | null>;
  /** How long Walrus keeps the blob, verified with its storage nodes; null when they cannot be reached now. */
  blobLifetime(blobId: string): Promise<BlobLifetime | null>;
  getUsdcDecimals(): Promise<number>;
  /** The enclave registered on Sui, checked against the expected PCRs; throws when it does not match. */
  verifyEnclave(): Promise<VerifiedEnclaveIdentity>;
  now(): number;
}

/** How long a checked enclave identity is reused before Sui is read again. */
export const ENCLAVE_RECHECK_MS = 60_000;
/** Submissions listed per whitehat; each one may cost a live Arc read. */
export const MAX_JOBS_PER_WHITEHAT = 50;

export type EnclaveView =
  | { readonly status: "verified"; readonly identity: VerifiedEnclaveIdentity }
  | { readonly status: "unverified" };

/** The pool's public rules as stored on Walrus, checked against the hash the pool committed to. */
export interface BlobLifetime {
  /** A permanent, certified copy exists: nobody can delete it before `endEpoch`. */
  readonly permanent: boolean;
  /** First Walrus epoch in which the blob is no longer kept. */
  readonly endEpoch: number;
  readonly currentEpoch: number;
  readonly epochMs: number;
}

/** How long a spec that does not last long enough waits before Walrus is asked again. */
export const SPEC_LIFETIME_RECHECK_MS = 60_000;

export interface SpecView {
  readonly blobId: string | null;
  readonly status: "verified" | "mismatch" | "unavailable" | "invalid-uri" | "short-lived";
  /** The spec JSON text, only when its hash matches the pool's `specHash`. */
  readonly text: string | null;
}

export interface PoolSummary {
  readonly poolId: string;
  readonly owner: Hex;
  readonly specHash: Hex;
  readonly specUri: string;
  readonly created: ChainRef;
  readonly payout: bigint;
  readonly bond: bigint;
  readonly evaluationFee: bigint;
  readonly funds: bigint;
  readonly feeFunds: bigint;
  readonly endTime: bigint;
  /** Unix seconds when a job opened at the last moment can still be evaluated. */
  readonly lastJobEnd: bigint;
  readonly maxWinners: number;
  readonly winners: number;
  readonly active: number;
  readonly entries: number;
  /** Open for new submissions: before the end, a free slot, and fee money when a fee is charged. */
  readonly acceptsSubmissions: boolean;
}

export interface JobSummary {
  readonly jobId: string;
  readonly poolId: string;
  readonly whitehat: Hex;
  /** Bond the whitehat locked, in USDC base units. */
  readonly bond: bigint;
  readonly opened: ChainRef;
  readonly status: JobStatusName;
  readonly deliverable: Hex;
  readonly expiredAt: bigint;
  readonly submitted: (ChainRef & { readonly provider: Hex }) | null;
  readonly verdict: (ChainRef & { readonly pass: boolean; readonly verdictHash: Hex }) | null;
  readonly released: ChainRef | null;
  readonly handover: (ChainRef & { readonly suiDigest: Hex }) | null;
}

export interface VerdictSummary {
  readonly jobId: string;
  readonly poolId: string;
  readonly pass: boolean;
}

export interface JobDetail extends JobSummary {
  readonly box: BoxState | null;
}

export interface ChainStatus {
  readonly scannedTo: bigint;
  readonly refreshedAt: number | null;
}

/** Builds page data from the Arc index plus live contract and Sui reads, with small caches. */
export class ChainViews {
  private readonly reads: ChainReads;
  private poolCache = new Map<string, { at: number | null; pool: ArcPool }>();
  private jobCache = new Map<string, { at: number | null; job: ArcJob }>();
  private boxIdCache = new Map<string, Hex | null>();
  private specCache = new Map<string, SpecView>();
  private lifetimeCache = new Map<string, { at: number; lasts: Promise<boolean | null> }>();
  private lastingSpecs = new Set<string>();
  private decimals: Promise<number> | null = null;
  private enclaveCache: { at: number; view: EnclaveView } | null = null;

  constructor(reads: ChainReads) {
    this.reads = reads;
  }

  private async livePool(snapshot: ArcIndexSnapshot, poolId: bigint): Promise<ArcPool> {
    const key = poolId.toString();
    const hit = this.poolCache.get(key);
    if (hit?.at === snapshot.refreshedAt) return hit.pool;
    const pool = await this.reads.getPool(poolId);
    this.poolCache.set(key, { at: snapshot.refreshedAt, pool });
    return pool;
  }

  private async liveJob(snapshot: ArcIndexSnapshot, jobId: bigint): Promise<ArcJob> {
    const key = jobId.toString();
    const hit = this.jobCache.get(key);
    // a finished job never changes again
    if (hit !== undefined && (hit.at === snapshot.refreshedAt || FINAL_STATUSES.has(statusName(hit.job.status)))) {
      return hit.job;
    }
    const job = await this.reads.getJob(jobId);
    this.jobCache.set(key, { at: snapshot.refreshedAt, job });
    return job;
  }

  private summarizePool(snapshot: ArcIndexSnapshot, indexed: IndexedPool, live: ArcPool): PoolSummary {
    const entries = [...snapshot.entries.values()].filter((e) => e.poolId === indexed.poolId).length;
    const nowSeconds = BigInt(Math.floor(this.reads.now() / 1000));
    const hasSlot = live.winners + live.active < live.maxWinners;
    const hasFee = live.evaluationFee === 0n || live.feeFunds >= live.evaluationFee;
    return {
      poolId: indexed.poolId.toString(),
      owner: indexed.owner,
      specHash: indexed.specHash,
      specUri: indexed.specUri,
      created: { txHash: indexed.txHash, blockNumber: indexed.blockNumber },
      payout: live.payout,
      bond: live.bond,
      evaluationFee: live.evaluationFee,
      funds: live.funds,
      feeFunds: live.feeFunds,
      endTime: live.endTime,
      lastJobEnd: live.endTime + BigInt(live.jobDuration),
      maxWinners: live.maxWinners,
      winners: live.winners,
      active: live.active,
      entries,
      acceptsSubmissions: nowSeconds < live.endTime && hasSlot && hasFee,
    };
  }

  async status(): Promise<ChainStatus> {
    const snapshot = await this.reads.refreshIndex();
    return { scannedTo: snapshot.scannedTo, refreshedAt: snapshot.refreshedAt };
  }

  /** Every pool, newest first. */
  async listPools(): Promise<PoolSummary[]> {
    const snapshot = await this.reads.refreshIndex();
    const pools = [...snapshot.pools.values()].sort((a, b) => (a.poolId < b.poolId ? 1 : -1));
    const out: PoolSummary[] = [];
    for (const indexed of pools) out.push(this.summarizePool(snapshot, indexed, await this.livePool(snapshot, indexed.poolId)));
    return out;
  }

  /** USDC decimals, read once per process. */
  usdcDecimals(): Promise<number> {
    this.decimals ??= this.reads.getUsdcDecimals().catch((err: unknown) => {
      this.decimals = null;
      throw err;
    });
    return this.decimals;
  }

  /** The attested enclave as registered on Sui; a failed check is shown, never hidden. */
  async enclave(): Promise<EnclaveView> {
    const now = this.reads.now();
    if (this.enclaveCache !== null && now - this.enclaveCache.at < ENCLAVE_RECHECK_MS) return this.enclaveCache.view;
    let view: EnclaveView;
    try {
      view = { status: "verified", identity: await this.reads.verifyEnclave() };
    } catch {
      view = { status: "unverified" };
    }
    this.enclaveCache = { at: now, view };
    return view;
  }

  /**
   * The bounty's rules, "verified" only when they match the hash on Arc and Walrus keeps them,
   * undeletable, until the last job the bounty can open has ended.
   */
  async getSpec(pool: Pick<PoolSummary, "specUri" | "specHash" | "lastJobEnd">): Promise<SpecView> {
    const content = await this.specContent(pool.specUri, pool.specHash);
    if (content.status !== "verified" || content.blobId === null) return content;
    const lasts = await this.specLasts(content.blobId, pool.lastJobEnd);
    if (lasts === null) return { blobId: content.blobId, status: "unavailable", text: content.text };
    return lasts ? content : { blobId: content.blobId, status: "short-lived", text: content.text };
  }

  /** Reads the spec once; a blob never changes, so only an unreadable one is tried again. */
  private async specContent(specUri: string, specHash: Hex): Promise<SpecView> {
    const key = `${specUri} ${specHash}`;
    const hit = this.specCache.get(key);
    if (hit !== undefined) return hit;
    let blobId: string;
    try {
      blobId = parseWalrusSpecUri(specUri);
    } catch {
      return { blobId: null, status: "invalid-uri", text: null };
    }
    const bytes = await this.reads.readBlob(blobId);
    if (bytes === null) return { blobId, status: "unavailable", text: null };
    const matches = keccak256(bytes).toLowerCase() === specHash.toLowerCase();
    const view: SpecView = matches
      ? { blobId, status: "verified", text: new TextDecoder().decode(bytes) }
      : { blobId, status: "mismatch", text: null };
    this.specCache.set(key, view);
    return view;
  }

  /**
   * Whether Walrus keeps the blob until `until` (unix seconds). Counted in whole epochs left after
   * the running one, so it holds whenever that epoch ends. A yes never turns into a no: a
   * permanent blob cannot be deleted and the bounty's end cannot move.
   */
  private specLasts(blobId: string, until: bigint): Promise<boolean | null> {
    const key = `${blobId} ${until.toString()}`;
    if (this.lastingSpecs.has(key)) return Promise.resolve(true);
    const now = this.reads.now();
    const hit = this.lifetimeCache.get(key);
    if (hit !== undefined && now - hit.at < SPEC_LIFETIME_RECHECK_MS) return hit.lasts;
    const lasts = this.reads.blobLifetime(blobId).then((life) => {
      if (life === null) return null;
      const keptMs = (life.endEpoch - life.currentEpoch - 1) * life.epochMs;
      const ok = life.permanent && keptMs >= Number(until) * 1000 - now;
      if (ok) {
        this.lastingSpecs.add(key);
        this.lifetimeCache.delete(key);
      }
      return ok;
    });
    this.lifetimeCache.set(key, { at: now, lasts });
    return lasts;
  }

  /** One pool and its submissions, newest first; null when no such pool exists. */
  async getPool(poolId: bigint): Promise<{ pool: PoolSummary; jobs: JobSummary[] } | null> {
    const snapshot = await this.reads.refreshIndex();
    const indexed = snapshot.pools.get(poolId.toString());
    if (indexed === undefined) return null;
    const pool = this.summarizePool(snapshot, indexed, await this.livePool(snapshot, poolId));
    const entries = [...snapshot.entries.values()]
      .filter((e) => e.poolId === poolId)
      .sort((a, b) => (a.jobId < b.jobId ? 1 : -1));
    const jobs: JobSummary[] = [];
    for (const entry of entries) jobs.push(await this.summarizeJob(snapshot, entry.jobId));
    return { pool, jobs };
  }

  /** A whitehat's submissions across our pools, newest first, at most `MAX_JOBS_PER_WHITEHAT`. */
  async listJobsBy(whitehat: Hex): Promise<JobSummary[]> {
    const snapshot = await this.reads.refreshIndex();
    const who = whitehat.toLowerCase();
    const entries = [...snapshot.entries.values()]
      .filter((e) => e.whitehat.toLowerCase() === who)
      .sort((a, b) => (a.jobId < b.jobId ? 1 : -1))
      .slice(0, MAX_JOBS_PER_WHITEHAT);
    const jobs: JobSummary[] = [];
    for (const entry of entries) jobs.push(await this.summarizeJob(snapshot, entry.jobId));
    return jobs;
  }

  /** The result of each chosen job, in the given order, skipping jobs without a verdict. Reads only the index. */
  async verdictsFor(jobIds: readonly string[]): Promise<VerdictSummary[]> {
    const snapshot = await this.reads.refreshIndex();
    return jobIds.flatMap((jobId) => {
      const entry = snapshot.entries.get(jobId);
      const verdict = snapshot.jobs.get(jobId)?.verdict;
      return entry === undefined || verdict === undefined
        ? []
        : [{ jobId, poolId: entry.poolId.toString(), pass: verdict.pass }];
    });
  }

  private async summarizeJob(snapshot: ArcIndexSnapshot, jobId: bigint): Promise<JobSummary> {
    const key = jobId.toString();
    const entry = snapshot.entries.get(key);
    if (entry === undefined) throw new Error(`job ${key} is not one of our entries`);
    const indexedPool = snapshot.pools.get(entry.poolId.toString());
    if (indexedPool === undefined) throw new Error(`bounty ${entry.poolId.toString()} of job ${key} is not indexed`);
    const events = snapshot.jobs.get(key) ?? {};
    const job = await this.liveJob(snapshot, jobId);
    return {
      jobId: key,
      poolId: entry.poolId.toString(),
      whitehat: entry.whitehat,
      bond: indexedPool.bond,
      opened: { txHash: entry.txHash, blockNumber: entry.blockNumber },
      status: statusName(job.status),
      deliverable: job.deliverable,
      expiredAt: job.expiredAt,
      submitted: events.submitted ?? null,
      verdict: events.verdict ?? null,
      released: events.released ?? null,
      handover: events.handover ?? null,
    };
  }

  /** One submission with its PoC box on Sui; null when it is not an entry of our pools. */
  async getJob(jobId: bigint): Promise<JobDetail | null> {
    const snapshot = await this.reads.refreshIndex();
    if (!snapshot.entries.has(jobId.toString())) return null;
    const summary = await this.summarizeJob(snapshot, jobId);
    let box: BoxState | null = null;
    if (summary.submitted !== null) {
      const key = summary.jobId;
      if (!this.boxIdCache.has(key)) {
        this.boxIdCache.set(
          key,
          await this.reads.getSubmittedBoxId({
            jobId,
            provider: summary.submitted.provider,
            transactionHash: summary.submitted.txHash,
            blockNumber: summary.submitted.blockNumber,
          }),
        );
      }
      const boxId = this.boxIdCache.get(key) ?? null;
      if (boxId !== null) box = await this.reads.readBox(boxId);
    }
    return { ...summary, box };
  }
}

export function statusName(status: number): JobStatusName {
  return JOB_STATUS_NAMES[status] ?? "Open";
}
