import { parseAbi, parseEventLogs, type Hex, type Log } from "viem";

/** Events the web follows, from `BountyPool.sol`, `BlindEvaluator.sol` and the escrow. */
export const INDEXED_EVENTS = parseAbi([
  "event PoolCreated(uint256 indexed poolId, address indexed owner, bytes32 specHash, string specUri, uint256 payout, uint256 maxWinners, uint256 endTime, uint256 jobDuration, uint256 bond, uint256 evaluationFee, uint256 feeBudget)",
  "event EntryOpened(uint256 indexed poolId, uint256 indexed jobId, address indexed whitehat)",
  "event EntryReleased(uint256 indexed poolId, uint256 indexed jobId, uint8 status)",
  "event Verdict(uint256 indexed jobId, bool pass, bytes32 verdictHash)",
  "event AccessHandedOver(uint256 indexed jobId, address indexed signer, bytes32 suiDigest)",
  "event JobSubmitted(uint256 indexed jobId, address indexed provider, bytes32 deliverable)",
]);

export interface ChainRef {
  readonly txHash: Hex;
  readonly blockNumber: bigint;
}

export interface IndexedPool extends ChainRef {
  readonly poolId: bigint;
  readonly owner: Hex;
  readonly specHash: Hex;
  readonly specUri: string;
  /** Bond each submission locks; fixed when the bounty is created. */
  readonly bond: bigint;
}

export interface IndexedEntry extends ChainRef {
  readonly poolId: bigint;
  readonly jobId: bigint;
  readonly whitehat: Hex;
}

export interface IndexedJobEvents {
  submitted?: ChainRef & { readonly provider: Hex };
  verdict?: ChainRef & { readonly pass: boolean; readonly verdictHash: Hex };
  handover?: ChainRef & { readonly suiDigest: Hex };
  released?: ChainRef;
}

export interface ArcIndexSnapshot {
  readonly scannedTo: bigint;
  /** When the last full refresh ended, or null before the first one. */
  readonly refreshedAt: number | null;
  readonly pools: ReadonlyMap<string, IndexedPool>;
  readonly entries: ReadonlyMap<string, IndexedEntry>;
  readonly jobs: ReadonlyMap<string, IndexedJobEvents>;
}

/** The two RPC reads the index needs, so tests can replace the network. */
export interface ArcLogSource {
  getBlockNumber(): Promise<bigint>;
  getLogs(params: { address: readonly Hex[]; fromBlock: bigint; toBlock: bigint }): Promise<readonly Log[]>;
}

export interface ArcIndexConfig {
  readonly bountyPoolAddress: Hex;
  readonly blindEvaluatorAddress: Hex;
  readonly escrowAddress: Hex;
  /** Block the BountyPool was deployed in; nothing before it is ours. */
  readonly startBlock: bigint;
  readonly maxLogBlockRange: bigint;
  /** Shortest time between two network refreshes, whatever the number of visitors. */
  readonly minRefreshMs: number;
}

const ref = (log: { transactionHash: Hex | null; blockNumber: bigint | null }): ChainRef => ({
  txHash: log.transactionHash ?? "0x",
  blockNumber: log.blockNumber ?? 0n,
});

/**
 * Incremental index of our Arc events. Each refresh reads only blocks after the last one read,
 * at most once per `minRefreshMs`, and concurrent callers share one refresh.
 */
export class ArcIndex {
  private scannedTo: bigint;
  private refreshedAt: number | null = null;
  private inFlight: Promise<void> | null = null;
  private readonly pools = new Map<string, IndexedPool>();
  private readonly entries = new Map<string, IndexedEntry>();
  private readonly jobs = new Map<string, IndexedJobEvents>();

  private readonly source: ArcLogSource;
  private readonly config: ArcIndexConfig;
  private readonly now: () => number;

  constructor(source: ArcLogSource, config: ArcIndexConfig, now: () => number = Date.now) {
    this.source = source;
    this.config = config;
    this.now = now;
    this.scannedTo = config.startBlock - 1n;
  }

  /** Brings the index up to the chain head unless it was refreshed recently. */
  async refresh(): Promise<ArcIndexSnapshot> {
    if (this.refreshedAt === null || this.now() - this.refreshedAt >= this.config.minRefreshMs) {
      this.inFlight ??= this.scan().finally(() => {
        this.inFlight = null;
      });
      await this.inFlight;
    }
    return this.snapshot();
  }

  snapshot(): ArcIndexSnapshot {
    return {
      scannedTo: this.scannedTo,
      refreshedAt: this.refreshedAt,
      pools: this.pools,
      entries: this.entries,
      jobs: this.jobs,
    };
  }

  private job(jobId: bigint): IndexedJobEvents {
    const key = jobId.toString();
    let events = this.jobs.get(key);
    if (events === undefined) {
      events = {};
      this.jobs.set(key, events);
    }
    return events;
  }

  private async scan(): Promise<void> {
    const head = await this.source.getBlockNumber();
    const { bountyPoolAddress, blindEvaluatorAddress, escrowAddress, maxLogBlockRange } = this.config;
    const addresses = [bountyPoolAddress, blindEvaluatorAddress, escrowAddress].map((a) => a.toLowerCase());
    for (let from = this.scannedTo + 1n; from <= head; ) {
      const to = from + maxLogBlockRange - 1n < head ? from + maxLogBlockRange - 1n : head;
      const logs = await this.source.getLogs({ address: addresses as Hex[], fromBlock: from, toBlock: to });
      this.apply(logs, addresses);
      // advance only after a whole chunk is applied, so a failure retries that chunk next time
      this.scannedTo = to;
      from = to + 1n;
    }
    this.refreshedAt = this.now();
  }

  private apply(logs: readonly Log[], [pool, evaluator, escrow]: string[]): void {
    const sorted = [...logs].sort((a, b) =>
      a.blockNumber === b.blockNumber
        ? (a.logIndex ?? 0) - (b.logIndex ?? 0)
        : (a.blockNumber ?? 0n) < (b.blockNumber ?? 0n)
          ? -1
          : 1,
    );
    for (const ev of parseEventLogs({ abi: INDEXED_EVENTS, logs: sorted, strict: true })) {
      const from = ev.address.toLowerCase();
      switch (ev.eventName) {
        case "PoolCreated":
          if (from !== pool) break;
          this.pools.set(ev.args.poolId.toString(), {
            ...ref(ev),
            poolId: ev.args.poolId,
            owner: ev.args.owner.toLowerCase() as Hex,
            specHash: ev.args.specHash.toLowerCase() as Hex,
            specUri: ev.args.specUri,
            bond: ev.args.bond,
          });
          break;
        case "EntryOpened":
          if (from !== pool) break;
          this.entries.set(ev.args.jobId.toString(), {
            ...ref(ev),
            poolId: ev.args.poolId,
            jobId: ev.args.jobId,
            whitehat: ev.args.whitehat.toLowerCase() as Hex,
          });
          break;
        case "EntryReleased":
          if (from === pool) this.job(ev.args.jobId).released = ref(ev);
          break;
        case "Verdict":
          if (from === evaluator) {
            this.job(ev.args.jobId).verdict = {
              ...ref(ev),
              pass: ev.args.pass,
              verdictHash: ev.args.verdictHash.toLowerCase() as Hex,
            };
          }
          break;
        case "AccessHandedOver":
          if (from === evaluator) {
            this.job(ev.args.jobId).handover = { ...ref(ev), suiDigest: ev.args.suiDigest.toLowerCase() as Hex };
          }
          break;
        case "JobSubmitted":
          // the escrow is shared: keep only jobs that one of our pools opened
          if (from === escrow && this.entries.has(ev.args.jobId.toString())) {
            this.job(ev.args.jobId).submitted = { ...ref(ev), provider: ev.args.provider.toLowerCase() as Hex };
          }
          break;
      }
    }
  }
}
