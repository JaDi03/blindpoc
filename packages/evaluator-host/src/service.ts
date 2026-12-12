import {
  ArcReadClient,
  ArcWriteClient,
  JobStatus,
  MAX_SPEC_BYTES,
  VerdictArtifactError,
  buildVerdictArtifact,
  serializeVerdictArtifact,
  verifyVerdictArtifact,
  parseDescription,
  parseSpecJson,
  parseWalrusSpecUri,
  type EnvironmentConfig,
  type PoolCreatedEvent,
  type VerifiedEnclaveIdentity,
} from "@blindpoc/core";
import { toWalrusBlobId, type WalrusReadAdapter } from "@arcadiasystems/morse-sdk";
import { keccak256, type Hex } from "viem";
import {
  EnclaveHttpClient,
  EnclaveNetworkError,
  EnclaveRejectedError,
} from "./enclave-client.ts";
import { HandoverSponsorError, type HandoverSponsor } from "./handover.ts";
import { type HostLogger } from "./logger.ts";
import {
  SealNetworkError,
  type SealKeyFetcher,
  fetchKeysWithRetry,
} from "./seal-fetcher.ts";
import { DailySpendGuard } from "./spend-guard.ts";
import { type HostState, loadHostState, saveHostState, utcDateKey } from "./state.ts";
import { type PocSource } from "./sui-poc-source.ts";
import { type VerdictPublisher } from "./verdict-publisher.ts";

const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";
const DEFAULT_ESTIMATED_TX_WEI = 5_000_000_000_000_000n;

export interface HostServiceDeps {
  readonly config: EnvironmentConfig;
  readonly enclaveIdentity: VerifiedEnclaveIdentity;
  readonly arcRead: ArcReadClient;
  readonly arcWrite: ArcWriteClient;
  readonly enclaveClient: EnclaveHttpClient;
  readonly sealFetcher: SealKeyFetcher;
  readonly pocSource: PocSource;
  readonly specWalrusReader: Pick<WalrusReadAdapter, "readBlob">;
  readonly logger: HostLogger;
  /** Pays and co-signs the client's access after payment; without it no handover is attempted. */
  readonly handoverSponsor?: HandoverSponsor;
  /** Stores public verdicts on Walrus once Arc settles them; without it nothing is published. */
  readonly verdictPublisher?: VerdictPublisher;
  readonly estimatedTxCostWei?: bigint;
  readonly sleep?: (ms: number) => Promise<void>;
}

interface CachedPoolMeta {
  readonly poolId: bigint;
  readonly specHash: Hex;
  readonly specUri: string;
}

/**
 * Idempotent host orchestrator (no listening ports). Polls Arc for submitted jobs in
 * `<= 10,000`-block chunks, fetches Seal keys, calls the colocated loopback enclave,
 * and submits `voteBySig` + `release` while persisting progress across restarts.
 */
export class EvaluatorHostService {
  readonly config: EnvironmentConfig;
  readonly enclaveIdentity: VerifiedEnclaveIdentity;
  readonly arcRead: ArcReadClient;
  readonly arcWrite: ArcWriteClient;
  readonly enclaveClient: EnclaveHttpClient;
  readonly sealFetcher: SealKeyFetcher;
  readonly pocSource: PocSource;
  readonly specWalrusReader: Pick<WalrusReadAdapter, "readBlob">;
  readonly logger: HostLogger;
  readonly handoverSponsor: HandoverSponsor | undefined;
  readonly verdictPublisher: VerdictPublisher | undefined;
  readonly spendGuard: DailySpendGuard;
  readonly estimatedTxCostWei: bigint;
  readonly sleep: (ms: number) => Promise<void>;

  private readonly poolCache = new Map<string, CachedPoolMeta>();
  private readonly specJsonCache = new Map<string, string>();
  private state: HostState | null = null;
  private timer: NodeJS.Timeout | null = null;
  private stopped = false;
  private polling = false;

  constructor(deps: HostServiceDeps) {
    this.config = deps.config;
    this.enclaveIdentity = deps.enclaveIdentity;
    this.arcRead = deps.arcRead;
    this.arcWrite = deps.arcWrite;
    this.enclaveClient = deps.enclaveClient;
    this.sealFetcher = deps.sealFetcher;
    this.pocSource = deps.pocSource;
    this.specWalrusReader = deps.specWalrusReader;
    this.logger = deps.logger;
    this.handoverSponsor = deps.handoverSponsor;
    this.verdictPublisher = deps.verdictPublisher;
    this.spendGuard = new DailySpendGuard(deps.config.host.maxDailySpendWei);
    this.estimatedTxCostWei = deps.estimatedTxCostWei ?? DEFAULT_ESTIMATED_TX_WEI;
    this.sleep =
      deps.sleep ??
      ((ms: number) => new Promise((resolve) => setTimeout(resolve, ms)));
  }

  private async hydrateUsedFileIdsFromChain(state: HostState): Promise<void> {
    if (this.pocSource.listFinalizedBoxBindings === undefined) return;
    const chainBindings = await this.pocSource.listFinalizedBoxBindings(
      this.enclaveIdentity.enclaveSuiAddress,
    );
    const signerSlot = await this.arcRead.getSignerSlot(this.enclaveIdentity.enclaveEvmAddress);
    let hydrated = false;
    for (const [boxId, boundJobId] of Object.entries(chainBindings)) {
      if (boxId in state.usedFileIds) continue;
      const jobId = BigInt(boundJobId);
      const job = await this.arcRead.getJob(jobId);
      const alreadyVoted =
        job.status !== JobStatus.Submitted ||
        (await this.arcRead.hasVoted(jobId, this.enclaveIdentity.enclaveEvmAddress)) ||
        (signerSlot > 0n && (await this.arcRead.slotHasVoted(jobId, signerSlot)));
      if (alreadyVoted) {
        state.usedFileIds[boxId] = boundJobId;
        hydrated = true;
      }
    }
    if (hydrated) {
      await this.persistState(state);
    }
  }

  /** Records the PocBox each pool job's provider named in its own `submit` transaction. */
  private async recordSubmittedBoxes(
    state: HostState,
    fromBlock: bigint,
    toBlock: bigint,
  ): Promise<void> {
    const submitted = await this.arcRead.getJobSubmittedLogs(fromBlock, toBlock);
    for (const ev of submitted) {
      const key = ev.jobId.toString();
      // only jobs of our pool; the escrow is shared, so other jobs are skipped without a lookup
      if (!state.activeJobIds.includes(key) || key in state.jobBoxIds) continue;
      const boxId = await this.arcRead.getSubmittedBoxId(ev);
      if (boxId === null) {
        this.logger.warn({ event: "submit_without_box", jobId: key });
        continue;
      }
      state.jobBoxIds[key] = boxId;
    }
  }

  private async ensureState(): Promise<HostState> {
    this.state ??= await loadHostState(
      this.config.host.stateFilePath,
      this.config.host.arcStartBlock,
    );
    return this.state;
  }

  private async persistState(state: HostState): Promise<void> {
    await saveHostState(this.config.host.stateFilePath, state);
  }

  /** Runs a single deterministic poll-and-settle cycle. Safe to call directly in tests. */
  async pollOnce(): Promise<void> {
    if (this.polling) return;
    this.polling = true;
    try {
      const state = await this.ensureState();
      if (
        Object.keys(state.usedFileIds).length === 0 &&
        this.pocSource.listFinalizedBoxBindings !== undefined
      ) {
        await this.hydrateUsedFileIdsFromChain(state);
      }
      const latestBlock = await this.arcRead.getBlockNumber();
      const lastScanned = BigInt(state.lastScannedBlock);
      const fromBlock = lastScanned === 0n ? this.config.host.arcStartBlock : lastScanned + 1n;
      // one log range per cycle: after downtime the backlog is read in steps the RPC accepts
      const rangeEnd = fromBlock + this.config.arc.maxLogBlockRange - 1n;
      const toBlock = rangeEnd < latestBlock ? rangeEnd : latestBlock;

      const candidateJobIds = new Set<bigint>();
      for (const activeId of state.activeJobIds) {
        if (!(activeId in state.completedJobs)) {
          candidateJobIds.add(BigInt(activeId));
        }
      }
      for (const pendingJobId of Object.keys(state.pendingVotes)) {
        candidateJobIds.add(BigInt(pendingJobId));
      }

      if (fromBlock <= toBlock) {
        const poolEvents = await this.arcRead.getPoolCreatedLogs(fromBlock, toBlock);
        this.recordPoolEvents(poolEvents);
        const entryEvents = await this.arcRead.getEntryOpenedLogs(fromBlock, toBlock);
        for (const ev of entryEvents) {
          const key = ev.jobId.toString();
          if (!(key in state.completedJobs)) {
            candidateJobIds.add(ev.jobId);
            if (!state.activeJobIds.includes(key)) {
              state.activeJobIds.push(key);
            }
          }
        }
        await this.recordSubmittedBoxes(state, fromBlock, toBlock);
      }

      // Process in ascending jobId order so earliest job claims a fileId first (A-01).
      const sortedJobIds = [...candidateJobIds].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      for (const jobId of sortedJobIds) {
        try {
          await this.processJob(jobId, state);
        } catch (err) {
          // one failing job must not hold back the others or the handovers of paid jobs
          this.logger.warn({
            event: "job_processing_failed",
            jobId: jobId.toString(),
            errorCode: err instanceof Error ? err.name : "UnknownError",
            message: err instanceof Error ? err.message : "job processing error",
          });
        }
      }
      await this.processHandovers(state);
      await this.publishVerdicts(state);

      if (toBlock >= lastScanned) {
        state.lastScannedBlock = toBlock.toString();
        await this.persistState(state);
      }
    } finally {
      this.polling = false;
    }
  }

  start(): void {
    if (this.timer !== null) return;
    this.stopped = false;
    const scheduleNext = () => {
      if (this.stopped) return;
      this.timer = setTimeout(() => {
        void this.pollOnce()
          .catch((err: unknown) => {
            this.logger.error({
              event: "poll_cycle_failed",
              message: err instanceof Error ? err.message : "unknown poll error",
            });
          })
          .finally(() => {
            scheduleNext();
          });
      }, this.config.host.pollIntervalMs);
    };
    void this.pollOnce()
      .catch((err: unknown) => {
        this.logger.error({
          event: "initial_poll_failed",
          message: err instanceof Error ? err.message : "unknown initial poll error",
        });
      })
      .finally(() => {
        scheduleNext();
      });
  }

  async stop(): Promise<void> {
    this.stopped = true;
    if (this.timer !== null) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    while (this.polling) {
      await this.sleep(25);
    }
  }

  private recordPoolEvents(events: readonly PoolCreatedEvent[]): void {
    for (const ev of events) {
      this.poolCache.set(ev.poolId.toString(), {
        poolId: ev.poolId,
        specHash: ev.specHash,
        specUri: ev.specUri,
      });
    }
  }

  private async resolvePoolSpecJson(poolId: bigint, expectedSpecHash: Hex): Promise<string> {
    const poolKey = poolId.toString();
    const cachedSpec = this.specJsonCache.get(poolKey);
    if (cachedSpec !== undefined) {
      return cachedSpec;
    }

    let meta = this.poolCache.get(poolKey);
    if (meta === undefined) {
      const latest = await this.arcRead.getBlockNumber();
      const events = await this.arcRead.getPoolCreatedLogs(this.config.host.arcStartBlock, latest);
      this.recordPoolEvents(events);
      meta = this.poolCache.get(poolKey);
    }
    if (meta === undefined) {
      throw new EnclaveRejectedError(`PoolCreated event not found for pool ${poolKey}`);
    }
    if (meta.specHash.toLowerCase() !== expectedSpecHash.toLowerCase()) {
      throw new EnclaveRejectedError(`Pool ${poolKey} specHash mismatch`);
    }

    const blobId = parseWalrusSpecUri(meta.specUri);
    const bytes = await this.specWalrusReader.readBlob(toWalrusBlobId(blobId));
    if (bytes.byteLength === 0 || bytes.byteLength > MAX_SPEC_BYTES) {
      throw new EnclaveRejectedError(`Spec blob for pool ${poolKey} exceeds size limits`);
    }
    const actualHash = keccak256(bytes).toLowerCase() as Hex;
    if (actualHash !== expectedSpecHash.toLowerCase()) {
      throw new EnclaveRejectedError(`Spec blob keccak256 mismatch for pool ${poolKey}`);
    }
    const specJson = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    // Validate v2.2 spec schema locally before sending to the enclave.
    parseSpecJson(specJson);
    this.specJsonCache.set(poolKey, specJson);
    return specJson;
  }

  private removeActiveJob(state: HostState, jobKey: string): void {
    const idx = state.activeJobIds.indexOf(jobKey);
    if (idx !== -1) state.activeJobIds.splice(idx, 1);
  }

  private async processJob(jobId: bigint, state: HostState): Promise<void> {
    const jobKey = jobId.toString();
    if (jobKey in state.completedJobs) {
      this.removeActiveJob(state, jobKey);
      return;
    }

    const entry = await this.arcRead.getEntry(jobId);
    const job = await this.arcRead.getJob(jobId);

    // Enforce A-01: only evaluate jobs opened through our deployed BountyPool targeting our BlindEvaluator.
    if (
      entry.whitehat === ZERO_ADDRESS ||
      job.client !== this.config.arc.bountyPoolAddress.toLowerCase() ||
      job.evaluator !== this.config.arc.blindEvaluatorAddress.toLowerCase()
    ) {
      this.removeActiveJob(state, jobKey);
      return;
    }

    if (entry.released) {
      Reflect.deleteProperty(state.pendingVotes, jobKey);
      this.removeActiveJob(state, jobKey);
      state.completedJobs[jobKey] = {
        verdictHash: state.completedJobs[jobKey]?.verdictHash ?? `0x${"00".repeat(32)}`,
        pass: job.status === JobStatus.Completed,
        released: true,
      };
      await this.persistState(state);
      return;
    }

    // If job already reached a terminal status on-chain, just finish release().
    if (
      job.status === JobStatus.Completed ||
      job.status === JobStatus.Rejected ||
      job.status === JobStatus.Expired
    ) {
      await this.releaseIfNeeded(jobId, job.status === JobStatus.Completed, state);
      return;
    }

    if (job.status !== JobStatus.Submitted) {
      return;
    }

    const signerSlot = await this.arcRead.getSignerSlot(this.enclaveIdentity.enclaveEvmAddress);
    const alreadyVoted =
      (await this.arcRead.hasVoted(jobId, this.enclaveIdentity.enclaveEvmAddress)) ||
      (signerSlot > 0n && (await this.arcRead.slotHasVoted(jobId, signerSlot)));

    if (!alreadyVoted) {
      let pending = state.pendingVotes[jobKey];
      const currentSigner = this.enclaveIdentity.enclaveEvmAddress.toLowerCase();
      if (pending !== undefined && pending.signer?.toLowerCase() !== currentSigner) {
        // a vote signed by a rotated-out enclave can never land, so the PoC is evaluated again
        Reflect.deleteProperty(state.pendingVotes, jobKey);
        Reflect.deleteProperty(state.usedFileIds, pending.fileId);
        await this.persistState(state);
        this.logger.warn({ event: "stale_pending_vote_discarded", jobId: jobKey, fileId: pending.fileId });
        pending = undefined;
      }
      if (pending === undefined) {
        const evaluated = await this.evaluateJobOnEnclave(jobId, entry.poolId, job.description, job.deliverable, state);
        if (evaluated === null) return;
        pending = evaluated;
      }

      this.spendGuard.assertCanSpend(state, this.estimatedTxCostWei);
      const voteTx = await this.arcWrite.voteBySig(
        {
          jobId: BigInt(pending.verdict.jobId),
          deliverable: pending.verdict.deliverable,
          descriptionHash: pending.verdict.descriptionHash,
          pass: pending.verdict.pass,
          verdictHash: pending.verdict.verdictHash,
        },
        pending.signature,
      );
      const spentToday = this.spendGuard.recordSpend(state, voteTx.gasCostWei);
      Reflect.deleteProperty(state.pendingVotes, jobKey);
      await this.persistState(state);

      this.logger.info({
        event: "vote_submitted",
        jobId: jobKey,
        poolId: entry.poolId.toString(),
        fileId: pending.fileId,
        pass: pending.verdict.pass,
        verdictHash: pending.verdict.verdictHash,
        txHash: voteTx.txHash,
        spentTodayWei: spentToday.toString(),
      });
    } else {
      Reflect.deleteProperty(state.pendingVotes, jobKey);
      await this.persistState(state);
    }

    const updatedJob = await this.arcRead.getJob(jobId);
    if (
      updatedJob.status === JobStatus.Completed ||
      updatedJob.status === JobStatus.Rejected
    ) {
      await this.releaseIfNeeded(
        jobId,
        updatedJob.status === JobStatus.Completed,
        state,
      );
    }
  }

  private async releaseIfNeeded(
    jobId: bigint,
    pass: boolean,
    state: HostState,
  ): Promise<void> {
    const jobKey = jobId.toString();
    const entry = await this.arcRead.getEntry(jobId);
    if (!entry.released) {
      this.spendGuard.assertCanSpend(state, this.estimatedTxCostWei);
      const relTx = await this.arcWrite.release(jobId);
      const spentToday = this.spendGuard.recordSpend(state, relTx.gasCostWei);
      this.logger.info({
        event: "entry_released",
        jobId: jobKey,
        poolId: entry.poolId.toString(),
        pass,
        txHash: relTx.txHash,
        spentTodayWei: spentToday.toString(),
      });
    }
    Reflect.deleteProperty(state.pendingVotes, jobKey);
    this.removeActiveJob(state, jobKey);
    state.completedJobs[jobKey] = {
      verdictHash: state.completedJobs[jobKey]?.verdictHash ?? `0x${"00".repeat(32)}`,
      pass,
      released: true,
    };
    await this.persistState(state);
  }

  private async evaluateJobOnEnclave(
    jobId: bigint,
    poolId: bigint,
    description: string,
    deliverable: Hex,
    state: HostState,
  ): Promise<HostState["pendingVotes"][string] | null> {
    const jobKey = jobId.toString();
    let parsedDesc: ReturnType<typeof parseDescription>;
    try {
      parsedDesc = parseDescription(description);
    } catch (err) {
      this.logger.warn({
        event: "job_description_invalid",
        jobId: jobKey,
        message: err instanceof Error ? err.message : "invalid description",
      });
      return null;
    }

    if (parsedDesc.poolId !== poolId) {
      this.logger.warn({
        event: "job_pool_mismatch",
        jobId: jobKey,
        poolId: poolId.toString(),
      });
      return null;
    }

    let specJson: string;
    try {
      specJson = await this.resolvePoolSpecJson(poolId, parsedDesc.specHash);
    } catch (err) {
      this.logger.warn({
        event: "spec_resolution_failed",
        jobId: jobKey,
        poolId: poolId.toString(),
        message: err instanceof Error ? err.message : "spec load error",
      });
      return null;
    }

    const boxId = state.jobBoxIds[jobKey];
    if (boxId === undefined) {
      return null;
    }

    const candidates = await this.pocSource.findCandidatesForJob({
      jobId,
      boxId,
      enclaveSuiAddress: this.enclaveIdentity.enclaveSuiAddress,
      usedFileIds: state.usedFileIds,
      requireDurableBlob: true,
    });

    if (candidates.length === 0) {
      return null;
    }

    for (const candidate of candidates) {
      if (candidate.fileId in state.usedFileIds) {
        continue;
      }
      try {
        const initRes = await this.callWithNetworkRetry(() =>
          this.enclaveClient.initSealFetch(
            {
              fileId: candidate.fileId,
              initialSharedVersion: candidate.initialSharedVersion,
              sealId: candidate.sealId,
            },
            this.enclaveIdentity.enclaveSuiAddress,
          ),
        );

        const sealResponses = await fetchKeysWithRetry(
          this.sealFetcher,
          initRes.encodedRequest,
          {
            clockSkewRetryDelayMs: this.config.host.clockSkewRetryDelayMs,
            sleep: this.sleep,
          },
        );

        const evalRes = await this.enclaveClient.evaluate(
          {
            jobId: jobKey,
            description,
            deliverable,
            specJson,
            sealRequestId: initRes.requestId,
            encryptedPoc: candidate.encryptedPocHex,
            sealResponses,
            chainId: this.config.arc.chainId,
            verifyingContract: this.config.arc.blindEvaluatorAddress,
          },
          this.enclaveIdentity.enclaveEvmAddress,
        );

        const pendingVote: HostState["pendingVotes"][string] = {
          fileId: candidate.fileId,
          verdict: {
            jobId: jobKey,
            deliverable,
            descriptionHash: evalRes.descriptionHash,
            pass: evalRes.verdict.pass,
            verdictHash: evalRes.verdictHash,
          },
          signature: evalRes.signature,
          signer: this.enclaveIdentity.enclaveEvmAddress,
        };
        state.usedFileIds[candidate.fileId] = jobKey;
        state.pendingVotes[jobKey] = pendingVote;
        if (this.verdictPublisher !== undefined) {
          state.unpublishedVerdicts[jobKey] = buildVerdictArtifact({
            chainId: this.config.arc.chainId,
            verifyingContract: this.config.arc.blindEvaluatorAddress,
            verdict: evalRes.verdict,
            descriptionHash: evalRes.descriptionHash,
            signature: evalRes.signature,
          });
        }
        await this.persistState(state);

        this.logger.info({
          event: "enclave_evaluated",
          jobId: jobKey,
          poolId: poolId.toString(),
          fileId: candidate.fileId,
          pass: evalRes.verdict.pass,
          verdictHash: evalRes.verdictHash,
        });
        return pendingVote;
      } catch (err) {
        if (err instanceof EnclaveRejectedError) {
          // Never retry enclave rejections on the same candidate; log sanitized error and stop.
          this.logger.warn({
            event: "enclave_rejected_candidate",
            jobId: jobKey,
            fileId: candidate.fileId,
            errorCode: err.name,
            message: err.message,
          });
          continue;
        }
        if (err instanceof SealNetworkError || err instanceof EnclaveNetworkError) {
          this.logger.warn({
            event: "transient_evaluation_error",
            jobId: jobKey,
            fileId: candidate.fileId,
            errorCode: err.name,
            message: err.message,
          });
          return null;
        }
        this.logger.warn({
          event: "candidate_evaluation_failed",
          jobId: jobKey,
          fileId: candidate.fileId,
          errorCode: err instanceof Error ? err.name : "UnknownError",
          message: err instanceof Error ? err.message : "evaluation error",
        });
      }
    }

    return null;
  }

  /**
   * Publishes signed verdicts on Walrus once Arc settled exactly that verdict. Runs after votes and
   * handovers and uploads at most one verdict per poll, each with a time limit, so a slow or failing
   * Walrus delays the next poll by one bounded upload at most.
   */
  private async publishVerdicts(state: HostState): Promise<void> {
    const publisher = this.verdictPublisher;
    if (publisher === undefined) return;
    for (const [jobKey, artifact] of Object.entries(state.unpublishedVerdicts)) {
      let uploaded = false;
      try {
        const settledKey = await this.arcRead.getSettledKey(BigInt(jobKey));
        if (/^0x0{64}$/.test(settledKey)) continue;
        const bytes = serializeVerdictArtifact(artifact);
        try {
          await verifyVerdictArtifact(bytes, {
            settledKey,
            chainId: this.config.arc.chainId,
            verifyingContract: this.config.arc.blindEvaluatorAddress,
          });
        } catch (err) {
          if (!(err instanceof VerdictArtifactError)) throw err;
          // Arc settled another verdict, or this one is malformed: it is never published
          Reflect.deleteProperty(state.unpublishedVerdicts, jobKey);
          await this.persistState(state);
          this.logger.warn({ event: "verdict_not_published", jobId: jobKey, message: err.message });
          continue;
        }

        const today = utcDateKey();
        if (state.dailyVerdicts.dateUtc !== today) state.dailyVerdicts = { dateUtc: today, count: 0 };
        if (state.dailyVerdicts.count >= this.config.host.maxDailyVerdicts) return;
        // the attempt is counted before it is paid for, so failures also stay under the cap
        state.dailyVerdicts = { dateUtc: today, count: state.dailyVerdicts.count + 1 };
        await this.persistState(state);

        uploaded = true;
        const published = await publisher.publish(bytes);
        state.publishedVerdicts[jobKey] = published;
        Reflect.deleteProperty(state.unpublishedVerdicts, jobKey);
        await this.persistState(state);
        this.logger.info({ event: "verdict_published", jobId: jobKey, blobId: published.blobId });
      } catch (err) {
        this.logger.warn({
          event: "verdict_publish_failed",
          jobId: jobKey,
          errorCode: err instanceof Error ? err.name : "UnknownError",
          message: err instanceof Error ? err.message : "verdict publish error",
        });
      }
      if (uploaded) return;
    }
  }

  /** Gives the pool owner access to each paid PoC once, through the enclave's `/handover`. */
  private async processHandovers(state: HostState): Promise<void> {
    const sponsor = this.handoverSponsor;
    if (sponsor === undefined) return;
    for (const [jobKey, record] of Object.entries(state.completedJobs)) {
      if (
        !record.pass ||
        !record.released ||
        record.handoverDigest !== undefined ||
        record.handoverError !== undefined
      ) {
        continue;
      }
      try {
        const boxId = state.jobBoxIds[jobKey];
        if (boxId === undefined) {
          throw new EnclaveRejectedError("no PocBox recorded for the paid job");
        }
        const digest = await this.handOverJob(BigInt(jobKey), boxId, sponsor);
        state.completedJobs[jobKey] = { ...record, handoverDigest: digest };
        await this.persistState(state);
        this.logger.info({ event: "handover_submitted", jobId: jobKey, fileId: boxId, txHash: digest });
      } catch (err) {
        const permanent =
          err instanceof EnclaveRejectedError ||
          (err instanceof HandoverSponsorError && err.permanent);
        const message = err instanceof Error ? err.message : "handover error";
        if (!permanent) {
          this.logger.warn({ event: "handover_retry_later", jobId: jobKey, message });
          continue;
        }
        state.completedJobs[jobKey] = { ...record, handoverError: message };
        await this.persistState(state);
        this.logger.warn({ event: "handover_failed", jobId: jobKey, message });
      }
    }
  }

  private async handOverJob(jobId: bigint, boxId: string, sponsor: HandoverSponsor): Promise<string> {
    const enclaveSuiAddress = this.enclaveIdentity.enclaveSuiAddress;
    const job = await this.arcRead.getJob(jobId);
    if (job.status !== JobStatus.Completed) {
      throw new EnclaveRejectedError("job is not Completed on Arc");
    }
    const entry = await this.arcRead.getEntry(jobId);
    const parsedDesc = parseDescription(job.description);
    const specJson = await this.resolvePoolSpecJson(entry.poolId, parsedDesc.specHash);
    // the box was already used for the verdict, so it is looked up again without the used-box filter
    const [candidate] = await this.pocSource.findCandidatesForJob({
      jobId,
      boxId,
      enclaveSuiAddress,
      usedFileIds: {},
      requireDurableBlob: false,
    });
    if (candidate === undefined) {
      throw new EnclaveRejectedError("PocBox of the paid job was not found");
    }

    // gas first: a Seal session is only opened when the handover can be paid for
    const gas = await sponsor.prepareGas();
    const initRes = await this.callWithNetworkRetry(() =>
      this.enclaveClient.initSealFetch(
        {
          fileId: candidate.fileId,
          initialSharedVersion: candidate.initialSharedVersion,
          sealId: candidate.sealId,
        },
        enclaveSuiAddress,
      ),
    );
    const sealResponses = await fetchKeysWithRetry(this.sealFetcher, initRes.encodedRequest, {
      clockSkewRetryDelayMs: this.config.host.clockSkewRetryDelayMs,
      sleep: this.sleep,
    });
    const res = await this.enclaveClient.handover(
      {
        jobId: jobId.toString(),
        description: job.description,
        specJson,
        fileId: candidate.fileId,
        initialSharedVersion: candidate.initialSharedVersion,
        sealRequestId: initRes.requestId,
        encryptedPoc: candidate.encryptedPocHex,
        sealResponses,
        gasSponsor: gas.gasSponsor,
        gasObjects: gas.gasObjects,
        gasPrice: gas.gasPrice,
        gasBudget: gas.gasBudget,
        expirationEpoch: gas.expirationEpoch,
      },
      enclaveSuiAddress,
    );
    return sponsor.cosignAndExecute(res.txBytes, res.enclaveSignature, {
      enclaveSuiAddress,
      pocBoxPackageId: this.config.sui.pocBoxPackageId,
      gas,
    });
  }

  private async callWithNetworkRetry<T>(fn: () => Promise<T>): Promise<T> {
    const maxRetries = 2;
    for (let attempt = 0; ; attempt += 1) {
      try {
        return await fn();
      } catch (err) {
        if (!(err instanceof EnclaveNetworkError) || attempt >= maxRetries) {
          throw err;
        }
        await this.sleep(300 * 2 ** attempt);
      }
    }
  }
}
