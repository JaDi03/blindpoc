import {
  encodeFunctionData,
  erc20Abi,
  parseEventLogs,
  type Hex,
  type Log,
  type TransactionReceipt,
} from "viem";
import type { ArcEnvironmentConfig } from "../config.ts";
import type { SignedVerdictPayload } from "../eip712.ts";
import {
  AGENTIC_ESCROW_ABI,
  BLIND_EVALUATOR_ABI,
  BOUNTY_POOL_ABI,
  MULTICALL3_FROM_ABI,
} from "./abis.ts";

export const JobStatus = {
  Open: 0,
  Funded: 1,
  Submitted: 2,
  Completed: 3,
  Rejected: 4,
  Expired: 5,
} as const;

export type JobStatusValue = (typeof JobStatus)[keyof typeof JobStatus];

export interface ArcJob {
  readonly id: bigint;
  readonly client: Hex;
  readonly provider: Hex;
  readonly evaluator: Hex;
  readonly description: string;
  readonly budget: bigint;
  readonly expiredAt: bigint;
  readonly status: JobStatusValue;
  readonly hook: Hex;
  readonly deliverable: Hex;
  readonly fundedAt: bigint;
}

export interface ArcPool {
  readonly owner: Hex;
  readonly specHash: Hex;
  readonly payout: bigint;
  readonly bond: bigint;
  readonly evaluationFee: bigint;
  readonly funds: bigint;
  readonly feeFunds: bigint;
  readonly endTime: bigint;
  readonly jobDuration: number;
  readonly maxWinners: number;
  readonly winners: number;
  readonly active: number;
}

export interface ArcEntry {
  readonly poolId: bigint;
  readonly whitehat: Hex;
  readonly bond: bigint;
  readonly fee: bigint;
  readonly released: boolean;
}

export interface PoolCreatedEvent {
  readonly poolId: bigint;
  readonly owner: Hex;
  readonly specHash: Hex;
  readonly specUri: string;
  readonly payout: bigint;
  readonly maxWinners: bigint;
  readonly endTime: bigint;
  readonly jobDuration: bigint;
  readonly bond: bigint;
  readonly evaluationFee: bigint;
  readonly feeBudget: bigint;
  readonly blockNumber: bigint;
}

export interface EntryOpenedEvent {
  readonly poolId: bigint;
  readonly jobId: bigint;
  readonly whitehat: Hex;
  readonly blockNumber: bigint;
}

export interface CreatePoolParams {
  readonly specHash: Hex;
  readonly specUri: string;
  readonly payout: bigint;
  readonly maxWinners: bigint;
  readonly endTime: bigint;
  readonly jobDuration: bigint;
  readonly bond: bigint;
  readonly evaluationFee: bigint;
  readonly feeBudget: bigint;
}

export interface ArcPublicClientLike {
  getBlockNumber(): Promise<bigint>;
  readContract(params: {
    readonly address: Hex;
    readonly abi: readonly unknown[];
    readonly functionName: string;
    readonly args?: readonly unknown[];
  }): Promise<unknown>;
  getLogs(params: {
    readonly address: Hex;
    readonly event: unknown;
    readonly fromBlock: bigint;
    readonly toBlock: bigint;
  }): Promise<readonly Log[]>;
  waitForTransactionReceipt(params: { readonly hash: Hex }): Promise<TransactionReceipt>;
}

export interface ArcWalletClientLike {
  readonly account: { readonly address: Hex };
  writeContract(params: {
    readonly address: Hex;
    readonly abi: readonly unknown[];
    readonly functionName: string;
    readonly args?: readonly unknown[];
    readonly maxFeePerGas?: bigint;
    readonly gas?: bigint;
  }): Promise<Hex>;
}

export interface ArcTxResult {
  readonly txHash: Hex;
  readonly receipt: TransactionReceipt;
  readonly gasCostWei: bigint;
}

export interface OpenAndSubmitResult extends ArcTxResult {
  readonly jobId: bigint;
}

export interface CreatePoolResult extends ArcTxResult {
  readonly poolId: bigint;
}

export class ArcClientError extends Error {
  override readonly name = "ArcClientError";
}

function receiptGasCostWei(receipt: TransactionReceipt): bigint {
  return receipt.gasUsed * receipt.effectiveGasPrice;
}

function findAbiEvent(abi: readonly unknown[], name: string): unknown {
  const item = abi.find(
    (entry) =>
      typeof entry === "object" &&
      entry !== null &&
      "type" in entry &&
      entry.type === "event" &&
      "name" in entry &&
      entry.name === name,
  );
  if (item === undefined) {
    throw new ArcClientError(`Missing ABI event ${name}`);
  }
  return item;
}

/** Read-only Arc Testnet client enforcing <= 10,000-block log query chunks. */
export class ArcReadClient {
  readonly publicClient: ArcPublicClientLike;
  readonly config: ArcEnvironmentConfig;

  constructor(publicClient: ArcPublicClientLike, config: ArcEnvironmentConfig) {
    this.publicClient = publicClient;
    this.config = config;
  }

  async getBlockNumber(): Promise<bigint> {
    return this.publicClient.getBlockNumber();
  }

  async getJobCount(): Promise<bigint> {
    const res = await this.publicClient.readContract({
      address: this.config.escrowAddress,
      abi: AGENTIC_ESCROW_ABI,
      functionName: "jobCount",
    });
    return res as bigint;
  }

  async getJob(jobId: bigint): Promise<ArcJob> {
    const raw = (await this.publicClient.readContract({
      address: this.config.escrowAddress,
      abi: AGENTIC_ESCROW_ABI,
      functionName: "getJob",
      args: [jobId],
    })) as {
      id: bigint;
      client: Hex;
      provider: Hex;
      evaluator: Hex;
      description: string;
      budget: bigint;
      expiredAt: bigint;
      status: number;
      hook: Hex;
      deliverable: Hex;
      fundedAt: bigint;
    };
    return {
      id: raw.id,
      client: raw.client.toLowerCase() as Hex,
      provider: raw.provider.toLowerCase() as Hex,
      evaluator: raw.evaluator.toLowerCase() as Hex,
      description: raw.description,
      budget: raw.budget,
      expiredAt: raw.expiredAt,
      status: raw.status as JobStatusValue,
      hook: raw.hook.toLowerCase() as Hex,
      deliverable: raw.deliverable.toLowerCase() as Hex,
      fundedAt: raw.fundedAt,
    };
  }

  async getPoolCount(): Promise<bigint> {
    const res = await this.publicClient.readContract({
      address: this.config.bountyPoolAddress,
      abi: BOUNTY_POOL_ABI,
      functionName: "poolCount",
    });
    return res as bigint;
  }

  async getPool(poolId: bigint): Promise<ArcPool> {
    const raw = (await this.publicClient.readContract({
      address: this.config.bountyPoolAddress,
      abi: BOUNTY_POOL_ABI,
      functionName: "pools",
      args: [poolId],
    })) as readonly [Hex, Hex, bigint, bigint, bigint, bigint, bigint, bigint, number, number, number, number];
    return {
      owner: raw[0].toLowerCase() as Hex,
      specHash: raw[1].toLowerCase() as Hex,
      payout: raw[2],
      bond: raw[3],
      evaluationFee: raw[4],
      funds: raw[5],
      feeFunds: raw[6],
      endTime: raw[7],
      jobDuration: raw[8],
      maxWinners: raw[9],
      winners: raw[10],
      active: raw[11],
    };
  }

  async getEntry(jobId: bigint): Promise<ArcEntry> {
    const raw = (await this.publicClient.readContract({
      address: this.config.bountyPoolAddress,
      abi: BOUNTY_POOL_ABI,
      functionName: "entries",
      args: [jobId],
    })) as readonly [bigint, Hex, bigint, bigint, boolean];
    return {
      poolId: raw[0],
      whitehat: raw[1].toLowerCase() as Hex,
      bond: raw[2],
      fee: raw[3],
      released: raw[4],
    };
  }

  async getClaimable(account: Hex): Promise<bigint> {
    const res = await this.publicClient.readContract({
      address: this.config.bountyPoolAddress,
      abi: BOUNTY_POOL_ABI,
      functionName: "claimable",
      args: [account],
    });
    return res as bigint;
  }

  async getUsdcBalance(account: Hex): Promise<bigint> {
    const res = await this.publicClient.readContract({
      address: this.config.usdcAddress,
      abi: erc20Abi,
      functionName: "balanceOf",
      args: [account],
    });
    return res as bigint;
  }

  async getUsdcAllowance(owner: Hex, spender: Hex): Promise<bigint> {
    const res = await this.publicClient.readContract({
      address: this.config.usdcAddress,
      abi: erc20Abi,
      functionName: "allowance",
      args: [owner, spender],
    });
    return res as bigint;
  }

  async getSignerSlot(account: Hex): Promise<bigint> {
    const res = await this.publicClient.readContract({
      address: this.config.blindEvaluatorAddress,
      abi: BLIND_EVALUATOR_ABI,
      functionName: "signerSlot",
      args: [account],
    });
    return res as bigint;
  }

  async hasVoted(jobId: bigint, signer: Hex): Promise<boolean> {
    const res = await this.publicClient.readContract({
      address: this.config.blindEvaluatorAddress,
      abi: BLIND_EVALUATOR_ABI,
      functionName: "hasVoted",
      args: [jobId, signer],
    });
    return res as boolean;
  }

  async slotHasVoted(jobId: bigint, slot: bigint): Promise<boolean> {
    const res = await this.publicClient.readContract({
      address: this.config.blindEvaluatorAddress,
      abi: BLIND_EVALUATOR_ABI,
      functionName: "slotHasVoted",
      args: [jobId, slot],
    });
    return res as boolean;
  }

  async getPoolCreatedLogs(fromBlock: bigint, toBlock: bigint): Promise<readonly PoolCreatedEvent[]> {
    const logs = await this.getChunkedLogs(
      this.config.bountyPoolAddress,
      findAbiEvent(BOUNTY_POOL_ABI, "PoolCreated"),
      fromBlock,
      toBlock,
    );
    const parsed = parseEventLogs({
      abi: BOUNTY_POOL_ABI,
      eventName: "PoolCreated",
      logs: [...logs],
    });
    return parsed.map((ev) => ({
      poolId: ev.args.poolId,
      owner: ev.args.owner.toLowerCase() as Hex,
      specHash: ev.args.specHash.toLowerCase() as Hex,
      specUri: ev.args.specUri,
      payout: ev.args.payout,
      maxWinners: ev.args.maxWinners,
      endTime: ev.args.endTime,
      jobDuration: ev.args.jobDuration,
      bond: ev.args.bond,
      evaluationFee: ev.args.evaluationFee,
      feeBudget: ev.args.feeBudget,
      blockNumber: ev.blockNumber,
    }));
  }

  async getEntryOpenedLogs(fromBlock: bigint, toBlock: bigint): Promise<readonly EntryOpenedEvent[]> {
    const logs = await this.getChunkedLogs(
      this.config.bountyPoolAddress,
      findAbiEvent(BOUNTY_POOL_ABI, "EntryOpened"),
      fromBlock,
      toBlock,
    );
    const parsed = parseEventLogs({
      abi: BOUNTY_POOL_ABI,
      eventName: "EntryOpened",
      logs: [...logs],
    });
    return parsed.map((ev) => ({
      poolId: ev.args.poolId,
      jobId: ev.args.jobId,
      whitehat: ev.args.whitehat.toLowerCase() as Hex,
      blockNumber: ev.blockNumber,
    }));
  }

  private async getChunkedLogs(
    address: Hex,
    event: unknown,
    fromBlock: bigint,
    toBlock: bigint,
  ): Promise<readonly Log[]> {
    if (fromBlock > toBlock) return [];
    const maxRange = this.config.maxLogBlockRange;
    const allLogs: Log[] = [];
    for (let cursor = fromBlock; cursor <= toBlock; ) {
      const end = cursor + maxRange - 1n < toBlock ? cursor + maxRange - 1n : toBlock;
      const chunk = await this.publicClient.getLogs({
        address,
        event,
        fromBlock: cursor,
        toBlock: end,
      });
      allLogs.push(...chunk);
      cursor = end + 1n;
    }
    return allLogs;
  }
}

/** Write client for Arc Testnet contracts (`BountyPool`, `AgenticEscrow`, `BlindEvaluator`). */
export class ArcWriteClient {
  readonly read: ArcReadClient;
  readonly walletClient: ArcWalletClientLike;

  constructor(read: ArcReadClient, walletClient: ArcWalletClientLike) {
    this.read = read;
    this.walletClient = walletClient;
  }

  private async sendAndWait(params: {
    readonly address: Hex;
    readonly abi: readonly unknown[];
    readonly functionName: string;
    readonly args?: readonly unknown[];
  }): Promise<ArcTxResult> {
    const hash = await this.walletClient.writeContract({
      ...params,
      maxFeePerGas: this.read.config.minMaxFeePerGasWei,
    });
    const receipt = await this.read.publicClient.waitForTransactionReceipt({ hash });
    if (receipt.status !== "success") {
      throw new ArcClientError(`Transaction ${params.functionName} reverted (${hash})`);
    }
    return {
      txHash: hash,
      receipt,
      gasCostWei: receiptGasCostWei(receipt),
    };
  }

  async ensureUsdcAllowance(spender: Hex, requiredAmount: bigint): Promise<void> {
    if (requiredAmount === 0n) return;
    const current = await this.read.getUsdcAllowance(this.walletClient.account.address, spender);
    if (current >= requiredAmount) return;
    await this.sendAndWait({
      address: this.read.config.usdcAddress,
      abi: erc20Abi,
      functionName: "approve",
      args: [spender, requiredAmount],
    });
  }

  async createPool(params: CreatePoolParams): Promise<CreatePoolResult> {
    const totalDeposit = params.payout * params.maxWinners + params.feeBudget;
    await this.ensureUsdcAllowance(this.read.config.bountyPoolAddress, totalDeposit);
    const tx = await this.sendAndWait({
      address: this.read.config.bountyPoolAddress,
      abi: BOUNTY_POOL_ABI,
      functionName: "createPool",
      args: [
        params.specHash,
        params.specUri,
        params.payout,
        params.maxWinners,
        params.endTime,
        params.jobDuration,
        params.bond,
        params.evaluationFee,
        params.feeBudget,
      ],
    });
    const events = parseEventLogs({
      abi: BOUNTY_POOL_ABI,
      eventName: "PoolCreated",
      logs: tx.receipt.logs,
    });
    const first = events[0];
    if (first === undefined) {
      throw new ArcClientError("createPool receipt missing PoolCreated event");
    }
    return { ...tx, poolId: first.args.poolId };
  }

  /**
   * Atomically calls `BountyPool.open(poolId)` + `AgenticEscrow.submit(nextJobId, deliverable, "0x")`
   * via `Multicall3From.aggregate3`, preserving the EOA as `msg.sender` and reverting if `jobCount` races.
   */
  async openAndSubmitViaMulticall3From(
    poolId: bigint,
    deliverable: Hex,
  ): Promise<OpenAndSubmitResult> {
    const pool = await this.read.getPool(poolId);
    await this.ensureUsdcAllowance(this.read.config.bountyPoolAddress, pool.bond);
    const predictedJobId = (await this.read.getJobCount()) + 1n;

    const openCallData = encodeFunctionData({
      abi: BOUNTY_POOL_ABI,
      functionName: "open",
      args: [poolId],
    });
    const submitCallData = encodeFunctionData({
      abi: AGENTIC_ESCROW_ABI,
      functionName: "submit",
      args: [predictedJobId, deliverable, "0x"],
    });

    const tx = await this.sendAndWait({
      address: this.read.config.multicall3FromAddress,
      abi: MULTICALL3_FROM_ABI,
      functionName: "aggregate3",
      args: [
        [
          { target: this.read.config.bountyPoolAddress, allowFailure: false, callData: openCallData },
          { target: this.read.config.escrowAddress, allowFailure: false, callData: submitCallData },
        ],
      ],
    });

    const opened = parseEventLogs({
      abi: BOUNTY_POOL_ABI,
      eventName: "EntryOpened",
      logs: tx.receipt.logs,
    });
    const submitted = parseEventLogs({
      abi: AGENTIC_ESCROW_ABI,
      eventName: "JobSubmitted",
      logs: tx.receipt.logs,
    });
    const entryEv = opened[0];
    const subEv = submitted[0];
    if (entryEv === undefined || subEv === undefined) {
      throw new ArcClientError("openAndSubmit receipt missing EntryOpened or JobSubmitted event");
    }
    if (entryEv.args.jobId !== subEv.args.jobId) {
      throw new ArcClientError("openAndSubmit jobId mismatch between EntryOpened and JobSubmitted");
    }
    return { ...tx, jobId: entryEv.args.jobId };
  }

  async voteBySig(verdict: SignedVerdictPayload, signature: Hex): Promise<ArcTxResult> {
    return this.sendAndWait({
      address: this.read.config.blindEvaluatorAddress,
      abi: BLIND_EVALUATOR_ABI,
      functionName: "voteBySig",
      args: [verdict, signature],
    });
  }

  async release(jobId: bigint): Promise<ArcTxResult> {
    return this.sendAndWait({
      address: this.read.config.bountyPoolAddress,
      abi: BOUNTY_POOL_ABI,
      functionName: "release",
      args: [jobId],
    });
  }

  async claim(): Promise<ArcTxResult> {
    return this.sendAndWait({
      address: this.read.config.bountyPoolAddress,
      abi: BOUNTY_POOL_ABI,
      functionName: "claim",
      args: [],
    });
  }

  async proposeRotation(
    oldSigner: Hex,
    newSigner: Hex,
    newPayout: Hex,
    attestationDigest: Hex,
  ): Promise<ArcTxResult> {
    return this.sendAndWait({
      address: this.read.config.blindEvaluatorAddress,
      abi: BLIND_EVALUATOR_ABI,
      functionName: "proposeRotation",
      args: [oldSigner, newSigner, newPayout, attestationDigest],
    });
  }

  async applyRotation(): Promise<ArcTxResult> {
    return this.sendAndWait({
      address: this.read.config.blindEvaluatorAddress,
      abi: BLIND_EVALUATOR_ABI,
      functionName: "applyRotation",
      args: [],
    });
  }
}
