import {
  AGENTIC_ESCROW_ABI,
  BOUNTY_POOL_ABI,
  MULTICALL3_FROM_ABI,
  buildPoc,
  EnclaveIdentityError,
  buildPocBoxSealIdWithNonce,
  verifyEnclaveIdentity,
  type PocStep,
} from "@blindpoc/core/browser";
import { SealClient } from "@mysten/seal";
import { SuiGrpcClient } from "@mysten/sui/grpc";
import { Ed25519Keypair } from "@mysten/sui/keypairs/ed25519";
import { fromBase64, toBase64 } from "@mysten/sui/utils";
import { bytesToHex, encodeFunctionData, erc20Abi, parseEventLogs, type Hex } from "viem";
import type { Config } from "wagmi";
import { getConnection, readContract, switchChain, waitForTransactionReceipt, writeContract } from "wagmi/actions";
import { PUBLIC_NETWORK } from "../../config/public-network.mjs";
import {
  blobRequestMessage,
  type ExecuteResponse,
  type PreparedBlobResponse,
  type PreparedTxResponse,
  type SubmitConfigResponse,
  type SubmitErrorResponse,
  type SubmitPublicConfig,
} from "../../lib/submit-protocol.ts";
import { pinnedChain } from "../../config/pinned-chain.ts";
import { pocBoxProblem } from "./box-check.ts";
import { ARC_CHAIN } from "../../lib/wagmi-config.ts";
import { walrusNotStoringReason } from "../../lib/walrus-status.ts";

const SEAL_NONCE_BYTES = 16;
const DECIMAL = /^(?:0|[1-9][0-9]{0,77})$/;

/** An error worded for the person submitting; `retryable` says the same button may work again. */
export class SubmitFlowError extends Error {
  override readonly name = "SubmitFlowError";
  readonly retryable: boolean;

  constructor(message: string, retryable: boolean) {
    super(message);
    this.retryable = retryable;
  }
}

export interface PoolView {
  readonly id: bigint;
  readonly owner: Hex;
  readonly specHash: Hex;
  readonly payout: bigint;
  readonly bond: bigint;
  readonly endTime: bigint;
  /** Why `open` would revert right now, or null when a whitehat can enter. */
  readonly closedReason: string | null;
}

export type StageId = "box" | "encrypt" | "arc" | "store" | "seal";
export type StageState = "pending" | "active" | "done" | "error";

export const STAGES: readonly { readonly id: StageId; readonly label: string }[] = [
  { id: "box", label: "Create a private box for your PoC on Sui" },
  { id: "encrypt", label: "Encrypt the PoC in this browser" },
  { id: "arc", label: "Lock the bond and submit on Arc" },
  { id: "store", label: "Store the encrypted PoC on Walrus" },
  { id: "seal", label: "Bind the stored file to your job" },
];

export interface SubmitResult {
  readonly jobId: bigint;
  readonly arcTxHash: Hex;
  readonly boxId: string;
  readonly blobId: string;
  readonly suiDigest: string;
}

function asSentence(text: string): string {
  const trimmed = text.trim();
  if (trimmed === "") return "The server refused the request.";
  const capitalized = trimmed.charAt(0).toUpperCase() + trimmed.slice(1);
  return /[.!?]$/.test(capitalized) ? capitalized : `${capitalized}.`;
}

async function api<T>(path: string, body?: unknown): Promise<T> {
  let response: Response;
  try {
    response = await fetch(
      path,
      body === undefined
        ? { cache: "no-store" }
        : { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) },
    );
  } catch {
    throw new SubmitFlowError("The server did not answer. Check your connection and try again.", true);
  }
  if (!response.ok) {
    let message = "The server refused the request.";
    try {
      message = asSentence(((await response.json()) as SubmitErrorResponse).message);
    } catch {
      // keep the generic message
    }
    throw new SubmitFlowError(message, response.status >= 500 || response.status === 429);
  }
  return (await response.json()) as T;
}

/** The chain values this page was built with, plus the server's hint of the current enclave object. */
export async function loadPublicConfig(): Promise<SubmitPublicConfig> {
  const { enclaveId } = await api<SubmitConfigResponse>("/api/submit/config");
  if (typeof enclaveId !== "string") throw new SubmitFlowError("Submissions are paused right now.", true);
  return pinnedChain(enclaveId);
}

const UNCONFIRMED = "We could not confirm that only the evaluator can open your PoC, so nothing was sent";

/** Parses `{ "steps": [{ "caller", "to", "data", "value" }] }` (or a full PoC with `specHash`) into steps. */
export function parseStepsJson(text: string): PocStep[] {
  let input: unknown;
  try {
    input = JSON.parse(text);
  } catch {
    throw new SubmitFlowError("The PoC is not valid JSON.", false);
  }
  const steps = (input as { steps?: unknown } | null)?.steps;
  if (!Array.isArray(steps) || steps.length === 0) {
    throw new SubmitFlowError('The PoC needs a "steps" list with at least one step.', false);
  }
  return steps.map((raw: unknown, i) => {
    const step = typeof raw === "object" && raw !== null ? (raw as Record<string, unknown>) : {};
    const { caller, to, data, value } = step;
    if (
      typeof caller !== "string" ||
      typeof to !== "string" ||
      typeof data !== "string" ||
      typeof value !== "string" ||
      !DECIMAL.test(value)
    ) {
      throw new SubmitFlowError(
        `Step ${String(i + 1)} needs "caller", "to", hex "data" and a decimal string "value".`,
        false,
      );
    }
    return { caller, to, data: data as Hex, value: BigInt(value) };
  });
}

export async function readLatestOpenPool(config: Config, arc: SubmitPublicConfig["arc"], account: Hex | undefined) {
  const count = await readContract(config, {
    address: arc.bountyPoolAddress as Hex,
    abi: BOUNTY_POOL_ABI,
    functionName: "poolCount",
  });
  for (let id = count; id >= 1n && id > count - 20n; id -= 1n) {
    const pool = await readPool(config, arc, id, account);
    if (pool.closedReason === null) return pool;
  }
  return count >= 1n ? readPool(config, arc, count, account) : null;
}

export async function readPool(
  config: Config,
  arc: SubmitPublicConfig["arc"],
  id: bigint,
  account: Hex | undefined,
): Promise<PoolView> {
  const raw = await readContract(config, {
    address: arc.bountyPoolAddress as Hex,
    abi: BOUNTY_POOL_ABI,
    functionName: "pools",
    args: [id],
  });
  const [owner, specHash, payout, bond, fee, funds, feeFunds, endTime, , maxWinners, winners, active] = raw;
  // the same checks BountyPool.open makes, so nothing is spent on an entry Arc would refuse
  let closedReason: string | null = null;
  if (owner === "0x0000000000000000000000000000000000000000") closedReason = "This bounty does not exist.";
  else if (BigInt(Math.floor(Date.now() / 1000)) >= endTime) closedReason = "This bounty has closed.";
  else if (account?.toLowerCase() === owner.toLowerCase())
    closedReason = "The bounty owner cannot submit to their own bounty.";
  else if (winners + active >= maxWinners || funds < payout) closedReason = "This bounty has no free slot right now.";
  else if (feeFunds < fee) closedReason = "This bounty cannot pay the evaluation fee right now.";
  return { id, owner, specHash: specHash.toLowerCase() as Hex, payout, bond, endTime, closedReason };
}

export async function readUsdcDecimals(config: Config, arc: SubmitPublicConfig["arc"]): Promise<number> {
  return readContract(config, { address: arc.usdcAddress as Hex, abi: erc20Abi, functionName: "decimals" });
}

interface SessionState {
  key: Ed25519Keypair | null;
  /** The enclave's Sui address, attested on Sui against the PCRs this page was built with. */
  enclaveSuiAddress?: string;
  boxId?: string;
  boxChecked?: boolean;
  ciphertext?: Uint8Array;
  deliverable?: Hex;
  jobId?: bigint;
  arcTxHash?: Hex;
  blob?: PreparedBlobResponse;
  suiDigest?: string;
}

/**
 * One submission. Its temporary Sui key lives only in this object; a failed run can be resumed
 * from the stage that failed, and the key is dropped once the PoC is bound to the job.
 */
export class SubmitSession {
  private readonly state: SessionState = { key: Ed25519Keypair.generate() };
  private readonly sui = new SuiGrpcClient({ network: PUBLIC_NETWORK.suiNetwork, baseUrl: PUBLIC_NETWORK.suiGrpcUrl });
  private readonly config: Config;
  private readonly publicConfig: SubmitPublicConfig;
  private readonly poolId: bigint;
  private readonly steps: readonly PocStep[];
  private readonly onStage: (stage: StageId, state: StageState) => void;

  constructor(params: {
    config: Config;
    publicConfig: SubmitPublicConfig;
    poolId: bigint;
    steps: readonly PocStep[];
    onStage: (stage: StageId, state: StageState) => void;
  }) {
    this.config = params.config;
    this.publicConfig = params.publicConfig;
    this.poolId = params.poolId;
    this.steps = params.steps;
    this.onStage = params.onStage;
  }

  /** True once the Arc job exists: from then on the same session must be retried, never restarted. */
  get submittedOnArc(): boolean {
    return this.state.jobId !== undefined;
  }

  async run(): Promise<SubmitResult> {
    try {
      return await this.runStages();
    } catch (err) {
      throw toFlowError(err);
    }
  }

  private async runStages(): Promise<SubmitResult> {
    const account = getConnection(this.config).address;
    if (account === undefined) throw new SubmitFlowError("Connect your wallet first.", false);
    const arc = this.publicConfig.arc;
    if (arc.chainId !== ARC_CHAIN.id) {
      throw new SubmitFlowError("This site is set up for another Arc network.", false);
    }

    if (this.state.jobId === undefined) {
      // before the box and the bond: a network that stores nothing must not cost the researcher
      const notStoring = await walrusNotStoringReason();
      if (notStoring !== null) throw new SubmitFlowError(`${notStoring}. Try again later.`, true);
      const pool = await readPool(this.config, arc, this.poolId, account);
      if (pool.closedReason !== null) throw new SubmitFlowError(pool.closedReason, false);
      const built = buildPoc(pool.specHash, this.steps);
      this.state.deliverable = built.deliverable;
      await this.stage("box", async () => {
        await this.verifyEnclave();
        await this.createBox();
        await this.checkBox();
      });
      await this.stage("encrypt", () => this.encrypt(built.pocBytes));
      await this.stage("arc", () => this.submitOnArc(account, pool.bond));
    }
    await this.stage("store", () => this.storeBlob());
    await this.stage("seal", () => this.bindBlob());

    const { jobId, arcTxHash, boxId, blob, suiDigest } = this.state;
    if (jobId === undefined || arcTxHash === undefined || boxId === undefined || blob === undefined || suiDigest === undefined) {
      throw new SubmitFlowError("The submission did not finish.", false);
    }
    // the temporary key has nothing left to sign
    this.state.key = null;
    return { jobId, arcTxHash, boxId, blobId: blob.blobId, suiDigest };
  }

  private async stage(id: StageId, task: () => Promise<void>): Promise<void> {
    this.onStage(id, "active");
    try {
      await task();
    } catch (err) {
      this.onStage(id, "error");
      throw toFlowError(err);
    }
    this.onStage(id, "done");
  }

  private requireKey(): Ed25519Keypair {
    if (this.state.key === null) throw new SubmitFlowError("This submission is already finished.", false);
    return this.state.key;
  }

  private async execute(prepared: PreparedTxResponse): Promise<ExecuteResponse> {
    const { signature } = await this.requireKey().signTransaction(fromBase64(prepared.txBytes));
    return api<ExecuteResponse>("/api/submit/execute", { txBytes: prepared.txBytes, ticket: prepared.ticket, senderSignature: signature });
  }

  private async verifyEnclave(): Promise<void> {
    if (this.state.enclaveSuiAddress !== undefined) return;
    try {
      const identity = await verifyEnclaveIdentity(this.sui, this.publicConfig.enclave);
      this.state.enclaveSuiAddress = identity.enclaveSuiAddress;
    } catch (err) {
      if (err instanceof EnclaveIdentityError) throw new SubmitFlowError(`${UNCONFIRMED}: the evaluator enclave does not match this page.`, false);
      throw new SubmitFlowError("Sui could not be reached to check the evaluator. Try again.", true);
    }
  }

  private async checkBox(): Promise<void> {
    const { boxId, enclaveSuiAddress } = this.state;
    if (this.state.boxChecked === true) return;
    if (boxId === undefined || enclaveSuiAddress === undefined) throw new SubmitFlowError("The box is missing.", false);
    let object;
    try {
      ({ object } = await this.sui.getObject({ objectId: boxId, include: { json: true } }));
    } catch {
      throw new SubmitFlowError("Sui could not be reached to check the box. Try again.", true);
    }
    const problem = pocBoxProblem(object, {
      packageId: this.publicConfig.pocBoxPackageId,
      creator: this.requireKey().toSuiAddress(),
      enclaveSuiAddress,
    });
    if (problem !== null) throw new SubmitFlowError(`${UNCONFIRMED}: ${problem}.`, false);
    this.state.boxChecked = true;
  }

  private async createBox(): Promise<void> {
    if (this.state.boxId !== undefined) return;
    const prepared = await api<PreparedTxResponse>("/api/submit/box", { sender: this.requireKey().toSuiAddress() });
    const executed = await this.execute(prepared);
    if (executed.boxId === undefined) throw new SubmitFlowError("Sui did not create the box. Try again.", true);
    this.state.boxId = executed.boxId;
  }

  private async encrypt(pocBytes: Uint8Array): Promise<void> {
    if (this.state.ciphertext !== undefined || this.state.boxId === undefined) return;
    if (this.state.boxChecked !== true) throw new SubmitFlowError(UNCONFIRMED + ".", false);
    const seal = new SealClient({
      suiClient: this.sui,
      serverConfigs: this.publicConfig.sealKeyServerIds.map((objectId) => ({ objectId, weight: 1 })),
      verifyKeyServers: true,
    });
    const nonce = crypto.getRandomValues(new Uint8Array(SEAL_NONCE_BYTES));
    const sealId = buildPocBoxSealIdWithNonce(this.state.boxId, nonce);
    const { encryptedObject } = await seal.encrypt({
      threshold: this.publicConfig.sealThreshold,
      packageId: this.publicConfig.pocBoxPackageId,
      id: bytesToHex(sealId).slice(2),
      data: pocBytes,
    });
    this.state.ciphertext = encryptedObject;
  }

  private async submitOnArc(account: Hex, bond: bigint): Promise<void> {
    const { boxId, deliverable } = this.state;
    if (boxId === undefined || deliverable === undefined) throw new SubmitFlowError("The box is missing.", false);
    const arc = this.publicConfig.arc;
    await switchChain(this.config, { chainId: ARC_CHAIN.id });

    if (bond > 0n) {
      const allowance = await readContract(this.config, {
        address: arc.usdcAddress as Hex,
        abi: erc20Abi,
        functionName: "allowance",
        args: [account, arc.bountyPoolAddress as Hex],
      });
      if (allowance < bond) {
        const approveHash = await writeContract(this.config, {
          address: arc.usdcAddress as Hex,
          abi: erc20Abi,
          functionName: "approve",
          args: [arc.bountyPoolAddress as Hex, bond],
        });
        const approved = await waitForTransactionReceipt(this.config, { hash: approveHash });
        if (approved.status !== "success") throw new SubmitFlowError("The bond approval failed on Arc.", true);
      }
    }

    // open() creates the next job id; submit() must name the same one in the same transaction
    const jobCount = await readContract(this.config, {
      address: arc.escrowAddress as Hex,
      abi: AGENTIC_ESCROW_ABI,
      functionName: "jobCount",
    });
    const predictedJobId = jobCount + 1n;
    const hash = await writeContract(this.config, {
      address: arc.multicall3FromAddress as Hex,
      abi: MULTICALL3_FROM_ABI,
      functionName: "aggregate3",
      args: [
        [
          {
            target: arc.bountyPoolAddress as Hex,
            allowFailure: false,
            callData: encodeFunctionData({ abi: BOUNTY_POOL_ABI, functionName: "open", args: [this.poolId] }),
          },
          {
            target: arc.escrowAddress as Hex,
            allowFailure: false,
            callData: encodeFunctionData({
              abi: AGENTIC_ESCROW_ABI,
              functionName: "submit",
              args: [predictedJobId, deliverable, boxId as Hex],
            }),
          },
        ],
      ],
    });
    const receipt = await waitForTransactionReceipt(this.config, { hash });
    if (receipt.status !== "success") {
      throw new SubmitFlowError("Arc rejected the submission, often because another entry took the job slot. Try again.", true);
    }
    const submitted = parseEventLogs({ abi: AGENTIC_ESCROW_ABI, eventName: "JobSubmitted", logs: receipt.logs }).find(
      (log) => log.address.toLowerCase() === arc.escrowAddress.toLowerCase(),
    );
    if (submitted === undefined) throw new SubmitFlowError("Arc did not report the submitted job.", false);
    this.state.jobId = submitted.args.jobId;
    this.state.arcTxHash = hash;
  }

  private async storeBlob(): Promise<void> {
    if (this.state.blob !== undefined) return;
    const { jobId, arcTxHash, ciphertext } = this.state;
    if (jobId === undefined || arcTxHash === undefined || ciphertext === undefined) {
      throw new SubmitFlowError("The Arc submission is missing.", false);
    }
    const digest = bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(ciphertext)))).slice(2);
    const message = new TextEncoder().encode(blobRequestMessage(jobId.toString(), arcTxHash, digest));
    const key = this.requireKey();
    const { signature } = await key.signPersonalMessage(message);
    this.state.blob = await api<PreparedBlobResponse>("/api/submit/blob", {
      jobId: jobId.toString(),
      arcTxHash,
      sender: key.toSuiAddress(),
      ciphertext: toBase64(ciphertext),
      signature,
    });
  }

  private async bindBlob(): Promise<void> {
    if (this.state.suiDigest !== undefined) return;
    const blob = this.state.blob;
    if (blob === undefined) throw new SubmitFlowError("The stored file is missing.", false);
    try {
      this.state.suiDigest = (await this.execute(blob)).digest;
    } catch (err) {
      // a refused or expired transaction is prepared again on the next try
      delete this.state.blob;
      throw err;
    }
  }
}

function toFlowError(err: unknown): SubmitFlowError {
  if (err instanceof SubmitFlowError) return err;
  const name = err instanceof Error ? err.name : "";
  if (name === "UserRejectedRequestError" || /user rejected|denied/i.test(err instanceof Error ? err.message : "")) {
    return new SubmitFlowError("You declined the request in your wallet. Nothing more was sent.", true);
  }
  if (name === "PocValidationError" && err instanceof Error) {
    return new SubmitFlowError(`The PoC is not valid: ${err.message}.`, false);
  }
  return new SubmitFlowError("Something failed on the way. Try again.", true);
}
