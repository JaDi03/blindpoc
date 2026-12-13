import { createHash } from "node:crypto";
import { EncryptedObject } from "@mysten/seal";
import { fromBase64, normalizeSuiAddress, toBase64 } from "@mysten/sui/utils";
import { verifyPersonalMessageSignature } from "@mysten/sui/verify";
import {
  MAX_CIPHERTEXT_BYTES,
  blobRequestMessage,
  type ExecuteResponse,
  type PreparedBlobResponse,
  type PreparedTxResponse,
  type SubmitConfigResponse,
  type SubmitPublicConfig,
} from "../../lib/submit-protocol.ts";
import { SubmitError } from "./errors.ts";
import { SHARED_CLIENT } from "./http.ts";
import { Mutex } from "./mutex.ts";
import { TxTickets } from "./tickets.ts";
import { WALRUS_HEALTH_UNKNOWN, WALRUS_NOT_STORING, type WalrusHealth } from "../walrus-health.ts";
import { emptyState, type StoredBlobStep, type SubmitState, type SubmitStateStore } from "./state.ts";

const SUI_ADDRESS_RE = /^0x[0-9a-fA-F]{64}$/;
const ARC_TX_HASH_RE = /^0x[0-9a-fA-F]{64}$/;
const JOB_ID_RE = /^[1-9][0-9]{0,30}$/;
const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

export interface SubmittedJob {
  /** True when the job is in `Submitted` on Arc, is judged by our evaluator and was submitted by `arcTxHash`. */
  readonly submitted: boolean;
  /** The PocBox the provider named in that submit, or null. */
  readonly boxId: string | null;
}

export interface PocBoxView {
  readonly creator: string;
  readonly enclave: string;
  readonly finalized: boolean;
}

export interface ExecutedTx {
  readonly digest: string;
  readonly success: boolean;
  readonly createdBoxId: string | null;
}

/** What the service needs from Sui, Walrus and Arc; `chain.ts` backs it with the real networks. */
export interface SubmitChain {
  readonly enclaveId: string;
  readonly enclaveSuiAddress: string;
  readonly pocBoxPackageId: string;
  /** Seal key servers the evaluator decrypts with, and how many of them a PoC needs. */
  readonly sealKeyServerIds: readonly string[];
  readonly sealThreshold: number;
  readonly arc: SubmitPublicConfig["arc"];
  sponsorHasGas(): Promise<boolean>;
  buildCreateBoxTx(sender: string): Promise<Uint8Array>;
  readSubmittedJob(jobId: bigint, arcTxHash: string): Promise<SubmittedJob>;
  readPocBox(boxId: string): Promise<PocBoxView | null>;
  /** Registers (paid by the sponsor, owned by `owner`) and uploads the blob, resuming from `resume`. */
  storeBlob(params: {
    readonly ciphertext: Uint8Array;
    readonly owner: string;
    readonly resume: StoredBlobStep | undefined;
    readonly onStep: (step: StoredBlobStep) => void;
    readonly signal: AbortSignal;
  }): Promise<Extract<StoredBlobStep, { step: "uploaded" }>>;
  buildFinalizeTx(params: {
    readonly sender: string;
    readonly boxId: string;
    readonly jobId: bigint;
    readonly uploaded: Extract<StoredBlobStep, { step: "uploaded" }>;
  }): Promise<Uint8Array>;
  /** Co-signs as gas owner and executes; throws when the network refused it before execution. */
  executeSponsored(txBytes: Uint8Array, senderSignature: string): Promise<ExecutedTx>;
}

export interface SubmitLimits {
  /** PocBoxes the sponsor creates per UTC day, for everyone; PoC blobs are bounded by Arc jobs instead. */
  readonly dailyTotal: number;
  /** PocBoxes the sponsor creates per UTC day, for one client address. */
  readonly dailyPerClient: number;
  /** How long a sponsored transaction's ticket stays valid for its signature. */
  readonly ticketTtlMs: number;
  /** Box requests per minute for one client; each one reads and builds on Sui. */
  readonly boxPerMinutePerClient: number;
  /** Box requests per minute for everyone. */
  readonly boxPerMinuteTotal: number;
  readonly walrusTimeoutMs: number;
}

export const DEFAULT_SUBMIT_LIMITS: SubmitLimits = {
  dailyTotal: 300,
  dailyPerClient: 12,
  ticketTtlMs: 10 * 60_000,
  boxPerMinutePerClient: 10,
  boxPerMinuteTotal: 120,
  // a healthy store took 11 to 13 s on testnet, register included
  walrusTimeoutMs: 45_000,
};

/** Runs a network read or build; a failure becomes a retryable 503 that spent nothing. */
async function upstream<T>(task: () => Promise<T>, code: string, message: string): Promise<T> {
  try {
    return await task();
  } catch (err) {
    if (err instanceof SubmitError) throw err;
    throw new SubmitError(503, code, message);
  }
}

function utcDay(nowMs: number): string {
  return new Date(nowMs).toISOString().slice(0, 10);
}

function parseSuiAddress(raw: unknown, field: string): string {
  if (typeof raw !== "string" || !SUI_ADDRESS_RE.test(raw)) {
    throw new SubmitError(400, "bad_request", `${field} must be a 32-byte Sui address`);
  }
  return normalizeSuiAddress(raw);
}

function parseBase64(raw: unknown, field: string): Uint8Array {
  if (typeof raw !== "string" || raw.length === 0 || !BASE64_RE.test(raw)) {
    throw new SubmitError(400, "bad_request", `${field} must be base64`);
  }
  return fromBase64(raw);
}

function parseSignature(raw: unknown, field: string): string {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 4096 || !BASE64_RE.test(raw)) {
    throw new SubmitError(400, "bad_request", `${field} must be a base64 Sui signature`);
  }
  return raw;
}

export class SubmitService {
  private readonly chain: SubmitChain;
  private readonly store: SubmitStateStore;
  private readonly limits: SubmitLimits;
  private readonly now: () => number;
  private readonly tickets: TxTickets;
  private boxMinute = { minute: -1, total: 0, perClient: new Map<string, number>() };
  private readonly state: SubmitState;
  // shared with every other Walrus write the sponsor signs: one at a time
  private readonly walrusLock: Mutex;
  private readonly walrusHealth: WalrusHealth;

  constructor(
    chain: SubmitChain,
    store: SubmitStateStore,
    limits: SubmitLimits,
    now: () => number = Date.now,
    walrusLock: Mutex = new Mutex(),
    walrusHealth: WalrusHealth = WALRUS_HEALTH_UNKNOWN,
  ) {
    this.walrusHealth = walrusHealth;
    this.chain = chain;
    this.store = store;
    this.limits = limits;
    this.now = now;
    this.walrusLock = walrusLock;
    this.tickets = new TxTickets(limits.ticketTtlMs, now);
    this.state = store.load();
  }

  publicConfig(): SubmitConfigResponse {
    return { enclaveId: this.chain.enclaveId };
  }

  // the daily limit is charged when the box is executed, the step the sponsor pays for
  async prepareBox(body: Record<string, unknown>, client: string): Promise<PreparedTxResponse> {
    const sender = parseSuiAddress(body.sender, "sender");
    this.countBoxRequest(client);
    await this.requireSponsorGas();
    const txBytes = await upstream(() => this.chain.buildCreateBoxTx(sender), "sui_unavailable", "Sui is not reachable; retry");
    return { txBytes: toBase64(txBytes), ticket: this.tickets.issue(txBytes, { kind: "create", sender }) };
  }

  /**
   * No daily limit here: each blob needs its own job submitted on Arc, which the researcher paid for,
   * and a researcher who already locked a bond must always be able to store the PoC.
   */
  async prepareBlob(body: Record<string, unknown>): Promise<PreparedBlobResponse> {
    if (typeof body.jobId !== "string" || !JOB_ID_RE.test(body.jobId)) {
      throw new SubmitError(400, "bad_request", "jobId must be a positive decimal integer");
    }
    if (typeof body.arcTxHash !== "string" || !ARC_TX_HASH_RE.test(body.arcTxHash)) {
      throw new SubmitError(400, "bad_request", "arcTxHash must be a 32-byte hex hash");
    }
    const jobIdText = body.jobId;
    const jobId = BigInt(jobIdText);
    const arcTxHash = body.arcTxHash.toLowerCase();
    const sender = parseSuiAddress(body.sender, "sender");
    const signature = parseSignature(body.signature, "signature");
    if (typeof body.ciphertext === "string" && body.ciphertext.length > Math.ceil(MAX_CIPHERTEXT_BYTES / 3) * 4) {
      throw new SubmitError(413, "too_large", "the encrypted PoC is larger than 256 KiB");
    }
    const ciphertext = parseBase64(body.ciphertext, "ciphertext");
    if (ciphertext.byteLength > MAX_CIPHERTEXT_BYTES) {
      throw new SubmitError(413, "too_large", "the encrypted PoC is larger than 256 KiB");
    }

    // only the holder of the temporary key may spend the sponsor's WAL on this job
    const digest = createHash("sha256").update(ciphertext).digest("hex");
    const message = new TextEncoder().encode(blobRequestMessage(jobIdText, arcTxHash, digest));
    try {
      await verifyPersonalMessageSignature(message, signature, { address: sender });
    } catch {
      throw new SubmitError(401, "bad_signature", "the request is not signed by the sender key");
    }

    if (this.state.jobs[jobIdText]?.finalized === true) {
      throw new SubmitError(409, "already_finalized", "this job already has its PoC on Walrus");
    }

    const job = await upstream(
      () => this.chain.readSubmittedJob(jobId, arcTxHash),
      "arc_unavailable",
      "Arc is not reachable; retry",
    );
    if (!job.submitted) {
      throw new SubmitError(409, "job_not_submitted", "the job is not submitted on Arc by this transaction");
    }
    if (job.boxId === null) {
      throw new SubmitError(409, "no_box", "the Arc submit does not name a PocBox");
    }
    const boxId = normalizeSuiAddress(job.boxId);
    const box = await upstream(() => this.chain.readPocBox(boxId), "sui_unavailable", "Sui is not reachable; retry");
    if (box === null) {
      throw new SubmitError(409, "box_not_found", "the PocBox named on Arc is not ours");
    }
    if (normalizeSuiAddress(box.creator) !== sender) {
      throw new SubmitError(403, "not_creator", "the PocBox was created by another key");
    }
    if (normalizeSuiAddress(box.enclave) !== normalizeSuiAddress(this.chain.enclaveSuiAddress)) {
      throw new SubmitError(409, "wrong_enclave", "the PocBox is bound to another enclave");
    }
    if (box.finalized) {
      throw new SubmitError(409, "already_finalized", "the PocBox is already finalized");
    }
    this.checkCiphertext(ciphertext, boxId);
    // a blob already uploaded only needs Sui to be bound, so a retry never waits on Walrus
    const uploaded = this.state.jobs[jobIdText]?.step?.step === "uploaded";
    if (!uploaded && (await this.walrusHealth.check()) === "not_storing") {
      throw new SubmitError(503, "walrus_not_storing", `${WALRUS_NOT_STORING}. Your submission is safe on Arc; retry later with the same file`);
    }
    await this.requireSponsorGas();

    return this.walrusLock.run(async () => {
      let record = this.state.jobs[jobIdText];
      if (record?.finalized === true) {
        throw new SubmitError(409, "already_finalized", "this job already has its PoC on Walrus");
      }
      if (record !== undefined && (record.boxId !== boxId || record.sender !== sender)) {
        throw new SubmitError(409, "job_bound", "this job is already bound to another box");
      }
      if (record === undefined) {
        record = { boxId, sender, finalized: false };
        this.state.jobs[jobIdText] = record;
        this.persist();
      }
      const current = record;

      let uploaded: Extract<StoredBlobStep, { step: "uploaded" }>;
      try {
        uploaded = await this.chain.storeBlob({
          ciphertext,
          owner: sender,
          resume: current.step,
          onStep: (step) => {
            current.step = step;
            this.persist();
          },
          signal: AbortSignal.timeout(this.limits.walrusTimeoutMs),
        });
      } catch (err) {
        if (err instanceof SubmitError) throw err;
        // the operator needs the cause; the researcher only gets the generic retry message
        console.error("walrus store failed:", err instanceof Error ? err.message : "unknown error");
        if ((await this.walrusHealth.check()) === "not_storing") {
          throw new SubmitError(503, "walrus_not_storing", `${WALRUS_NOT_STORING}. Your submission is safe on Arc; retry later with the same file`);
        }
        throw new SubmitError(503, "walrus_unavailable", "Walrus did not store the PoC; retry with the same file");
      }

      const txBytes = await upstream(
        () => this.chain.buildFinalizeTx({ sender, boxId, jobId, uploaded }),
        "sui_unavailable",
        "Sui is not reachable; retry",
      );
      const ticket = this.tickets.issue(txBytes, { kind: "finalize", sender, jobId: jobIdText });
      return { txBytes: toBase64(txBytes), ticket, blobId: uploaded.blobId };
    });
  }

  async execute(body: Record<string, unknown>, client: string): Promise<ExecuteResponse> {
    const txBytes = parseBase64(body.txBytes, "txBytes");
    const senderSignature = parseSignature(body.senderSignature, "senderSignature");
    const ticket = typeof body.ticket === "string" ? body.ticket : "";
    const tx = this.tickets.check(txBytes, ticket);
    if (tx === null) {
      throw new SubmitError(400, "unknown_tx", "these bytes were not issued by this server, have expired or were already sent");
    }

    if (tx.kind === "create") this.reserveDaily(client);
    // no await between the check and the claim: a second request with the same ticket stops here
    this.tickets.claim(txBytes, tx);
    let result: ExecutedTx;
    try {
      result = await this.chain.executeSponsored(txBytes, senderSignature);
    } catch {
      // refused before execution: the sponsor paid nothing, so the slot and the ticket come back
      if (tx.kind === "create") this.releaseDaily(client);
      this.tickets.release(txBytes, tx);
      throw new SubmitError(502, "not_executed", "Sui did not accept the transaction; check the signature and retry");
    }
    if (!result.success) {
      throw new SubmitError(422, "tx_failed", `the transaction failed on chain: ${result.digest}`);
    }

    if (tx.kind === "finalize" && tx.jobId !== undefined) {
      const record = this.state.jobs[tx.jobId];
      if (record !== undefined) {
        record.finalized = true;
        this.persist();
      }
      return { digest: result.digest };
    }
    if (result.createdBoxId === null) {
      throw new SubmitError(502, "no_box", `the transaction did not create a PocBox: ${result.digest}`);
    }
    return { digest: result.digest, boxId: result.createdBoxId };
  }

  private checkCiphertext(ciphertext: Uint8Array, boxId: string): void {
    let parsed: ReturnType<typeof EncryptedObject.parse>;
    try {
      parsed = EncryptedObject.parse(ciphertext);
    } catch {
      throw new SubmitError(400, "bad_ciphertext", "the PoC is not a Seal ciphertext");
    }
    if (normalizeSuiAddress(parsed.packageId) !== normalizeSuiAddress(this.chain.pocBoxPackageId)) {
      throw new SubmitError(400, "bad_ciphertext", "the PoC is not encrypted under the PocBox policy");
    }
    const boxHex = boxId.slice(2).toLowerCase();
    const id = parsed.id.toLowerCase();
    if (id.length <= boxHex.length || !id.startsWith(boxHex)) {
      throw new SubmitError(400, "bad_ciphertext", "the PoC is not encrypted for this PocBox");
    }
    const allowed = new Set(this.chain.sealKeyServerIds.map((id) => normalizeSuiAddress(id)));
    const services = parsed.services.map(([serverId]) => normalizeSuiAddress(serverId));
    if (parsed.threshold !== this.chain.sealThreshold || services.some((serverId) => !allowed.has(serverId))) {
      throw new SubmitError(400, "bad_ciphertext", "the PoC is not encrypted to the evaluator's key servers");
    }
  }

  private async requireSponsorGas(): Promise<void> {
    const hasGas = await upstream(() => this.chain.sponsorHasGas(), "sui_unavailable", "Sui is not reachable; retry");
    if (!hasGas) {
      throw new SubmitError(503, "sponsor_empty", "submissions are paused; try again later");
    }
  }

  private reserveDaily(client: string): void {
    const day = utcDay(this.now());
    if (this.state.day !== day) {
      const fresh = emptyState(day);
      this.state.day = day;
      this.state.total = fresh.total;
      this.state.perClient = fresh.perClient;
    }
    const used = this.state.perClient[client] ?? 0;
    // with no proxy header every caller shares one key, so only the total can apply to it
    const overClient = client !== SHARED_CLIENT && used >= this.limits.dailyPerClient;
    if (this.state.total >= this.limits.dailyTotal || overClient) {
      throw new SubmitError(429, "limit_reached", "the daily submission limit is reached; try again tomorrow");
    }
    this.state.total += 1;
    this.state.perClient[client] = used + 1;
    this.persist();
  }

  private releaseDaily(client: string): void {
    const used = this.state.perClient[client] ?? 0;
    if (this.state.total > 0) this.state.total -= 1;
    if (used > 0) this.state.perClient[client] = used - 1;
    this.persist();
  }

  // checked before any Sui call, so a flood of box requests costs the sponsor nothing
  private countBoxRequest(client: string): void {
    const minute = Math.floor(this.now() / 60_000);
    if (this.boxMinute.minute !== minute) this.boxMinute = { minute, total: 0, perClient: new Map() };
    const used = this.boxMinute.perClient.get(client) ?? 0;
    const overClient = client !== SHARED_CLIENT && used >= this.limits.boxPerMinutePerClient;
    if (this.boxMinute.total >= this.limits.boxPerMinuteTotal || overClient) {
      throw new SubmitError(429, "rate_limited", "too many requests; wait a minute and retry");
    }
    this.boxMinute.total += 1;
    this.boxMinute.perClient.set(client, used + 1);
  }

  private persist(): void {
    this.store.save(this.state);
  }
}
