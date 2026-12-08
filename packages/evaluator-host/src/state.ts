import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import type { VerdictArtifact } from "@blindpoc/core";
import type { Hex } from "viem";

export interface PendingVoteRecord {
  readonly fileId: string;
  readonly verdict: {
    readonly jobId: string;
    readonly deliverable: Hex;
    readonly descriptionHash: Hex;
    readonly pass: boolean;
    readonly verdictHash: Hex;
  };
  readonly signature: Hex;
  /** EVM address of the enclave that signed; a vote signed by an older enclave is evaluated again. */
  readonly signer?: Hex;
}

export interface CompletedJobRecord {
  readonly verdictHash: Hex;
  readonly pass: boolean;
  readonly released: boolean;
  /** Sui digest of `poc_box::add_client` once the client was given access. */
  readonly handoverDigest?: string;
  /** Why the handover was refused or failed on chain; it is not retried. */
  readonly handoverError?: string;
}

export interface DailySpendRecord {
  readonly dateUtc: string;
  readonly spentWei: string;
}

export interface PublishedVerdictRecord {
  readonly blobId: string;
  readonly blobObjectId: string;
}

export interface DailyCountRecord {
  readonly dateUtc: string;
  readonly count: number;
}

export interface HostState {
  lastScannedBlock: string;
  readonly activeJobIds: string[];
  readonly usedFileIds: Record<string, string>;
  /** PocBox id each job's provider named in its own `submit` (jobId -> boxId). */
  readonly jobBoxIds: Record<string, string>;
  readonly pendingVotes: Record<string, PendingVoteRecord>;
  readonly completedJobs: Record<string, CompletedJobRecord>;
  dailySpend: DailySpendRecord;
  /** Signed verdicts waiting to be published on Walrus once Arc settles them. */
  readonly unpublishedVerdicts: Record<string, VerdictArtifact>;
  readonly publishedVerdicts: Record<string, PublishedVerdictRecord>;
  dailyVerdicts: DailyCountRecord;
}

export function utcDateKey(now: Date = new Date()): string {
  return now.toISOString().slice(0, 10);
}

export function createInitialHostState(startBlock: bigint, now: Date = new Date()): HostState {
  return {
    lastScannedBlock: startBlock.toString(),
    activeJobIds: [],
    usedFileIds: {},
    jobBoxIds: {},
    pendingVotes: {},
    completedJobs: {},
    dailySpend: {
      dateUtc: utcDateKey(now),
      spentWei: "0",
    },
    unpublishedVerdicts: {},
    publishedVerdicts: {},
    dailyVerdicts: { dateUtc: utcDateKey(now), count: 0 },
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Loads persisted host state or initializes a fresh state starting from `defaultStartBlock`. */
export async function loadHostState(
  filePath: string,
  defaultStartBlock: bigint,
): Promise<HostState> {
  let raw: string;
  try {
    raw = await readFile(filePath, "utf8");
  } catch (err) {
    if (err instanceof Error && "code" in err && err.code === "ENOENT") {
      return createInitialHostState(defaultStartBlock);
    }
    throw err;
  }

  const parsed: unknown = JSON.parse(raw);
  if (!isRecord(parsed)) {
    throw new Error("Host state file must be a JSON object");
  }
  const lastScannedBlock =
    typeof parsed.lastScannedBlock === "string" && /^(?:0|[1-9][0-9]*)$/.test(parsed.lastScannedBlock)
      ? parsed.lastScannedBlock
      : defaultStartBlock.toString();

  const activeJobIds = Array.isArray(parsed.activeJobIds)
    ? parsed.activeJobIds.filter((id): id is string => typeof id === "string" && /^(?:0|[1-9][0-9]*)$/.test(id))
    : [];

  const usedFileIds: Record<string, string> = {};
  if (isRecord(parsed.usedFileIds)) {
    for (const [fileId, jobId] of Object.entries(parsed.usedFileIds)) {
      if (typeof jobId === "string") usedFileIds[fileId] = jobId;
    }
  }

  const jobBoxIds: Record<string, string> = {};
  if (isRecord(parsed.jobBoxIds)) {
    for (const [jobId, boxId] of Object.entries(parsed.jobBoxIds)) {
      if (/^(?:0|[1-9][0-9]*)$/.test(jobId) && typeof boxId === "string" && /^0x[0-9a-f]{64}$/.test(boxId)) {
        jobBoxIds[jobId] = boxId;
      }
    }
  }

  const pendingVotes: Record<string, PendingVoteRecord> = {};
  if (isRecord(parsed.pendingVotes)) {
    for (const [jobId, val] of Object.entries(parsed.pendingVotes)) {
      if (
        isRecord(val) &&
        typeof val.fileId === "string" &&
        typeof val.signature === "string" &&
        isRecord(val.verdict) &&
        typeof val.verdict.jobId === "string" &&
        typeof val.verdict.deliverable === "string" &&
        typeof val.verdict.descriptionHash === "string" &&
        typeof val.verdict.pass === "boolean" &&
        typeof val.verdict.verdictHash === "string"
      ) {
        pendingVotes[jobId] = {
          fileId: val.fileId,
          signature: val.signature as Hex,
          ...(typeof val.signer === "string" ? { signer: val.signer as Hex } : {}),
          verdict: {
            jobId: val.verdict.jobId,
            deliverable: val.verdict.deliverable as Hex,
            descriptionHash: val.verdict.descriptionHash as Hex,
            pass: val.verdict.pass,
            verdictHash: val.verdict.verdictHash as Hex,
          },
        };
      }
    }
  }

  const completedJobs: Record<string, CompletedJobRecord> = {};
  if (isRecord(parsed.completedJobs)) {
    for (const [jobId, val] of Object.entries(parsed.completedJobs)) {
      if (
        isRecord(val) &&
        typeof val.verdictHash === "string" &&
        typeof val.pass === "boolean" &&
        typeof val.released === "boolean"
      ) {
        completedJobs[jobId] = {
          verdictHash: val.verdictHash as Hex,
          pass: val.pass,
          released: val.released,
          ...(typeof val.handoverDigest === "string" ? { handoverDigest: val.handoverDigest } : {}),
          ...(typeof val.handoverError === "string" ? { handoverError: val.handoverError } : {}),
        };
      }
    }
  }

  const dailySpend: DailySpendRecord =
    isRecord(parsed.dailySpend) &&
    typeof parsed.dailySpend.dateUtc === "string" &&
    typeof parsed.dailySpend.spentWei === "string" &&
    /^(?:0|[1-9][0-9]*)$/.test(parsed.dailySpend.spentWei)
      ? { dateUtc: parsed.dailySpend.dateUtc, spentWei: parsed.dailySpend.spentWei }
      : { dateUtc: utcDateKey(), spentWei: "0" };

  const unpublishedVerdicts: Record<string, VerdictArtifact> = {};
  if (isRecord(parsed.unpublishedVerdicts)) {
    for (const [jobId, val] of Object.entries(parsed.unpublishedVerdicts)) {
      if (
        isRecord(val) &&
        val.version === 1 &&
        typeof val.chainId === "number" &&
        typeof val.verifyingContract === "string" &&
        typeof val.jobId === "string" &&
        typeof val.deliverable === "string" &&
        typeof val.descriptionHash === "string" &&
        typeof val.verdictJson === "string" &&
        typeof val.verdictHash === "string" &&
        typeof val.signature === "string"
      ) {
        unpublishedVerdicts[jobId] = {
          version: 1,
          chainId: val.chainId,
          verifyingContract: val.verifyingContract as Hex,
          jobId: val.jobId,
          deliverable: val.deliverable as Hex,
          descriptionHash: val.descriptionHash as Hex,
          verdictJson: val.verdictJson,
          verdictHash: val.verdictHash as Hex,
          signature: val.signature as Hex,
        };
      }
    }
  }

  const publishedVerdicts: Record<string, PublishedVerdictRecord> = {};
  if (isRecord(parsed.publishedVerdicts)) {
    for (const [jobId, val] of Object.entries(parsed.publishedVerdicts)) {
      if (isRecord(val) && typeof val.blobId === "string" && typeof val.blobObjectId === "string") {
        publishedVerdicts[jobId] = { blobId: val.blobId, blobObjectId: val.blobObjectId };
      }
    }
  }

  const dailyVerdicts: DailyCountRecord =
    isRecord(parsed.dailyVerdicts) &&
    typeof parsed.dailyVerdicts.dateUtc === "string" &&
    typeof parsed.dailyVerdicts.count === "number" &&
    Number.isSafeInteger(parsed.dailyVerdicts.count) &&
    parsed.dailyVerdicts.count >= 0
      ? { dateUtc: parsed.dailyVerdicts.dateUtc, count: parsed.dailyVerdicts.count }
      : { dateUtc: utcDateKey(), count: 0 };

  return {
    lastScannedBlock,
    activeJobIds,
    usedFileIds,
    jobBoxIds,
    pendingVotes,
    completedJobs,
    dailySpend,
    unpublishedVerdicts,
    publishedVerdicts,
    dailyVerdicts,
  };
}

/** Atomically writes host state using temp file + rename so mid-write crashes never corrupt state. */
export async function saveHostState(filePath: string, state: HostState): Promise<void> {
  await mkdir(dirname(filePath), { recursive: true });
  const tempPath = `${filePath}.tmp`;
  await writeFile(tempPath, `${JSON.stringify(state, null, 2)}\n`, "utf8");
  await rename(tempPath, filePath);
}
