import {
  VerdictArtifactError,
  settledKeyFor,
  verifyVerdictArtifact,
  type PublicVerdict,
  type VerdictArtifact,
} from "@blindpoc/core";
import type { Hex } from "viem";
import { isRecord } from "./move-json.ts";

/** What the records need from Sui, Walrus and Arc. */
export interface VerdictRecordSource {
  /** Walrus blob ids of every blob the verdict publisher owns, all pages. */
  listPublisherBlobIds(): Promise<readonly string[]>;
  /** The blob's bytes, "too-large" past the artifact cap, or null when it cannot be read now. */
  readBlob(blobId: string): Promise<Uint8Array | "too-large" | null>;
}

export interface VerdictRecordConfig {
  readonly chainId: number;
  readonly verifyingContract: Hex;
  readonly minRefreshMs: number;
}

/** New blobs read per scan, so one visit never waits on hundreds of reads. */
export const MAX_BLOB_READS_PER_SCAN = 20;
/** Reads of one blob before it is given up on (an expired blob stays owned but unreadable). */
export const MAX_BLOB_READ_ATTEMPTS = 3;

export interface VerifiedVerdictRecord {
  readonly blobId: string;
  /** The record exactly as stored on Walrus, so a browser can check it again. */
  readonly text: string;
  readonly artifact: VerdictArtifact;
  readonly verdict: PublicVerdict;
}

/** A settled verdict as Arc's `Verdict` event recorded it. */
export interface SettledVerdict {
  readonly pass: boolean;
  readonly verdictHash: Hex;
}

type BlobState = { readonly kind: "candidate"; readonly jobId: string; readonly bytes: Uint8Array } | { readonly kind: "other" };

/**
 * Finds the public verdict record of a job among the blobs the host's publisher owns on Walrus.
 * Anyone can own a blob, so a record counts only when it verifies against the verdict Arc settled.
 */
export class VerdictRecords {
  private readonly source: VerdictRecordSource;
  private readonly config: VerdictRecordConfig;
  private readonly now: () => number;
  private readonly blobs = new Map<string, BlobState>();
  private readonly failedReads = new Map<string, number>();
  private refreshedAt: number | null = null;
  private inFlight: Promise<void> | null = null;

  constructor(source: VerdictRecordSource, config: VerdictRecordConfig, now: () => number = Date.now) {
    this.source = source;
    this.config = config;
    this.now = now;
  }

  /** The verified record of `jobId`, or null when none is published yet. */
  async forJob(jobId: bigint, settled: SettledVerdict): Promise<VerifiedVerdictRecord | null> {
    await this.refresh();
    const settledKey = settledKeyFor(settled.pass, settled.verdictHash);
    for (const [blobId, state] of this.blobs) {
      if (state.kind !== "candidate" || state.jobId !== jobId.toString()) continue;
      try {
        const { artifact, verdict } = await verifyVerdictArtifact(state.bytes, {
          settledKey,
          chainId: this.config.chainId,
          verifyingContract: this.config.verifyingContract,
        });
        return { blobId, text: new TextDecoder().decode(state.bytes), artifact, verdict };
      } catch (err) {
        if (!(err instanceof VerdictArtifactError)) throw err;
      }
    }
    return null;
  }

  private refresh(): Promise<void> {
    if (this.inFlight !== null) return this.inFlight;
    const last = this.refreshedAt;
    if (last !== null && this.now() - last < this.config.minRefreshMs) return Promise.resolve();
    this.inFlight = this.scan().finally(() => {
      this.inFlight = null;
    });
    return this.inFlight;
  }

  private async scan(): Promise<void> {
    const ids = await this.source.listPublisherBlobIds();
    let reads = 0;
    for (const blobId of ids) {
      if (this.blobs.has(blobId)) continue;
      if (reads >= MAX_BLOB_READS_PER_SCAN) break;
      reads++;
      // blob content never changes, so each blob is read once; a failed read is retried next scan
      const bytes = await this.source.readBlob(blobId);
      if (bytes === null) {
        const attempts = (this.failedReads.get(blobId) ?? 0) + 1;
        this.failedReads.set(blobId, attempts);
        if (attempts >= MAX_BLOB_READ_ATTEMPTS) this.blobs.set(blobId, { kind: "other" });
        continue;
      }
      this.failedReads.delete(blobId);
      this.blobs.set(blobId, bytes === "too-large" ? { kind: "other" } : classify(bytes));
    }
    this.refreshedAt = this.now();
  }
}

function classify(bytes: Uint8Array): BlobState {
  try {
    const raw: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    if (isRecord(raw) && typeof raw.jobId === "string" && /^\d+$/.test(raw.jobId)) {
      return { kind: "candidate", jobId: raw.jobId, bytes };
    }
  } catch {
    // not a verdict record
  }
  return { kind: "other" };
}
