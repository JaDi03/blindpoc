import type { RunSpec } from "@blindpoc/core";
import type { Hex } from "viem";
import { SourceBundleError, bundleSpecHash, verifySourceBundle, type ContractSource } from "../../lib/source-bundle.ts";

/** What the finder needs from Sui and Walrus. */
export interface SourceBundleSource {
  /** Walrus blob ids of every blob the web's sponsor owns, all pages. */
  listSponsorBlobIds(): Promise<readonly string[]>;
  /** The blob's bytes, "too-large" past the bundle cap, or null when it cannot be read now. */
  readBlob(blobId: string): Promise<Uint8Array | "too-large" | null>;
}

/** New blobs read per scan, so one visit never waits on hundreds of reads. */
export const MAX_SOURCE_READS_PER_SCAN = 20;
/** Reads of one blob before it is given up on (an expired blob stays owned but unreadable). */
export const MAX_SOURCE_READ_ATTEMPTS = 3;

type BlobState = { readonly kind: "bundle"; readonly specHash: string; readonly text: string } | { readonly kind: "other" };

/**
 * Finds a bounty's source code among the blobs the web's sponsor owns on Walrus. A bundle counts
 * only when every file verifies against the bytecode of the bounty's spec.
 */
export class SourceBundles {
  private readonly source: SourceBundleSource;
  private readonly minRefreshMs: number;
  private readonly now: () => number;
  private readonly blobs = new Map<string, BlobState>();
  private readonly failedReads = new Map<string, number>();
  private refreshedAt: number | null = null;
  private inFlight: Promise<void> | null = null;

  constructor(source: SourceBundleSource, minRefreshMs: number, now: () => number = Date.now) {
    this.source = source;
    this.minRefreshMs = minRefreshMs;
    this.now = now;
  }

  /** The verified source code of the spec, or null when none is published or none verifies. */
  async forSpec(spec: RunSpec, specHash: Hex): Promise<ContractSource[] | null> {
    await this.refresh();
    for (const state of this.blobs.values()) {
      if (state.kind !== "bundle" || state.specHash !== specHash.toLowerCase()) continue;
      try {
        return verifySourceBundle(state.text, spec, specHash);
      } catch (err) {
        if (!(err instanceof SourceBundleError)) throw err;
      }
    }
    return null;
  }

  private refresh(): Promise<void> {
    if (this.inFlight !== null) return this.inFlight;
    const last = this.refreshedAt;
    if (last !== null && this.now() - last < this.minRefreshMs) return Promise.resolve();
    this.inFlight = this.scan().finally(() => {
      this.inFlight = null;
    });
    return this.inFlight;
  }

  private async scan(): Promise<void> {
    const ids = await this.source.listSponsorBlobIds();
    let reads = 0;
    for (const blobId of ids) {
      if (this.blobs.has(blobId)) continue;
      if (reads >= MAX_SOURCE_READS_PER_SCAN) break;
      reads++;
      // blob content never changes, so each blob is read once; a failed read is retried next scan
      const bytes = await this.source.readBlob(blobId);
      if (bytes === null) {
        const attempts = (this.failedReads.get(blobId) ?? 0) + 1;
        this.failedReads.set(blobId, attempts);
        if (attempts >= MAX_SOURCE_READ_ATTEMPTS) this.blobs.set(blobId, { kind: "other" });
        continue;
      }
      this.failedReads.delete(blobId);
      this.blobs.set(blobId, bytes === "too-large" ? { kind: "other" } : classify(bytes));
    }
    this.refreshedAt = this.now();
  }
}

function classify(bytes: Uint8Array): BlobState {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return { kind: "other" };
  }
  const specHash = bundleSpecHash(text);
  return specHash === null ? { kind: "other" } : { kind: "bundle", specHash: specHash.toLowerCase(), text };
}
