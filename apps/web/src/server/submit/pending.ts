import { createHash } from "node:crypto";

export interface PendingTx {
  readonly kind: "create" | "finalize";
  readonly sender: string;
  readonly jobId?: string;
}

interface Entry extends PendingTx {
  readonly expiresAt: number;
}

export function txKey(txBytes: Uint8Array): string {
  return createHash("sha256").update(txBytes).digest("hex");
}

/** Transactions the sponsor built and will co-sign once, keyed by the sha256 of their bytes. */
export class PendingTxs {
  private readonly entries = new Map<string, Entry>();
  private readonly ttlMs: number;
  private readonly maxEntries: number;
  private readonly now: () => number;

  constructor(ttlMs: number, maxEntries: number, now: () => number = Date.now) {
    this.ttlMs = ttlMs;
    this.maxEntries = maxEntries;
    this.now = now;
  }

  /** False when the table is full of live entries: the caller must refuse to build more. */
  issue(txBytes: Uint8Array, tx: PendingTx): boolean {
    this.prune();
    if (this.entries.size >= this.maxEntries) return false;
    this.entries.set(txKey(txBytes), { ...tx, expiresAt: this.now() + this.ttlMs });
    return true;
  }

  peek(txBytes: Uint8Array): PendingTx | null {
    const key = txKey(txBytes);
    const entry = this.entries.get(key);
    if (entry === undefined) return null;
    if (entry.expiresAt <= this.now()) {
      this.entries.delete(key);
      return null;
    }
    return entry;
  }

  consume(txBytes: Uint8Array): void {
    this.entries.delete(txKey(txBytes));
  }

  private prune(): void {
    const now = this.now();
    for (const [key, entry] of this.entries) {
      if (entry.expiresAt <= now) this.entries.delete(key);
    }
  }
}
