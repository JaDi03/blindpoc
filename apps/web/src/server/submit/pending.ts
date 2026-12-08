import { createHash } from "node:crypto";

export interface PendingTx {
  readonly kind: "create" | "finalize";
  readonly sender: string;
  readonly jobId?: string;
}

interface Entry extends PendingTx {
  readonly slot: string;
  readonly expiresAt: number;
}

export function txKey(txBytes: Uint8Array): string {
  return createHash("sha256").update(txBytes).digest("hex");
}

// one live transaction per sender's box and per job's finalize: a new one replaces the old
function slotOf(tx: PendingTx): string {
  return tx.kind === "create" ? `create:${tx.sender}` : `finalize:${tx.jobId ?? tx.sender}`;
}

/**
 * Transactions the sponsor built and will co-sign once, keyed by the sha256 of their bytes.
 * Each kind has its own capacity, so box requests can never crowd out the finalize of a paid job.
 */
export class PendingTxs {
  private readonly entries = new Map<string, Entry>();
  private readonly slots = new Map<string, string>();
  private readonly ttlMs: number;
  private readonly maxPerKind: number;
  private readonly now: () => number;

  constructor(ttlMs: number, maxPerKind: number, now: () => number = Date.now) {
    this.ttlMs = ttlMs;
    this.maxPerKind = maxPerKind;
    this.now = now;
  }

  /** False when this kind is full of live entries: the caller must refuse to build more. */
  issue(txBytes: Uint8Array, tx: PendingTx): boolean {
    this.prune();
    const slot = slotOf(tx);
    const previous = this.slots.get(slot);
    if (previous !== undefined) this.remove(previous);
    let sameKind = 0;
    for (const entry of this.entries.values()) if (entry.kind === tx.kind) sameKind += 1;
    if (sameKind >= this.maxPerKind) return false;
    const key = txKey(txBytes);
    this.entries.set(key, { ...tx, slot, expiresAt: this.now() + this.ttlMs });
    this.slots.set(slot, key);
    return true;
  }

  peek(txBytes: Uint8Array): PendingTx | null {
    const key = txKey(txBytes);
    const entry = this.entries.get(key);
    if (entry === undefined) return null;
    if (entry.expiresAt <= this.now()) {
      this.remove(key);
      return null;
    }
    return entry;
  }

  consume(txBytes: Uint8Array): void {
    this.remove(txKey(txBytes));
  }

  private remove(key: string): void {
    const entry = this.entries.get(key);
    if (entry === undefined) return;
    this.entries.delete(key);
    if (this.slots.get(entry.slot) === key) this.slots.delete(entry.slot);
  }

  private prune(): void {
    const now = this.now();
    for (const [key, entry] of this.entries) {
      if (entry.expiresAt <= now) this.remove(key);
    }
  }
}
