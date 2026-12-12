import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";

export interface IssuedTx {
  readonly kind: "create" | "finalize";
  readonly sender: string;
  readonly jobId?: string;
}

interface TicketBody extends IssuedTx {
  readonly hash: string;
  readonly expiresAt: number;
}

const SEPARATOR = ".";
const MAX_TICKET_CHARS = 1024;

export function txKey(txBytes: Uint8Array): string {
  return createHash("sha256").update(txBytes).digest("hex");
}

// one box per sender and one finalize per job
function slotOf(tx: IssuedTx): string {
  return tx.kind === "create" ? `create:${tx.sender}` : `finalize:${tx.jobId ?? tx.sender}`;
}

/**
 * Transactions the sponsor built, proven by a signed ticket instead of server memory, so anonymous
 * requests cannot fill anything. Only claimed transactions are remembered, until their tickets
 * expire; claims are already capped by the daily limit or by jobs paid on Arc.
 */
export class TxTickets {
  // lives only in this process: a restart voids every ticket, and the browser asks for a new one
  private readonly secret = randomBytes(32);
  private readonly claimed = new Map<string, number>();
  private readonly ttlMs: number;
  private readonly now: () => number;

  constructor(ttlMs: number, now: () => number = Date.now) {
    this.ttlMs = ttlMs;
    this.now = now;
  }

  issue(txBytes: Uint8Array, tx: IssuedTx): string {
    const body: TicketBody = { ...tx, hash: txKey(txBytes), expiresAt: this.now() + this.ttlMs };
    const payload = Buffer.from(JSON.stringify(body)).toString("base64url");
    return `${payload}${SEPARATOR}${this.sign(payload)}`;
  }

  /** The transaction the ticket was issued for, or null when forged, for other bytes, expired or already claimed. */
  check(txBytes: Uint8Array, ticket: string): IssuedTx | null {
    if (ticket.length > MAX_TICKET_CHARS) return null;
    const [payload, mac, extra] = ticket.split(SEPARATOR);
    if (payload === undefined || mac === undefined || extra !== undefined) return null;
    const expected = Buffer.from(this.sign(payload));
    const given = Buffer.from(mac);
    if (given.length !== expected.length || !timingSafeEqual(given, expected)) return null;
    let body: TicketBody;
    try {
      body = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as TicketBody;
    } catch {
      return null;
    }
    const key = txKey(txBytes);
    if (body.hash !== key || body.expiresAt <= this.now()) return null;
    const tx: IssuedTx = body.jobId === undefined ? { kind: body.kind, sender: body.sender } : { kind: body.kind, sender: body.sender, jobId: body.jobId };
    this.prune();
    if (this.claimed.has(key) || this.claimed.has(slotOf(tx))) return null;
    return tx;
  }

  /**
   * Taken right after `check`, before the transaction is sent, so two requests with one ticket
   * never both reach Sui; neither these bytes nor another ticket for the slot run again.
   */
  claim(txBytes: Uint8Array, tx: IssuedTx): void {
    const until = this.now() + this.ttlMs;
    this.claimed.set(txKey(txBytes), until);
    this.claimed.set(slotOf(tx), until);
  }

  /** Gives the slot back when Sui refused the transaction before executing it. */
  release(txBytes: Uint8Array, tx: IssuedTx): void {
    this.claimed.delete(txKey(txBytes));
    this.claimed.delete(slotOf(tx));
  }

  private sign(payload: string): string {
    return createHmac("sha256", this.secret).update(payload).digest("base64url");
  }

  private prune(): void {
    const now = this.now();
    for (const [key, until] of this.claimed) if (until <= now) this.claimed.delete(key);
  }
}
