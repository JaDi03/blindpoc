import { parseUnits } from "viem";
import { formatUsdc } from "./format.ts";

/** Escrow job statuses, in the contract's order. */
export const JobStatus = { Open: 0, Funded: 1, Submitted: 2, Completed: 3, Rejected: 4, Expired: 5 } as const;

/** The pool fields the actions depend on, read live from Arc. */
export interface LivePool {
  readonly owner: string;
  readonly evaluationFee: bigint;
  readonly funds: bigint;
  readonly feeFunds: bigint;
  readonly endTime: bigint;
}

export interface OwnerActions {
  readonly isOwner: boolean;
  readonly canTopUp: boolean;
  readonly canWithdraw: boolean;
}

/** Which owner actions to offer; `now` is the latest Arc block time, never the browser clock. */
export function ownerActions(pool: LivePool, account: string | undefined, now: bigint): OwnerActions {
  const isOwner = account?.toLowerCase() === pool.owner.toLowerCase();
  const open = now < pool.endTime;
  return {
    isOwner,
    canTopUp: isOwner && open && pool.evaluationFee > 0n,
    canWithdraw: isOwner && !open && pool.funds + pool.feeFunds > 0n,
  };
}

export type AmountCheck = { readonly ok: true; readonly amount: bigint } | { readonly ok: false; readonly reason: string };

/** Parses a USDC amount typed by the person, in the token's own decimals. */
export function parseUsdcAmount(text: string, decimals: number, balance: bigint | null): AmountCheck {
  const value = text.trim();
  if (value === "") return { ok: false, reason: "Enter an amount." };
  if (!/^\d+(\.\d+)?$/.test(value)) return { ok: false, reason: "Use a plain number, like 1.5." };
  const fraction = value.split(".")[1] ?? "";
  if (fraction.length > decimals) return { ok: false, reason: `USDC has ${String(decimals)} decimals at most.` };
  const amount = parseUnits(value, decimals);
  if (amount === 0n) return { ok: false, reason: "The amount must be more than 0." };
  if (balance !== null && amount > balance) {
    return { ok: false, reason: `Your wallet holds ${formatUsdc(balance, decimals)}.` };
  }
  return { ok: true, amount };
}

/** An exact-amount approval is needed only when the current allowance does not cover the top-up. */
export function approvalNeeded(allowance: bigint, amount: bigint): bigint | null {
  return allowance >= amount ? null : amount;
}

/** How many evaluations the fee budget covers after adding `amount`. */
export function evaluationsCovered(pool: LivePool, amount: bigint): bigint {
  return pool.evaluationFee === 0n ? 0n : (pool.feeFunds + amount) / pool.evaluationFee;
}

/** The pool entry and escrow job fields release depends on, read live from Arc. */
export interface LiveEntry {
  readonly poolId: bigint;
  readonly bond: bigint;
  readonly fee: bigint;
  readonly released: boolean;
}

export interface LiveJob {
  readonly status: number;
  readonly expiredAt: bigint;
  readonly deliverable: string;
  readonly budget: bigint;
}

/** The outcome `release` will settle, or null when the job cannot be settled now. */
export type ReleaseOutcome = "paid" | "rejected" | "expired-submitted" | "expired-empty";

export function releaseOutcome(entry: LiveEntry, job: LiveJob, now: bigint): ReleaseOutcome | null {
  if (entry.released) return null;
  if (job.status === JobStatus.Completed) return "paid";
  if (job.status === JobStatus.Rejected) return "rejected";
  const submitted = !/^0x0{64}$/.test(job.deliverable);
  const expired =
    job.status === JobStatus.Expired ||
    ((job.status === JobStatus.Funded || job.status === JobStatus.Submitted) && now >= job.expiredAt);
  if (!expired) return null;
  return submitted ? "expired-submitted" : "expired-empty";
}

// the contract pays the fee to the voters behind the settled verdict, or refunds it when there were none
function feeLine(fee: string, majorityVoters: number): string {
  return majorityVoters > 0
    ? `The evaluation fee of ${fee} becomes claimable by the evaluators.`
    : `The evaluation fee of ${fee} goes back to the bounty's fee funds.`;
}

/** What `release` moves, in the person's words; the caller pays only gas. */
export function releaseSummary(
  outcome: ReleaseOutcome,
  entry: LiveEntry,
  job: LiveJob,
  majorityVoters: number,
  decimals: number,
): string[] {
  const bond = formatUsdc(entry.bond, decimals);
  const fee = formatUsdc(entry.fee, decimals);
  const payout = formatUsdc(job.budget, decimals);
  const lines: string[] = [];
  switch (outcome) {
    case "paid":
      lines.push(`The whitehat was already paid ${payout}. Their bond of ${bond} becomes claimable by them.`);
      if (entry.fee > 0n) lines.push(feeLine(fee, majorityVoters));
      break;
    case "rejected":
      lines.push(`The payout of ${payout} goes back to the bounty. The bond of ${bond} is burned.`);
      if (entry.fee > 0n) lines.push(feeLine(fee, majorityVoters));
      break;
    case "expired-submitted":
      lines.push(`No verdict arrived in time. The payout of ${payout} goes back to the bounty.`);
      lines.push(`The bond of ${bond} becomes claimable by the whitehat.`);
      if (entry.fee > 0n) lines.push(`The evaluation fee of ${fee} goes back to the bounty's fee funds.`);
      break;
    case "expired-empty":
      lines.push(`No PoC was sent in time. The payout of ${payout} goes back to the bounty.`);
      lines.push(`The bond of ${bond} is burned.`);
      if (entry.fee > 0n) lines.push(`The evaluation fee of ${fee} goes back to the bounty's fee funds.`);
      break;
  }
  lines.push("You pay only the network fee and receive nothing.");
  return lines;
}
