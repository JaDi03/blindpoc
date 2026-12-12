import { decodeEventLog, parseUnits, type Abi, type Hex } from "viem";
import { formatUsdc } from "../../../lib/format.ts";

/** Contract limits, read in `BountyPool.sol`. */
export const MAX_WINNERS = 100;
export const MIN_JOB_HOURS = 1;
export const MAX_JOB_HOURS = 720;
/**
 * The rules file is stored on Walrus for 53 one-day epochs; the bounty and its last job must end
 * two epochs before that, counting the epoch already running.
 */
export const MAX_POOL_DAYS = 50;

const DAY = 86_400n;
const HOUR = 3_600n;

export interface TermsInput {
  readonly payout: string;
  readonly winners: string;
  readonly days: string;
  readonly jobHours: string;
  readonly evaluationFee: string;
  readonly bond: string;
}

export interface PoolTerms {
  readonly payout: bigint;
  readonly maxWinners: bigint;
  /** Seconds the bounty stays open, added to the Arc block time when the bounty is created. */
  readonly openFor: bigint;
  readonly jobDuration: bigint;
  readonly bond: bigint;
  readonly evaluationFee: bigint;
  /** The least the contract accepts: one evaluation fee per possible winner. */
  readonly feeBudget: bigint;
  /** What `createPool` takes from the owner's wallet. */
  readonly total: bigint;
}

export type TermsField = keyof TermsInput | "total";
export type TermsCheck =
  | { readonly ok: true; readonly terms: PoolTerms }
  | { readonly ok: false; readonly field: TermsField; readonly reason: string };

function usdc(text: string, decimals: number, allowZero: boolean): bigint | string {
  const value = text.trim();
  if (value === "") return "Enter an amount.";
  if (!/^\d+(\.\d+)?$/.test(value)) return "Use a plain number, like 1.5.";
  if ((value.split(".")[1] ?? "").length > decimals) return `USDC has ${String(decimals)} decimals at most.`;
  const amount = parseUnits(value, decimals);
  if (amount === 0n && !allowZero) return "The amount must be more than 0.";
  return amount;
}

function whole(text: string): bigint | null {
  const value = text.trim();
  return /^[1-9][0-9]{0,5}$/.test(value) ? BigInt(value) : null;
}

/** Checks the bounty terms against the contract's limits and the owner's balance, when known. */
export function checkTerms(input: TermsInput, decimals: number, balance: bigint | null): TermsCheck {
  const fail = (field: TermsField, reason: string): TermsCheck => ({ ok: false, field, reason });

  const payout = usdc(input.payout, decimals, false);
  if (typeof payout === "string") return fail("payout", payout);
  const maxWinners = whole(input.winners);
  if (maxWinners === null || maxWinners > BigInt(MAX_WINNERS)) {
    return fail("winners", `Choose 1 to ${String(MAX_WINNERS)} winners.`);
  }
  const days = whole(input.days);
  if (days === null || days >= BigInt(MAX_POOL_DAYS)) {
    return fail("days", `Choose 1 to ${String(MAX_POOL_DAYS - 1)} whole days.`);
  }
  const hours = whole(input.jobHours);
  if (hours === null || hours < BigInt(MIN_JOB_HOURS) || hours > BigInt(MAX_JOB_HOURS)) {
    return fail("jobHours", `Choose ${String(MIN_JOB_HOURS)} to ${String(MAX_JOB_HOURS)} whole hours.`);
  }
  const openFor = days * DAY;
  const jobDuration = hours * HOUR;
  if (openFor + jobDuration > BigInt(MAX_POOL_DAYS) * DAY) {
    return fail("jobHours", `The bounty days plus the evaluation time must fit in ${String(MAX_POOL_DAYS)} days.`);
  }
  const evaluationFee = usdc(input.evaluationFee, decimals, true);
  if (typeof evaluationFee === "string") return fail("evaluationFee", evaluationFee);
  const bond = usdc(input.bond, decimals, true);
  if (typeof bond === "string") return fail("bond", bond);
  if (evaluationFee > 0n && bond < evaluationFee) {
    return fail("bond", "The bond must be at least the evaluation fee, so spam costs the sender.");
  }

  const feeBudget = evaluationFee * maxWinners;
  const total = payout * maxWinners + feeBudget;
  if (balance !== null && total > balance) {
    return fail("total", `The bounty needs ${formatUsdc(total, decimals)} and your wallet holds ${formatUsdc(balance, decimals)}.`);
  }
  return { ok: true, terms: { payout, maxWinners, openFor, jobDuration, bond, evaluationFee, feeBudget, total } };
}

interface ReceiptLog {
  readonly address: string;
  readonly topics: readonly Hex[];
  readonly data: Hex;
}

/** The id of the bounty a `createPool` receipt created, from the BountyPool's own `PoolCreated` log. */
export function createdPoolId(logs: readonly ReceiptLog[], bountyPool: string, abi: Abi): bigint | null {
  for (const log of logs) {
    if (log.address.toLowerCase() !== bountyPool.toLowerCase()) continue;
    const [signature, ...rest] = log.topics;
    if (signature === undefined) continue;
    try {
      const event = decodeEventLog({ abi, data: log.data, topics: [signature, ...rest], eventName: "PoolCreated" });
      const { poolId } = event.args as unknown as { poolId: bigint };
      return poolId;
    } catch {
      // another event of the same contract
    }
  }
  return null;
}
