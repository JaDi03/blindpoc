import { type HostState, utcDateKey } from "./state.ts";

export class DailySpendLimitError extends Error {
  override readonly name = "DailySpendLimitError";
}

/** Tracks and enforces a daily UTC spend cap for the host wallet sending Arc transactions. */
export class DailySpendGuard {
  readonly maxDailySpendWei: bigint;
  readonly now: () => Date;

  constructor(maxDailySpendWei: bigint, now: () => Date = () => new Date()) {
    if (maxDailySpendWei < 0n) {
      throw new DailySpendLimitError("maxDailySpendWei must be non-negative");
    }
    this.maxDailySpendWei = maxDailySpendWei;
    this.now = now;
  }

  private rolloverIfNeeded(state: HostState): void {
    const today = utcDateKey(this.now());
    if (state.dailySpend.dateUtc !== today) {
      state.dailySpend = { dateUtc: today, spentWei: "0" };
    }
  }

  getSpentTodayWei(state: HostState): bigint {
    this.rolloverIfNeeded(state);
    return BigInt(state.dailySpend.spentWei);
  }

  assertCanSpend(state: HostState, estimatedMaxTxCostWei: bigint): void {
    const spent = this.getSpentTodayWei(state);
    if (spent + estimatedMaxTxCostWei > this.maxDailySpendWei) {
      throw new DailySpendLimitError(
        `Daily spend cap reached (${spent.toString()} + ${estimatedMaxTxCostWei.toString()} > ${this.maxDailySpendWei.toString()})`,
      );
    }
  }

  recordSpend(state: HostState, actualGasCostWei: bigint): bigint {
    this.rolloverIfNeeded(state);
    const updated = BigInt(state.dailySpend.spentWei) + actualGasCostWei;
    state.dailySpend = {
      dateUtc: state.dailySpend.dateUtc,
      spentWei: updated.toString(),
    };
    return updated;
  }
}
