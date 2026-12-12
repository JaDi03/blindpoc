import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  JobStatus,
  approvalNeeded,
  evaluationsCovered,
  ownerActions,
  parseUsdcAmount,
  releaseOutcome,
  releaseSummary,
  type LiveEntry,
  type LiveJob,
  type LivePool,
} from "../src/lib/pool-actions.ts";

const OWNER = "0x00000000000000000000000000000000000000aa";
const OTHER = "0x00000000000000000000000000000000000000bb";
const POOL: LivePool = { owner: OWNER, evaluationFee: 100_000n, funds: 1_000_000n, feeFunds: 0n, endTime: 1_000n };
const ZERO32 = `0x${"0".repeat(64)}`;
const ENTRY: LiveEntry = { poolId: 1n, bond: 200_000n, fee: 100_000n, released: false };
const JOB: LiveJob = { status: JobStatus.Submitted, expiredAt: 500n, deliverable: `0x${"d1".repeat(32)}`, budget: 1_000_000n };

void describe("ownerActions", () => {
  void it("offers top-up only to the owner while the pool is open", () => {
    assert.deepEqual(ownerActions(POOL, OWNER, 999n), { isOwner: true, canTopUp: true, canWithdraw: false });
    assert.equal(ownerActions(POOL, OWNER.toUpperCase().replace("0X", "0x"), 999n).isOwner, true);
    assert.deepEqual(ownerActions(POOL, OTHER, 999n), { isOwner: false, canTopUp: false, canWithdraw: false });
    assert.deepEqual(ownerActions(POOL, undefined, 999n), { isOwner: false, canTopUp: false, canWithdraw: false });
  });

  void it("closes top-up and opens withdraw exactly at endTime", () => {
    assert.deepEqual(ownerActions(POOL, OWNER, 1_000n), { isOwner: true, canTopUp: false, canWithdraw: true });
  });

  void it("offers no top-up when the pool charges no fee", () => {
    assert.equal(ownerActions({ ...POOL, evaluationFee: 0n }, OWNER, 1n).canTopUp, false);
  });

  void it("offers no withdraw when nothing is left", () => {
    assert.equal(ownerActions({ ...POOL, funds: 0n, feeFunds: 0n }, OWNER, 2_000n).canWithdraw, false);
    assert.equal(ownerActions({ ...POOL, funds: 0n, feeFunds: 1n }, OWNER, 2_000n).canWithdraw, true);
  });
});

void describe("parseUsdcAmount", () => {
  void it("reads amounts in the token's decimals", () => {
    assert.deepEqual(parseUsdcAmount(" 1.5 ", 6, null), { ok: true, amount: 1_500_000n });
    assert.deepEqual(parseUsdcAmount("0.000001", 6, null), { ok: true, amount: 1n });
  });

  void it("refuses empty, zero, negative, malformed and over-precise amounts", () => {
    for (const text of ["", "0", "0.0", "-1", "1e3", "1,5", "abc", ".5", "0.0000001"]) {
      assert.equal(parseUsdcAmount(text, 6, null).ok, false, text);
    }
  });

  void it("refuses more than the wallet holds, and accepts exactly the balance", () => {
    assert.equal(parseUsdcAmount("2", 6, 1_999_999n).ok, false);
    assert.deepEqual(parseUsdcAmount("2", 6, 2_000_000n), { ok: true, amount: 2_000_000n });
  });
});

void describe("approval and coverage", () => {
  void it("approves the exact amount only when the allowance is short", () => {
    assert.equal(approvalNeeded(0n, 5n), 5n);
    assert.equal(approvalNeeded(4n, 5n), 5n);
    assert.equal(approvalNeeded(5n, 5n), null);
    assert.equal(approvalNeeded(9n, 5n), null);
  });

  void it("counts the evaluations the fee funds cover", () => {
    assert.equal(evaluationsCovered({ ...POOL, feeFunds: 50_000n }, 250_000n), 3n);
    assert.equal(evaluationsCovered({ ...POOL, evaluationFee: 0n }, 1n), 0n);
  });
});

void describe("releaseOutcome", () => {
  void it("settles paid and rejected jobs at any time", () => {
    assert.equal(releaseOutcome(ENTRY, { ...JOB, status: JobStatus.Completed }, 0n), "paid");
    assert.equal(releaseOutcome(ENTRY, { ...JOB, status: JobStatus.Rejected }, 0n), "rejected");
  });

  void it("settles a running job only from its expiry on", () => {
    assert.equal(releaseOutcome(ENTRY, JOB, 499n), null);
    assert.equal(releaseOutcome(ENTRY, JOB, 500n), "expired-submitted");
    assert.equal(releaseOutcome(ENTRY, { ...JOB, status: JobStatus.Funded, deliverable: ZERO32 }, 500n), "expired-empty");
    assert.equal(releaseOutcome(ENTRY, { ...JOB, status: JobStatus.Expired }, 0n), "expired-submitted");
  });

  void it("never offers an entry already released", () => {
    assert.equal(releaseOutcome({ ...ENTRY, released: true }, { ...JOB, status: JobStatus.Completed }, 0n), null);
  });
});

void describe("releaseSummary", () => {
  void it("says where every amount goes and that the caller receives nothing", () => {
    const paid = releaseSummary("paid", ENTRY, JOB, 1, 6);
    assert.match(paid.join(" "), /bond of 0\.2 USDC becomes claimable by them/);
    assert.match(paid.join(" "), /fee of 0\.1 USDC becomes claimable by the evaluators/);
    assert.match(paid.at(-1) ?? "", /receive nothing/);
    assert.match(releaseSummary("rejected", ENTRY, JOB, 1, 6).join(" "), /bond of 0\.2 USDC is burned/);
    assert.match(releaseSummary("expired-submitted", ENTRY, JOB, 0, 6).join(" "), /claimable by the whitehat.*back to the bounty's fee funds/);
    assert.match(releaseSummary("expired-empty", ENTRY, JOB, 0, 6).join(" "), /is burned/);
  });

  void it("refunds the fee when no evaluator majority exists", () => {
    assert.match(releaseSummary("rejected", ENTRY, JOB, 0, 6).join(" "), /back to the bounty's fee funds/);
  });
});
