import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { jobStateText } from "../src/lib/job-state.ts";
import type { JobSummary } from "../src/server/chain/views.ts";

const TX = `0x${"11".repeat(32)}` as const;
const job = (change: Partial<JobSummary>): JobSummary => ({
  jobId: "7",
  poolId: "1",
  whitehat: `0x${"22".repeat(20)}`,
  bond: 5_000_000n,
  opened: { txHash: TX, blockNumber: 1n },
  status: "Submitted",
  deliverable: `0x${"cc".repeat(32)}`,
  expiredAt: 0n,
  submitted: null,
  verdict: null,
  released: null,
  handover: null,
  ...change,
});
const rejected = { status: "Rejected", verdict: { txHash: TX, blockNumber: 2n, pass: false, verdictHash: TX } } as const;

void describe("submission state text", () => {
  void it("tells the whitehat a rejected PoC lost the bond, with the amount", () => {
    assert.equal(jobStateText(job(rejected), 6, true), "PoC rejected: you lost your bond of 5 USDC");
    assert.equal(jobStateText(job(rejected), 6), "PoC rejected: the bond of 5 USDC is lost");
    assert.equal(jobStateText(job({ ...rejected, bond: 0n }), 6, true), "PoC rejected");
  });

  void it("returns the bond when the evaluator did not answer, and burns it when no PoC was sent", () => {
    assert.match(jobStateText(job({ status: "Expired" }), 6, true), /did not answer in time, the bond of 5 USDC is returned/);
    assert.equal(
      jobStateText(job({ status: "Expired", deliverable: `0x${"0".repeat(64)}` }), 6, true),
      "Expired before a PoC was sent: you lost your bond of 5 USDC",
    );
  });

  void it("keeps the other states", () => {
    assert.equal(jobStateText(job({}), 6), "Being evaluated in the enclave");
    assert.equal(
      jobStateText(job({ status: "Completed", verdict: { txHash: TX, blockNumber: 2n, pass: true, verdictHash: TX } }), 6, true),
      "PoC confirmed",
    );
  });
});
