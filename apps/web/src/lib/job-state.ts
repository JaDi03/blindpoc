import type { JobSummary } from "../server/chain/views.ts";
import { formatUsdc } from "./format.ts";

/**
 * One sentence for where a submission stands, from its Arc status and events. `own` words it for
 * the whitehat who sent it. Settling burns the bond of a rejected PoC and of one never sent.
 */
export function jobStateText(job: JobSummary, decimals: number, own = false): string {
  const bond = formatUsdc(job.bond, decimals);
  const lost = job.bond === 0n ? "" : own ? `: you lost your bond of ${bond}` : `: the bond of ${bond} is lost`;
  if (job.status === "Expired") {
    if (job.deliverable === `0x${"0".repeat(64)}`) return `Expired before a PoC was sent${lost}`;
    return job.bond === 0n
      ? "Expired: the evaluator did not answer in time"
      : `Expired: the evaluator did not answer in time, the bond of ${bond} is returned`;
  }
  if (job.verdict !== null) return job.verdict.pass ? "PoC confirmed" : `PoC rejected${lost}`;
  if (job.status === "Submitted") return "Being evaluated in the enclave";
  if (job.status === "Funded" || job.status === "Open") return "Opened, PoC not sent yet";
  return job.status;
}
