import type { JobSummary } from "../server/chain/views.ts";

/** One sentence for where a submission stands, from its Arc status and events. */
export function jobStateText(job: JobSummary): string {
  if (job.status === "Expired") return "Expired: the evaluator did not answer in time";
  if (job.verdict !== null) return job.verdict.pass ? "PoC confirmed" : "PoC rejected";
  if (job.status === "Submitted") return "Being evaluated in the enclave";
  if (job.status === "Funded" || job.status === "Open") return "Opened, PoC not sent yet";
  return job.status;
}
