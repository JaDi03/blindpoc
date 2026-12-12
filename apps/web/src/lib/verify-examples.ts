const JOB_ID = /^[1-9][0-9]{0,18}$/;

/** Most examples offered on the verify page. */
export const MAX_VERIFY_EXAMPLES = 6;

/** Job numbers from `VERIFY_EXAMPLE_JOBS` ("10,9"): whole numbers only, no repeats, at most the limit. */
export function parseExampleJobs(raw: string | undefined): string[] {
  const out: string[] = [];
  for (const part of (raw ?? "").split(",")) {
    const id = part.trim();
    if (JOB_ID.test(id) && !out.includes(id)) out.push(id);
    if (out.length === MAX_VERIFY_EXAMPLES) break;
  }
  return out;
}
