import { ExpiredSessionKeyError } from "@mysten/seal";

/** True when Seal refused a session key because of clock skew, which one retry a few seconds later fixes. */
export function isSealClockSkewError(err: unknown): boolean {
  const parts: string[] = [];
  let cur: unknown = err;
  for (let depth = 0; depth < 4 && cur !== undefined && cur !== null; depth += 1) {
    if (cur instanceof ExpiredSessionKeyError) {
      return true;
    }
    if (cur instanceof Error) {
      parts.push(cur.name, cur.message);
      cur = cur.cause;
    } else if (typeof cur === "object") {
      parts.push(JSON.stringify(cur));
      break;
    } else {
      parts.push(typeof cur === "string" ? cur : "");
      break;
    }
  }
  const combined = parts.join(" ").toLowerCase();
  return (
    combined.includes("creation time in the future") ||
    combined.includes("session key expired") ||
    combined.includes("session key has expired") ||
    combined.includes("invalidtimestamp") ||
    combined.includes("expiredsessionkeyerror")
  );
}
