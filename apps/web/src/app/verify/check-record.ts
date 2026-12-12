import { VerdictArtifactError, settledKeyFor, verifyVerdictArtifact } from "@blindpoc/core/browser";
import type { Hex } from "viem";

/** What Arc stored for the job, and the contract that accepted it. */
export interface ArcSettlement {
  readonly pass: boolean;
  readonly verdictHash: Hex;
  readonly chainId: number;
  readonly verifyingContract: Hex;
}

export type CheckState = "pass" | "fail" | "skipped";

export interface RecordChecks {
  readonly wellFormed: CheckState;
  readonly matchesArc: CheckState;
  readonly signed: CheckState;
  /** The enclave that signed it, when the signature checks out. */
  readonly signer: Hex | null;
  /** Why the first failing check failed. */
  readonly reason: string | null;
}

/** Which of the three checks an error from `verifyVerdictArtifact` belongs to. */
function failedCheck(message: string): 0 | 1 | 2 {
  if (message.startsWith("signature")) return 2;
  if (message.startsWith("verdict")) return 1;
  return 0;
}

/** Checks the record in this browser with the same code the server uses. */
export async function checkRecord(text: string, arc: ArcSettlement): Promise<RecordChecks> {
  try {
    const { verdict } = await verifyVerdictArtifact(new TextEncoder().encode(text), {
      settledKey: settledKeyFor(arc.pass, arc.verdictHash),
      chainId: arc.chainId,
      verifyingContract: arc.verifyingContract,
    });
    return { wellFormed: "pass", matchesArc: "pass", signed: "pass", signer: verdict.enclaveEvmAddress, reason: null };
  } catch (err) {
    const message = err instanceof Error ? err.message : "the record could not be checked";
    const at = err instanceof VerdictArtifactError ? failedCheck(message) : 2;
    const state = (i: number): CheckState => (i < at ? "pass" : i === at ? "fail" : "skipped");
    return { wellFormed: state(0), matchesArc: state(1), signed: state(2), signer: null, reason: message };
  }
}

/**
 * Changes one digit inside the signed verdict, keeping the record valid JSON, so what fails is
 * the hash check and not the parser.
 */
export function changeOneByte(text: string): string {
  const start = text.indexOf('"verdictJson"');
  const from = start === -1 ? 0 : start;
  for (let i = from; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c >= 48 && c <= 57) return `${text.slice(0, i)}${String.fromCharCode(c === 57 ? 48 : c + 1)}${text.slice(i + 1)}`;
  }
  return text.length === 0 ? " " : `${text.slice(0, -1)}${text.endsWith(" ") ? "\n" : " "}`;
}
