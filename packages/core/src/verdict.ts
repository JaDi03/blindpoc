import { keccak256, stringToBytes, type Hex } from "viem";
import type { RunResult } from "./runner/run-poc.ts";

const HEX_32 = /^0x[0-9a-fA-F]{64}$/;
const HEX_20 = /^0x[0-9a-fA-F]{40}$/;
const DECIMAL_UINT256 = /^(?:0|[1-9][0-9]{0,77})$/;
const ZERO_BYTES32 = `0x${"00".repeat(32)}`;

/** Public per-step trace entry; omits caller, calldata, and value so no exploit details leak. */
export interface PublicStepTrace {
  readonly index: number;
  readonly phase: "setup" | "poc";
  readonly ok: boolean;
  readonly gasUsed: string;
}

/** Public verdict artifact hashed into EIP-712 `Verdict.verdictHash`. */
export interface PublicVerdict {
  readonly jobId: string;
  readonly specHash: Hex;
  readonly deliverable: Hex;
  readonly pass: boolean;
  readonly targetBalance: string;
  readonly totalClaims: string;
  readonly attackerProfit: string;
  readonly trace: readonly PublicStepTrace[];
  readonly enclaveEvmAddress: Hex;
}

export interface SerializedVerdict {
  readonly verdict: PublicVerdict;
  readonly verdictJson: string;
  readonly verdictHash: Hex;
}

export class VerdictValidationError extends Error {
  override readonly name = "VerdictValidationError";
}

function normalizeHex32(value: string, label: string): Hex {
  if (!HEX_32.test(value)) {
    throw new VerdictValidationError(`${label} must be 0x plus 64 hex chars`);
  }
  return value.toLowerCase() as Hex;
}

function normalizeHex20(value: string, label: string): Hex {
  if (!HEX_20.test(value)) {
    throw new VerdictValidationError(`${label} must be 0x plus 40 hex chars`);
  }
  return value.toLowerCase() as Hex;
}

/** Builds a `PublicVerdict` from an EVM runner result without exposing exploit steps. */
export function buildPublicVerdict(params: {
  readonly jobId: string | bigint;
  readonly specHash: Hex;
  readonly deliverable: Hex;
  readonly enclaveEvmAddress: Hex;
  readonly result: RunResult;
}): PublicVerdict {
  const jobId = typeof params.jobId === "bigint" ? params.jobId.toString() : params.jobId;
  if (!DECIMAL_UINT256.test(jobId)) {
    throw new VerdictValidationError("jobId must be a canonical decimal uint256");
  }

  return {
    jobId,
    specHash: normalizeHex32(params.specHash, "specHash"),
    deliverable: normalizeHex32(params.deliverable, "deliverable"),
    pass: params.result.broken,
    targetBalance: params.result.targetBalance.toString(),
    totalClaims: params.result.totalClaims.toString(),
    attackerProfit: params.result.attackerProfit.toString(),
    trace: params.result.trace.map((step) => ({
      index: step.index,
      phase: step.phase,
      ok: step.ok,
      gasUsed: step.gasUsed.toString(),
    })),
    enclaveEvmAddress: normalizeHex20(params.enclaveEvmAddress, "enclaveEvmAddress"),
  };
}

/**
 * Serializes `PublicVerdict` into compact JSON with the exact key order expected by the enclave
 * and computes its non-zero Keccak-256 `verdictHash`.
 */
export function serializeCanonicalVerdict(verdict: PublicVerdict): SerializedVerdict {
  if (!DECIMAL_UINT256.test(verdict.jobId)) {
    throw new VerdictValidationError("jobId must be a canonical decimal uint256");
  }
  const canonical: PublicVerdict = {
    jobId: verdict.jobId,
    specHash: normalizeHex32(verdict.specHash, "specHash"),
    deliverable: normalizeHex32(verdict.deliverable, "deliverable"),
    pass: verdict.pass,
    targetBalance: verdict.targetBalance,
    totalClaims: verdict.totalClaims,
    attackerProfit: verdict.attackerProfit,
    trace: verdict.trace.map((step) => ({
      index: step.index,
      phase: step.phase,
      ok: step.ok,
      gasUsed: step.gasUsed,
    })),
    enclaveEvmAddress: normalizeHex20(verdict.enclaveEvmAddress, "enclaveEvmAddress"),
  };

  const verdictJson = JSON.stringify(canonical);
  const verdictHash = keccak256(stringToBytes(verdictJson)).toLowerCase() as Hex;
  if (verdictHash === ZERO_BYTES32) {
    throw new VerdictValidationError("verdictHash unexpectedly zero");
  }
  return {
    verdict: canonical,
    verdictJson,
    verdictHash,
  };
}
