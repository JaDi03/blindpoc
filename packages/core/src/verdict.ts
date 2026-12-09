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

/** Per-asset outcome as signed decimal strings. */
export interface PublicAssetOutcome {
  readonly asset: string;
  readonly scopeLoss: string;
  readonly attackerGain: string;
}

const SIGNED_DECIMAL = /^-?(?:0|[1-9][0-9]{0,77})$/;
const ASSET_LABEL = /^[a-z][a-z0-9_-]{0,31}$/;

/** Reads the `assets` list of an untrusted verdict JSON, or returns null when it is malformed. */
export function parsePublicAssets(raw: unknown): PublicAssetOutcome[] | null {
  if (!Array.isArray(raw) || raw.length === 0) return null;
  const out: PublicAssetOutcome[] = [];
  for (const item of raw as unknown[]) {
    if (typeof item !== "object" || item === null || Array.isArray(item)) return null;
    const entry = item as Record<string, unknown>;
    if (Object.keys(entry).length !== 3) return null;
    const { asset, scopeLoss, attackerGain } = entry;
    if (
      typeof asset !== "string" ||
      !ASSET_LABEL.test(asset) ||
      typeof scopeLoss !== "string" ||
      !SIGNED_DECIMAL.test(scopeLoss) ||
      scopeLoss === "-0" ||
      typeof attackerGain !== "string" ||
      !SIGNED_DECIMAL.test(attackerGain) ||
      attackerGain === "-0"
    ) {
      return null;
    }
    out.push({ asset, scopeLoss, attackerGain });
  }
  return out;
}

/** Public verdict artifact hashed into EIP-712 `Verdict.verdictHash`. */
export interface PublicVerdict {
  readonly jobId: string;
  readonly specHash: Hex;
  readonly deliverable: Hex;
  readonly pass: boolean;
  readonly assets: readonly PublicAssetOutcome[];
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
    assets: params.result.assets.map((a) => ({
      asset: a.asset,
      scopeLoss: a.scopeLoss.toString(),
      attackerGain: a.attackerGain.toString(),
    })),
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
    assets: verdict.assets.map((a) => ({
      asset: a.asset,
      scopeLoss: a.scopeLoss,
      attackerGain: a.attackerGain,
    })),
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
