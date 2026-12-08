import { sha256, stringToBytes, type Hex } from "viem";

// PoC v2.1 format: no EVM here, so the browser can build the same bytes the evaluator checks
export const MAX_STEPS = 16;
export const MAX_DATA_BYTES = 8 * 1024;

export const MAX_UINT256 = (1n << 256n) - 1n;
export const HEX_DATA = /^0x(?:[0-9a-fA-F]{2})*$/;
const HEX_32_LOWER = /^0x[0-9a-f]{64}$/;
export const DECIMAL = /^(?:0|[1-9][0-9]{0,77})$/;
export const ACCOUNT_NAME = /^[a-z][a-z0-9_-]{0,31}$/;

export interface PocStep {
  readonly caller: string;
  readonly data: Hex;
  readonly value: bigint;
}

export interface Poc {
  readonly specHash: Hex;
  readonly steps: readonly PocStep[];
}

export interface BuiltPoc {
  readonly poc: Poc;
  readonly pocJson: string;
  readonly pocBytes: Uint8Array;
  readonly deliverable: Hex;
}

export class PocValidationError extends Error {
  override readonly name = "PocValidationError";
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function parseDecimalUint256(value: unknown, label: string): bigint {
  if (typeof value !== "string" || !DECIMAL.test(value)) {
    throw new PocValidationError(`${label} must be a decimal string`);
  }
  const parsed = BigInt(value);
  if (parsed > MAX_UINT256) {
    throw new PocValidationError(`${label} overflows uint256`);
  }
  return parsed;
}

export function parseStep(raw: unknown, i: number, knownCallers: readonly string[]): PocStep {
  const at = `step ${String(i)}`;
  if (!isRecord(raw)) throw new PocValidationError(`${at} must be an object`);
  const extra = Object.keys(raw).filter((k) => k !== "caller" && k !== "data" && k !== "value");
  if (extra.length > 0) throw new PocValidationError(`${at} has unknown fields`);
  const { caller, data, value } = raw;
  if (typeof caller !== "string" || !knownCallers.includes(caller)) {
    throw new PocValidationError(`${at} caller is not allowed`);
  }
  if (typeof data !== "string" || !HEX_DATA.test(data) || (data.length - 2) / 2 > MAX_DATA_BYTES) {
    throw new PocValidationError(`${at} data must be hex up to ${String(MAX_DATA_BYTES)} bytes`);
  }
  return { caller, data: data as Hex, value: parseDecimalUint256(value, `${at} value`) };
}

export function assertLowerHex32(value: unknown, label: string): Hex {
  if (typeof value !== "string" || !HEX_32_LOWER.test(value)) {
    throw new PocValidationError(`${label} must be 0x plus 64 lowercase hex chars`);
  }
  return value as Hex;
}

/**
 * Parses untrusted PoC v2.1 JSON into a specHash-bound step sequence, or throws PocValidationError.
 * When `expectedSpecHash` is provided, its match is verified before reading `steps` or `knownCallers`.
 */
export function parsePoc(
  input: unknown,
  knownCallers: readonly string[],
  expectedSpecHash?: Hex,
): Poc {
  if (!isRecord(input)) throw new PocValidationError("poc must be an object");
  const keys = Object.keys(input);
  if (keys.length !== 2 || !("specHash" in input) || !("steps" in input)) {
    throw new PocValidationError("poc accepts only the fields specHash and steps");
  }
  const specHash = assertLowerHex32(input.specHash, "poc specHash");
  if (expectedSpecHash !== undefined) {
    const normalizedExpected = assertLowerHex32(expectedSpecHash, "expected specHash");
    if (specHash !== normalizedExpected) {
      throw new PocValidationError("PoC specHash does not match description specHash");
    }
  }
  const steps = input.steps;
  if (!Array.isArray(steps)) throw new PocValidationError("steps must be an array");
  if (steps.length === 0 || steps.length > MAX_STEPS) {
    throw new PocValidationError(`steps must have 1 to ${String(MAX_STEPS)} items`);
  }
  return {
    specHash,
    steps: steps.map((raw: unknown, i) => parseStep(raw, i, knownCallers)),
  };
}

/** Builds a canonical PoC v2.1 JSON payload and its sha256 deliverable commitment. */
export function buildPoc(specHash: Hex, steps: readonly PocStep[]): BuiltPoc {
  const validSpecHash = assertLowerHex32(specHash, "poc specHash");
  if (steps.length === 0 || steps.length > MAX_STEPS) {
    throw new PocValidationError(`steps must have 1 to ${String(MAX_STEPS)} items`);
  }
  const serializedSteps = steps.map((step, i) => {
    const at = `step ${String(i)}`;
    if (!ACCOUNT_NAME.test(step.caller)) {
      throw new PocValidationError(`${at} caller is invalid`);
    }
    if (!HEX_DATA.test(step.data) || (step.data.length - 2) / 2 > MAX_DATA_BYTES) {
      throw new PocValidationError(`${at} data must be hex up to ${String(MAX_DATA_BYTES)} bytes`);
    }
    if (step.value < 0n || step.value > MAX_UINT256) {
      throw new PocValidationError(`${at} value out of uint256 range`);
    }
    return {
      caller: step.caller,
      data: step.data,
      value: step.value.toString(),
    };
  });

  const pocJson = JSON.stringify({ specHash: validSpecHash, steps: serializedSteps });
  const pocBytes = stringToBytes(pocJson);
  const deliverable = sha256(pocBytes).toLowerCase() as Hex;
  return {
    poc: {
      specHash: validSpecHash,
      steps: steps.map((s) => ({ caller: s.caller, data: s.data, value: s.value })),
    },
    pocJson,
    pocBytes,
    deliverable,
  };
}
