import { sha256, stringToBytes, type Hex } from "viem";

// PoC v3 format: no EVM here, so the browser can build the same bytes the evaluator checks
export const MAX_STEPS = 16;
export const MAX_DATA_BYTES = 8 * 1024;
/** Creation code a PoC step may deploy (EIP-170 runtime size). */
export const MAX_CREATE_DATA_BYTES = 24 * 1024;
/** Whole PoC JSON, so the encrypted box stays under the submission cap. */
export const MAX_POC_BYTES = 192 * 1024;
/** `to` value of a step that deploys its `data` as a new attacker contract. */
export const CREATE_TARGET = "new";

export const MAX_UINT256 = (1n << 256n) - 1n;
export const HEX_DATA = /^0x(?:[0-9a-fA-F]{2})*$/;
const HEX_32_LOWER = /^0x[0-9a-f]{64}$/;
export const ADDRESS_LOWER = /^0x[0-9a-f]{40}$/;
export const DECIMAL = /^(?:0|[1-9][0-9]{0,77})$/;
export const ACCOUNT_NAME = /^[a-z][a-z0-9_-]{0,31}$/;

/** One call or deployment. `to` is a spec contract name, `"new"`, or a lowercase address. */
export interface PocStep {
  readonly caller: string;
  readonly to: string;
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

/** Names a step may use: who may sign and which spec contracts it may call by name. */
export interface StepNames {
  readonly callers: readonly string[];
  readonly contracts: readonly string[];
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

function dataBytes(data: string): number {
  return (data.length - 2) / 2;
}

/** Checks one step against the allowed names; `allowCreate` is false for setup steps. */
export function checkStep(step: PocStep, at: string, names: StepNames, allowCreate: boolean): void {
  if (!names.callers.includes(step.caller)) {
    throw new PocValidationError(`${at} caller is not allowed`);
  }
  const creates = step.to === CREATE_TARGET;
  if (creates && !allowCreate) {
    throw new PocValidationError(`${at} cannot deploy contracts`);
  }
  if (!creates && !names.contracts.includes(step.to) && !ADDRESS_LOWER.test(step.to)) {
    throw new PocValidationError(`${at} target is unknown`);
  }
  const cap = creates ? MAX_CREATE_DATA_BYTES : MAX_DATA_BYTES;
  if (!HEX_DATA.test(step.data) || dataBytes(step.data) > cap) {
    throw new PocValidationError(`${at} data must be hex up to ${String(cap)} bytes`);
  }
  if (creates && dataBytes(step.data) === 0) {
    throw new PocValidationError(`${at} creation code is empty`);
  }
  if (step.value < 0n || step.value > MAX_UINT256) {
    throw new PocValidationError(`${at} value out of uint256 range`);
  }
}

/** Parses one untrusted step object, or throws PocValidationError. */
export function parseStep(
  raw: unknown,
  at: string,
  names: StepNames,
  allowCreate: boolean,
): PocStep {
  if (!isRecord(raw)) throw new PocValidationError(`${at} must be an object`);
  if (Object.keys(raw).some((k) => k !== "caller" && k !== "to" && k !== "data" && k !== "value")) {
    throw new PocValidationError(`${at} has unknown fields`);
  }
  const { caller, to, data, value } = raw;
  if (typeof caller !== "string") throw new PocValidationError(`${at} caller is not allowed`);
  if (typeof to !== "string") throw new PocValidationError(`${at} target is unknown`);
  if (typeof data !== "string") throw new PocValidationError(`${at} data must be hex`);
  const step: PocStep = {
    caller,
    to,
    data: data as Hex,
    value: parseDecimalUint256(value, `${at} value`),
  };
  checkStep(step, at, names, allowCreate);
  return step;
}

export function assertLowerHex32(value: unknown, label: string): Hex {
  if (typeof value !== "string" || !HEX_32_LOWER.test(value)) {
    throw new PocValidationError(`${label} must be 0x plus 64 lowercase hex chars`);
  }
  return value as Hex;
}

/**
 * Parses untrusted PoC v3 JSON into a specHash-bound step sequence, or throws PocValidationError.
 * When `expectedSpecHash` is provided, its match is verified before reading `steps`.
 */
export function parsePoc(input: unknown, names: StepNames, expectedSpecHash?: Hex): Poc {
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
    steps: steps.map((raw: unknown, i) => parseStep(raw, `step ${String(i)}`, names, true)),
  };
}

/** Builds a canonical PoC v3 JSON payload and its sha256 deliverable commitment. */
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
    // the spec is not known here: any well-formed contract name passes, the evaluator checks it
    const contracts = ACCOUNT_NAME.test(step.to) ? [step.to] : [];
    checkStep(step, at, { callers: [step.caller], contracts }, true);
    return { caller: step.caller, to: step.to, data: step.data, value: step.value.toString() };
  });

  const pocJson = JSON.stringify({ specHash: validSpecHash, steps: serializedSteps });
  const pocBytes = stringToBytes(pocJson);
  if (pocBytes.byteLength > MAX_POC_BYTES) {
    throw new PocValidationError(`poc exceeds maximum of ${String(MAX_POC_BYTES)} bytes`);
  }
  const deliverable = sha256(pocBytes).toLowerCase() as Hex;
  return {
    poc: {
      specHash: validSpecHash,
      steps: steps.map((s) => ({ caller: s.caller, to: s.to, data: s.data, value: s.value })),
    },
    pocJson,
    pocBytes,
    deliverable,
  };
}
