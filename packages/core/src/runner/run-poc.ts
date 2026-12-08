import { Common, Hardfork, Mainnet } from "@ethereumjs/common";
import { createEVM } from "@ethereumjs/evm";
import { SimpleStateManager } from "@ethereumjs/statemanager";
import { createAccount, createAddressFromString, type Address } from "@ethereumjs/util";
import {
  bytesToHex,
  decodeFunctionResult,
  encodeFunctionData,
  hexToBytes,
  isAddress,
  keccak256,
  sha256,
  stringToBytes,
  type Hex,
} from "viem";

export const MAX_STEPS = 16;
export const MAX_SETUP_STEPS = 64;
export const MAX_ACCOUNTS = 64;
export const STEP_GAS_LIMIT = 5_000_000n;
export const MAX_DATA_BYTES = 8 * 1024;
export const MAX_SPEC_BYTES = 256 * 1024;
export const MAX_DESCRIPTION_BYTES = 256;

const MAX_UINT256 = (1n << 256n) - 1n;
const HEX_DATA = /^0x(?:[0-9a-fA-F]{2})*$/;
const HEX_32_LOWER = /^0x[0-9a-f]{64}$/;
const DECIMAL = /^(?:0|[1-9][0-9]{0,77})$/;
const ACCOUNT_NAME = /^[a-z][a-z0-9_-]{0,31}$/;

const balanceOfAbi = [
  {
    type: "function",
    name: "balanceOf",
    stateMutability: "view",
    inputs: [{ name: "account", type: "address" }],
    outputs: [{ name: "", type: "uint256" }],
  },
] as const;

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

/** Fixed setup of one bounty: target code, known accounts and the steps run before the PoC. */
export interface RunSpec {
  readonly targetCreationCode: Hex;
  readonly deployer: Hex;
  readonly accounts: Readonly<Record<string, { readonly address: Hex; readonly balance: bigint }>>;
  readonly setup: readonly PocStep[];
  readonly attacker: string;
  readonly clientSuiAddress: Hex;
}

export interface BuiltSpec {
  readonly spec: RunSpec;
  readonly specJson: string;
  readonly specBytes: Uint8Array;
  readonly specHash: Hex;
}

export interface StepTrace {
  readonly index: number;
  readonly phase: "setup" | "poc";
  readonly caller: string;
  readonly ok: boolean;
  readonly gasUsed: bigint;
}

export interface RunResult {
  /** True when the target's balance no longer covers the sum of its users' balances. */
  readonly broken: boolean;
  readonly targetBalance: bigint;
  readonly totalClaims: bigint;
  readonly attackerProfit: bigint;
  readonly trace: readonly StepTrace[];
}

export class PocValidationError extends Error {
  override readonly name = "PocValidationError";
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseDecimalUint256(value: unknown, label: string): bigint {
  if (typeof value !== "string" || !DECIMAL.test(value)) {
    throw new PocValidationError(`${label} must be a decimal string`);
  }
  const parsed = BigInt(value);
  if (parsed > MAX_UINT256) {
    throw new PocValidationError(`${label} overflows uint256`);
  }
  return parsed;
}

function parseStep(raw: unknown, i: number, knownCallers: readonly string[]): PocStep {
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

function assertLowerHex32(value: unknown, label: string): Hex {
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

function checkSpec(spec: RunSpec): void {
  if (
    !HEX_DATA.test(spec.targetCreationCode) ||
    spec.targetCreationCode.length <= 2 ||
    (spec.targetCreationCode.length - 2) / 2 > MAX_SPEC_BYTES
  ) {
    throw new PocValidationError("target creation code must be non-empty hex");
  }
  if (!isAddress(spec.deployer, { strict: false })) throw new PocValidationError("bad deployer");
  const accountEntries = Object.entries(spec.accounts);
  if (accountEntries.length === 0 || accountEntries.length > MAX_ACCOUNTS) {
    throw new PocValidationError(`accounts must have 1 to ${String(MAX_ACCOUNTS)} entries`);
  }
  for (const [name, account] of accountEntries) {
    if (!ACCOUNT_NAME.test(name) || !isAddress(account.address, { strict: false })) {
      throw new PocValidationError(`bad account ${name}`);
    }
    if (account.balance < 0n || account.balance > MAX_UINT256) {
      throw new PocValidationError(`bad account ${name} balance`);
    }
  }
  if (spec.setup.length > MAX_SETUP_STEPS) {
    throw new PocValidationError(`setup cannot exceed ${String(MAX_SETUP_STEPS)} steps`);
  }
  const names = Object.keys(spec.accounts);
  for (const [i, step] of spec.setup.entries()) {
    if (!names.includes(step.caller)) {
      throw new PocValidationError(`setup step ${String(i)} caller is not allowed`);
    }
    if (!HEX_DATA.test(step.data) || (step.data.length - 2) / 2 > MAX_DATA_BYTES) {
      throw new PocValidationError(`setup step ${String(i)} data exceeds cap`);
    }
    if (step.value < 0n || step.value > MAX_UINT256) {
      throw new PocValidationError(`setup step ${String(i)} value out of uint256 range`);
    }
  }
  if (!(spec.attacker in spec.accounts)) throw new PocValidationError("attacker is not an account");
  assertLowerHex32(spec.clientSuiAddress, "clientSuiAddress");
}

/** Parses an untrusted RunSpec v2.2 object, requiring `clientSuiAddress` and strict schemas. */
export function parseSpec(input: unknown): RunSpec {
  if (!isRecord(input)) throw new PocValidationError("spec must be an object");
  const allowedKeys = new Set([
    "targetCreationCode",
    "deployer",
    "accounts",
    "setup",
    "attacker",
    "clientSuiAddress",
  ]);
  for (const key of Object.keys(input)) {
    if (!allowedKeys.has(key)) {
      throw new PocValidationError(`spec has unknown field ${key}`);
    }
  }
  if (typeof input.targetCreationCode !== "string") {
    throw new PocValidationError("target creation code must be non-empty hex");
  }
  if (typeof input.deployer !== "string" || !isAddress(input.deployer, { strict: false })) {
    throw new PocValidationError("bad deployer");
  }
  if (!isRecord(input.accounts)) {
    throw new PocValidationError("accounts must be an object");
  }
  const rawAccounts = Object.entries(input.accounts);
  if (rawAccounts.length === 0 || rawAccounts.length > MAX_ACCOUNTS) {
    throw new PocValidationError(`accounts must have 1 to ${String(MAX_ACCOUNTS)} entries`);
  }
  const accounts: Record<string, { readonly address: Hex; readonly balance: bigint }> = {};
  for (const [name, rawAccount] of rawAccounts) {
    if (!ACCOUNT_NAME.test(name) || !isRecord(rawAccount)) {
      throw new PocValidationError(`bad account ${name}`);
    }
    for (const key of Object.keys(rawAccount)) {
      if (key !== "address" && key !== "balance") {
        throw new PocValidationError(`bad account ${name}`);
      }
    }
    if (typeof rawAccount.address !== "string" || !isAddress(rawAccount.address, { strict: false })) {
      throw new PocValidationError(`bad account ${name}`);
    }
    accounts[name] = {
      address: rawAccount.address,
      balance: parseDecimalUint256(rawAccount.balance, `account ${name} balance`),
    };
  }
  if (!Array.isArray(input.setup)) {
    throw new PocValidationError("setup must be an array");
  }
  if (input.setup.length > MAX_SETUP_STEPS) {
    throw new PocValidationError(`setup cannot exceed ${String(MAX_SETUP_STEPS)} steps`);
  }
  const knownCallers = Object.keys(accounts);
  const setup = input.setup.map((raw: unknown, i) => parseStep(raw, i, knownCallers));
  if (typeof input.attacker !== "string" || !(input.attacker in accounts)) {
    throw new PocValidationError("attacker is not an account");
  }
  const clientSuiAddress = assertLowerHex32(input.clientSuiAddress, "clientSuiAddress");

  const spec: RunSpec = {
    targetCreationCode: input.targetCreationCode as Hex,
    deployer: input.deployer,
    accounts,
    setup,
    attacker: input.attacker,
    clientSuiAddress,
  };
  checkSpec(spec);
  return spec;
}

/** Parses raw RunSpec v2.2 JSON string or UTF-8 bytes with a strict 256 KiB size cap. */
export function parseSpecJson(raw: string | Uint8Array): RunSpec {
  const bytes = typeof raw === "string" ? stringToBytes(raw) : raw;
  if (bytes.byteLength > MAX_SPEC_BYTES) {
    throw new PocValidationError(`spec exceeds maximum of ${String(MAX_SPEC_BYTES)} bytes`);
  }
  let parsed: unknown;
  try {
    const text = typeof raw === "string" ? raw : new TextDecoder("utf-8", { fatal: true }).decode(raw);
    parsed = JSON.parse(text) as unknown;
  } catch {
    throw new PocValidationError("spec must be valid JSON");
  }
  return parseSpec(parsed);
}

/** Serializes a RunSpec v2.2 with fixed key order and computes its keccak256 specHash. */
export function buildSpec(spec: RunSpec): BuiltSpec {
  checkSpec(spec);
  const serializedAccounts = Object.fromEntries(
    Object.entries(spec.accounts).map(([name, acc]) => [
      name,
      { address: acc.address, balance: acc.balance.toString() },
    ]),
  );
  const serializedSetup = spec.setup.map((step) => ({
    caller: step.caller,
    data: step.data,
    value: step.value.toString(),
  }));
  const specJson = JSON.stringify(
    {
      targetCreationCode: spec.targetCreationCode,
      deployer: spec.deployer,
      accounts: serializedAccounts,
      setup: serializedSetup,
      attacker: spec.attacker,
      clientSuiAddress: spec.clientSuiAddress,
    },
    null,
    2,
  ).concat("\n");
  const specBytes = stringToBytes(specJson);
  if (specBytes.byteLength > MAX_SPEC_BYTES) {
    throw new PocValidationError(`spec exceeds maximum of ${String(MAX_SPEC_BYTES)} bytes`);
  }
  const specHash = keccak256(specBytes).toLowerCase() as Hex;
  return {
    spec,
    specJson,
    specBytes,
    specHash,
  };
}

/** Formats the canonical BountyPool job description string. */
export function formatDescription(poolId: bigint, specHash: Hex): string {
  if (poolId < 0n) throw new PocValidationError("poolId must be non-negative");
  const validSpecHash = assertLowerHex32(specHash, "specHash");
  const description = `blindpoc pool ${poolId.toString()} spec ${validSpecHash}`;
  if (stringToBytes(description).byteLength > MAX_DESCRIPTION_BYTES) {
    throw new PocValidationError("description exceeds maximum length");
  }
  return description;
}

/** Parses `poolId` and `specHash` from the canonical BountyPool job description string. */
export function parseDescription(description: string): { poolId: bigint; specHash: Hex } {
  if (stringToBytes(description).byteLength > MAX_DESCRIPTION_BYTES) {
    throw new PocValidationError("description exceeds maximum length");
  }
  const prefix = "blindpoc pool ";
  if (!description.startsWith(prefix)) {
    throw new PocValidationError("description must start with 'blindpoc pool '");
  }
  const rest = description.slice(prefix.length);
  const sep = " spec ";
  const sepIndex = rest.indexOf(sep);
  if (sepIndex === -1) {
    throw new PocValidationError("description must contain ' spec '");
  }
  const poolIdStr = rest.slice(0, sepIndex);
  const specPart = rest.slice(sepIndex + sep.length);
  if (!DECIMAL.test(poolIdStr)) {
    throw new PocValidationError("description poolId must be canonical decimal");
  }
  const specHash = assertLowerHex32(specPart, "description specHash");
  return { poolId: BigInt(poolIdStr), specHash };
}

async function resetTxContext(
  evm: Awaited<ReturnType<typeof createEVM>>,
  stateManager: SimpleStateManager,
  warmCaller?: Address,
): Promise<void> {
  // Isolate each step as a fresh transaction for EIP-2929 warm lists and EIP-2200 original slots.
  await evm.journal.cleanup();
  stateManager.originalStorageCache.clear();
  if (warmCaller !== undefined) {
    evm.journal.addWarmedAddress(warmCaller.bytes);
  }
}

/**
 * Runs the PoC against a fresh in-memory copy of the target and reports whether the rule
 * "target balance >= sum of user balances" still holds. Same inputs give the same result.
 */
export async function runPoc(spec: RunSpec, poc: Poc): Promise<RunResult> {
  checkSpec(spec);
  const names = Object.keys(spec.accounts);
  const parsed = parsePoc(
    {
      specHash: poc.specHash,
      steps: poc.steps.map((s) => ({ caller: s.caller, data: s.data, value: s.value.toString() })),
    },
    names,
  );

  const stateManager = new SimpleStateManager();
  const evm = await createEVM({
    common: new Common({ chain: Mainnet, hardfork: Hardfork.Osaka }),
    stateManager,
  });
  const addressOf = new Map<string, Address>();
  for (const [name, account] of Object.entries(spec.accounts)) {
    const address = createAddressFromString(account.address);
    addressOf.set(name, address);
    await evm.stateManager.putAccount(address, createAccount({ balance: account.balance }));
  }
  const deployer = createAddressFromString(spec.deployer);
  await evm.stateManager.putAccount(deployer, createAccount({}));

  await resetTxContext(evm, stateManager, deployer);
  const deployed = await evm.runCall({
    caller: deployer,
    data: hexToBytes(spec.targetCreationCode),
    gasLimit: STEP_GAS_LIMIT,
  });
  const target = deployed.createdAddress;
  if (target === undefined || deployed.execResult.exceptionError !== undefined) {
    throw new PocValidationError("target deployment failed");
  }
  await resetTxContext(evm, stateManager);

  const trace: StepTrace[] = [];
  const runStep = async (step: PocStep, index: number, phase: StepTrace["phase"]) => {
    const caller = addressOf.get(step.caller);
    if (caller === undefined) throw new PocValidationError(`unknown caller ${step.caller}`);
    await resetTxContext(evm, stateManager, caller);
    const res = await evm.runCall({
      caller,
      to: target,
      data: hexToBytes(step.data),
      value: step.value,
      gasLimit: STEP_GAS_LIMIT,
    });
    await resetTxContext(evm, stateManager);
    trace.push({
      index,
      phase,
      caller: step.caller,
      ok: res.execResult.exceptionError === undefined,
      gasUsed: res.execResult.executionGasUsed,
    });
  };

  for (const [i, step] of spec.setup.entries()) await runStep(step, i, "setup");
  const attackerAddress = addressOf.get(spec.attacker);
  if (attackerAddress === undefined) throw new PocValidationError("attacker is not an account");
  const attackerBefore = (await evm.stateManager.getAccount(attackerAddress))?.balance ?? 0n;
  for (const [i, step] of parsed.steps.entries()) await runStep(step, i, "poc");

  let totalClaims = 0n;
  for (const address of addressOf.values()) {
    await resetTxContext(evm, stateManager, deployer);
    const res = await evm.runCall({
      caller: deployer,
      to: target,
      data: hexToBytes(
        encodeFunctionData({
          abi: balanceOfAbi,
          functionName: "balanceOf",
          args: [address.toString()],
        }),
      ),
      gasLimit: STEP_GAS_LIMIT,
    });
    await resetTxContext(evm, stateManager);
    if (res.execResult.exceptionError !== undefined || res.execResult.returnValue.length !== 32) {
      throw new PocValidationError("target has no working balanceOf");
    }
    totalClaims += decodeFunctionResult({
      abi: balanceOfAbi,
      functionName: "balanceOf",
      data: bytesToHex(res.execResult.returnValue),
    });
  }
  const targetBalance = (await evm.stateManager.getAccount(target))?.balance ?? 0n;
  const attackerAfter = (await evm.stateManager.getAccount(attackerAddress))?.balance ?? 0n;

  return {
    broken: totalClaims > targetBalance,
    targetBalance,
    totalClaims,
    attackerProfit: attackerAfter - attackerBefore,
    trace,
  };
}
