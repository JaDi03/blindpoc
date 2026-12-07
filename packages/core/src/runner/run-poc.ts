import { Common, Hardfork, Mainnet } from "@ethereumjs/common";
import { createEVM } from "@ethereumjs/evm";
import { createAccount, createAddressFromString, type Address } from "@ethereumjs/util";
import {
  bytesToHex,
  decodeFunctionResult,
  encodeFunctionData,
  hexToBytes,
  isAddress,
  type Hex,
} from "viem";

export const MAX_STEPS = 16;
export const STEP_GAS_LIMIT = 5_000_000n;
export const MAX_DATA_BYTES = 8 * 1024;

const HEX_DATA = /^0x(?:[0-9a-fA-F]{2})*$/;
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
  readonly steps: readonly PocStep[];
}

/** Fixed setup of one bounty: target code, known accounts and the steps run before the PoC. */
export interface RunSpec {
  readonly targetCreationCode: Hex;
  readonly deployer: Hex;
  readonly accounts: Readonly<Record<string, { readonly address: Hex; readonly balance: bigint }>>;
  readonly setup: readonly PocStep[];
  readonly attacker: string;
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
  if (typeof value !== "string" || !DECIMAL.test(value)) {
    throw new PocValidationError(`${at} value must be a decimal string`);
  }
  return { caller, data: data as Hex, value: BigInt(value) };
}

/** Parses untrusted PoC JSON into steps the runner accepts, or throws PocValidationError. */
export function parsePoc(input: unknown, knownCallers: readonly string[]): Poc {
  if (!isRecord(input)) throw new PocValidationError("poc must be an object");
  const keys = Object.keys(input);
  if (keys.length !== 1 || keys[0] !== "steps") {
    throw new PocValidationError("poc accepts only the field steps");
  }
  const steps = input.steps;
  if (!Array.isArray(steps)) throw new PocValidationError("steps must be an array");
  if (steps.length === 0 || steps.length > MAX_STEPS) {
    throw new PocValidationError(`steps must have 1 to ${String(MAX_STEPS)} items`);
  }
  return { steps: steps.map((raw: unknown, i) => parseStep(raw, i, knownCallers)) };
}

function checkSpec(spec: RunSpec): void {
  if (!HEX_DATA.test(spec.targetCreationCode) || spec.targetCreationCode.length <= 2) {
    throw new PocValidationError("target creation code must be non-empty hex");
  }
  if (!isAddress(spec.deployer, { strict: false })) throw new PocValidationError("bad deployer");
  for (const [name, account] of Object.entries(spec.accounts)) {
    if (!ACCOUNT_NAME.test(name) || !isAddress(account.address, { strict: false })) {
      throw new PocValidationError(`bad account ${name}`);
    }
  }
  if (!(spec.attacker in spec.accounts)) throw new PocValidationError("attacker is not an account");
}

/**
 * Runs the PoC against a fresh in-memory copy of the target and reports whether the rule
 * "target balance >= sum of user balances" still holds. Same inputs give the same result.
 */
export async function runPoc(spec: RunSpec, poc: Poc): Promise<RunResult> {
  checkSpec(spec);
  const names = Object.keys(spec.accounts);
  const parsed = parsePoc(
    { steps: poc.steps.map((s) => ({ caller: s.caller, data: s.data, value: s.value.toString() })) },
    names,
  );

  const evm = await createEVM({
    common: new Common({ chain: Mainnet, hardfork: Hardfork.Osaka }),
  });
  const addressOf = new Map<string, Address>();
  for (const [name, account] of Object.entries(spec.accounts)) {
    const address = createAddressFromString(account.address);
    addressOf.set(name, address);
    await evm.stateManager.putAccount(address, createAccount({ balance: account.balance }));
  }
  const deployer = createAddressFromString(spec.deployer);
  await evm.stateManager.putAccount(deployer, createAccount({}));

  const deployed = await evm.runCall({
    caller: deployer,
    data: hexToBytes(spec.targetCreationCode),
    gasLimit: STEP_GAS_LIMIT,
  });
  const target = deployed.createdAddress;
  if (target === undefined || deployed.execResult.exceptionError !== undefined) {
    throw new PocValidationError("target deployment failed");
  }

  const trace: StepTrace[] = [];
  const runStep = async (step: PocStep, index: number, phase: StepTrace["phase"]) => {
    const caller = addressOf.get(step.caller);
    if (caller === undefined) throw new PocValidationError(`unknown caller ${step.caller}`);
    const res = await evm.runCall({
      caller,
      to: target,
      data: hexToBytes(step.data),
      value: step.value,
      gasLimit: STEP_GAS_LIMIT,
    });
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
    if (res.execResult.exceptionError !== undefined) {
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
