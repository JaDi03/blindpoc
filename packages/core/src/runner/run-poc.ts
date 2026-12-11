import { Common, Hardfork, Mainnet } from "@ethereumjs/common";
import { createEVM, type EVMRunCallOpts } from "@ethereumjs/evm";
import { SimpleStateManager } from "@ethereumjs/statemanager";
import { createAccount, createAddressFromString, createZeroAddress, type Address } from "@ethereumjs/util";
import {
  bytesToHex,
  concatHex,
  decodeFunctionResult,
  encodeFunctionData,
  hexToBytes,
  numberToHex,
  pad,
  type Hex,
} from "viem";
import { CREATE_TARGET, PocValidationError, parsePocSteps, type PocRun, type PocStep } from "./poc-format.ts";
import {
  BLOCK_BASE_FEE,
  BLOCK_BLOB_BASE_FEE,
  BLOCK_CHAIN_ID,
  BLOCK_COINBASE,
  BLOCK_GAS_LIMIT,
  BLOCK_NUMBER,
  BLOCK_PREV_RANDAO,
  BLOCK_TIMESTAMP,
  NATIVE_ASSET,
  STEP_GAS_LIMIT,
  checkSpec,
  pocContractAddress,
  specContractAddresses,
  type AssetOutcome,
  type RunResult,
  type RunSpec,
  type StepTrace,
} from "./spec-format.ts";

export {
  CREATE_TARGET,
  MAX_CREATE_DATA_BYTES,
  MAX_DATA_BYTES,
  MAX_POC_BYTES,
  MAX_STEPS,
  PocValidationError,
  buildPoc,
  parsePoc,
  parsePocSteps,
  type BuiltPoc,
  type Poc,
  type PocRun,
  type PocStep,
  type StepNames,
} from "./poc-format.ts";
export * from "./spec-format.ts";

const balanceOfAbi = [
  {
    type: "function",
    name: "balanceOf",
    stateMutability: "view",
    inputs: [{ name: "account", type: "address" }],
    outputs: [{ name: "", type: "uint256" }],
  },
] as const;

const min = (a: bigint, b: bigint): bigint => (a < b ? a : b);

function lowerAddress(value: string): Hex {
  return value.toLowerCase() as Hex;
}

type Evm = Awaited<ReturnType<typeof createEVM>>;

const FIXED_BLOCK: NonNullable<EVMRunCallOpts["block"]> = {
  header: {
    number: BLOCK_NUMBER,
    coinbase: createAddressFromString(BLOCK_COINBASE),
    timestamp: BLOCK_TIMESTAMP,
    difficulty: 0n,
    prevRandao: hexToBytes(pad(numberToHex(BLOCK_PREV_RANDAO), { size: 32 })),
    gasLimit: BLOCK_GAS_LIMIT,
    baseFeePerGas: BLOCK_BASE_FEE,
    slotNumber: 0n,
    getBlobGasPrice: () => BLOCK_BLOB_BASE_FEE,
  },
};

async function resetTxContext(
  evm: Evm,
  stateManager: SimpleStateManager,
  warm: readonly Address[] = [],
): Promise<void> {
  // Each step is a fresh transaction: EIP-2929 starts it with the sender, the call target, the
  // active precompiles and the coinbase (EIP-3651) warm, and EIP-2200 original slots are reset.
  await evm.journal.cleanup();
  stateManager.originalStorageCache.clear();
  for (const address of [...warm, createZeroAddress()]) evm.journal.addWarmedAddress(address.bytes);
  for (const precompile of evm.precompiles.keys()) {
    evm.journal.addWarmedAddress(createAddressFromString(`0x${precompile}`).bytes);
  }
}

async function setNonce(evm: Evm, address: Address, nonce: bigint): Promise<void> {
  const account = (await evm.stateManager.getAccount(address)) ?? createAccount({});
  account.nonce = nonce;
  await evm.stateManager.putAccount(address, account);
}

async function nativeBalance(evm: Evm, address: Hex): Promise<bigint> {
  return (await evm.stateManager.getAccount(createAddressFromString(address)))?.balance ?? 0n;
}

/**
 * Runs the PoC against a fresh in-memory copy of the spec's contracts and reports, per listed
 * asset, what the scope lost and what the attacker gained. Same inputs give the same result.
 */
export async function runPoc(spec: RunSpec, poc: PocRun): Promise<RunResult> {
  checkSpec(spec);
  const attackerAccount = spec.accounts[spec.attacker];
  if (attackerAccount === undefined) throw new PocValidationError("attacker is not an account");
  const parsed = parsePocSteps(
    poc.specHash,
    poc.steps.map((s) => ({ caller: s.caller, to: s.to, data: s.data, value: s.value.toString() })),
    { callers: [spec.attacker], contracts: spec.contracts.map((c) => c.name) },
  );

  const stateManager = new SimpleStateManager();
  const evm = await createEVM({
    common: new Common({ chain: Mainnet, hardfork: Hardfork.Osaka }),
    stateManager,
  });
  if (evm.common.chainId() !== BLOCK_CHAIN_ID) throw new PocValidationError("unexpected chain id");
  const addressOf = new Map<string, Address>();
  for (const [name, account] of Object.entries(spec.accounts)) {
    const address = createAddressFromString(account.address);
    addressOf.set(name, address);
    await evm.stateManager.putAccount(address, createAccount({ balance: account.balance }));
  }
  const deployer = createAddressFromString(spec.deployer);
  await evm.stateManager.putAccount(deployer, createAccount({}));

  const contractAddress = specContractAddresses(spec);
  for (const [i, contract] of spec.contracts.entries()) {
    await setNonce(evm, deployer, BigInt(i));
    await resetTxContext(evm, stateManager, [deployer]);
    const deployed = await evm.runCall({
      caller: deployer,
      data: hexToBytes(concatHex([contract.creationCode, contract.constructorArgs])),
      block: FIXED_BLOCK,
      gasLimit: STEP_GAS_LIMIT,
    });
    await resetTxContext(evm, stateManager);
    const created = deployed.createdAddress?.toString().toLowerCase();
    if (deployed.execResult.exceptionError !== undefined || created !== contractAddress[contract.name]) {
      throw new PocValidationError(`contract ${contract.name} deployment failed`);
    }
  }

  const targetOf = (to: string): Hex => contractAddress[to] ?? (to as Hex);
  const trace: StepTrace[] = [];
  const pocContracts: Hex[] = [];
  const runStep = async (step: PocStep, index: number, phase: StepTrace["phase"]) => {
    const caller = addressOf.get(step.caller);
    if (caller === undefined) throw new PocValidationError(`unknown caller ${step.caller}`);
    const creates = step.to === CREATE_TARGET;
    if (creates) await setNonce(evm, caller, BigInt(pocContracts.length));
    const to = creates ? undefined : createAddressFromString(targetOf(step.to));
    await resetTxContext(evm, stateManager, to === undefined ? [caller] : [caller, to]);
    const res = await evm.runCall({
      caller,
      ...(to === undefined ? {} : { to }),
      data: hexToBytes(step.data),
      value: step.value,
      block: FIXED_BLOCK,
      gasLimit: STEP_GAS_LIMIT,
    });
    await resetTxContext(evm, stateManager);
    const ok = res.execResult.exceptionError === undefined;
    if (creates) {
      const expected = pocContractAddress(lowerAddress(caller.toString()), pocContracts.length);
      // the address slot is used even when the deployment fails, so later addresses stay fixed
      pocContracts.push(expected);
      if (ok && res.createdAddress?.toString().toLowerCase() !== expected) {
        throw new PocValidationError(`step ${String(index)} deployed at an unexpected address`);
      }
    }
    trace.push({ index, phase, caller: step.caller, ok, gasUsed: res.execResult.executionGasUsed });
  };

  // balanceOf runs as a call whose state changes are thrown away, so measuring never alters the run
  const tokenBalance = async (token: Hex, holder: Hex): Promise<bigint> => {
    await evm.journal.checkpoint();
    const to = createAddressFromString(token);
    await resetTxContext(evm, stateManager, [deployer, to]);
    const res = await evm.runCall({
      caller: deployer,
      to,
      data: hexToBytes(encodeFunctionData({ abi: balanceOfAbi, functionName: "balanceOf", args: [holder] })),
      block: FIXED_BLOCK,
      gasLimit: STEP_GAS_LIMIT,
    });
    await evm.journal.revert();
    await resetTxContext(evm, stateManager);
    if (res.execResult.exceptionError !== undefined || res.execResult.returnValue.length !== 32) {
      throw new PocValidationError("asset has no working balanceOf");
    }
    return decodeFunctionResult({
      abi: balanceOfAbi,
      functionName: "balanceOf",
      data: bytesToHex(res.execResult.returnValue),
    });
  };

  const assetNames = [...(spec.assets.native ? [NATIVE_ASSET] : []), ...spec.assets.erc20];
  const balanceOf = (asset: string, holder: Hex): Promise<bigint> => {
    if (asset === NATIVE_ASSET) return nativeBalance(evm, holder);
    const token = contractAddress[asset];
    if (token === undefined) throw new PocValidationError(`asset ${asset} is unknown`);
    return tokenBalance(token, holder);
  };
  const scopeAddresses = spec.scope.map((name) => {
    const address = contractAddress[name];
    if (address === undefined) throw new PocValidationError(`scope contract ${name} is unknown`);
    return address;
  });
  const attackerAddress = lowerAddress(attackerAccount.address);
  const sum = async (asset: string, holders: readonly Hex[]): Promise<bigint> => {
    let total = 0n;
    for (const holder of holders) total += await balanceOf(asset, holder);
    return total;
  };

  const origin = new Map<string, bigint>();
  for (const asset of assetNames) origin.set(asset, await balanceOf(asset, attackerAddress));

  for (const [i, step] of spec.setup.entries()) await runStep(step, i, "setup");

  const before = new Map<string, { scope: bigint; attacker: bigint }>();
  for (const asset of assetNames) {
    before.set(asset, {
      scope: await sum(asset, scopeAddresses),
      attacker: await balanceOf(asset, attackerAddress),
    });
  }

  for (const [i, step] of parsed.steps.entries()) await runStep(step, i, "poc");

  const assets: AssetOutcome[] = [];
  for (const asset of assetNames) {
    const start = before.get(asset);
    const first = origin.get(asset);
    if (start === undefined || first === undefined) throw new PocValidationError(`asset ${asset} was not measured`);
    const scopeAfter = await sum(asset, scopeAddresses);
    const attackerAfter = await sum(asset, [attackerAddress, ...pocContracts]);
    assets.push({
      asset,
      scopeLoss: start.scope - scopeAfter,
      attackerGain: min(attackerAfter - first, attackerAfter - start.attacker),
    });
  }

  return {
    broken: assets.every((a) => a.attackerGain >= 0n) && assets.some((a) => a.scopeLoss > 0n && a.attackerGain > 0n),
    assets,
    trace,
  };
}
