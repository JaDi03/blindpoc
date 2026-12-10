import { CREATE_TARGET, MAX_STEPS, pocContractAddress, specContractAddresses, type PocStep, type RunSpec } from "@blindpoc/core/browser";
import {
  concat,
  encodeAbiParameters,
  parseEther,
  toFunctionSelector,
  toFunctionSignature,
  type Abi,
  type AbiFunction,
  type AbiParameter,
  type Hex,
} from "viem";
import { SpecDraftError, parseAbiValue, type Artifact } from "../pools/new/spec-builder.ts";

/** A bounty contract a researcher can call: its spec name and verified ABI. */
export interface BountyContract {
  readonly name: string;
  readonly abi: Abi;
}

/** Calls a function of a bounty contract, or of a contract an earlier step deployed. */
export interface CallStepDraft {
  readonly kind: "call";
  /** A bounty contract name, or the name given to a deploy step. */
  readonly target: string;
  /** `toFunctionSignature` of the function. */
  readonly signature: string;
  readonly args: readonly string[];
  /** Native value in whole units with up to 18 decimals, as typed. */
  readonly value: string;
}

/** Deploys a contract the researcher compiled, such as an attacker contract. */
export interface DeployStepDraft {
  readonly kind: "deploy";
  /** How later steps refer to it, as a call target or `@name`. */
  readonly name: string;
  readonly artifact: Artifact;
  readonly args: readonly string[];
  readonly value: string;
}

export type PocStepDraft = CallStepDraft | DeployStepDraft;

const NATIVE_UNITS = /^\d+(\.\d{1,18})?$/;

/** Functions a step can call: everything that is not `view` or `pure`. */
export function callableFunctions(abi: Abi): AbiFunction[] {
  return abi.filter(
    (item): item is AbiFunction => item.type === "function" && item.stateMutability !== "view" && item.stateMutability !== "pure",
  );
}

function toWei(text: string, label: string): bigint {
  const value = text.trim() === "" ? "0" : text.trim();
  if (!NATIVE_UNITS.test(value)) throw new SpecDraftError(`${label} must be a plain number with at most 18 decimals.`);
  return parseEther(value);
}

function encodeArgs(inputs: readonly AbiParameter[], texts: readonly string[], addresses: Readonly<Record<string, Hex>>, label: string): Hex {
  if (texts.length !== inputs.length) throw new SpecDraftError(`${label} needs ${String(inputs.length)} values.`);
  const values = inputs.map((input, i) => parseAbiValue(input, texts[i] ?? "", addresses));
  try {
    return encodeAbiParameters(inputs, values);
  } catch {
    throw new SpecDraftError(`${label}: a value does not fit its type.`);
  }
}

/** The steps the evaluator runs, from what the researcher filled in. The attacker account signs every step. */
export function buildPocSteps(spec: RunSpec, contracts: readonly BountyContract[], drafts: readonly PocStepDraft[]): PocStep[] {
  if (drafts.length === 0 || drafts.length > MAX_STEPS) throw new SpecDraftError(`A PoC has 1 to ${String(MAX_STEPS)} steps.`);
  const attacker = spec.accounts[spec.attacker];
  if (attacker === undefined) throw new SpecDraftError("The rules name no attacker account.");

  // every name a value can refer to as @name: bounty contracts, accounts, and what the PoC deploys
  const addresses: Record<string, Hex> = { ...specContractAddresses(spec) };
  for (const [name, account] of Object.entries(spec.accounts)) addresses[name] = account.address.toLowerCase() as Hex;
  const deployed = new Map<string, { readonly address: Hex; readonly artifact: Artifact; readonly step: number }>();
  let deploys = 0;
  drafts.forEach((draft, step) => {
    if (draft.kind !== "deploy") return;
    if (draft.name in addresses || draft.name === CREATE_TARGET || !/^[a-z][a-z0-9_-]{0,31}$/.test(draft.name)) {
      throw new SpecDraftError(`"${draft.name}" cannot name a deployed contract: use lowercase letters and digits, unlike other names.`);
    }
    // the evaluator deploys the k-th "new" step at CREATE(attacker, k)
    const address = pocContractAddress(attacker.address, deploys++);
    addresses[draft.name] = address;
    deployed.set(draft.name, { address, artifact: draft.artifact, step });
  });
  const bounty = new Map(contracts.map((c) => [c.name, c.abi]));

  return drafts.map((draft, i): PocStep => {
    const label = `Step ${String(i + 1)}`;
    const value = toWei(draft.value, `${label} value`);
    if (draft.kind === "deploy") {
      const payable = draft.artifact.abi.some((item) => item.type === "constructor" && item.stateMutability === "payable");
      if (value > 0n && !payable) throw new SpecDraftError(`${label}: the constructor of ${draft.name} does not accept native value.`);
      const args = encodeArgs(draft.artifact.constructorInputs, draft.args, addresses, `${label} constructor`);
      return { caller: spec.attacker, to: CREATE_TARGET, data: concat([draft.artifact.creationCode, args]), value };
    }
    const own = deployed.get(draft.target);
    if (own !== undefined && own.step > i) throw new SpecDraftError(`${label}: deploy ${draft.target} in an earlier step first.`);
    const abi = own?.artifact.abi ?? bounty.get(draft.target);
    if (abi === undefined) throw new SpecDraftError(`${label}: choose a contract.`);
    const fn = callableFunctions(abi).find((f) => toFunctionSignature(f) === draft.signature);
    if (fn === undefined) throw new SpecDraftError(`${label}: choose a function of ${draft.target}.`);
    if (value > 0n && fn.stateMutability !== "payable") throw new SpecDraftError(`${label}: ${fn.name} does not accept native value.`);
    const data = concat([toFunctionSelector(fn), encodeArgs(fn.inputs, draft.args, addresses, label)]);
    return { caller: spec.attacker, to: own?.address ?? draft.target, data, value };
  });
}
