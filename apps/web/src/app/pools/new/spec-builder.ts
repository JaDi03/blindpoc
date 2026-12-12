import {
  MAX_ACCOUNTS,
  MAX_CONTRACTS,
  MAX_SETUP_STEPS,
  buildSpec,
  specContractAddresses,
  type BuiltSpec,
  type PocStep,
  type RunSpec,
} from "@blindpoc/core/browser";
import {
  concat,
  encodeAbiParameters,
  isAddress,
  isHex,
  keccak256,
  stringToBytes,
  toFunctionSelector,
  toFunctionSignature,
  type Abi,
  type AbiFunction,
  type AbiParameter,
  type Hex,
} from "viem";

export class SpecDraftError extends Error {
  override readonly name = "SpecDraftError";
}

/** What the page needs from a compiled contract: its ABI and the code that deploys it. */
export interface Artifact {
  readonly abi: Abi;
  readonly creationCode: Hex;
  readonly constructorInputs: readonly AbiParameter[];
  /** Functions that can change state, so setup steps can call them. */
  readonly functions: readonly AbiFunction[];
  /** The compiler metadata the bytecode commits to (Foundry `rawMetadata`), or null when the file has none. */
  readonly metadata: string | null;
}

export interface ContractDraft {
  readonly name: string;
  readonly artifact: Artifact;
  /** One text value per constructor input. */
  readonly args: readonly string[];
}

export interface AccountDraft {
  readonly name: string;
  /** Native balance in wei, as a decimal string. */
  readonly balance: string;
}

export interface StepDraft {
  readonly caller: string;
  readonly contract: string;
  /** `toFunctionSignature` of the function, so overloads stay distinct. */
  readonly signature: string;
  readonly args: readonly string[];
  /** Native value in wei, as a decimal string. */
  readonly value: string;
}

export interface SpecDraft {
  readonly contracts: readonly ContractDraft[];
  readonly accounts: readonly AccountDraft[];
  readonly attacker: string;
  readonly setup: readonly StepDraft[];
  readonly scope: readonly string[];
  readonly assets: { readonly native: boolean; readonly erc20: readonly string[] };
}

const DECIMAL = /^(0|[1-9][0-9]*)$/;
/** A value written as `@name` is the address of that spec contract or account. */
const REFERENCE = /^@([a-z][a-z0-9_-]{0,31})$/;

/** Reads a Foundry (`bytecode.object`) or Hardhat (`bytecode`) artifact JSON. */
export function readArtifact(json: string): Artifact {
  let raw: unknown;
  try {
    raw = JSON.parse(json);
  } catch {
    throw new SpecDraftError("The file is not valid JSON.");
  }
  if (typeof raw !== "object" || raw === null) throw new SpecDraftError("The file is not a compiled contract.");
  const { abi, bytecode, rawMetadata } = raw as { abi?: unknown; bytecode?: unknown; rawMetadata?: unknown };
  if (!Array.isArray(abi)) throw new SpecDraftError("The file has no ABI. Choose the JSON your compiler wrote.");
  const code =
    typeof bytecode === "string"
      ? bytecode
      : typeof bytecode === "object" && bytecode !== null
        ? (bytecode as { object?: unknown }).object
        : undefined;
  if (typeof code !== "string") throw new SpecDraftError("The file has no bytecode.");
  const creationCode = (code.startsWith("0x") ? code : `0x${code}`).toLowerCase();
  if (creationCode.includes("__")) {
    throw new SpecDraftError("The bytecode still needs linked libraries. Deploy-ready bytecode is required.");
  }
  if (!isHex(creationCode, { strict: true }) || creationCode.length <= 2 || creationCode.length % 2 !== 0) {
    throw new SpecDraftError("The contract has no deployable bytecode (an interface or an abstract contract?).");
  }
  const typedAbi = abi as Abi;
  const constructor = typedAbi.find((item) => item.type === "constructor");
  return {
    abi: typedAbi,
    creationCode,
    constructorInputs: constructor?.inputs ?? [],
    functions: typedAbi.filter(
      (item): item is AbiFunction =>
        item.type === "function" && item.stateMutability !== "view" && item.stateMutability !== "pure",
    ),
    metadata: typeof rawMetadata === "string" ? rawMetadata : null,
  };
}

/** A valid spec name from a file name (`TokenVault.json` → `tokenvault`), unlike any name in `taken`. */
export function nameFromFile(fileName: string, taken: readonly string[]): string {
  const stem = fileName.replace(/\.json$/i, "").toLowerCase().replace(/[^a-z0-9_-]/g, "");
  const start = stem.replace(/^[^a-z]+/, "");
  const base = (start === "" ? "contract" : start).slice(0, 28);
  if (!taken.includes(base) && base !== "new") return base;
  for (let i = 2; ; i += 1) {
    const candidate = `${base}${String(i)}`;
    if (!taken.includes(candidate)) return candidate;
  }
}

/** True when the ABI has `balanceOf(address) view returns (uint256)`, so its balances can be measured. */
export function hasTokenBalances(artifact: Artifact): boolean {
  return artifact.abi.some(
    (item) =>
      item.type === "function" &&
      item.name === "balanceOf" &&
      item.stateMutability === "view" &&
      item.inputs.length === 1 &&
      item.inputs[0]?.type === "address" &&
      item.outputs.length === 1 &&
      item.outputs[0]?.type === "uint256",
  );
}

/** Fixed simulated address for a spec name: no one holds its key, it only exists in the run. */
export function simulatedAddress(label: string): Hex {
  return `0x${keccak256(stringToBytes(`blindpoc:simulated:${label}`)).slice(-40)}`;
}

export const DEPLOYER_ADDRESS = simulatedAddress("deployer");

function decimal(text: string, label: string): bigint {
  const trimmed = text.trim();
  if (!DECIMAL.test(trimmed)) throw new SpecDraftError(`${label} must be a whole number of wei.`);
  return BigInt(trimmed);
}

/** Turns the text a person typed into the value an ABI parameter expects. */
export function parseAbiValue(param: AbiParameter, text: string, addresses: Readonly<Record<string, Hex>>): unknown {
  const label = param.name !== undefined && param.name !== "" ? param.name : param.type;
  return valueOf(param, text.trim(), addresses, label);
}

function valueOf(param: AbiParameter, text: string, addresses: Readonly<Record<string, Hex>>, label: string): unknown {
  const type = param.type;
  if (type.endsWith("]") || type === "tuple") {
    let items: unknown;
    try {
      items = JSON.parse(text);
    } catch {
      throw new SpecDraftError(`${label} must be a JSON list, for example ["1","2"].`);
    }
    if (!Array.isArray(items)) throw new SpecDraftError(`${label} must be a JSON list.`);
    const inner = (value: unknown) => (typeof value === "string" ? value : JSON.stringify(value));
    if (type === "tuple") {
      const components = (param as { components?: readonly AbiParameter[] }).components ?? [];
      if (items.length !== components.length) throw new SpecDraftError(`${label} needs ${String(components.length)} values.`);
      return components.map((c, i) => valueOf(c, inner(items[i]), addresses, `${label}.${c.name ?? String(i)}`));
    }
    const element: AbiParameter = { ...param, type: type.slice(0, type.lastIndexOf("[")) };
    return items.map((item, i) => valueOf(element, inner(item), addresses, `${label}[${String(i)}]`));
  }
  if (type === "address") {
    const ref = REFERENCE.exec(text);
    if (ref !== null) {
      const address = addresses[ref[1] ?? ""];
      if (address === undefined) throw new SpecDraftError(`${label}: there is no contract or account named ${text.slice(1)}.`);
      return address;
    }
    if (!isAddress(text, { strict: false })) throw new SpecDraftError(`${label} must be an address or @name.`);
    return text.toLowerCase();
  }
  if (type === "bool") {
    if (text !== "true" && text !== "false") throw new SpecDraftError(`${label} must be true or false.`);
    return text === "true";
  }
  if (type === "string") return text;
  if (type.startsWith("uint") || type.startsWith("int")) {
    if (!/^-?(0|[1-9][0-9]*)$/.test(text)) throw new SpecDraftError(`${label} must be a whole number.`);
    return BigInt(text);
  }
  if (type.startsWith("bytes")) {
    if (!isHex(text, { strict: true }) || text.length % 2 !== 0) throw new SpecDraftError(`${label} must be hex.`);
    return text.toLowerCase();
  }
  throw new SpecDraftError(`${label} has a type this form does not support yet (${type}).`);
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

/** Builds the spec the evaluator runs from what the owner filled in. */
export function buildSpecFromDraft(draft: SpecDraft, clientSuiAddress: Hex): BuiltSpec {
  if (draft.contracts.length === 0 || draft.contracts.length > MAX_CONTRACTS) {
    throw new SpecDraftError(`Add 1 to ${String(MAX_CONTRACTS)} contracts.`);
  }
  if (draft.accounts.length === 0 || draft.accounts.length > MAX_ACCOUNTS) {
    throw new SpecDraftError(`Add 1 to ${String(MAX_ACCOUNTS)} accounts.`);
  }
  if (draft.setup.length > MAX_SETUP_STEPS) throw new SpecDraftError(`Setup can have at most ${String(MAX_SETUP_STEPS)} steps.`);

  const accounts: RunSpec["accounts"] = Object.fromEntries(
    draft.accounts.map((a) => [a.name, { address: simulatedAddress(`account:${a.name}`), balance: decimal(a.balance, `${a.name} balance`) }]),
  );
  // constructor arguments may name any contract or account, so addresses come first
  const contractAddress = specContractAddresses({
    deployer: DEPLOYER_ADDRESS,
    contracts: draft.contracts.map((c) => ({ name: c.name, creationCode: c.artifact.creationCode, constructorArgs: "0x" })),
  });
  const addresses: Record<string, Hex> = { ...contractAddress };
  for (const [name, account] of Object.entries(accounts)) addresses[name] = account.address;

  const contracts = draft.contracts.map((c) => ({
    name: c.name,
    creationCode: c.artifact.creationCode,
    constructorArgs: encodeArgs(c.artifact.constructorInputs, c.args, addresses, `${c.name} constructor`),
  }));

  const byName = new Map(draft.contracts.map((c) => [c.name, c]));
  const setup: PocStep[] = draft.setup.map((step, i) => {
    const label = `Setup step ${String(i + 1)}`;
    const contract = byName.get(step.contract);
    if (contract === undefined) throw new SpecDraftError(`${label}: choose a contract.`);
    const fn = contract.artifact.functions.find((f) => toFunctionSignature(f) === step.signature);
    if (fn === undefined) throw new SpecDraftError(`${label}: choose a function of ${step.contract}.`);
    const value = decimal(step.value, `${label} value`);
    if (value > 0n && fn.stateMutability !== "payable") {
      throw new SpecDraftError(`${label}: ${fn.name} does not accept native value.`);
    }
    const args = encodeArgs(fn.inputs, step.args, addresses, label);
    return { caller: step.caller, to: step.contract, data: concat([toFunctionSelector(fn), args]), value };
  });

  return buildSpec({
    deployer: DEPLOYER_ADDRESS,
    contracts,
    accounts,
    setup,
    attacker: draft.attacker,
    scope: draft.scope,
    assets: draft.assets,
    clientSuiAddress,
  });
}
