// RunSpec v3 format: no EVM here, so the browser can build the same bytes the evaluator hashes
import { getContractAddress, isAddress, keccak256, stringToBytes, type Hex } from "viem";
import {
  ACCOUNT_NAME,
  CREATE_TARGET,
  DECIMAL,
  HEX_DATA,
  MAX_UINT256,
  PocValidationError,
  assertLowerHex32,
  checkStep,
  isRecord,
  parseDecimalUint256,
  parseStep,
  type PocStep,
  type StepNames,
} from "./poc-format.ts";


export const SPEC_VERSION = "3";
export const MAX_CONTRACTS = 8;
export const MAX_SETUP_STEPS = 64;
export const MAX_ACCOUNTS = 64;
export const MAX_ERC20_ASSETS = 8;
export const STEP_GAS_LIMIT = 5_000_000n;
/** Fixed block environment of every call a run makes: deploys, setup, PoC steps and balance reads. */
export const BLOCK_NUMBER = 1n;
/** 2026-01-01 00:00:00 UTC */
export const BLOCK_TIMESTAMP = 1_767_225_600n;
export const BLOCK_GAS_LIMIT = 30_000_000n;
export const BLOCK_BASE_FEE = 0n;
/** Blob base fee when the excess blob gas is zero. */
export const BLOCK_BLOB_BASE_FEE = 1n;
export const BLOCK_PREV_RANDAO = 0n;
export const BLOCK_COINBASE: Hex = "0x0000000000000000000000000000000000000000";
export const BLOCK_CHAIN_ID = 1n;
export const MAX_SPEC_BYTES = 256 * 1024;
export const MAX_DESCRIPTION_BYTES = 256;
/** Asset label of the chain's native balance in results and verdicts. */
export const NATIVE_ASSET = "native";


/** A contract the deployer creates, in spec order, from `creationCode ++ constructorArgs`. */
export interface SpecContract {
  readonly name: string;
  readonly creationCode: Hex;
  readonly constructorArgs: Hex;
}

export interface SpecAccount {
  readonly address: Hex;
  readonly balance: bigint;
}

/** Assets whose loss from the scope counts: the native balance and listed ERC-20 contracts. */
export interface SpecAssets {
  readonly native: boolean;
  readonly erc20: readonly string[];
}

/** RunSpec v3: what a repo's test fixture sets up before an attacker acts. */
export interface RunSpec {
  readonly deployer: Hex;
  readonly contracts: readonly SpecContract[];
  readonly accounts: Readonly<Record<string, SpecAccount>>;
  readonly setup: readonly PocStep[];
  readonly attacker: string;
  readonly scope: readonly string[];
  readonly assets: SpecAssets;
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

/** Per-asset change; the scope is measured around the PoC, the attacker from before setup too. */
export interface AssetOutcome {
  readonly asset: string;
  /** What the scope contracts lost between the end of setup and the end of the PoC; negative when they gained. */
  readonly scopeLoss: bigint;
  /**
   * What the attacker and the contracts it deployed gained: the smaller of the change since before
   * setup and the change since after setup. Negative when they lost.
   */
  readonly attackerGain: bigint;
}

export interface RunResult {
  /** True when the attacker lost nothing in any listed asset and, in some asset, the scope lost and the attacker gained. */
  readonly broken: boolean;
  readonly assets: readonly AssetOutcome[];
  readonly trace: readonly StepTrace[];
}

function hexBytes(data: string): number {
  return (data.length - 2) / 2;
}

function lowerAddress(value: string): Hex {
  return value.toLowerCase() as Hex;
}

function assertUniqueNames(names: readonly string[], label: string): void {
  if (new Set(names).size !== names.length) {
    throw new PocValidationError(`${label} names must be unique`);
  }
}

function stepNamesFor(spec: RunSpec): StepNames {
  return { callers: Object.keys(spec.accounts), contracts: spec.contracts.map((c) => c.name) };
}

/** Addresses the deployer gives each spec contract: CREATE with nonce 0, 1, ... */
export function specContractAddresses(spec: Pick<RunSpec, "deployer" | "contracts">): Record<string, Hex> {
  return Object.fromEntries(
    spec.contracts.map((c, i) => [
      c.name,
      lowerAddress(getContractAddress({ from: spec.deployer, nonce: BigInt(i) })),
    ]),
  );
}

/** Address of the `index`-th contract a PoC deploys with a `"new"` step (0-based). */
export function pocContractAddress(attacker: Hex, index: number): Hex {
  return lowerAddress(getContractAddress({ from: attacker, nonce: BigInt(index) }));
}

/** Checks a spec built in code; parseSpec runs the same checks on untrusted JSON. */
export function checkSpec(spec: RunSpec): void {
  if (!isAddress(spec.deployer, { strict: false })) throw new PocValidationError("bad deployer");
  if (spec.contracts.length === 0 || spec.contracts.length > MAX_CONTRACTS) {
    throw new PocValidationError(`contracts must have 1 to ${String(MAX_CONTRACTS)} entries`);
  }
  const contractNames = spec.contracts.map((c) => c.name);
  assertUniqueNames(contractNames, "contract");
  for (const c of spec.contracts) {
    if (!ACCOUNT_NAME.test(c.name) || c.name === CREATE_TARGET) {
      throw new PocValidationError(`bad contract name ${c.name}`);
    }
    if (!HEX_DATA.test(c.creationCode) || hexBytes(c.creationCode) === 0) {
      throw new PocValidationError(`contract ${c.name} creation code must be non-empty hex`);
    }
    if (!HEX_DATA.test(c.constructorArgs)) {
      throw new PocValidationError(`contract ${c.name} constructor args must be hex`);
    }
  }

  const accountEntries = Object.entries(spec.accounts);
  if (accountEntries.length === 0 || accountEntries.length > MAX_ACCOUNTS) {
    throw new PocValidationError(`accounts must have 1 to ${String(MAX_ACCOUNTS)} entries`);
  }
  const deployer = lowerAddress(spec.deployer);
  const contractAddresses = Object.values(specContractAddresses(spec));
  const seen = new Set<string>([deployer, ...contractAddresses]);
  for (const [name, account] of accountEntries) {
    if (!ACCOUNT_NAME.test(name) || contractNames.includes(name)) {
      throw new PocValidationError(`bad account ${name}`);
    }
    if (!isAddress(account.address, { strict: false })) {
      throw new PocValidationError(`bad account ${name}`);
    }
    const address = lowerAddress(account.address);
    if (seen.has(address)) throw new PocValidationError(`account ${name} address is not unique`);
    seen.add(address);
    if (account.balance < 0n || account.balance > MAX_UINT256) {
      throw new PocValidationError(`bad account ${name} balance`);
    }
  }

  if (spec.setup.length > MAX_SETUP_STEPS) {
    throw new PocValidationError(`setup cannot exceed ${String(MAX_SETUP_STEPS)} steps`);
  }
  const names = stepNamesFor(spec);
  for (const [i, step] of spec.setup.entries()) {
    checkStep(step, `setup step ${String(i)}`, names, false);
  }
  if (!(spec.attacker in spec.accounts)) throw new PocValidationError("attacker is not an account");

  if (spec.scope.length === 0 || spec.scope.length > MAX_CONTRACTS) {
    throw new PocValidationError(`scope must have 1 to ${String(MAX_CONTRACTS)} contracts`);
  }
  assertUniqueNames(spec.scope, "scope");
  for (const name of spec.scope) {
    if (!contractNames.includes(name)) throw new PocValidationError(`scope contract ${name} is unknown`);
  }
  if (spec.assets.erc20.length > MAX_ERC20_ASSETS) {
    throw new PocValidationError(`assets cannot list more than ${String(MAX_ERC20_ASSETS)} tokens`);
  }
  assertUniqueNames(spec.assets.erc20, "asset");
  for (const name of spec.assets.erc20) {
    if (!contractNames.includes(name)) throw new PocValidationError(`asset ${name} is unknown`);
  }
  if (!spec.assets.native && spec.assets.erc20.length === 0) {
    throw new PocValidationError("assets must list at least one asset");
  }
  assertClientSuiAddress(spec.clientSuiAddress);
}

function assertClientSuiAddress(value: unknown): Hex {
  const address = assertLowerHex32(value, "clientSuiAddress");
  if (/^0x0{64}$/.test(address)) throw new PocValidationError("bad clientSuiAddress");
  return address;
}

function onlyKeys(raw: Record<string, unknown>, allowed: readonly string[], label: string): void {
  for (const key of Object.keys(raw)) {
    if (!allowed.includes(key)) throw new PocValidationError(`${label} has unknown field ${key}`);
  }
}

function parseNameList(raw: unknown, label: string): string[] {
  if (!Array.isArray(raw) || raw.some((n) => typeof n !== "string")) {
    throw new PocValidationError(`${label} must be a list of names`);
  }
  return raw as string[];
}

/** Parses an untrusted RunSpec v3 object with strict schemas. */
export function parseSpec(input: unknown): RunSpec {
  if (!isRecord(input)) throw new PocValidationError("spec must be an object");
  onlyKeys(
    input,
    ["version", "deployer", "contracts", "accounts", "setup", "attacker", "scope", "assets", "clientSuiAddress"],
    "spec",
  );
  if (input.version !== SPEC_VERSION) {
    throw new PocValidationError(`spec version must be "${SPEC_VERSION}"`);
  }
  if (typeof input.deployer !== "string" || !isAddress(input.deployer, { strict: false })) {
    throw new PocValidationError("bad deployer");
  }

  if (!Array.isArray(input.contracts)) throw new PocValidationError("contracts must be an array");
  if (input.contracts.length === 0 || input.contracts.length > MAX_CONTRACTS) {
    throw new PocValidationError(`contracts must have 1 to ${String(MAX_CONTRACTS)} entries`);
  }
  const contracts = input.contracts.map((raw: unknown, i): SpecContract => {
    if (!isRecord(raw)) throw new PocValidationError(`contract ${String(i)} must be an object`);
    onlyKeys(raw, ["name", "creationCode", "constructorArgs"], `contract ${String(i)}`);
    const { name, creationCode, constructorArgs } = raw;
    if (typeof name !== "string" || typeof creationCode !== "string" || typeof constructorArgs !== "string") {
      throw new PocValidationError(`contract ${String(i)} must have name, creationCode and constructorArgs`);
    }
    return { name, creationCode: creationCode as Hex, constructorArgs: constructorArgs as Hex };
  });

  if (!isRecord(input.accounts)) throw new PocValidationError("accounts must be an object");
  const rawAccounts = Object.entries(input.accounts);
  if (rawAccounts.length === 0 || rawAccounts.length > MAX_ACCOUNTS) {
    throw new PocValidationError(`accounts must have 1 to ${String(MAX_ACCOUNTS)} entries`);
  }
  const accounts: Record<string, SpecAccount> = {};
  for (const [name, rawAccount] of rawAccounts) {
    if (!ACCOUNT_NAME.test(name) || !isRecord(rawAccount)) {
      throw new PocValidationError(`bad account ${name}`);
    }
    if (Object.keys(rawAccount).some((k) => k !== "address" && k !== "balance")) {
      throw new PocValidationError(`bad account ${name}`);
    }
    if (typeof rawAccount.address !== "string" || !isAddress(rawAccount.address, { strict: false })) {
      throw new PocValidationError(`bad account ${name}`);
    }
    accounts[name] = {
      address: rawAccount.address,
      balance: parseDecimalUint256(rawAccount.balance, `account ${name} balance`),
    };
  }

  if (!Array.isArray(input.setup)) throw new PocValidationError("setup must be an array");
  if (input.setup.length > MAX_SETUP_STEPS) {
    throw new PocValidationError(`setup cannot exceed ${String(MAX_SETUP_STEPS)} steps`);
  }
  const names: StepNames = { callers: Object.keys(accounts), contracts: contracts.map((c) => c.name) };
  const setup = input.setup.map((raw: unknown, i) =>
    parseStep(raw, `setup step ${String(i)}`, names, false),
  );
  if (typeof input.attacker !== "string" || !(input.attacker in accounts)) {
    throw new PocValidationError("attacker is not an account");
  }
  const scope = parseNameList(input.scope, "scope");
  if (!isRecord(input.assets)) throw new PocValidationError("assets must be an object");
  onlyKeys(input.assets, ["native", "erc20"], "assets");
  if (typeof input.assets.native !== "boolean") {
    throw new PocValidationError("assets native must be true or false");
  }
  const assets: SpecAssets = {
    native: input.assets.native,
    erc20: parseNameList(input.assets.erc20, "assets erc20"),
  };
  const clientSuiAddress = assertClientSuiAddress(input.clientSuiAddress);

  const spec: RunSpec = {
    deployer: input.deployer,
    contracts,
    accounts,
    setup,
    attacker: input.attacker,
    scope,
    assets,
    clientSuiAddress,
  };
  checkSpec(spec);
  return spec;
}

/** Parses raw RunSpec v3 JSON string or UTF-8 bytes with a strict 256 KiB size cap. */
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

/** Serializes a RunSpec v3 with fixed key order and computes its keccak256 specHash. */
export function buildSpec(spec: RunSpec): BuiltSpec {
  checkSpec(spec);
  const specJson = JSON.stringify(
    {
      version: SPEC_VERSION,
      deployer: spec.deployer,
      contracts: spec.contracts.map((c) => ({
        name: c.name,
        creationCode: c.creationCode,
        constructorArgs: c.constructorArgs,
      })),
      accounts: Object.fromEntries(
        Object.entries(spec.accounts).map(([name, acc]) => [
          name,
          { address: acc.address, balance: acc.balance.toString() },
        ]),
      ),
      setup: spec.setup.map((step) => ({
        caller: step.caller,
        to: step.to,
        data: step.data,
        value: step.value.toString(),
      })),
      attacker: spec.attacker,
      scope: [...spec.scope],
      assets: { native: spec.assets.native, erc20: [...spec.assets.erc20] },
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
  return { spec, specJson, specBytes, specHash };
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

