import { Ed25519PublicKey } from "@mysten/sui/keypairs/ed25519";
import { normalizeSuiAddress } from "@mysten/sui/utils";
import { bytesToHex, isAddress, type Hex } from "viem";
import type { EnclaveIdentityConfig } from "../config.ts";

export interface SuiGrpcObjectResponse {
  readonly object?: {
    readonly objectId: string;
    readonly type?: string;
    readonly owner?: unknown;
    readonly previousTransaction?: string | null | undefined;
    readonly json?: Record<string, unknown> | null | undefined;
  } | null;
}

export interface SuiGrpcEventsResponse {
  readonly events: readonly {
    readonly eventType: string;
    readonly json: Record<string, unknown> | null;
  }[];
  readonly hasNextPage: boolean;
  readonly endCursor: string | null;
}

export interface SuiGrpcTransactionResponse {
  readonly $kind: string;
  readonly Transaction?:
    | {
        readonly status: {
          readonly success: boolean;
          readonly error?: unknown;
        };
        readonly transaction?:
          | {
              readonly inputs?: readonly Record<string, unknown>[];
              readonly commands?: readonly Record<string, unknown>[];
            }
          | null
          | undefined;
        readonly effects?:
          | {
              readonly changedObjects?: readonly {
                readonly objectId: string;
                readonly idOperation?: string;
              }[];
            }
          | null
          | undefined;
        readonly objectTypes?: Readonly<Record<string, string>> | undefined;
      }
    | undefined;
}

export interface SuiIdentityReader {
  getObject(input: {
    readonly objectId: string;
    readonly include?: {
      readonly json?: boolean;
      readonly previousTransaction?: boolean;
    };
  }): Promise<SuiGrpcObjectResponse>;
  getTransaction(input: {
    readonly digest: string;
    readonly include?: {
      readonly transaction?: boolean;
      readonly effects?: boolean;
      readonly objectTypes?: boolean;
    };
  }): Promise<SuiGrpcTransactionResponse>;
  listEvents(input: {
    readonly filter: { readonly eventType: string };
    readonly limit?: number;
    readonly after?: string;
  }): Promise<SuiGrpcEventsResponse>;
}

export interface VerifiedEnclaveIdentity {
  readonly enclaveId: Hex;
  readonly enclaveConfigId: Hex;
  readonly configVersion: bigint;
  readonly publicKeyHex: string;
  readonly enclaveSuiAddress: Hex;
  readonly enclaveEvmAddress: Hex;
  readonly attestedTimestampMs: bigint;
}

export class EnclaveIdentityError extends Error {
  override readonly name = "EnclaveIdentityError";
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function decodeByteVector(value: unknown, expectedLength: number, label: string): Uint8Array {
  let bytes: Uint8Array;
  if (typeof value === "string") {
    const buf = Buffer.from(value, "base64");
    if (buf.length === 0 && value.length > 0) {
      throw new EnclaveIdentityError(`${label} is invalid base64`);
    }
    bytes = new Uint8Array(buf);
  } else if (Array.isArray(value)) {
    const out = new Uint8Array(value.length);
    for (let i = 0; i < value.length; i += 1) {
      const item: unknown = value[i];
      const n = typeof item === "string" ? Number(item) : item;
      if (typeof n !== "number" || !Number.isInteger(n) || n < 0 || n > 255) {
        throw new EnclaveIdentityError(`${label}[${String(i)}] is not a valid byte`);
      }
      out[i] = n;
    }
    bytes = out;
  } else {
    throw new EnclaveIdentityError(`${label} must be base64 or byte array`);
  }

  if (bytes.length !== expectedLength) {
    throw new EnclaveIdentityError(
      `${label} must be ${String(expectedLength)} bytes, got ${String(bytes.length)}`,
    );
  }
  return bytes;
}

function normalizeMoveType(rawType: string): string {
  return rawType.replace(/0x[0-9a-fA-F]+/g, (addr) => normalizeSuiAddress(addr));
}

function parseUint64String(value: unknown, label: string): bigint {
  if (typeof value === "number" && Number.isInteger(value) && value >= 0) {
    return BigInt(value);
  }
  if (typeof value === "string" && /^(?:0|[1-9][0-9]*)$/.test(value)) {
    return BigInt(value);
  }
  throw new EnclaveIdentityError(`${label} must be a non-negative integer`);
}

function verifyEnclaveCreationTransaction(
  txRes: SuiGrpcTransactionResponse,
  params: {
    readonly enclaveId: Hex;
    readonly enclaveConfigId: Hex;
    readonly enclavePkg: string;
    readonly enclaveModuleName: string;
    readonly expectedAppTag: string;
    readonly expectedEnclaveType: string;
  },
): void {
  if (txRes.$kind !== "Transaction" || txRes.Transaction === undefined) {
    throw new EnclaveIdentityError("Enclave creation transaction did not succeed");
  }
  const txData = txRes.Transaction;
  if (!txData.status.success) {
    throw new EnclaveIdentityError("Enclave creation transaction failed on Sui");
  }

  const changedObjects = txData.effects?.changedObjects;
  const objectTypes = txData.objectTypes;
  if (changedObjects === undefined || objectTypes === undefined) {
    throw new EnclaveIdentityError("Enclave creation transaction missing effects or objectTypes");
  }

  const createdEnclaves = changedObjects.filter((obj) => {
    if (obj.idOperation !== "Created") return false;
    const rawType = objectTypes[obj.objectId];
    return typeof rawType === "string" && normalizeMoveType(rawType) === params.expectedEnclaveType;
  });

  const singleCreated = createdEnclaves[0];
  if (
    createdEnclaves.length !== 1 ||
    singleCreated === undefined ||
    normalizeSuiAddress(singleCreated.objectId) !== params.enclaveId
  ) {
    throw new EnclaveIdentityError(
      "Enclave creation transaction must create exactly the verified Enclave object",
    );
  }

  const commands = txData.transaction?.commands;
  const inputs = txData.transaction?.inputs;
  if (commands === undefined || inputs === undefined) {
    throw new EnclaveIdentityError("Enclave creation transaction missing commands or inputs");
  }

  const registerCalls: Record<string, unknown>[] = [];
  for (const cmd of commands) {
    if (cmd.$kind !== "MoveCall" || !isRecord(cmd.MoveCall)) continue;
    const mc = cmd.MoveCall;
    if (
      typeof mc.package === "string" &&
      normalizeSuiAddress(mc.package) === params.enclavePkg &&
      mc.module === params.enclaveModuleName &&
      mc.function === "register_enclave"
    ) {
      registerCalls.push(mc);
    }
  }

  const moveCall = registerCalls[0];
  if (registerCalls.length !== 1 || moveCall === undefined) {
    throw new EnclaveIdentityError(
      "Enclave creation transaction must invoke register_enclave exactly once",
    );
  }

  const typeArgsRaw: unknown = moveCall.typeArguments;
  if (
    !Array.isArray(typeArgsRaw) ||
    typeArgsRaw.length !== 1 ||
    typeof typeArgsRaw[0] !== "string" ||
    normalizeMoveType(typeArgsRaw[0]) !== params.expectedAppTag
  ) {
    throw new EnclaveIdentityError("register_enclave type argument does not match expected app type");
  }

  const argsRaw: unknown = moveCall.arguments;
  const firstArg: unknown = Array.isArray(argsRaw) ? (argsRaw[0] as unknown) : undefined;
  if (
    !isRecord(firstArg) ||
    firstArg.$kind !== "Input" ||
    typeof firstArg.Input !== "number" ||
    !Number.isInteger(firstArg.Input) ||
    firstArg.Input < 0 ||
    firstArg.Input >= inputs.length
  ) {
    throw new EnclaveIdentityError("register_enclave missing config input argument");
  }

  const configInput = inputs[firstArg.Input];
  if (
    configInput?.$kind !== "Object" ||
    !isRecord(configInput.Object) ||
    configInput.Object.$kind !== "SharedObject" ||
    !isRecord(configInput.Object.SharedObject) ||
    typeof configInput.Object.SharedObject.objectId !== "string"
  ) {
    throw new EnclaveIdentityError("register_enclave config argument is not a shared object input");
  }

  if (normalizeSuiAddress(configInput.Object.SharedObject.objectId) !== params.enclaveConfigId) {
    throw new EnclaveIdentityError("Enclave was registered against a different EnclaveConfig");
  }
}

/**
 * Verifies the live enclave identity from Sui state (`EnclaveConfig`, `Enclave`, creation
 * transaction binding `Enclave` to `EnclaveConfig` for R2-02, and `EvmIdentityVerified` events),
 * rejecting any PCR mismatch or stale config version (T-06).
 */
export async function verifyEnclaveIdentity(
  suiClient: SuiIdentityReader,
  config: EnclaveIdentityConfig,
): Promise<VerifiedEnclaveIdentity> {
  const enclavePkg = normalizeSuiAddress(config.enclavePackageId);
  const appPkg = normalizeSuiAddress(config.appPackageId);
  const enclaveConfigId = normalizeSuiAddress(config.enclaveConfigId) as Hex;
  const enclaveId = normalizeSuiAddress(config.enclaveId) as Hex;
  const expectedAppTag = `${appPkg}::${config.appModuleName}::${config.appTypeName}`;
  const expectedConfigType = `${enclavePkg}::${config.enclaveModuleName}::EnclaveConfig<${expectedAppTag}>`;
  const expectedEnclaveType = `${enclavePkg}::${config.enclaveModuleName}::Enclave<${expectedAppTag}>`;

  const configRes = await suiClient.getObject({
    objectId: enclaveConfigId,
    include: { json: true },
  });
  const configObj = configRes.object;
  if (!configObj?.json || typeof configObj.type !== "string") {
    throw new EnclaveIdentityError("EnclaveConfig object not found on Sui");
  }
  if (normalizeMoveType(configObj.type) !== expectedConfigType) {
    throw new EnclaveIdentityError(`Unexpected EnclaveConfig type: ${configObj.type}`);
  }

  const pcrsRaw = configObj.json.pcrs;
  if (!isRecord(pcrsRaw)) {
    throw new EnclaveIdentityError("EnclaveConfig missing pcrs");
  }
  const actualPcr0 = bytesToHex(decodeByteVector(pcrsRaw.pos0, 48, "pcr0")).slice(2).toLowerCase();
  const actualPcr1 = bytesToHex(decodeByteVector(pcrsRaw.pos1, 48, "pcr1")).slice(2).toLowerCase();
  const actualPcr2 = bytesToHex(decodeByteVector(pcrsRaw.pos2, 48, "pcr2")).slice(2).toLowerCase();
  if (
    actualPcr0 !== config.expectedPcrs.pcr0.toLowerCase() ||
    actualPcr1 !== config.expectedPcrs.pcr1.toLowerCase() ||
    actualPcr2 !== config.expectedPcrs.pcr2.toLowerCase()
  ) {
    throw new EnclaveIdentityError("EnclaveConfig PCRs do not match expected values");
  }
  const configVersion = parseUint64String(configObj.json.version, "EnclaveConfig.version");

  const enclaveRes = await suiClient.getObject({
    objectId: enclaveId,
    include: { json: true, previousTransaction: true },
  });
  const enclaveObj = enclaveRes.object;
  if (!enclaveObj?.json || typeof enclaveObj.type !== "string") {
    throw new EnclaveIdentityError("Enclave object not found on Sui");
  }
  if (normalizeMoveType(enclaveObj.type) !== expectedEnclaveType) {
    throw new EnclaveIdentityError(`Unexpected Enclave type: ${enclaveObj.type}`);
  }
  if (
    typeof enclaveObj.previousTransaction !== "string" ||
    enclaveObj.previousTransaction.length === 0
  ) {
    throw new EnclaveIdentityError("Enclave object missing creation transaction digest");
  }

  let creationTx: SuiGrpcTransactionResponse;
  try {
    creationTx = await suiClient.getTransaction({
      digest: enclaveObj.previousTransaction,
      include: { transaction: true, effects: true, objectTypes: true },
    });
  } catch (err) {
    if (err instanceof EnclaveIdentityError) throw err;
    throw new EnclaveIdentityError("Failed to read Enclave creation transaction");
  }

  verifyEnclaveCreationTransaction(creationTx, {
    enclaveId,
    enclaveConfigId,
    enclavePkg,
    enclaveModuleName: config.enclaveModuleName,
    expectedAppTag,
    expectedEnclaveType,
  });

  const enclaveConfigVersion = parseUint64String(
    enclaveObj.json.config_version,
    "Enclave.config_version",
  );
  if (enclaveConfigVersion !== configVersion) {
    throw new EnclaveIdentityError("Enclave config_version is behind EnclaveConfig.version");
  }

  const pkBytes = decodeByteVector(enclaveObj.json.pk, 32, "Enclave.pk");
  const publicKeyHex = bytesToHex(pkBytes).slice(2).toLowerCase();
  const enclaveSuiAddress = normalizeSuiAddress(
    new Ed25519PublicKey(pkBytes).toSuiAddress(),
  ) as Hex;

  const eventType = `${appPkg}::${config.appModuleName}::EvmIdentityVerified`;
  let cursor: string | null = null;
  let matchedEvmAddress: Hex | undefined;
  let matchedTimestampMs = 0n;
  const maxPages = 20;

  for (let page = 0; page < maxPages; page += 1) {
    const eventsRes = await suiClient.listEvents({
      filter: { eventType },
      limit: 50,
      ...(cursor === null ? {} : { after: cursor }),
    });
    for (const ev of eventsRes.events) {
      if (!isRecord(ev.json)) continue;
      if (typeof ev.json.enclave_id !== "string") continue;
      if (normalizeSuiAddress(ev.json.enclave_id) !== enclaveId) continue;
      if (typeof ev.json.evm_address !== "string" || !isAddress(ev.json.evm_address, { strict: false })) {
        throw new EnclaveIdentityError("EvmIdentityVerified event has invalid evm_address");
      }
      const evmAddr = ev.json.evm_address.toLowerCase() as Hex;
      const ts = parseUint64String(ev.json.timestamp_ms, "EvmIdentityVerified.timestamp_ms");
      if (matchedEvmAddress !== undefined && matchedEvmAddress !== evmAddr) {
        throw new EnclaveIdentityError("Conflicting EvmIdentityVerified events for enclave_id");
      }
      matchedEvmAddress = evmAddr;
      if (ts > matchedTimestampMs) matchedTimestampMs = ts;
    }
    if (!eventsRes.hasNextPage || eventsRes.endCursor === null) break;
    cursor = eventsRes.endCursor;
  }

  if (matchedEvmAddress === undefined) {
    throw new EnclaveIdentityError("No EvmIdentityVerified event found for enclave_id");
  }

  return {
    enclaveId,
    enclaveConfigId,
    configVersion,
    publicKeyHex,
    enclaveSuiAddress,
    enclaveEvmAddress: matchedEvmAddress,
    attestedTimestampMs: matchedTimestampMs,
  };
}
