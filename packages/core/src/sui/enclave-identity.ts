import { Ed25519PublicKey } from "@mysten/sui/keypairs/ed25519";
import { normalizeSuiAddress } from "@mysten/sui/utils";
import { bytesToHex, isAddress, type Hex } from "viem";
import type { EnclaveIdentityConfig } from "../config.ts";

export interface SuiGrpcObjectResponse {
  readonly object?: {
    readonly objectId: string;
    readonly type?: string;
    readonly owner?: unknown;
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

export interface SuiIdentityReader {
  getObject(input: {
    readonly objectId: string;
    readonly include?: { readonly json?: boolean };
  }): Promise<SuiGrpcObjectResponse>;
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

/**
 * Verifies the live enclave identity from Sui state (`EnclaveConfig`, `Enclave`, and
 * `EvmIdentityVerified` events), rejecting any PCR mismatch or stale config version (T-06).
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
    include: { json: true },
  });
  const enclaveObj = enclaveRes.object;
  if (!enclaveObj?.json || typeof enclaveObj.type !== "string") {
    throw new EnclaveIdentityError("Enclave object not found on Sui");
  }
  if (normalizeMoveType(enclaveObj.type) !== expectedEnclaveType) {
    throw new EnclaveIdentityError(`Unexpected Enclave type: ${enclaveObj.type}`);
  }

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
