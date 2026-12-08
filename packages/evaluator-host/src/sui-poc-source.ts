import {
  DefaultWalrusReadAdapter,
  toWalrusBlobId,
  type WalrusReadAdapter,
} from "@arcadiasystems/morse-sdk";
import { SUI_TESTNET_DEFAULTS } from "@blindpoc/core";
import { EncryptedObject } from "@mysten/seal";
import type { SuiGrpcClient } from "@mysten/sui/grpc";
import { normalizeSuiAddress } from "@mysten/sui/utils";
import { bytesToHex, type Hex } from "viem";

export const MAX_ENCRYPTED_POC_BYTES = 256 * 1024;

export interface SuiPocCandidate {
  readonly fileId: string;
  readonly initialSharedVersion: number;
  readonly sealId: Hex;
  readonly encryptedPocHex: Hex;
}

export interface PocSource {
  findCandidatesForJob(params: {
    readonly jobId: bigint;
    readonly boxId: string;
    readonly enclaveSuiAddress: string;
    readonly usedFileIds: Readonly<Record<string, string>>;
  }): Promise<readonly SuiPocCandidate[]>;
  listFinalizedBoxBindings?(enclaveSuiAddress: string): Promise<Readonly<Record<string, string>>>;
}

export interface SuiPocGrpcLike {
  getObject(input: {
    readonly objectId: string;
    readonly include?: { readonly json?: boolean };
  }): Promise<{
    readonly object?: {
      readonly type?: string;
      readonly owner?: unknown;
      readonly json?: Record<string, unknown> | null | undefined;
    } | null;
  }>;
  listEvents(input: {
    readonly filter: { readonly eventType: string };
    readonly limit?: number;
    readonly after?: string;
  }): Promise<{
    readonly events: readonly { readonly json: Record<string, unknown> | null }[];
    readonly hasNextPage: boolean;
    readonly endCursor: string | null;
  }>;
}

export interface SuiPocSourceDeps {
  readonly suiClient: SuiPocGrpcLike;
  readonly walrusReader: Pick<WalrusReadAdapter, "readBlob">;
  readonly pocBoxPackageId: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function normalizeMoveType(rawType: string): string {
  return rawType.replace(/0x[0-9a-fA-F]+/g, (addr) => normalizeSuiAddress(addr));
}

function extractInitialSharedVersion(owner: unknown): number | null {
  if (!isRecord(owner)) return null;
  if (owner.$kind === "Shared" && isRecord(owner.Shared)) {
    const raw = owner.Shared.initialSharedVersion;
    const num = typeof raw === "string" ? Number(raw) : typeof raw === "number" ? raw : NaN;
    if (Number.isSafeInteger(num) && num > 0) return num;
  }
  return null;
}

function unwrapMoveOption(raw: unknown): unknown {
  if (raw === null || raw === undefined) return null;
  if (isRecord(raw) && Array.isArray(raw.vec)) {
    return raw.vec.length === 1 ? raw.vec[0] : null;
  }
  return raw;
}

function parseUint256(raw: unknown): bigint | null {
  if (typeof raw === "number" && Number.isInteger(raw) && raw >= 0) {
    return BigInt(raw);
  }
  if (typeof raw === "string" && /^(?:0|[1-9][0-9]*)$/.test(raw)) {
    return BigInt(raw);
  }
  return null;
}

function parseOptionalByteVector(raw: unknown, expectedLength: number): Uint8Array | null {
  const inner = unwrapMoveOption(raw);
  if (typeof inner === "string") {
    const buf = Buffer.from(inner, "base64");
    return buf.length === expectedLength ? new Uint8Array(buf) : null;
  }
  if (Array.isArray(inner) && inner.length === expectedLength) {
    const out = new Uint8Array(expectedLength);
    for (let i = 0; i < expectedLength; i += 1) {
      const item: unknown = inner[i];
      const n = typeof item === "string" ? Number(item) : item;
      if (typeof n !== "number" || !Number.isInteger(n) || n < 0 || n > 255) {
        return null;
      }
      out[i] = n;
    }
    return out;
  }
  return null;
}

function blobBytesToWalrusId(bytes: Uint8Array): ReturnType<typeof toWalrusBlobId> {
  const b64url = Buffer.from(bytes)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
  return toWalrusBlobId(b64url);
}

/**
 * Loads the `PocBox` a job's provider named on Arc, checks it is bound to `(jobId, enclaveSuiAddress)`, verifies
 * `EncryptedObject.packageId === pocBoxPackageId` and that `EncryptedObject.id` starts with the
 * 32-byte `boxId` (R2-01), and can rebuild `boxId -> jobId` bindings from chain state (R2-04).
 */
export class SuiWalrusPocSource implements PocSource {
  readonly suiClient: SuiPocSourceDeps["suiClient"];
  readonly walrusReader: SuiPocSourceDeps["walrusReader"];
  readonly pocBoxPackageId: string;

  constructor(deps: SuiPocSourceDeps) {
    this.suiClient = deps.suiClient;
    this.walrusReader = deps.walrusReader;
    this.pocBoxPackageId = normalizeSuiAddress(deps.pocBoxPackageId);
  }

  static fromSuiGrpcClient(
    suiClient: SuiGrpcClient,
    options?: {
      readonly network?: "testnet" | "mainnet";
      readonly pocBoxPackageId?: string;
    },
  ): SuiWalrusPocSource {
    const net = options?.network ?? "testnet";
    const pkg = options?.pocBoxPackageId ?? SUI_TESTNET_DEFAULTS.pocBoxPackageId;
    return new SuiWalrusPocSource({
      suiClient,
      walrusReader: DefaultWalrusReadAdapter.fromConfig({
        network: net,
        suiClient,
      }),
      pocBoxPackageId: pkg,
    });
  }

  async listFinalizedBoxBindings(enclaveSuiAddress: string): Promise<Readonly<Record<string, string>>> {
    const enclaveAddr = normalizeSuiAddress(enclaveSuiAddress);
    const finalizedEventType = `${this.pocBoxPackageId}::poc_box::PocBoxFinalized`;
    const bindings: Record<string, string> = {};
    let cursor: string | null = null;
    const maxPages = 20;

    for (let page = 0; page < maxPages; page += 1) {
      const res = await this.suiClient.listEvents({
        filter: { eventType: finalizedEventType },
        limit: 50,
        ...(cursor === null ? {} : { after: cursor }),
      });
      for (const ev of res.events) {
        if (!isRecord(ev.json)) continue;
        if (typeof ev.json.box_id !== "string" || typeof ev.json.enclave !== "string") continue;
        if (normalizeSuiAddress(ev.json.enclave) !== enclaveAddr) continue;
        const evJobId = parseUint256(ev.json.job_id);
        if (evJobId === null) continue;
        const boxId = normalizeSuiAddress(ev.json.box_id);
        if (!(boxId in bindings)) {
          bindings[boxId] = evJobId.toString();
        }
      }
      if (!res.hasNextPage || res.endCursor === null) break;
      cursor = res.endCursor;
    }

    return bindings;
  }

  async findCandidatesForJob(params: {
    readonly jobId: bigint;
    readonly boxId: string;
    readonly enclaveSuiAddress: string;
    readonly usedFileIds: Readonly<Record<string, string>>;
  }): Promise<readonly SuiPocCandidate[]> {
    const enclaveAddr = normalizeSuiAddress(params.enclaveSuiAddress);
    const expectedBoxType = `${this.pocBoxPackageId}::poc_box::PocBox`;
    // only the box the job's provider named on Arc is read; boxes others finalize for the job are never looked at
    const namedBoxId = normalizeSuiAddress(params.boxId);
    const boundJob = params.usedFileIds[namedBoxId];
    const candidateIds = boundJob === undefined ? [namedBoxId] : [];

    const candidates: SuiPocCandidate[] = [];

    for (const boxId of candidateIds) {
      const objRes = await this.suiClient.getObject({
        objectId: boxId,
        include: { json: true },
      });
      const obj = objRes.object;
      if (!obj?.json || typeof obj.type !== "string") continue;
      if (normalizeMoveType(obj.type) !== expectedBoxType) continue;

      const initialSharedVersion = extractInitialSharedVersion(obj.owner);
      if (initialSharedVersion === null) continue;

      if (typeof obj.json.enclave !== "string") continue;
      if (normalizeSuiAddress(obj.json.enclave) !== enclaveAddr) continue;

      const onchainJobId = parseUint256(unwrapMoveOption(obj.json.job_id));
      if (onchainJobId !== params.jobId) continue;

      const blobBytes = parseOptionalByteVector(obj.json.blob_id, 32);
      if (blobBytes === null) continue;
      const blobId = blobBytesToWalrusId(blobBytes);

      const encryptedBytes = await this.walrusReader.readBlob(blobId);
      if (encryptedBytes.byteLength === 0 || encryptedBytes.byteLength > MAX_ENCRYPTED_POC_BYTES) {
        continue;
      }

      let encryptedObj: ReturnType<typeof EncryptedObject.parse>;
      try {
        encryptedObj = EncryptedObject.parse(encryptedBytes);
      } catch {
        continue;
      }

      if (normalizeSuiAddress(encryptedObj.packageId) !== this.pocBoxPackageId) {
        continue;
      }

      const cleanSealId = encryptedObj.id.startsWith("0x")
        ? encryptedObj.id.slice(2).toLowerCase()
        : encryptedObj.id.toLowerCase();
      const expectedBoxPrefix = boxId.slice(2).toLowerCase();
      // 32-byte PocBox ID prefix + >= 1 byte nonce = >= 66 hex chars.
      if (cleanSealId.length < 66 || !cleanSealId.startsWith(expectedBoxPrefix)) {
        continue;
      }

      candidates.push({
        fileId: boxId,
        initialSharedVersion,
        sealId: `0x${cleanSealId}`,
        encryptedPocHex: bytesToHex(encryptedBytes).toLowerCase() as Hex,
      });
    }

    return candidates;
  }
}
