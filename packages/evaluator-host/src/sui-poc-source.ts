import {
  DefaultWalrusReadAdapter,
  RpcRecipientFilesReader,
  buildRecipientFileEventTypes,
  morseConfig,
  type NetworkConfig,
  type WalrusReadAdapter,
} from "@arcadiasystems/morse-sdk";
import { EncryptedObject } from "@mysten/seal";
import type { SuiGrpcClient } from "@mysten/sui/grpc";
import { normalizeSuiAddress } from "@mysten/sui/utils";
import { formatJobFileName } from "@blindpoc/core";
import { bytesToHex, type Hex } from "viem";

export const MAX_ENCRYPTED_POC_BYTES = 256 * 1024;
export const MAX_FILE_CANDIDATES_PER_JOB = 5;

export interface SuiPocCandidate {
  readonly fileId: string;
  readonly initialSharedVersion: number;
  readonly sealId: Hex;
  readonly encryptedPocHex: Hex;
}

export interface PocSource {
  findCandidatesForJob(params: {
    readonly jobId: bigint;
    readonly enclaveSuiAddress: string;
    readonly usedFileIds: Readonly<Record<string, string>>;
  }): Promise<readonly SuiPocCandidate[]>;
}

export interface SuiPocGrpcLike {
  getObject(input: {
    readonly objectId: string;
    readonly include?: { readonly json?: boolean };
  }): Promise<{ readonly object?: { readonly owner?: unknown } | null }>;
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
  readonly recipientFilesReader: Pick<
    RpcRecipientFilesReader,
    "getRecipientFile" | "getRecipientFileSealPrefix"
  >;
  readonly morseConfig: NetworkConfig;
  readonly requireEnclaveOwner?: boolean;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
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

/**
 * Discovers `RecipientFile` objects in Sui named `blindpoc-job-<jobId>` that include the verified
 * enclave Sui address, fetches the encrypted PoC blob from Walrus, and checks BCS `EncryptedObject`.
 */
export class SuiWalrusPocSource implements PocSource {
  readonly suiClient: SuiPocSourceDeps["suiClient"];
  readonly walrusReader: SuiPocSourceDeps["walrusReader"];
  readonly recipientFilesReader: SuiPocSourceDeps["recipientFilesReader"];
  readonly config: NetworkConfig;
  readonly requireEnclaveOwner: boolean;

  constructor(deps: SuiPocSourceDeps) {
    this.suiClient = deps.suiClient;
    this.walrusReader = deps.walrusReader;
    this.recipientFilesReader = deps.recipientFilesReader;
    this.config = deps.morseConfig;
    this.requireEnclaveOwner = deps.requireEnclaveOwner ?? true;
  }

  static fromSuiGrpcClient(
    suiClient: SuiGrpcClient,
    options?: {
      readonly network?: "testnet" | "mainnet";
      readonly morsePackageId?: string;
      readonly morseOriginalPackageId?: string;
      readonly morseEventOriginPackageId?: string;
      readonly walrusAggregatorUrl?: string;
    },
  ): SuiWalrusPocSource {
    const net = options?.network ?? "testnet";
    const cfg = morseConfig({
      network: net,
      ...(options?.morsePackageId === undefined ? {} : { packageId: options.morsePackageId as never }),
      ...(options?.morseOriginalPackageId === undefined
        ? {}
        : { originalPackageId: options.morseOriginalPackageId as never }),
      ...(options?.morseEventOriginPackageId === undefined
        ? {}
        : { recipientFileEventOriginPackageId: options.morseEventOriginPackageId as never }),
    });
    return new SuiWalrusPocSource({
      suiClient,
      walrusReader: DefaultWalrusReadAdapter.fromConfig({
        network: net,
        suiClient,
      }),
      recipientFilesReader: RpcRecipientFilesReader.fromConfig(suiClient, cfg),
      morseConfig: cfg,
    });
  }

  async findCandidatesForJob(params: {
    readonly jobId: bigint;
    readonly enclaveSuiAddress: string;
    readonly usedFileIds: Readonly<Record<string, string>>;
  }): Promise<readonly SuiPocCandidate[]> {
    const targetName = formatJobFileName(params.jobId);
    const enclaveAddr = normalizeSuiAddress(params.enclaveSuiAddress);
    const originPkg =
      this.config.recipientFileEventOriginPackageId ?? this.config.packageId;
    const eventTypes = buildRecipientFileEventTypes(originPkg);

    const candidateIds: string[] = [];
    let cursor: string | null = null;
    const maxPages = 5;

    for (let page = 0; page < maxPages; page += 1) {
      const res = await this.suiClient.listEvents({
        filter: { eventType: eventTypes.RecipientFileCreated },
        limit: 50,
        ...(cursor === null ? {} : { after: cursor }),
      });
      for (const ev of res.events) {
        if (!isRecord(ev.json)) continue;
        if (ev.json.name !== targetName) continue;
        if (typeof ev.json.file !== "string") continue;
        const fileId = normalizeSuiAddress(ev.json.file);
        if (fileId in params.usedFileIds) continue;
        const members = Array.isArray(ev.json.members)
          ? ev.json.members
              .filter((m): m is string => typeof m === "string")
              .map((m) => normalizeSuiAddress(m))
          : [];
        if (!members.includes(enclaveAddr)) continue;
        if (!candidateIds.includes(fileId)) {
          candidateIds.push(fileId);
        }
        if (candidateIds.length >= MAX_FILE_CANDIDATES_PER_JOB) break;
      }
      if (candidateIds.length >= MAX_FILE_CANDIDATES_PER_JOB || !res.hasNextPage || res.endCursor === null) {
        break;
      }
      cursor = res.endCursor;
    }

    const candidates: SuiPocCandidate[] = [];
    const expectedSealPkg = normalizeSuiAddress(
      this.config.originalPackageId ?? this.config.packageId,
    );

    for (const fileId of candidateIds) {
      const objRes = await this.suiClient.getObject({
        objectId: fileId,
        include: { json: true },
      });
      const initialSharedVersion = extractInitialSharedVersion(objRes.object?.owner);
      if (initialSharedVersion === null) continue;

      const rf = await this.recipientFilesReader.getRecipientFile(fileId as never);
      if (rf.name !== targetName) continue;
      if (this.requireEnclaveOwner && normalizeSuiAddress(rf.owner) !== enclaveAddr) {
        continue;
      }
      if (!rf.members.map((m) => normalizeSuiAddress(m)).includes(enclaveAddr)) {
        continue;
      }

      const sealPrefix = await this.recipientFilesReader.getRecipientFileSealPrefix(fileId as never);
      if (sealPrefix === null || sealPrefix.length === 0) continue;

      const encryptedBytes = await this.walrusReader.readBlob(rf.blobId);
      if (encryptedBytes.byteLength === 0 || encryptedBytes.byteLength > MAX_ENCRYPTED_POC_BYTES) {
        continue;
      }

      let encryptedObj: ReturnType<typeof EncryptedObject.parse>;
      try {
        encryptedObj = EncryptedObject.parse(encryptedBytes);
      } catch {
        continue;
      }

      if (normalizeSuiAddress(encryptedObj.packageId) !== expectedSealPkg) {
        continue;
      }

      const cleanSealId = encryptedObj.id.startsWith("0x")
        ? encryptedObj.id.slice(2).toLowerCase()
        : encryptedObj.id.toLowerCase();
      const expectedPrefixWithTag = `${bytesToHex(sealPrefix).slice(2).toLowerCase()}03`;
      if (!cleanSealId.startsWith(expectedPrefixWithTag)) {
        continue;
      }

      candidates.push({
        fileId,
        initialSharedVersion,
        sealId: `0x${cleanSealId}`,
        encryptedPocHex: bytesToHex(encryptedBytes).toLowerCase() as Hex,
      });
    }

    return candidates;
  }
}
