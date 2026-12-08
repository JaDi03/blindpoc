import {
  DefaultSealAdapter,
  type NetworkConfig,
  type SealAdapter,
  type SealDecryptUnderRecipientFileOptions,
  type SealId,
  type WalrusReadAdapter,
  type WalrusUploadCommonOptions,
  type WalrusWriteAdapter,
  toRecipientFileId,
  toWalrusBlobId,
} from "@arcadiasystems/morse-sdk";
import { SessionKey, type SealCompatibleClient } from "@mysten/seal";
import type { Signer } from "@mysten/sui/cryptography";
import { hexToBytes, sha256, type Hex } from "viem";
import type { ArcWriteClient, CreatePoolParams, CreatePoolResult } from "../arc/client.ts";
import { formatWalrusSpecUri } from "../config.ts";
import { buildSpec, type RunSpec } from "../runner/run-poc.ts";

export class OwnerClientError extends Error {
  override readonly name = "OwnerClientError";
}

export interface PublishedSpecResult {
  readonly spec: RunSpec;
  readonly specJson: string;
  readonly specBytes: Uint8Array;
  readonly specHash: Hex;
  readonly blobId: string;
  readonly blobObjectId: string;
  readonly specUri: string;
}

export interface DecryptPaidPocParams {
  readonly suiClient: SealCompatibleClient;
  readonly morseConfig: NetworkConfig;
  readonly walrusReader: Pick<WalrusReadAdapter, "readBlob">;
  readonly signer: Signer;
  readonly fileId: string;
  readonly sealId: SealId | Hex;
  readonly blobId: string;
  readonly expectedDeliverable: Hex;
  readonly clockSkewRetryDelayMs?: number;
  readonly createSealAdapter?: () => SealAdapter;
}

export interface DecryptedPocResult {
  readonly plaintextBytes: Uint8Array;
  readonly plaintextJson: string;
  readonly deliverable: Hex;
}

export function isSealClockSkewError(err: unknown): boolean {
  const parts: string[] = [];
  let cur: unknown = err;
  for (let depth = 0; depth < 4 && cur !== undefined && cur !== null; depth += 1) {
    if (cur instanceof Error) {
      parts.push(cur.name, cur.message);
      cur = cur.cause;
    } else if (typeof cur === "object") {
      parts.push(JSON.stringify(cur));
      break;
    } else {
      parts.push(typeof cur === "string" ? cur : "");
      break;
    }
  }
  const combined = parts.join(" ").toLowerCase();
  return (
    combined.includes("creation time in the future") ||
    combined.includes("session key expired") ||
    combined.includes("invalidtimestamp") ||
    combined.includes("expiredsessionkeyerror")
  );
}

/** Validates a Spec v2.2 (with `clientSuiAddress`) and uploads it to Walrus. */
export async function publishSpec(
  walrusWriter: WalrusWriteAdapter,
  spec: RunSpec,
  uploadOptions: WalrusUploadCommonOptions,
): Promise<PublishedSpecResult> {
  const built = buildSpec(spec);
  const uploaded = await walrusWriter.uploadBlob(built.specBytes, uploadOptions);
  return {
    ...built,
    blobId: uploaded.blobId,
    blobObjectId: uploaded.blobObjectId,
    specUri: formatWalrusSpecUri(uploaded.blobId),
  };
}

/** Creates an Arc `BountyPool` backed by USDC for an already-published spec. */
export async function createBountyPool(
  arcWriteClient: ArcWriteClient,
  params: CreatePoolParams,
): Promise<CreatePoolResult> {
  return arcWriteClient.createPool(params);
}

/**
 * Decrypts a paid PoC from Morse/Walrus using a fresh SealAdapter per call (H-11),
 * retrying once on Seal clock-skew errors (H-10), and verifies `sha256 == expectedDeliverable`.
 */
export async function decryptPaidPoc(params: DecryptPaidPocParams): Promise<DecryptedPocResult> {
  const retryDelayMs = params.clockSkewRetryDelayMs ?? 5500;
  const ciphertext = await params.walrusReader.readBlob(toWalrusBlobId(params.blobId));
  const sealPackageId = params.morseConfig.originalPackageId ?? params.morseConfig.packageId;
  const fileId = toRecipientFileId(params.fileId);

  const attemptDecrypt = async (): Promise<Uint8Array> => {
    const sessionKey = await SessionKey.create({
      address: params.signer.toSuiAddress(),
      packageId: sealPackageId,
      ttlMin: 10,
      signer: params.signer,
      suiClient: params.suiClient,
    });
    // Fresh adapter per request/identity so SealClient never reuses cached keys across roles (H-11).
    const adapter =
      params.createSealAdapter !== undefined
        ? params.createSealAdapter()
        : DefaultSealAdapter.fromMorseConfig(params.morseConfig, {}, params.suiClient);
    const sealIdBytes: SealId =
      typeof params.sealId === "string" ? (hexToBytes(params.sealId) as SealId) : params.sealId;
    const opts: SealDecryptUnderRecipientFileOptions = {
      sessionKey,
      sealId: sealIdBytes,
      fileId,
    };
    return adapter.decryptUnderRecipientFile(ciphertext, opts);
  };

  let plaintextBytes: Uint8Array;
  try {
    plaintextBytes = await attemptDecrypt();
  } catch (err) {
    if (!isSealClockSkewError(err)) {
      throw err;
    }
    await new Promise((resolve) => setTimeout(resolve, retryDelayMs));
    plaintextBytes = await attemptDecrypt();
  }

  const deliverable = sha256(plaintextBytes).toLowerCase() as Hex;
  if (deliverable !== params.expectedDeliverable.toLowerCase()) {
    throw new OwnerClientError("Decrypted PoC sha256 does not match job deliverable");
  }

  const plaintextJson = new TextDecoder("utf-8", { fatal: true }).decode(plaintextBytes);
  return {
    plaintextBytes,
    plaintextJson,
    deliverable,
  };
}
