import {
  morseConfig as defaultMorseConfig,
  type NetworkConfig,
  type SealId,
  type WalrusReadAdapter,
  type WalrusUploadCommonOptions,
  type WalrusWriteAdapter,
  toWalrusBlobId,
} from "@arcadiasystems/morse-sdk";
import {
  ExpiredSessionKeyError,
  SealClient,
  SessionKey,
  type KeyServerConfig,
  type SealCompatibleClient,
} from "@mysten/seal";
import type { Signer } from "@mysten/sui/cryptography";
import { Transaction } from "@mysten/sui/transactions";
import { normalizeSuiAddress } from "@mysten/sui/utils";
import { hexToBytes, sha256, type Hex } from "viem";
import type { ArcWriteClient, CreatePoolParams, CreatePoolResult } from "../arc/client.ts";
import { SUI_TESTNET_DEFAULTS, formatWalrusSpecUri } from "../config.ts";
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
  readonly pocBoxPackageId?: string;
  readonly morseConfig?: NetworkConfig;
  readonly sealServerConfigs?: readonly KeyServerConfig[];
  readonly sealThreshold?: number;
  readonly walrusReader: Pick<WalrusReadAdapter, "readBlob">;
  readonly signer: Signer;
  readonly fileId: string;
  readonly sealId: SealId | Hex;
  readonly blobId: string;
  readonly expectedDeliverable: Hex;
  readonly clockSkewRetryDelayMs?: number;
  readonly createSealClient?: () => Pick<SealClient, "decrypt">;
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
    if (cur instanceof ExpiredSessionKeyError) {
      return true;
    }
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
    combined.includes("session key has expired") ||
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
 * Decrypts a paid PoC from Walrus under `blindpoc_poc::poc_box::seal_approve` using a fresh
 * `SealClient` per attempt (H-11), reusing the same `SessionKey` across one H-10 clock-skew wait,
 * and verifies `sha256 == expectedDeliverable`.
 */
export async function decryptPaidPoc(params: DecryptPaidPocParams): Promise<DecryptedPocResult> {
  const retryDelayMs = params.clockSkewRetryDelayMs ?? 5500;
  const pocBoxPackageId = normalizeSuiAddress(
    params.pocBoxPackageId ?? SUI_TESTNET_DEFAULTS.pocBoxPackageId,
  );
  const boxId = normalizeSuiAddress(params.fileId);
  const ciphertext = await params.walrusReader.readBlob(toWalrusBlobId(params.blobId));
  const sealIdBytes: SealId =
    typeof params.sealId === "string" ? (hexToBytes(params.sealId) as SealId) : params.sealId;

  const fallbackServers = (params.morseConfig ?? defaultMorseConfig({ network: "testnet" })).sealKeyServers;
  const serverConfigs = [...(params.sealServerConfigs ?? fallbackServers)];
  if (params.createSealClient === undefined && serverConfigs.length === 0) {
    throw new OwnerClientError("At least one Seal key server config is required");
  }

  // Create SessionKey once so waiting on H-10 clock skew lets its creationTimeMs pass server time.
  const sessionKey = await SessionKey.create({
    address: params.signer.toSuiAddress(),
    packageId: pocBoxPackageId,
    ttlMin: 10,
    signer: params.signer,
    suiClient: params.suiClient,
  });

  const tx = new Transaction();
  tx.moveCall({
    target: `${pocBoxPackageId}::poc_box::seal_approve`,
    arguments: [tx.pure.vector("u8", Array.from(sealIdBytes)), tx.object(boxId)],
  });
  tx.setSender(sessionKey.getAddress());
  const txBytes = await tx.build({
    client: params.suiClient,
    onlyTransactionKind: true,
  });

  const attemptDecrypt = async (): Promise<Uint8Array> => {
    // Fresh SealClient per attempt so key caches are never shared across roles/requests (H-11).
    const client =
      params.createSealClient !== undefined
        ? params.createSealClient()
        : new SealClient({
            suiClient: params.suiClient,
            serverConfigs,
          });
    return client.decrypt({
      data: ciphertext,
      sessionKey,
      txBytes,
    });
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
