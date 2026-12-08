import {
  morseConfig as defaultMorseConfig,
  isWalrusFlowCapable,
  randomSealNonce,
  type NetworkConfig,
  type SealId,
  type WalrusUploadCommonOptions,
  type WalrusWriteAdapter,
  type WalletAdapter,
} from "@arcadiasystems/morse-sdk";
import { SealClient, type KeyServerConfig, type SealCompatibleClient } from "@mysten/seal";
import type { Transaction as SuiTransaction } from "@mysten/sui/transactions";
import { Transaction } from "@mysten/sui/transactions";
import { normalizeSuiAddress } from "@mysten/sui/utils";
import { bytesToHex, hexToBytes, type Hex } from "viem";
import type { ArcWriteClient } from "../arc/client.ts";
import { SUI_TESTNET_DEFAULTS, type EnclaveIdentityConfig } from "../config.ts";
import { buildPoc, type PocStep } from "../runner/run-poc.ts";
import {
  type SuiIdentityReader,
  type VerifiedEnclaveIdentity,
  verifyEnclaveIdentity,
} from "../sui/enclave-identity.ts";

const WALRUS_BLOB_ID_CHARS = 43;

export class WhitehatClientError extends Error {
  override readonly name = "WhitehatClientError";
}

function walrusBlobIdToBytes(blobId: string): Uint8Array {
  if (blobId.length !== WALRUS_BLOB_ID_CHARS) {
    throw new WhitehatClientError(`WalrusBlobId must be ${String(WALRUS_BLOB_ID_CHARS)} chars`);
  }
  const padded = `${blobId.replace(/-/g, "+").replace(/_/g, "/")}=`;
  const buf = Buffer.from(padded, "base64");
  if (buf.length !== 32) {
    throw new WhitehatClientError("WalrusBlobId decoded length must be 32 bytes");
  }
  return new Uint8Array(buf);
}

/**
 * Builds the `poc_box::seal_approve` identity bound to the unique 32-byte `PocBox` object ID:
 * `boxId(32 bytes) || nonce(>= 1 byte)`.
 */
export function buildPocBoxSealId(
  boxId: string,
  nonce: Uint8Array = randomSealNonce(),
): SealId {
  if (nonce.byteLength < 1) {
    throw new WhitehatClientError("Seal nonce must be at least 1 byte");
  }
  const boxBytes = hexToBytes(normalizeSuiAddress(boxId) as Hex);
  if (boxBytes.byteLength !== 32) {
    throw new WhitehatClientError("boxId must normalize to 32 bytes");
  }
  const out = new Uint8Array(32 + nonce.byteLength);
  out.set(boxBytes, 0);
  out.set(nonce, 32);
  return out as SealId;
}

export interface CreatePocBoxArgs {
  readonly packageId: string;
  readonly enclaveSuiAddress: string;
}

/** Appends `blindpoc_poc::poc_box::create(enclave)` to create a shared `PocBox` without creator read access (H-05). */
export function buildCreatePocBoxTx(tx: SuiTransaction, args: CreatePocBoxArgs): void {
  tx.moveCall({
    target: `${normalizeSuiAddress(args.packageId)}::poc_box::create`,
    arguments: [tx.pure.address(normalizeSuiAddress(args.enclaveSuiAddress))],
  });
}

export interface FinalizePocBoxArgs {
  readonly packageId: string;
  readonly boxId: string;
  readonly jobId: bigint;
  readonly blobId: string;
}

/** Appends `blindpoc_poc::poc_box::finalize(box, job_id, blob_id)` to bind `jobId` and Walrus `blobId` once. */
export function buildFinalizePocBoxTx(tx: SuiTransaction, args: FinalizePocBoxArgs): void {
  if (args.jobId < 0n) {
    throw new WhitehatClientError("jobId must be non-negative");
  }
  tx.moveCall({
    target: `${normalizeSuiAddress(args.packageId)}::poc_box::finalize`,
    arguments: [
      tx.object(normalizeSuiAddress(args.boxId)),
      tx.pure.u256(args.jobId),
      tx.pure.vector("u8", Array.from(walrusBlobIdToBytes(args.blobId))),
    ],
  });
}

export interface SubmitWhitehatPocParams {
  readonly suiClient: SuiIdentityReader & SealCompatibleClient;
  readonly pocBoxPackageId?: string;
  readonly morseConfig?: NetworkConfig;
  readonly sealServerConfigs?: readonly KeyServerConfig[];
  readonly sealThreshold?: number;
  readonly walrusWriter: WalrusWriteAdapter;
  readonly walletAdapter: WalletAdapter;
  readonly arcWriteClient: ArcWriteClient;
  readonly enclaveIdentityConfig: EnclaveIdentityConfig;
  readonly poolId: bigint;
  readonly specHash: Hex;
  readonly steps: readonly PocStep[];
  readonly uploadOptions: WalrusUploadCommonOptions;
  readonly createSealClient?: () => Pick<SealClient, "encrypt">;
}

export interface SubmitWhitehatPocResult {
  readonly jobId: bigint;
  readonly arcTxHash: Hex;
  readonly deliverable: Hex;
  readonly boxId: string;
  readonly fileId: string;
  readonly blobId: string;
  readonly blobObjectId: string;
  readonly sealId: SealId;
  readonly sealIdHex: Hex;
  readonly createSuiDigest: string;
  readonly suiDigest: string;
  readonly enclaveIdentity: VerifiedEnclaveIdentity;
}

/**
 * Full whitehat submission flow (R2-01 + R2-02 + H-05 + H-11):
 * 1. Verifies enclave identity, PCRs, and creation tx directly on Sui (T-06 + R2-02).
 * 2. Builds PoC v2.1 and `deliverable = sha256(pocBytes)`.
 * 3. Creates an empty shared `PocBox` on Sui to obtain its unique on-chain `boxId`.
 * 4. Encrypts under a fresh `SealClient` (H-11) bound to `pocBoxPackageId` and `boxId || nonce`.
 * 5. Uploads ciphertext to Walrus, submits the job on Arc via `Multicall3From`, and finalizes
 *    the `PocBox` with `(jobId, blobId)` in the Walrus certify PTB.
 */
export async function submitWhitehatPoc(
  params: SubmitWhitehatPocParams,
): Promise<SubmitWhitehatPocResult> {
  if (!isWalrusFlowCapable(params.walrusWriter)) {
    throw new WhitehatClientError("walrusWriter must implement WalrusFlowCapable");
  }

  const pocBoxPackageId = normalizeSuiAddress(
    params.pocBoxPackageId ?? SUI_TESTNET_DEFAULTS.pocBoxPackageId,
  );
  const enclaveIdentity = await verifyEnclaveIdentity(
    params.suiClient,
    params.enclaveIdentityConfig,
  );

  const builtPoc = buildPoc(params.specHash, params.steps);

  // Tx 1: allocate the unique shared PocBox before encrypting so its object ID forms the Seal prefix.
  const createBoxTx = new Transaction();
  buildCreatePocBoxTx(createBoxTx, {
    packageId: pocBoxPackageId,
    enclaveSuiAddress: enclaveIdentity.enclaveSuiAddress,
  });
  const createReceipt = await params.walletAdapter.signAndExecuteTransaction(createBoxTx);
  const expectedBoxType = `${pocBoxPackageId}::poc_box::PocBox`;
  const createdBox =
    createReceipt.createdObjects.find((obj) => normalizeSuiAddress(obj.objectType) === expectedBoxType) ??
    createReceipt.createdObjects.find((obj) => obj.objectType.endsWith("::poc_box::PocBox"));
  if (createdBox === undefined) {
    throw new WhitehatClientError("Sui receipt is missing created PocBox object");
  }
  const boxId = normalizeSuiAddress(createdBox.objectId);

  const sealId = buildPocBoxSealId(boxId);
  const sealIdHex = bytesToHex(sealId).toLowerCase() as Hex;

  const fallbackServers = (params.morseConfig ?? defaultMorseConfig({ network: "testnet" })).sealKeyServers;
  const serverConfigs = [...(params.sealServerConfigs ?? fallbackServers)];
  if (serverConfigs.length === 0) {
    throw new WhitehatClientError("At least one Seal key server config is required");
  }
  const threshold = params.sealThreshold ?? Math.min(2, serverConfigs.length);

  const sealClient =
    params.createSealClient !== undefined
      ? params.createSealClient()
      : new SealClient({
          suiClient: params.suiClient,
          serverConfigs,
        });
  const { encryptedObject: ciphertext } = await sealClient.encrypt({
    threshold,
    packageId: pocBoxPackageId,
    id: sealIdHex.slice(2),
    data: builtPoc.pocBytes,
  });

  const upload = await params.walrusWriter.startBlobUpload(ciphertext, params.uploadOptions);
  // the box id rides in the whitehat's own submit, so only the whitehat can name the job's box
  const arcResult = await params.arcWriteClient.openAndSubmitViaMulticall3From(
    params.poolId,
    builtPoc.deliverable,
    boxId as Hex,
  );

  const finalizeTx = upload.certifyTransaction;
  buildFinalizePocBoxTx(finalizeTx, {
    packageId: pocBoxPackageId,
    boxId,
    jobId: arcResult.jobId,
    blobId: upload.blobId,
  });
  const finalizeReceipt = await params.walletAdapter.signAndExecuteTransaction(finalizeTx);

  return {
    jobId: arcResult.jobId,
    arcTxHash: arcResult.txHash,
    deliverable: builtPoc.deliverable,
    boxId,
    fileId: boxId,
    blobId: upload.blobId,
    blobObjectId: upload.blobObjectId,
    sealId,
    sealIdHex,
    createSuiDigest: createReceipt.digest,
    suiDigest: finalizeReceipt.digest,
    enclaveIdentity,
  };
}
