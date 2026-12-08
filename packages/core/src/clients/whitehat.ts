import {
  DefaultSealAdapter,
  type NetworkConfig,
  type SealAdapter,
  type SealId,
  type WalrusUploadCommonOptions,
  type WalrusWriteAdapter,
  type WalletAdapter,
  buildRecipientFileSealId,
  isWalrusFlowCapable,
  randomSealNonce,
  randomSealPrefix,
} from "@arcadiasystems/morse-sdk";
import type { SealCompatibleClient } from "@mysten/seal";
import type { Transaction } from "@mysten/sui/transactions";
import { bytesToHex, type Hex } from "viem";
import type { ArcWriteClient } from "../arc/client.ts";
import type { EnclaveIdentityConfig } from "../config.ts";
import { buildPoc, type PocStep } from "../runner/run-poc.ts";
import {
  type SuiIdentityReader,
  type VerifiedEnclaveIdentity,
  verifyEnclaveIdentity,
} from "../sui/enclave-identity.ts";

const SUI_CLOCK_OBJECT_ID = "0x6";
const WALRUS_BLOB_ID_CHARS = 43;

export class WhitehatClientError extends Error {
  override readonly name = "WhitehatClientError";
}

export function formatJobFileName(jobId: bigint): string {
  if (jobId < 0n) {
    throw new WhitehatClientError("jobId must be non-negative");
  }
  return `blindpoc-job-${jobId.toString()}`;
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

export interface CreateAndTransferRecipientFileArgs {
  readonly packageId: string;
  readonly sealIdPrefix: Uint8Array;
  readonly blobId: string;
  readonly blobObjectId?: string;
  readonly jobId: bigint;
  readonly plaintextSize: number;
  readonly enclaveSuiAddress: string;
}

/**
 * Appends `new_recipient_file_with_seal_prefix`, `transfer_ownership` to the enclave, and
 * `share_recipient_file` in one atomic PTB so the file is named `blindpoc-job-<jobId>` and
 * owned exclusively by the verified enclave Sui address.
 */
export function buildCreateAndTransferRecipientFileTx(
  tx: Transaction,
  args: CreateAndTransferRecipientFileArgs,
): void {
  const blobOption =
    args.blobObjectId === undefined
      ? tx.moveCall({
          target: "0x1::option::none",
          typeArguments: ["0x2::object::ID"],
        })
      : tx.moveCall({
          target: "0x1::option::some",
          typeArguments: ["0x2::object::ID"],
          arguments: [tx.pure.id(args.blobObjectId)],
        });

  const file = tx.moveCall({
    target: `${args.packageId}::recipient_file::new_recipient_file_with_seal_prefix`,
    arguments: [
      tx.pure.vector("u8", Array.from(args.sealIdPrefix)),
      tx.pure.vector("u8", Array.from(walrusBlobIdToBytes(args.blobId))),
      blobOption,
      tx.pure.string(formatJobFileName(args.jobId)),
      tx.pure.string("application/json"),
      tx.pure.u64(args.plaintextSize),
      tx.pure.vector("address", [args.enclaveSuiAddress]),
      tx.object(SUI_CLOCK_OBJECT_ID),
    ],
  });

  tx.moveCall({
    target: `${args.packageId}::recipient_file::transfer_ownership`,
    arguments: [file, tx.pure.address(args.enclaveSuiAddress)],
  });

  tx.moveCall({
    target: `${args.packageId}::recipient_file::share_recipient_file`,
    arguments: [file],
  });
}

export interface SubmitWhitehatPocParams {
  readonly suiClient: SuiIdentityReader & SealCompatibleClient;
  readonly morseConfig: NetworkConfig;
  readonly walrusWriter: WalrusWriteAdapter;
  readonly walletAdapter: WalletAdapter;
  readonly arcWriteClient: ArcWriteClient;
  readonly enclaveIdentityConfig: EnclaveIdentityConfig;
  readonly poolId: bigint;
  readonly specHash: Hex;
  readonly steps: readonly PocStep[];
  readonly uploadOptions: WalrusUploadCommonOptions;
  readonly createSealAdapter?: () => SealAdapter;
}

export interface SubmitWhitehatPocResult {
  readonly jobId: bigint;
  readonly arcTxHash: Hex;
  readonly deliverable: Hex;
  readonly fileId: string;
  readonly fileName: string;
  readonly blobId: string;
  readonly blobObjectId: string;
  readonly sealId: SealId;
  readonly sealIdHex: Hex;
  readonly suiDigest: string;
  readonly enclaveIdentity: VerifiedEnclaveIdentity;
}

/**
 * Full whitehat submission flow:
 * 1. Verifies enclave identity & PCRs directly on Sui (T-06).
 * 2. Builds PoC v2.1 and `deliverable = sha256(pocBytes)`.
 * 3. Atomically opens & submits the job on Arc via `Multicall3From` to obtain `jobId`.
 * 4. Encrypts under a fresh SealAdapter (H-11) for `[enclaveSuiAddress]`, uploads to Walrus, and
 *    creates + transfers ownership + shares `RecipientFile("blindpoc-job-<jobId>")` in one PTB.
 */
export async function submitWhitehatPoc(
  params: SubmitWhitehatPocParams,
): Promise<SubmitWhitehatPocResult> {
  if (!isWalrusFlowCapable(params.walrusWriter)) {
    throw new WhitehatClientError("walrusWriter must implement WalrusFlowCapable");
  }

  const enclaveIdentity = await verifyEnclaveIdentity(
    params.suiClient,
    params.enclaveIdentityConfig,
  );

  const builtPoc = buildPoc(params.specHash, params.steps);
  const arcResult = await params.arcWriteClient.openAndSubmitViaMulticall3From(
    params.poolId,
    builtPoc.deliverable,
  );

  const sealIdPrefix = randomSealPrefix();
  const sealNonce = randomSealNonce();
  const sealId = buildRecipientFileSealId(sealIdPrefix, sealNonce);

  const sealAdapter =
    params.createSealAdapter !== undefined
      ? params.createSealAdapter()
      : DefaultSealAdapter.fromMorseConfig(params.morseConfig, {}, params.suiClient);

  const { ciphertext } = await sealAdapter.encrypt(builtPoc.pocBytes, { sealId });
  const upload = await params.walrusWriter.startBlobUpload(ciphertext, params.uploadOptions);

  const tx = upload.certifyTransaction;
  buildCreateAndTransferRecipientFileTx(tx, {
    packageId: params.morseConfig.packageId,
    sealIdPrefix,
    blobId: upload.blobId,
    blobObjectId: upload.blobObjectId,
    jobId: arcResult.jobId,
    plaintextSize: builtPoc.pocBytes.byteLength,
    enclaveSuiAddress: enclaveIdentity.enclaveSuiAddress,
  });

  const receipt = await params.walletAdapter.signAndExecuteTransaction(tx);
  const origin =
    params.morseConfig.recipientFileEventOriginPackageId ?? params.morseConfig.packageId;
  const expectedType = `${origin}::recipient_file::RecipientFile`;
  const created =
    receipt.createdObjects.find((obj) => obj.objectType === expectedType) ??
    receipt.createdObjects.find((obj) => obj.objectType.endsWith("::recipient_file::RecipientFile"));
  if (created === undefined) {
    throw new WhitehatClientError("Sui receipt is missing created RecipientFile object");
  }

  return {
    jobId: arcResult.jobId,
    arcTxHash: arcResult.txHash,
    deliverable: builtPoc.deliverable,
    fileId: created.objectId,
    fileName: formatJobFileName(arcResult.jobId),
    blobId: upload.blobId,
    blobObjectId: upload.blobObjectId,
    sealId,
    sealIdHex: bytesToHex(sealId).toLowerCase() as Hex,
    suiDigest: receipt.digest,
    enclaveIdentity,
  };
}
