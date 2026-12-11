/** Request and response shapes of the sponsored submit API, shared by the browser and the server. */

import type { EnclaveIdentityConfig } from "@blindpoc/core/browser";

/** Largest Seal ciphertext the sponsor stores on Walrus for one PoC. */
export const MAX_CIPHERTEXT_BYTES = 256 * 1024;

/** Public values the browser needs; the server validates every request against the same ones. */
export interface SubmitPublicConfig {
  /** Where the browser checks, on Sui, which enclave a PocBox is bound to. */
  readonly enclave: EnclaveIdentityConfig;
  readonly pocBoxPackageId: string;
  readonly sealKeyServerIds: readonly string[];
  readonly sealThreshold: number;
  readonly arc: {
    readonly chainId: number;
    readonly usdcAddress: string;
    readonly bountyPoolAddress: string;
    readonly escrowAddress: string;
    readonly multicall3FromAddress: string;
  };
}

/** What `/api/submit/config` returns: the enclave object id, a hint the browser verifies on Sui. */
export interface SubmitConfigResponse {
  readonly enclaveId: string;
}

export interface PrepareBoxRequest {
  readonly sender: string;
}

export interface PrepareBlobRequest {
  readonly jobId: string;
  readonly arcTxHash: string;
  readonly sender: string;
  /** Seal ciphertext, base64. */
  readonly ciphertext: string;
  /** Personal-message signature of `blobRequestMessage(...)` by the sender's key. */
  readonly signature: string;
}

export interface ExecuteRequest {
  /** Transaction bytes exactly as `/box` or `/blob` returned them, base64. */
  readonly txBytes: string;
  readonly senderSignature: string;
  /** The ticket `/box` or `/blob` returned with these bytes. */
  readonly ticket: string;
}

export interface PreparedTxResponse {
  readonly txBytes: string;
  /** Proof that this server built these bytes; sent back unchanged to `/execute`. */
  readonly ticket: string;
}

export interface PreparedBlobResponse extends PreparedTxResponse {
  readonly blobId: string;
}

export interface ExecuteResponse {
  readonly digest: string;
  /** The new PocBox, for a `/box` transaction. */
  readonly boxId?: string;
}

export interface SubmitErrorResponse {
  readonly error: string;
  readonly message: string;
}

/** What the temporary key signs to ask the sponsor to store one job's ciphertext. */
export function blobRequestMessage(jobId: string, arcTxHash: string, ciphertextSha256Hex: string): string {
  return `BlindPoC blob request\njob:${jobId}\narc-tx:${arcTxHash.toLowerCase()}\nciphertext-sha256:${ciphertextSha256Hex.toLowerCase()}`;
}
