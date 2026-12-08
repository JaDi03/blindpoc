import type { WalrusWriteAdapter } from "@arcadiasystems/morse-sdk";

/** Stores one public verdict artifact on Walrus. */
export interface VerdictPublisher {
  publish(artifactBytes: Uint8Array): Promise<{ readonly blobId: string; readonly blobObjectId: string }>;
}

/** Longest a single verdict upload may take before it is abandoned and retried later. */
export const VERDICT_UPLOAD_TIMEOUT_MS = 120_000;

/** Publishes through the Walrus writer, as a blob nobody can delete before it expires. */
export function createWalrusVerdictPublisher(
  writer: Pick<WalrusWriteAdapter, "uploadBlob">,
  epochs: number,
  timeoutMs: number = VERDICT_UPLOAD_TIMEOUT_MS,
): VerdictPublisher {
  return {
    async publish(artifactBytes) {
      const res = await writer.uploadBlob(artifactBytes, {
        epochs,
        deletable: false,
        signal: AbortSignal.timeout(timeoutMs),
      });
      return { blobId: String(res.blobId), blobObjectId: String(res.blobObjectId) };
    },
  };
}
