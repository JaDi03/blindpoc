import type { SealId } from "@arcadiasystems/morse-sdk";
import { normalizeSuiAddress } from "@mysten/sui/utils";
import { hexToBytes, type Hex } from "viem";

/**
 * Builds the `poc_box::seal_approve` identity bound to the unique 32-byte `PocBox` object ID:
 * `boxId(32 bytes) || nonce(>= 1 byte)`.
 */
export function buildPocBoxSealIdWithNonce(boxId: string, nonce: Uint8Array): SealId {
  if (nonce.byteLength < 1) {
    throw new Error("Seal nonce must be at least 1 byte");
  }
  const boxBytes = hexToBytes(normalizeSuiAddress(boxId) as Hex);
  if (boxBytes.byteLength !== 32) {
    throw new Error("boxId must normalize to 32 bytes");
  }
  const out = new Uint8Array(32 + nonce.byteLength);
  out.set(boxBytes, 0);
  out.set(nonce, 32);
  return out as SealId;
}
