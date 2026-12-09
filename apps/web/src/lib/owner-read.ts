import { normalizeSuiAddress } from "@mysten/sui/utils";
import { sha256, type Hex } from "viem";

/** Largest encrypted PoC the browser downloads; the same cap the server applies to spec files. */
export const MAX_CIPHERTEXT_BYTES = 256 * 1024;

/** The public settings the browser needs to ask Seal for the owner's key. */
export interface OwnerReadSettings {
  readonly pocBoxPackageId: string;
  readonly sealKeyServerIds: readonly string[];
  readonly sealThreshold: number;
}

/** The fields of a parsed Seal ciphertext the checks look at. */
export interface ParsedCiphertext {
  readonly packageId: string;
  readonly id: string;
  readonly threshold: number;
  readonly services: readonly (readonly [string, number])[];
}

export class OwnerReadError extends Error {}

/**
 * Accepts a ciphertext only when it is bound to this box under the PocBox policy and to the
 * configured key servers, so a swapped blob can never make the browser ask other servers for keys.
 */
export function checkCiphertext(parsed: ParsedCiphertext, boxId: string, settings: OwnerReadSettings): string {
  if (normalizeSuiAddress(parsed.packageId) !== normalizeSuiAddress(settings.pocBoxPackageId)) {
    throw new OwnerReadError("The file is not encrypted under the BlindPoC access policy.");
  }
  const boxHex = normalizeSuiAddress(boxId).slice(2);
  const id = parsed.id.toLowerCase().replace(/^0x/, "");
  if (id.length <= boxHex.length || !id.startsWith(boxHex)) {
    throw new OwnerReadError("The file is not encrypted for this job's access object.");
  }
  const allowed = new Set(settings.sealKeyServerIds.map((server) => normalizeSuiAddress(server)));
  const unknown = parsed.services.some(([server]) => !allowed.has(normalizeSuiAddress(server)));
  if (parsed.threshold !== settings.sealThreshold || unknown) {
    throw new OwnerReadError("The file is not encrypted to the BlindPoC key servers.");
  }
  return id;
}

/** The decrypted text, only when it is exactly what the whitehat committed to on Arc. */
export function checkDeliverable(plaintext: Uint8Array, deliverable: Hex): string {
  if (sha256(plaintext).toLowerCase() !== deliverable.toLowerCase()) {
    throw new OwnerReadError("The decrypted file does not match what the whitehat committed to on Arc.");
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(plaintext);
}

/** Only the address written in the box as its client can receive a key. */
export function canAskForKey(connected: string | undefined, boxClient: string | null): boolean {
  return connected !== undefined && boxClient !== null && normalizeSuiAddress(connected) === normalizeSuiAddress(boxClient);
}
