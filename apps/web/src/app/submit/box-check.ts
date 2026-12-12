import { normalizeSuiAddress } from "@mysten/sui/utils";
import { isRecord, normalizeMoveType, unwrapMoveOption } from "../../server/chain/move-json.ts";

export interface ExpectedBox {
  /** The PocBox package this page was built with. */
  readonly packageId: string;
  /** This submission's temporary key. */
  readonly creator: string;
  /** The enclave's Sui address, as attested on Sui against the bundled PCRs. */
  readonly enclaveSuiAddress: string;
}

export interface SuiObjectView {
  readonly type?: string | undefined;
  readonly json?: Record<string, unknown> | null | undefined;
}

/**
 * Why a PocBox read from Sui must not receive the PoC, or null when only the attested enclave
 * (and later the client it names after payment) can open what is sealed to it.
 */
export function pocBoxProblem(object: SuiObjectView | null | undefined, expected: ExpectedBox): string | null {
  if (object === null || object === undefined || typeof object.type !== "string" || !isRecord(object.json)) {
    return "the box was not found on Sui";
  }
  if (normalizeMoveType(object.type) !== `${normalizeSuiAddress(expected.packageId)}::poc_box::PocBox`) {
    return "the box is not a BlindPoC box";
  }
  const { creator, enclave, client, job_id: jobId, blob_id: blobId } = object.json;
  if (typeof creator !== "string" || normalizeSuiAddress(creator) !== normalizeSuiAddress(expected.creator)) {
    return "the box belongs to another submission";
  }
  if (typeof enclave !== "string" || normalizeSuiAddress(enclave) !== normalizeSuiAddress(expected.enclaveSuiAddress)) {
    return "the box is bound to another enclave";
  }
  if (unwrapMoveOption(client) !== null || unwrapMoveOption(jobId) !== null || unwrapMoveOption(blobId) !== null) {
    return "the box was already used";
  }
  return null;
}
