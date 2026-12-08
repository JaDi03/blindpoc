import { normalizeSuiAddress } from "@mysten/sui/utils";
import { blobIdFromInt } from "@mysten/walrus";

/** Sui reads the durability check needs; the gRPC client satisfies it. */
export interface BlobDurabilitySuiReader {
  getObject(input: {
    readonly objectId: string;
    readonly include?: { readonly json?: boolean; readonly previousTransaction?: boolean };
  }): Promise<{
    readonly object?: {
      readonly json?: Record<string, unknown> | null | undefined;
      readonly previousTransaction?: string | null | undefined;
    } | null | undefined;
  }>;
  getTransaction(input: {
    readonly digest: string;
    readonly include?: { readonly effects?: boolean; readonly objectTypes?: boolean };
  }): Promise<{
    readonly $kind?: string;
    readonly Transaction?: {
      readonly effects?: {
        readonly changedObjects?: readonly { readonly objectId: string }[] | undefined;
      } | null | undefined;
      readonly objectTypes?: Readonly<Record<string, string>> | undefined;
    } | undefined;
  }>;
}

/** Walrus reads the durability check needs; `WalrusClient` satisfies it. */
export interface BlobDurabilityWalrusReader {
  getBlobType(): string | Promise<string>;
  stakingState(): Promise<{ readonly epoch: number }>;
  /** Drops cached chain reads; `WalrusClient` otherwise keeps the epoch it first read. */
  reset?(): void;
}

export interface BlobDurabilityDeps {
  readonly sui: BlobDurabilitySuiReader;
  readonly walrus: BlobDurabilityWalrusReader;
  readonly minEpochsLeft: number;
}

export type BlobDurability =
  | { readonly durable: true; readonly blobObjectId: string; readonly endEpoch: number }
  | { readonly durable: false; readonly reason: string };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function toBase64Url(blobId: string): string {
  return blobId.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * Checks that the PoC blob of a PocBox is certified, not deletable and stored for at least
 * `minEpochsLeft` more Walrus epochs. Only `Blob` objects changed by the box's `finalize`
 * transaction are considered: the whitehat's client certifies the blob in that same transaction.
 * Sui errors propagate so the caller retries; bad data is not durable.
 */
export async function checkPocBlobDurability(
  deps: BlobDurabilityDeps,
  params: { readonly finalizeTransaction: string; readonly blobId: string },
): Promise<BlobDurability> {
  const wantedBlobId = toBase64Url(params.blobId);
  const blobType = normalizeType(await deps.walrus.getBlobType());
  const tx = await deps.sui.getTransaction({
    digest: params.finalizeTransaction,
    include: { effects: true, objectTypes: true },
  });
  if (tx.$kind !== "Transaction" || tx.Transaction === undefined) {
    return { durable: false, reason: "finalize transaction not found" };
  }
  const objectTypes = tx.Transaction.objectTypes ?? {};
  const blobObjectIds = (tx.Transaction.effects?.changedObjects ?? [])
    .map((c) => c.objectId)
    .filter((id) => {
      const type = objectTypes[id];
      return type !== undefined && normalizeType(type) === blobType;
    });
  if (blobObjectIds.length === 0) {
    return { durable: false, reason: "no Walrus blob certified with the box" };
  }

  deps.walrus.reset?.();
  const { epoch } = await deps.walrus.stakingState();
  let reason = "blob id does not match the box";
  for (const blobObjectId of blobObjectIds) {
    const res = await deps.sui.getObject({ objectId: blobObjectId, include: { json: true } });
    const json = res.object?.json;
    if (!isRecord(json) || !isRecord(json.storage)) continue;
    const rawId = json.blob_id;
    if (typeof rawId !== "string" && typeof rawId !== "number") continue;
    let id: string;
    try {
      id = blobIdFromInt(String(rawId));
    } catch {
      continue;
    }
    if (id !== wantedBlobId) continue;
    const endEpoch = json.storage.end_epoch;
    if (json.certified_epoch === null || json.certified_epoch === undefined) {
      reason = "blob is not certified";
    } else if (json.deletable !== false) {
      reason = "blob is deletable";
    } else if (typeof endEpoch !== "number" || endEpoch - epoch < deps.minEpochsLeft) {
      reason = "blob storage ends too soon";
    } else {
      return { durable: true, blobObjectId, endEpoch };
    }
  }
  return { durable: false, reason };
}

function normalizeType(rawType: string): string {
  return rawType.replace(/0x[0-9a-fA-F]+/g, (addr) => normalizeSuiAddress(addr));
}
