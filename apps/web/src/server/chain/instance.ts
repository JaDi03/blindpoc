import "server-only";
import { ArcReadClient, loadEnvironmentConfig, verifyEnclaveIdentity, type ArcPublicClientLike } from "@blindpoc/core";
import { SuiGrpcClient } from "@mysten/sui/grpc";
import { isValidSuiAddress, normalizeSuiAddress } from "@mysten/sui/utils";
import { BlobNotCertifiedError, WalrusClient, blobIdFromInt } from "@mysten/walrus";
import { createPublicClient, defineChain, erc20Abi, http, type Hex } from "viem";
import { morseConfig } from "@arcadiasystems/morse-sdk";
import type { OwnerReadSettings } from "../../lib/owner-read.ts";
import { MAX_SOURCE_BUNDLE_BYTES } from "../../lib/source-bundle.ts";
import { decodeSponsorKey } from "../submit/chain.ts";
import { ArcIndex } from "./arc-index.ts";
import { FileArcIndexStore } from "./index-store.ts";
import { isRecord, moveBytes, normalizeMoveType, unwrapMoveOption, walrusBlobIdFromBytes } from "./move-json.ts";
import { SourceBundles } from "./source-bundles.ts";
import { VerdictRecords } from "./verdict-records.ts";
import { ChainViews, type BlobLifetime, type BoxState } from "./views.ts";

/** Shortest time between two Arc log scans, shared by every visitor of this server. */
const INDEX_MIN_REFRESH_MS = 15_000;
/** Wait between log reads of one catch-up; the public Arc RPC answers a burst of them with 429. */
const INDEX_RANGE_PAUSE_MS = 250;
/** Retries of an Arc read answered with 429; viem doubles the wait each time (0.2 s up to 3.2 s, 6.2 s in all). */
const ARC_RETRY_COUNT = 5;
const ARC_RETRY_DELAY_MS = 200;
/** Largest spec the web reads; the same cap the runner enforces on a spec (`MAX_SPEC_BYTES`). */
const SPEC_READ_LIMIT_BYTES = 256 * 1024;
const BLOB_READ_TIMEOUT_MS = 15_000;
/** Same cap `verifyVerdictArtifact` enforces on a verdict record. */
const VERDICT_READ_LIMIT_BYTES = 64 * 1024;
/** Owned-object pages read per scan; at 50 per page this covers 2,000 published verdicts. */
const MAX_PUBLISHER_PAGES = 40;

/** Reads a whole response body, or null when it is larger than `limit`. */
async function readCapped(res: Response, limit: number): Promise<Uint8Array | null> {
  if (res.body === null) return null;
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > limit) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

export class ChainUnavailableError extends Error {}

interface ChainServices {
  readonly views: ChainViews;
  /** Null when the server has no verdict publisher address configured. */
  readonly verdicts: VerdictRecords | null;
  /** Null when the server has no web sponsor configured. */
  readonly sources: SourceBundles | null;
}

let services: ChainServices | null = null;

function create(): ChainServices {
  const env = loadEnvironmentConfig(process.env);
  const startBlock = env.host.arcStartBlock;
  if (startBlock === 0n) {
    throw new ChainUnavailableError("ARC_START_BLOCK must be the block the BountyPool was deployed in");
  }
  const arcChain = defineChain({
    id: env.arc.chainId,
    name: "Arc",
    nativeCurrency: { name: "USDC", symbol: "USDC", decimals: 18 },
    rpcUrls: { default: { http: [env.arc.rpcUrl] } },
  });
  const arcPublic = createPublicClient({
    chain: arcChain,
    transport: http(env.arc.rpcUrl, { retryCount: ARC_RETRY_COUNT, retryDelay: ARC_RETRY_DELAY_MS }),
  });
  const indexPath = process.env.ARC_INDEX_STATE_PATH?.trim();
  const arcRead = new ArcReadClient(arcPublic as unknown as ArcPublicClientLike, env.arc);
  const index = new ArcIndex(
    {
      getBlockNumber: () => arcPublic.getBlockNumber(),
      getLogs: ({ address, fromBlock, toBlock }) => arcPublic.getLogs({ address: [...address], fromBlock, toBlock }),
    },
    {
      bountyPoolAddress: env.arc.bountyPoolAddress,
      blindEvaluatorAddress: env.arc.blindEvaluatorAddress,
      escrowAddress: env.arc.escrowAddress,
      startBlock,
      maxLogBlockRange: env.arc.maxLogBlockRange,
      minRefreshMs: INDEX_MIN_REFRESH_MS,
      rangePauseMs: INDEX_RANGE_PAUSE_MS,
    },
    { store: new FileArcIndexStore(indexPath === undefined || indexPath === "" ? "./.data/arc-index.json" : indexPath) },
  );

  const sui = new SuiGrpcClient({ network: env.sui.network, baseUrl: env.sui.grpcUrl });
  const boxType = `${normalizeSuiAddress(env.sui.pocBoxPackageId)}::poc_box::PocBox`;

  const fetchBlob = async (blobId: string, limit: number): Promise<Uint8Array | "too-large" | null> => {
    try {
      const res = await fetch(`${env.sui.walrusAggregatorUrl}/v1/blobs/${encodeURIComponent(blobId)}`, {
        signal: AbortSignal.timeout(BLOB_READ_TIMEOUT_MS),
        cache: "no-store",
      });
      if (!res.ok) return null;
      return (await readCapped(res, limit)) ?? "too-large";
    } catch {
      return null;
    }
  };

  const walrus = new WalrusClient({ network: env.sui.network, suiClient: sui });
  /** Walrus blob ids of every `Blob` object `owner` holds, all pages up to the cap. */
  const listOwnedBlobIds = async (owner: string): Promise<string[]> => {
    const blobType = await walrus.getBlobType();
    const ids: string[] = [];
    let cursor: string | null = null;
    for (let page = 0; page < MAX_PUBLISHER_PAGES; page++) {
      const res: Awaited<ReturnType<typeof sui.listOwnedObjects<{ json: true }>>> = await sui.listOwnedObjects({ owner, type: blobType, cursor, include: { json: true } });
      for (const object of res.objects) {
        const json = object.json;
        if (isRecord(json) && typeof json.blob_id === "string" && /^\d+$/.test(json.blob_id)) {
          ids.push(blobIdFromInt(BigInt(json.blob_id)));
        }
      }
      if (!res.hasNextPage) break;
      cursor = res.cursor;
    }
    return ids;
  };

  const publisherRaw = process.env.VERDICT_PUBLISHER_SUI_ADDRESS?.trim() ?? "";
  let verdicts: VerdictRecords | null = null;
  if (publisherRaw !== "") {
    if (!isValidSuiAddress(publisherRaw)) {
      throw new ChainUnavailableError("VERDICT_PUBLISHER_SUI_ADDRESS is not a Sui address");
    }
    const publisher = normalizeSuiAddress(publisherRaw);
    verdicts = new VerdictRecords(
      {
        listPublisherBlobIds: () => listOwnedBlobIds(publisher),
        readBlob: (blobId) => fetchBlob(blobId, VERDICT_READ_LIMIT_BYTES),
      },
      {
        chainId: env.arc.chainId,
        verifyingContract: env.arc.blindEvaluatorAddress,
        minRefreshMs: INDEX_MIN_REFRESH_MS,
      },
    );
  }

  // the web's sponsor stores every bounty's source code, so its blobs are where to look for it
  const sponsorRaw = process.env.WEB_SUI_SPONSOR_SECRET_KEY?.trim() ?? "";
  let sources: SourceBundles | null = null;
  if (sponsorRaw !== "") {
    const sponsor = decodeSponsorKey(sponsorRaw, "WEB_SUI_SPONSOR_SECRET_KEY").toSuiAddress();
    sources = new SourceBundles(
      {
        listSponsorBlobIds: () => listOwnedBlobIds(sponsor),
        readBlob: (blobId) => fetchBlob(blobId, MAX_SOURCE_BUNDLE_BYTES),
      },
      INDEX_MIN_REFRESH_MS,
    );
  }

  const views = new ChainViews({
    refreshIndex: () => index.refresh(),
    getPool: (poolId) => arcRead.getPool(poolId),
    getJob: (jobId) => arcRead.getJob(jobId),
    getSubmittedBoxId: (ev) => arcRead.getSubmittedBoxId(ev),
    async readBox(boxId: Hex): Promise<BoxState | null> {
      let object;
      try {
        ({ object } = await sui.getObject({ objectId: boxId, include: { json: true } }));
      } catch {
        return null;
      }
      const json = object.json;
      if (!isRecord(json) || normalizeMoveType(object.type) !== boxType) return null;
      if (typeof json.creator !== "string" || typeof json.enclave !== "string") return null;
      const client = unwrapMoveOption(json.client);
      const blobBytes = moveBytes(json.blob_id);
      return {
        boxId,
        creator: json.creator,
        enclave: json.enclave,
        client: typeof client === "string" ? client : null,
        blobId: blobBytes === null ? null : walrusBlobIdFromBytes(blobBytes),
      };
    },
    async readBlob(blobId) {
      const bytes = await fetchBlob(blobId, SPEC_READ_LIMIT_BYTES);
      return bytes === "too-large" ? null : bytes;
    },
    async blobLifetime(blobId): Promise<BlobLifetime | null> {
      try {
        const [status, system, staking] = await Promise.all([
          walrus.getVerifiedBlobStatus({ blobId, signal: AbortSignal.timeout(BLOB_READ_TIMEOUT_MS) }),
          walrus.systemState(),
          walrus.stakingState(),
        ]);
        const permanent = status.type === "permanent" && status.isCertified;
        return {
          permanent,
          endEpoch: permanent ? status.endEpoch : 0,
          currentEpoch: system.committee.epoch,
          epochMs: Number(staking.epoch_duration),
        };
      } catch (error) {
        // a quorum of storage nodes does not know the blob: it is gone or was never stored
        if (error instanceof BlobNotCertifiedError) return { permanent: false, endEpoch: 0, currentEpoch: 0, epochMs: 0 };
        return null;
      }
    },
    getUsdcDecimals: () => arcPublic.readContract({ address: env.arc.usdcAddress, abi: erc20Abi, functionName: "decimals" }),
    verifyEnclave: () => verifyEnclaveIdentity(sui, env.enclaveIdentity),
    now: () => Date.now(),
  });
  return { views, verdicts, sources };
}

/** The process-wide source code finder, or null when this server has no web sponsor configured. */
export function sourceBundles(): SourceBundles | null {
  services ??= create();
  return services.sources;
}

/** The process-wide chain views, built on first use from the server's environment. */
export function chainViews(): ChainViews {
  services ??= create();
  return services.views;
}

/** The process-wide verdict records, or null when no publisher address is configured. */
export function verdictRecords(): VerdictRecords | null {
  services ??= create();
  return services.verdicts;
}

/** Contract addresses the browser needs to sign pool actions; all public. */
export interface PublicArcAddresses {
  readonly chainId: number;
  readonly usdcAddress: Hex;
  readonly bountyPoolAddress: Hex;
  readonly escrowAddress: Hex;
  readonly blindEvaluatorAddress: Hex;
}

export function publicArcAddresses(): PublicArcAddresses {
  const { arc } = loadEnvironmentConfig(process.env);
  return {
    chainId: arc.chainId,
    usdcAddress: arc.usdcAddress,
    bountyPoolAddress: arc.bountyPoolAddress,
    escrowAddress: arc.escrowAddress,
    blindEvaluatorAddress: arc.blindEvaluatorAddress,
  };
}

/** The public Seal settings the pool owner's browser uses to ask for a key. */
export function ownerReadSettings(): OwnerReadSettings {
  const { sui } = loadEnvironmentConfig(process.env);
  return {
    pocBoxPackageId: normalizeSuiAddress(sui.pocBoxPackageId),
    sealKeyServerIds: sui.sealKeyServerIds ?? morseConfig({ network: sui.network }).sealKeyServers.map((server) => server.objectId),
    sealThreshold: sui.sealThreshold,
  };
}
