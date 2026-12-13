import "server-only";
import { loadEnvironmentConfig } from "@blindpoc/core";
import { SuiGrpcClient } from "@mysten/sui/grpc";
import { WalrusClient } from "@mysten/walrus";
import { decodeSponsorKey } from "../submit/chain.ts";
import { SubmitError } from "../submit/errors.ts";
import { sponsorWalrusLock } from "../sponsor-lock.ts";
import { resetWalrusOnFailure } from "../walrus-reset.ts";
import { getWalrusHealth } from "../walrus-health.ts";
import { DEFAULT_SPEC_PUBLISH_LIMITS, SPEC_BLOB_EPOCHS, SpecPublishService } from "./spec-service.ts";
import { FileSpecPublishStateStore } from "./state.ts";

// same tip cap as the sponsored submit uploads
const UPLOAD_RELAY_MAX_TIP_MIST = 10_000_000;
// a healthy store took 11 to 13 s on testnet, register included
const UPLOAD_TIMEOUT_MS = 45_000;

let service: SpecPublishService | null = null;

function positiveInt(raw: string | undefined, fallback: number, name: string): number {
  if (raw === undefined || raw.trim() === "") return fallback;
  const value = Number(raw);
  if (!Number.isInteger(value) || value < 1) throw new Error(`${name} must be a positive integer`);
  return value;
}

function create(): SpecPublishService {
  const sponsorRaw = process.env.WEB_SUI_SPONSOR_SECRET_KEY?.trim();
  if (sponsorRaw === undefined || sponsorRaw === "") {
    throw new SubmitError(503, "disabled", "publishing bounty rules is not enabled on this server");
  }
  const sponsor = decodeSponsorKey(sponsorRaw, "WEB_SUI_SPONSOR_SECRET_KEY");
  const env = loadEnvironmentConfig(process.env);
  const sui = new SuiGrpcClient({ network: env.sui.network, baseUrl: env.sui.grpcUrl });
  const walrus = new WalrusClient({
    network: env.sui.network,
    suiClient: sui,
    uploadRelay: { host: env.sui.walrusUploadRelayUrl, sendTip: { max: UPLOAD_RELAY_MAX_TIP_MIST } },
  });
  const statePath = process.env.POOL_SPEC_STATE_PATH?.trim();
  return new SpecPublishService(
    {
      async publish(bytes) {
        // the sponsor owns the blob and nobody can delete it before it expires
        const { blobId } = await resetWalrusOnFailure(walrus, () =>
          walrus.writeBlob({
            blob: bytes,
            deletable: false,
            epochs: SPEC_BLOB_EPOCHS,
            signer: sponsor,
            signal: AbortSignal.timeout(UPLOAD_TIMEOUT_MS),
          }),
        );
        return { blobId };
      },
    },
    new FileSpecPublishStateStore(statePath === undefined || statePath === "" ? "./.data/pool-spec-state.json" : statePath),
    {
      dailyTotal: positiveInt(process.env.POOL_SPEC_DAILY_TOTAL, DEFAULT_SPEC_PUBLISH_LIMITS.dailyTotal, "POOL_SPEC_DAILY_TOTAL"),
      dailyPerClient: positiveInt(
        process.env.POOL_SPEC_DAILY_PER_CLIENT,
        DEFAULT_SPEC_PUBLISH_LIMITS.dailyPerClient,
        "POOL_SPEC_DAILY_PER_CLIENT",
      ),
    },
    undefined,
    Date.now,
    sponsorWalrusLock(),
    getWalrusHealth(env.sui.network),
  );
}

/** The one spec publishing service of this process, built on first use. */
export function getSpecPublishService(): SpecPublishService {
  service ??= create();
  return service;
}
