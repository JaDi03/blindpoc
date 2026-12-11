import { loadEnvironmentConfig } from "@blindpoc/core/browser";
import type { SubmitPublicConfig } from "../lib/submit-protocol.ts";
import { PUBLIC_NETWORK } from "./public-network.mjs";

function bundledValues(): Record<string, string> {
  const raw = process.env.BLINDPOC_PUBLIC_CHAIN_CONFIG;
  if (raw === undefined || raw === "") return {};
  const parsed: unknown = JSON.parse(raw);
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return {};
  return Object.fromEntries(Object.entries(parsed).filter((entry): entry is [string, string] => typeof entry[1] === "string"));
}

/**
 * The chain values this page was built with. Only the enclave object id comes from the server,
 * because it changes on every enclave restart; `verifyEnclaveIdentity` checks it against the
 * bundled PCRs before anything is encrypted for it.
 */
export function pinnedChain(enclaveIdHint: string, values: Record<string, string> = bundledValues()): SubmitPublicConfig {
  const env = loadEnvironmentConfig({
    ...values,
    ARC_RPC_URL: PUBLIC_NETWORK.arcRpcUrl,
    SUI_GRPC_URL: PUBLIC_NETWORK.suiGrpcUrl,
    SUI_ENCLAVE_ID: enclaveIdHint,
  });
  if (env.sui.sealKeyServerIds === undefined || env.sui.sealKeyServerIds.length === 0) {
    throw new Error("the page was built without Seal key servers");
  }
  return {
    enclave: env.enclaveIdentity,
    pocBoxPackageId: env.sui.pocBoxPackageId,
    sealKeyServerIds: env.sui.sealKeyServerIds,
    sealThreshold: env.sui.sealThreshold,
    arc: {
      chainId: env.arc.chainId,
      usdcAddress: env.arc.usdcAddress,
      bountyPoolAddress: env.arc.bountyPoolAddress,
      escrowAddress: env.arc.escrowAddress,
      multicall3FromAddress: env.arc.multicall3FromAddress,
    },
  };
}
