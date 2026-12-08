import {
  ArcReadClient,
  ArcWriteClient,
  loadEnvironmentConfig,
  verifyEnclaveIdentity,
  type ArcPublicClientLike,
} from "@blindpoc/core";
import { morseConfig } from "@arcadiasystems/morse-sdk";
import { DefaultWalrusReadAdapter } from "@arcadiasystems/morse-sdk";
import { SuiGrpcClient } from "@mysten/sui/grpc";
import { createPublicClient, createWalletClient, defineChain, http, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { EnclaveHttpClient } from "./enclave-client.ts";
import { createConsoleLogger } from "./logger.ts";
import { SealCliKeyFetcher } from "./seal-fetcher.ts";
import { EvaluatorHostService } from "./service.ts";
import { SuiWalrusPocSource } from "./sui-poc-source.ts";

async function main(): Promise<void> {
  const logger = createConsoleLogger();
  const config = loadEnvironmentConfig(process.env);
  const relayerKeyRaw = process.env.ARC_RELAYER_PRIVATE_KEY?.trim();
  if (relayerKeyRaw === undefined || !/^0x[0-9a-fA-F]{64}$/.test(relayerKeyRaw)) {
    throw new Error("ARC_RELAYER_PRIVATE_KEY must be set to a 32-byte hex private key");
  }

  const suiClient = new SuiGrpcClient({
    network: config.sui.network,
    baseUrl: config.sui.grpcUrl,
  });

  // Verify enclave PCRs, config_version, Sui address, and EVM attestation from Sui before starting.
  const enclaveIdentity = await verifyEnclaveIdentity(suiClient, config.enclaveIdentity);
  const enclaveClient = new EnclaveHttpClient(
    config.host.enclaveBaseUrl,
    config.host.httpTimeoutMs,
  );
  const health = await enclaveClient.healthCheck();
  if (health.pk !== enclaveIdentity.publicKeyHex) {
    throw new Error("Local enclave public key does not match verified Sui Enclave object");
  }

  const arcChain = defineChain({
    id: config.arc.chainId,
    name: "Arc Testnet",
    nativeCurrency: { name: "USDC", symbol: "USDC", decimals: 18 },
    rpcUrls: { default: { http: [config.arc.rpcUrl] } },
  });
  const publicClient = createPublicClient({
    chain: arcChain,
    transport: http(config.arc.rpcUrl),
  });
  const account = privateKeyToAccount(relayerKeyRaw as Hex);
  const walletClient = createWalletClient({
    account,
    chain: arcChain,
    transport: http(config.arc.rpcUrl),
  });

  const arcRead = new ArcReadClient(publicClient as unknown as ArcPublicClientLike, config.arc);
  const arcWrite = new ArcWriteClient(arcRead, walletClient);

  const morse = morseConfig({
    network: config.sui.network,
    ...(config.sui.morsePackageId === undefined ? {} : { packageId: config.sui.morsePackageId as never }),
    ...(config.sui.morseOriginalPackageId === undefined
      ? {}
      : { originalPackageId: config.sui.morseOriginalPackageId as never }),
    ...(config.sui.morseEventOriginPackageId === undefined
      ? {}
      : { recipientFileEventOriginPackageId: config.sui.morseEventOriginPackageId as never }),
  });

  const keyServerIds =
    config.sui.sealKeyServerIds ?? morse.sealKeyServers.map((server) => server.objectId);
  const sealFetcher = new SealCliKeyFetcher({
    cliPath: config.host.sealCliPath,
    keyServerIds,
    threshold: config.sui.sealThreshold,
    network: config.sui.network,
    timeoutMs: config.host.httpTimeoutMs,
  });

  const pocSource = SuiWalrusPocSource.fromSuiGrpcClient(suiClient, {
    network: config.sui.network,
    ...(config.sui.morsePackageId === undefined ? {} : { morsePackageId: config.sui.morsePackageId }),
    ...(config.sui.morseOriginalPackageId === undefined
      ? {}
      : { morseOriginalPackageId: config.sui.morseOriginalPackageId }),
    ...(config.sui.morseEventOriginPackageId === undefined
      ? {}
      : { morseEventOriginPackageId: config.sui.morseEventOriginPackageId }),
  });
  const specWalrusReader = DefaultWalrusReadAdapter.fromConfig({
    network: config.sui.network,
    suiClient,
  });

  const service = new EvaluatorHostService({
    config,
    enclaveIdentity,
    arcRead,
    arcWrite,
    enclaveClient,
    sealFetcher,
    pocSource,
    specWalrusReader,
    logger,
  });

  const shutdown = async () => {
    logger.info({ event: "host_stopping" });
    await service.stop();
    process.exit(0);
  };
  process.on("SIGINT", () => {
    void shutdown();
  });
  process.on("SIGTERM", () => {
    void shutdown();
  });

  logger.info({ event: "host_started" });
  service.start();
}

void main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : "Fatal evaluator host error");
  process.exit(1);
});
