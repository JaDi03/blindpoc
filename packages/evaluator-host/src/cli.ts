import {
  ArcReadClient,
  ArcWriteClient,
  loadEnvironmentConfig,
  verifyEnclaveIdentity,
  type ArcPublicClientLike,
} from "@blindpoc/core";
import { morseConfig } from "@arcadiasystems/morse-sdk";
import { DefaultWalrusReadAdapter, DefaultWalrusWriteAdapter } from "@arcadiasystems/morse-sdk";
import { decodeEd25519SuiKey } from "./sui-key.ts";
import { SuiGrpcClient } from "@mysten/sui/grpc";
import { Transaction, coinWithBalance } from "@mysten/sui/transactions";
import { createPublicClient, createWalletClient, defineChain, http, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { EnclaveHttpClient } from "./enclave-client.ts";
import { HandoverSponsorError, SuiGasSponsor, type SponsorSuiClientLike } from "./handover.ts";
import { createConsoleLogger } from "./logger.ts";
import { SealCliKeyFetcher } from "./seal-fetcher.ts";
import { FileSeedStore, prepareEnclaveSeed } from "./seed.ts";
import { SuiKeyAttester } from "./sui-attester.ts";
import { EvaluatorHostService } from "./service.ts";
import { SuiWalrusPocSource } from "./sui-poc-source.ts";
import { createWalrusVerdictPublisher, type VerdictPublisher } from "./verdict-publisher.ts";

// most SUI (in MIST) the upload relay may take as its tip for one verdict
const UPLOAD_RELAY_MAX_TIP_MIST = 10_000_000;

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

  const enclaveForSeed = new EnclaveHttpClient(config.host.enclaveBaseUrl, config.host.httpTimeoutMs);
  const attesterKeyRaw = process.env.SUI_GAS_SPONSOR_SECRET_KEY?.trim() ?? "";
  if (attesterKeyRaw === "") throw new Error("SUI_GAS_SPONSOR_SECRET_KEY must be set: it attests the enclave's key on Sui");
  const attesterSigner = decodeEd25519SuiKey(attesterKeyRaw, "SUI_GAS_SPONSOR_SECRET_KEY");
  await prepareEnclaveSeed({
    enclave: enclaveForSeed,
    attester: new SuiKeyAttester(
      {
        execute: async (tx) => {
          const result = await suiClient.signAndExecuteTransaction({
            transaction: tx,
            signer: attesterSigner,
            include: { effects: true, objectTypes: true },
          });
          if (result.$kind !== "Transaction") return { success: false, created: [] };
          await suiClient.waitForTransaction({ digest: result.Transaction.digest });
          const types = result.Transaction.objectTypes;
          return {
            success: result.Transaction.status.success,
            created: result.Transaction.effects.changedObjects
              .filter((change) => change.idOperation === "Created")
              .map((change) => ({ id: change.objectId, type: types[change.objectId] ?? "" })),
          };
        },
        readShared: async (objectId) => {
          const { object } = await suiClient.getObject({ objectId, include: { json: true } });
          const owner = object.owner as { $kind?: string; Shared?: { initialSharedVersion?: string | number } };
          const version = Number(owner.$kind === "Shared" ? owner.Shared?.initialSharedVersion : NaN);
          if (!Number.isSafeInteger(version) || object.json === null || typeof object.json !== "object") return null;
          return { initialSharedVersion: version, json: object.json };
        },
      },
      config.sui.pocBoxPackageId,
    ),
    // the seed is sealed to every configured key server, so recovering it needs all of them
    fetcher: new SealCliKeyFetcher({
      cliPath: config.host.sealCliPath,
      keyServerIds,
      threshold: keyServerIds.length,
      network: config.sui.network,
      timeoutMs: config.host.httpTimeoutMs,
    }),
    store: new FileSeedStore(config.host.seedFilePath),
    logger,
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

  const pocSource = SuiWalrusPocSource.fromSuiGrpcClient(suiClient, {
    network: config.sui.network,
    pocBoxPackageId: config.sui.pocBoxPackageId,
    minBlobEpochsLeft: config.host.pocBlobMinEpochsLeft,
    logger,
  });
  const specWalrusReader = DefaultWalrusReadAdapter.fromConfig({
    network: config.sui.network,
    suiClient,
  });

  const sponsorKeyRaw = process.env.SUI_GAS_SPONSOR_SECRET_KEY?.trim();
  let handoverSponsor: SuiGasSponsor | undefined;
  let verdictPublisher: VerdictPublisher | undefined;
  if (sponsorKeyRaw !== undefined && sponsorKeyRaw !== "") {
    const sponsorSigner = decodeEd25519SuiKey(sponsorKeyRaw, "SUI_GAS_SPONSOR_SECRET_KEY");
    const sponsorClient: SponsorSuiClientLike = {
      listCoins: (options) => suiClient.listCoins(options),
      getCurrentSystemState: () => suiClient.getCurrentSystemState(),
      getBalance: (options) => suiClient.getBalance(options),
      createCoinFromBalance: async (signer, amount) => {
        const owner = signer.toSuiAddress();
        const tx = new Transaction();
        tx.setSender(owner);
        tx.transferObjects([coinWithBalance({ balance: amount })], owner);
        const result = await suiClient.signAndExecuteTransaction({ transaction: tx, signer });
        if (result.$kind !== "Transaction" || !result.Transaction.status.success) {
          throw new HandoverSponsorError("could not turn the sponsor's address balance into a coin", false);
        }
        await suiClient.waitForTransaction({ result });
      },
      executeTransaction: async (options) => {
        const result = await suiClient.executeTransaction(options);
        return result.$kind === "Transaction"
          ? {
              $kind: "Transaction",
              Transaction: {
                digest: result.Transaction.digest,
                status: { success: result.Transaction.status.success },
              },
            }
          : { $kind: "FailedTransaction", FailedTransaction: { digest: result.FailedTransaction.digest } };
      },
    };
    handoverSponsor = new SuiGasSponsor(sponsorSigner, sponsorClient);
    // the sponsor also pays the WAL and SUI of public verdicts
    verdictPublisher = createWalrusVerdictPublisher(
      DefaultWalrusWriteAdapter.fromConfig(
        {
          network: config.sui.network,
          suiClient,
          uploadRelay: { host: config.sui.walrusUploadRelayUrl, sendTip: { max: UPLOAD_RELAY_MAX_TIP_MIST } },
        },
        sponsorSigner,
      ),
      config.host.verdictBlobEpochs,
    );
    if (handoverSponsor.address === enclaveIdentity.enclaveSuiAddress) {
      throw new Error("SUI_GAS_SPONSOR_SECRET_KEY must not be the enclave's Sui address");
    }
  } else {
    logger.warn({ event: "handover_disabled", message: "SUI_GAS_SPONSOR_SECRET_KEY is not set" });
  }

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
    ...(handoverSponsor === undefined ? {} : { handoverSponsor }),
    ...(verdictPublisher === undefined ? {} : { verdictPublisher }),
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
