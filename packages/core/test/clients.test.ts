import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  buildRecipientFileSealId,
  morseConfig,
  toBlobObjectId,
  toSuiAddress,
  toSuiObjectId,
  toWalrusBlobId,
  type WalletAdapter,
} from "@arcadiasystems/morse-sdk";
import type { SealCompatibleClient } from "@mysten/seal";
import { SuiGrpcClient } from "@mysten/sui/grpc";
import { Ed25519Keypair } from "@mysten/sui/keypairs/ed25519";
import { Transaction } from "@mysten/sui/transactions";
import { keccak256, sha256, stringToBytes, type Hex } from "viem";
import {
  ARC_TESTNET_DEFAULTS,
  ArcReadClient,
  ArcWriteClient,
  EnclaveIdentityError,
  OwnerClientError,
  PocValidationError,
  buildCreateAndTransferRecipientFileTx,
  decryptPaidPoc,
  formatJobFileName,
  publishSpec,
  submitWhitehatPoc,
  type EnclaveIdentityConfig,
  type RunSpec,
  type SuiIdentityReader,
} from "../src/index.ts";

const CLIENT_SUI: Hex = `0x${"cc".repeat(32)}`;
const ENCLAVE_PKG: Hex = `0x${"6a".repeat(32)}`;
const APP_PKG: Hex = `0x${"f6".repeat(32)}`;
const CONFIG_ID: Hex = `0x${"74".repeat(32)}`;
const ENCLAVE_ID: Hex = `0x${"002a".padEnd(64, "b")}`;
const PCR0 = "aa".repeat(48);
const PK_BASE64 = "jEGcHUExzgeLmAlVWkuyX8+swlKn4X/lmSXmbtM/h6s=";
const ENCLAVE_SUI = "0xa0b4b373ba5916d65bcf9aa172bdc90088062fa4347eedf8ce02b755723ac2f3";
const BLOB_ID = "6v3wQZcfMsjYtCR7JpcdRfnW6QRplFVdCRcEGAUdhkw";

const BASE_SPEC: RunSpec = {
  targetCreationCode: "0x6080604052",
  deployer: "0x00000000000000000000000000000000000000d0",
  accounts: {
    attacker: { address: "0x2000000000000000000000000000000000000002", balance: 10n },
  },
  setup: [],
  attacker: "attacker",
  clientSuiAddress: CLIENT_SUI,
};

const ID_CONFIG: EnclaveIdentityConfig = {
  enclavePackageId: ENCLAVE_PKG,
  appPackageId: APP_PKG,
  enclaveModuleName: "enclave",
  appModuleName: "blindpoc_spike",
  appTypeName: "BLINDPOC_SPIKE",
  enclaveConfigId: CONFIG_ID,
  enclaveId: ENCLAVE_ID,
  expectedPcrs: { pcr0: PCR0, pcr1: PCR0, pcr2: PCR0 },
};

function makeSuiReader(badPcr = false): SuiIdentityReader & SealCompatibleClient {
  const pcrB64 = Buffer.from(badPcr ? "00".repeat(48) : PCR0, "hex").toString("base64");
  const appTag = `${APP_PKG}::blindpoc_spike::BLINDPOC_SPIKE`;
  const client = new SuiGrpcClient({
    network: "testnet",
    baseUrl: "https://rpc.example.invalid",
  });
  client.core.getObject = (async ({ objectId }: { readonly objectId: string }) => {
    await Promise.resolve();
    return {
      object: {
        objectId,
        version: "1",
        digest: "mock",
        owner: { $kind: "Immutable" as const, Immutable: true as const },
        type: "package",
        content: undefined,
        previousTransaction: undefined,
        objectBcs: undefined,
        json: undefined,
      },
    };
  }) as typeof client.core.getObject;
  return {
    core: client.core,
    async getObject({ objectId }: { readonly objectId: string }) {
      await Promise.resolve();
      if (objectId === CONFIG_ID) {
        return {
          object: {
            objectId: CONFIG_ID,
            type: `${ENCLAVE_PKG}::enclave::EnclaveConfig<${appTag}>`,
            json: { id: CONFIG_ID, version: "1", pcrs: { pos0: pcrB64, pos1: pcrB64, pos2: pcrB64 } },
          },
        };
      }
      return {
        object: {
          objectId: ENCLAVE_ID,
          type: `${ENCLAVE_PKG}::enclave::Enclave<${appTag}>`,
          json: { id: ENCLAVE_ID, config_version: "1", pk: PK_BASE64 },
        },
      };
    },
    async listEvents() {
      await Promise.resolve();
      return {
        events: [
          {
            eventType: `${APP_PKG}::blindpoc_spike::EvmIdentityVerified`,
            json: {
              enclave_id: ENCLAVE_ID,
              evm_address: "0x68527873a6f8ccb7285894fbb6b4de1272cf1ca2",
              timestamp_ms: "100",
            },
          },
        ],
        hasNextPage: false,
        endCursor: null,
      };
    },
  } as unknown as SuiIdentityReader & SealCompatibleClient;
}

void describe("owner and whitehat clients", () => {
  void it("publishes spec v2.2 with clientSuiAddress and walrus:// URI", async () => {
    let uploadedBytes: Uint8Array | undefined;
    const res = await publishSpec(
      {
        async uploadBlob(data) {
          await Promise.resolve();
          uploadedBytes = data;
          return { blobId: BLOB_ID as never, blobObjectId: `0x${"ee".repeat(32)}` as never };
        },
        async uploadQuilt() {
          await Promise.resolve();
          throw new Error("unused");
        },
      },
      BASE_SPEC,
      { epochs: 1, deletable: true },
    );

    assert.equal(res.specUri, `walrus://${BLOB_ID}`);
    assert.ok(uploadedBytes !== undefined);
    assert.equal(res.specHash, keccak256(uploadedBytes).toLowerCase());

    const badSpec = { ...BASE_SPEC, clientSuiAddress: "0x1234" as Hex };
    await assert.rejects(
      () =>
        publishSpec(
          {
            async uploadBlob() {
              await Promise.resolve();
              return { blobId: BLOB_ID as never, blobObjectId: `0x${"ee".repeat(32)}` as never };
            },
            async uploadQuilt() {
              await Promise.resolve();
              throw new Error("unused");
            },
          },
          badSpec,
          { epochs: 1, deletable: true },
        ),
      PocValidationError,
    );
  });

  void it("builds atomic Sui PTB: new_recipient_file_with_seal_prefix -> transfer_ownership -> share", () => {
    const tx = new Transaction();
    const cfg = morseConfig({ network: "testnet" });
    buildCreateAndTransferRecipientFileTx(tx, {
      packageId: cfg.packageId,
      sealIdPrefix: new Uint8Array(32).fill(7),
      blobId: BLOB_ID,
      blobObjectId: `0x${"55".repeat(32)}`,
      jobId: 42n,
      plaintextSize: 128,
      enclaveSuiAddress: ENCLAVE_SUI,
    });
    const commands = tx.getData().commands;
    assert.equal(commands.length, 4);
    assert.equal(commands[0]?.MoveCall?.function, "some");
    assert.equal(commands[1]?.MoveCall?.function, "new_recipient_file_with_seal_prefix");
    assert.equal(commands[2]?.MoveCall?.function, "transfer_ownership");
    assert.equal(commands[3]?.MoveCall?.function, "share_recipient_file");
    assert.equal(formatJobFileName(42n), "blindpoc-job-42");
  });

  void it("whitehat verifies enclave identity (T-06), runs Arc first, then uses a fresh Seal adapter (H-11)", async () => {
    const cfg = morseConfig({ network: "testnet" });
    const arcWrite = new ArcWriteClient(
      new ArcReadClient(
        {
          async getBlockNumber() {
            await Promise.resolve();
            return 1n;
          },
          async readContract() {
            await Promise.resolve();
            return 0n;
          },
          async getLogs() {
            await Promise.resolve();
            return [];
          },
          async waitForTransactionReceipt() {
            await Promise.resolve();
            throw new Error("unused");
          },
        },
        {
          rpcUrl: "https://rpc.example.invalid",
          chainId: ARC_TESTNET_DEFAULTS.chainId,
          usdcAddress: ARC_TESTNET_DEFAULTS.usdcAddress,
          multicall3FromAddress: ARC_TESTNET_DEFAULTS.multicall3FromAddress,
          escrowAddress: "0x0000000000000000000000000000000000000101",
          blindEvaluatorAddress: "0x0000000000000000000000000000000000000102",
          bountyPoolAddress: "0x0000000000000000000000000000000000000103",
          maxLogBlockRange: 10_000n,
          minMaxFeePerGasWei: 20_000_000_000n,
        },
      ),
      { account: { address: "0x0000000000000000000000000000000000000201" }, writeContract: () => Promise.resolve("0x") },
    );
    const callOrder: string[] = [];
    arcWrite.openAndSubmitViaMulticall3From = async (_poolId, deliverable) => {
      await Promise.resolve();
      callOrder.push(`arc:${deliverable}`);
      return {
        txHash: `0x${"aa".repeat(32)}`,
        receipt: {} as never,
        gasCostWei: 1n,
        jobId: 9n,
      };
    };

    const walrusWriter = {
      async uploadBlob() {
        await Promise.resolve();
        throw new Error("unused");
      },
      async uploadQuilt() {
        await Promise.resolve();
        throw new Error("unused");
      },
      async startBlobUpload() {
        await Promise.resolve();
        callOrder.push("walrus_start");
        return {
          blobId: toWalrusBlobId(BLOB_ID),
          blobObjectId: toBlobObjectId(`0x${"77".repeat(32)}`),
          certifyTransaction: new Transaction(),
        };
      },
    };

    const walletAdapter: WalletAdapter = {
      address: toSuiAddress(`0x${"88".repeat(32)}`),
      async signAndExecuteTransaction() {
        await Promise.resolve();
        callOrder.push("sui_ptb");
        return {
          digest: "suiDigest123",
          gasUsedMist: 100n,
          createdObjects: [
            {
              objectId: toSuiObjectId(`0x${"99".repeat(32)}`),
              objectType: `${cfg.recipientFileEventOriginPackageId ?? cfg.packageId}::recipient_file::RecipientFile`,
            },
          ],
          deletedObjects: [],
          events: [],
        };
      },
      async simulateTransaction() {
        await Promise.resolve();
        return [];
      },
    };

    let adapterCreations = 0;
    const specHash: Hex = `0x${"12".repeat(32)}`;

    await assert.rejects(
      () =>
        submitWhitehatPoc({
          suiClient: makeSuiReader(true),
          morseConfig: cfg,
          walrusWriter,
          walletAdapter,
          arcWriteClient: arcWrite,
          enclaveIdentityConfig: ID_CONFIG,
          poolId: 1n,
          specHash,
          steps: [{ caller: "attacker", data: "0xd0e30db0", value: 1n }],
          uploadOptions: { epochs: 1, deletable: true },
        }),
      EnclaveIdentityError,
    );

    const out = await submitWhitehatPoc({
      suiClient: makeSuiReader(false),
      morseConfig: cfg,
      walrusWriter,
      walletAdapter,
      arcWriteClient: arcWrite,
      enclaveIdentityConfig: ID_CONFIG,
      poolId: 1n,
      specHash,
      steps: [{ caller: "attacker", data: "0xd0e30db0", value: 1n }],
      uploadOptions: { epochs: 1, deletable: true },
      createSealAdapter: () => {
        adapterCreations += 1;
        return {
          async encrypt(plaintext) {
            await Promise.resolve();
            callOrder.push("seal_encrypt");
            return { ciphertext: plaintext };
          },
          async decrypt() {
            await Promise.resolve();
            throw new Error("unused");
          },
          async decryptUnderRecipientFile() {
            await Promise.resolve();
            throw new Error("unused");
          },
        };
      },
    });

    assert.equal(out.jobId, 9n);
    assert.equal(out.fileName, "blindpoc-job-9");
    assert.equal(adapterCreations, 1);
    assert.equal(callOrder[0]?.startsWith("arc:"), true);
    assert.deepEqual(callOrder.slice(1), ["seal_encrypt", "walrus_start", "sui_ptb"]);
  });

  void it("decryptPaidPoc uses fresh SealAdapter (H-11), retries once on clock skew (H-10), and verifies sha256", async () => {
    const cfg = morseConfig({ network: "testnet" });
    const signer = new Ed25519Keypair();

    const plaintextJson = JSON.stringify({ specHash: `0x${"12".repeat(32)}`, steps: [] });
    const plaintextBytes = stringToBytes(plaintextJson);
    const expectedDeliverable: Hex = sha256(plaintextBytes).toLowerCase() as Hex;
    const testSealId = buildRecipientFileSealId(new Uint8Array(32).fill(5), new Uint8Array(16).fill(6));

    let attempts = 0;
    let adapterInstances = 0;
    const result = await decryptPaidPoc({
      suiClient: makeSuiReader(false),
      morseConfig: cfg,
      walrusReader: {
        async readBlob() {
          await Promise.resolve();
          return new Uint8Array([1, 2, 3]);
        },
      },
      signer,
      fileId: `0x${"44".repeat(32)}`,
      sealId: testSealId,
      blobId: BLOB_ID,
      expectedDeliverable,
      clockSkewRetryDelayMs: 5,
      createSealAdapter: () => {
        adapterInstances += 1;
        return {
          async encrypt() {
            await Promise.resolve();
            throw new Error("unused");
          },
          async decrypt() {
            await Promise.resolve();
            throw new Error("unused");
          },
          async decryptUnderRecipientFile() {
            await Promise.resolve();
            attempts += 1;
            if (attempts === 1) {
              throw new Error("Invalid session: creation time in the future");
            }
            return plaintextBytes;
          },
        };
      },
    });

    assert.equal(attempts, 2);
    assert.equal(adapterInstances, 2);
    assert.equal(result.deliverable, expectedDeliverable);

    await assert.rejects(
      () =>
        decryptPaidPoc({
          suiClient: makeSuiReader(false),
          morseConfig: cfg,
          walrusReader: {
            async readBlob() {
              await Promise.resolve();
              return new Uint8Array([1, 2, 3]);
            },
          },
          signer,
          fileId: `0x${"44".repeat(32)}`,
          sealId: testSealId,
          blobId: BLOB_ID,
          expectedDeliverable: `0x${"00".repeat(32)}`,
          createSealAdapter: () => ({
            async encrypt() {
              await Promise.resolve();
              throw new Error("unused");
            },
            async decrypt() {
              await Promise.resolve();
              throw new Error("unused");
            },
            async decryptUnderRecipientFile() {
              await Promise.resolve();
              return plaintextBytes;
            },
          }),
        }),
      OwnerClientError,
    );
  });
});
