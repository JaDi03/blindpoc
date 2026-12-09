import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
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
  SUI_TESTNET_DEFAULTS,
  buildCreatePocBoxTx,
  buildFinalizePocBoxTx,
  buildPocBoxSealId,
  decryptPaidPoc,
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
const BOX_ID: Hex = `0x${"99".repeat(32)}`;
const PCR0 = "aa".repeat(48);
const PK_BASE64 = "jEGcHUExzgeLmAlVWkuyX8+swlKn4X/lmSXmbtM/h6s=";
const ENCLAVE_SUI = "0xa0b4b373ba5916d65bcf9aa172bdc90088062fa4347eedf8ce02b755723ac2f3";
const BLOB_ID = "6v3wQZcfMsjYtCR7JpcdRfnW6QRplFVdCRcEGAUdhkw";

const BASE_SPEC: RunSpec = {
  deployer: "0x00000000000000000000000000000000000000d0",
  contracts: [{ name: "target", creationCode: "0x6080604052", constructorArgs: "0x" }],
  accounts: {
    attacker: { address: "0x2000000000000000000000000000000000000002", balance: 10n },
  },
  setup: [],
  attacker: "attacker",
  scope: ["target"],
  assets: { native: true, erc20: [] },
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
  const enclaveType = `${ENCLAVE_PKG}::enclave::Enclave<${appTag}>`;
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
  client.core.resolveTransactionPlugin = () =>
    async (
      txData: {
        readonly inputs: {
          $kind: string;
          UnresolvedObject?: { readonly objectId: string };
        }[];
      },
      _opts: unknown,
      next: () => Promise<void>,
    ) => {
      for (const input of txData.inputs) {
        if (input.$kind === "UnresolvedObject" && input.UnresolvedObject !== undefined) {
          const objectId = input.UnresolvedObject.objectId;
          Object.assign(input, {
            $kind: "Object",
            Object: {
              $kind: "SharedObject",
              SharedObject: { objectId, initialSharedVersion: "42", mutable: false },
            },
          });
          Reflect.deleteProperty(input, "UnresolvedObject");
        }
      }
      await next();
    };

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
          type: enclaveType,
          previousTransaction: "mockCreationTxDigest",
          json: { id: ENCLAVE_ID, config_version: "1", pk: PK_BASE64 },
        },
      };
    },
    async getTransaction() {
      await Promise.resolve();
      return {
        $kind: "Transaction",
        Transaction: {
          status: { success: true, error: null },
          transaction: {
            inputs: [
              {
                $kind: "Object",
                Object: { $kind: "SharedObject", SharedObject: { objectId: CONFIG_ID } },
              },
            ],
            commands: [
              {
                $kind: "MoveCall",
                MoveCall: {
                  package: ENCLAVE_PKG,
                  module: "enclave",
                  function: "register_enclave",
                  typeArguments: [appTag],
                  arguments: [{ $kind: "Input", Input: 0 }],
                },
              },
            ],
          },
          effects: {
            changedObjects: [{ objectId: ENCLAVE_ID, idOperation: "Created" }],
          },
          objectTypes: { [ENCLAVE_ID]: enclaveType },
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

  void it("builds poc_box create and finalize Sui PTBs and box-bound SealId", () => {
    const pkg = SUI_TESTNET_DEFAULTS.pocBoxPackageId;
    const createTx = new Transaction();
    buildCreatePocBoxTx(createTx, {
      packageId: pkg,
      enclaveSuiAddress: ENCLAVE_SUI,
    });
    const createCmds = createTx.getData().commands;
    assert.equal(createCmds.length, 1);
    const createMc = createCmds[0]?.MoveCall;
    assert.ok(createMc !== undefined);
    assert.equal(createMc.module, "poc_box");
    assert.equal(createMc.function, "create");

    const finalizeTx = new Transaction();
    buildFinalizePocBoxTx(finalizeTx, {
      packageId: pkg,
      boxId: BOX_ID,
      jobId: 42n,
      blobId: BLOB_ID,
    });
    const finalizeCmds = finalizeTx.getData().commands;
    assert.equal(finalizeCmds.length, 1);
    const finalizeMc = finalizeCmds[0]?.MoveCall;
    assert.ok(finalizeMc !== undefined);
    assert.equal(finalizeMc.module, "poc_box");
    assert.equal(finalizeMc.function, "finalize");

    const nonce = new Uint8Array(16).fill(7);
    const sealId = buildPocBoxSealId(BOX_ID, nonce);
    assert.equal(sealId.length, 48);
    assert.deepEqual(sealId.slice(0, 32), new Uint8Array(32).fill(0x99));
    assert.deepEqual(sealId.slice(32), nonce);
  });

  void it("whitehat verifies enclave identity (T-06+R2-02), creates PocBox, encrypts with boxId prefix, runs Arc, then finalizes", async () => {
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
          async getTransaction() {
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
    let arcBoxId: string | undefined;
    arcWrite.openAndSubmitViaMulticall3From = async (_poolId, deliverable, boxId) => {
      await Promise.resolve();
      callOrder.push(`arc:${deliverable}`);
      arcBoxId = boxId;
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

    let txCount = 0;
    const walletAdapter: WalletAdapter = {
      address: toSuiAddress(`0x${"88".repeat(32)}`),
      async signAndExecuteTransaction() {
        await Promise.resolve();
        txCount += 1;
        if (txCount === 1) {
          callOrder.push("sui_create_box");
          return {
            digest: "createDigest1",
            gasUsedMist: 100n,
            createdObjects: [
              {
                objectId: toSuiObjectId(BOX_ID),
                objectType: `${SUI_TESTNET_DEFAULTS.pocBoxPackageId}::poc_box::PocBox`,
              },
            ],
            deletedObjects: [],
            events: [],
          };
        }
        callOrder.push("sui_finalize_box");
        return {
          digest: "finalizeDigest2",
          gasUsedMist: 100n,
          createdObjects: [],
          deletedObjects: [],
          events: [],
        };
      },
      async simulateTransaction() {
        await Promise.resolve();
        return [];
      },
    };

    let clientCreations = 0;
    let encryptedWithPkg = "";
    let encryptedWithId = "";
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
          steps: [{ caller: "attacker", to: "target", data: "0xd0e30db0", value: 1n }],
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
      steps: [{ caller: "attacker", to: "target", data: "0xd0e30db0", value: 1n }],
      uploadOptions: { epochs: 1, deletable: true },
      createSealClient: () => {
        clientCreations += 1;
        return {
          async encrypt({ packageId, id, data }) {
            await Promise.resolve();
            encryptedWithPkg = packageId;
            encryptedWithId = id;
            callOrder.push("seal_encrypt");
            return { encryptedObject: data as Uint8Array<ArrayBuffer>, key: new Uint8Array(32) };
          },
        };
      },
    });

    assert.equal(out.jobId, 9n);
    assert.equal(out.boxId, BOX_ID);
    assert.equal(out.fileId, BOX_ID);
    assert.equal(out.createSuiDigest, "createDigest1");
    assert.equal(out.suiDigest, "finalizeDigest2");
    assert.equal(clientCreations, 1);
    assert.equal(encryptedWithPkg, SUI_TESTNET_DEFAULTS.pocBoxPackageId);
    assert.ok(encryptedWithId.startsWith("99".repeat(32)));
    assert.equal(callOrder[0], "sui_create_box");
    assert.equal(callOrder[1], "seal_encrypt");
    assert.equal(callOrder[2], "walrus_start");
    assert.equal(callOrder[3]?.startsWith("arc:"), true);
    // R2-08: the whitehat names its own box in its Arc submit
    assert.equal(arcBoxId, out.boxId);
    assert.equal(callOrder[4], "sui_finalize_box");
  });

  void it("decryptPaidPoc uses poc_box::seal_approve with fresh SealClient (H-11), reuses SessionKey on H-10 retry, and verifies sha256", async () => {
    const cfg = morseConfig({ network: "testnet" });
    const signer = new Ed25519Keypair();

    const plaintextJson = JSON.stringify({ specHash: `0x${"12".repeat(32)}`, steps: [] });
    const plaintextBytes = stringToBytes(plaintextJson);
    const expectedDeliverable: Hex = sha256(plaintextBytes).toLowerCase() as Hex;
    const testSealId = buildPocBoxSealId(BOX_ID, new Uint8Array(16).fill(6));

    let attempts = 0;
    let clientInstances = 0;
    let seenSessionKey: unknown;
    let sameSessionKeyOnRetry = false;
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
      fileId: BOX_ID,
      sealId: testSealId,
      blobId: BLOB_ID,
      expectedDeliverable,
      clockSkewRetryDelayMs: 5,
      createSealClient: () => {
        clientInstances += 1;
        return {
          async decrypt({ sessionKey }) {
            await Promise.resolve();
            attempts += 1;
            if (attempts === 1) {
              seenSessionKey = sessionKey;
              throw new Error("Invalid session: creation time in the future");
            }
            sameSessionKeyOnRetry = sessionKey === seenSessionKey;
            return plaintextBytes;
          },
        };
      },
    });

    assert.equal(attempts, 2);
    assert.equal(clientInstances, 2);
    assert.equal(sameSessionKeyOnRetry, true);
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
          fileId: BOX_ID,
          sealId: testSealId,
          blobId: BLOB_ID,
          expectedDeliverable: `0x${"00".repeat(32)}`,
          createSealClient: () => ({
            async decrypt() {
              await Promise.resolve();
              return plaintextBytes;
            },
          }),
        }),
      OwnerClientError,
    );
  });
});
