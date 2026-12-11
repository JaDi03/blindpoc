import {
  ArcReadClient,
  JobStatus,
  buildCreatePocBoxTx,
  buildFinalizePocBoxTx,
  loadEnvironmentConfig,
  verifyEnclaveIdentity,
  type ArcPublicClientLike,
  type EnvironmentConfig,
} from "@blindpoc/core";
import { morseConfig } from "@arcadiasystems/morse-sdk";
import { bcs } from "@mysten/sui/bcs";
import { decodeSuiPrivateKey } from "@mysten/sui/cryptography";
import { SuiGrpcClient } from "@mysten/sui/grpc";
import { Ed25519Keypair } from "@mysten/sui/keypairs/ed25519";
import { Transaction } from "@mysten/sui/transactions";
import { normalizeSuiAddress } from "@mysten/sui/utils";
import { WalrusClient, WalrusClientError } from "@mysten/walrus";
import { createPublicClient, defineChain, http, type Hex } from "viem";
import { resetWalrusOnFailure } from "../walrus-reset.ts";
import { SubmitError } from "./errors.ts";
import type { ExecutedTx, PocBoxView, SubmitChain, SubmittedJob } from "./service.ts";

/** Gas budget of each sponsored Sui transaction, in MIST; paid from the sponsor's address balance. */
export const SPONSORED_TX_GAS_BUDGET = 50_000_000n;
/** Address balance the sponsor keeps before it builds more sponsored transactions. */
const MIN_SPONSOR_ADDRESS_BALANCE = 4n * SPONSORED_TX_GAS_BUDGET;
// most SUI (in MIST) the upload relay may take as its tip for one PoC
const UPLOAD_RELAY_MAX_TIP_MIST = 10_000_000;

// same layout as the certificate inside a Walrus "uploaded" step
const WalrusCertificate = bcs.struct("Certificate", {
  signers: bcs.vector(bcs.u16()),
  serializedMessage: bcs.byteVector(),
  signature: bcs.byteVector(),
});

export interface SubmitChainConfig {
  readonly env: EnvironmentConfig;
  readonly sponsor: Ed25519Keypair;
  readonly blobEpochs: number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function unwrapMoveOption(raw: unknown): unknown {
  if (raw === null || raw === undefined) return null;
  if (isRecord(raw) && Array.isArray(raw.vec)) return raw.vec.length === 1 ? raw.vec[0] : null;
  return raw;
}

function normalizeMoveType(rawType: string): string {
  return rawType.replace(/0x[0-9a-fA-F]+/g, (addr) => normalizeSuiAddress(addr));
}

export function decodeSponsorKey(raw: string, name: string): Ed25519Keypair {
  let decoded: ReturnType<typeof decodeSuiPrivateKey>;
  try {
    decoded = decodeSuiPrivateKey(raw);
  } catch {
    throw new Error(`${name} is not a valid suiprivkey value`);
  }
  if (decoded.scheme !== "ED25519") throw new Error(`${name} must be an Ed25519 key`);
  return Ed25519Keypair.fromSecretKey(decoded.secretKey);
}

export function loadSubmitChainConfig(
  env: Readonly<Record<string, string | undefined>>,
): SubmitChainConfig | null {
  const sponsorRaw = env.WEB_SUI_SPONSOR_SECRET_KEY?.trim();
  if (sponsorRaw === undefined || sponsorRaw === "") return null;
  const epochsRaw = env.SUBMIT_BLOB_EPOCHS?.trim();
  const blobEpochs = epochsRaw === undefined || epochsRaw === "" ? 14 : Number(epochsRaw);
  if (!Number.isInteger(blobEpochs) || blobEpochs < 3 || blobEpochs > 53) {
    throw new Error("SUBMIT_BLOB_EPOCHS must be an integer between 3 and 53");
  }
  return {
    env: loadEnvironmentConfig(env),
    sponsor: decodeSponsorKey(sponsorRaw, "WEB_SUI_SPONSOR_SECRET_KEY"),
    blobEpochs,
  };
}

/** `SubmitChain` on the real Sui, Walrus and Arc networks of the configured environment. */
export async function createSubmitChain(config: SubmitChainConfig): Promise<SubmitChain> {
  const { env, sponsor } = config;
  const sponsorAddress = normalizeSuiAddress(sponsor.toSuiAddress());
  const sui = new SuiGrpcClient({ network: env.sui.network, baseUrl: env.sui.grpcUrl });
  const walrus = new WalrusClient({
    network: env.sui.network,
    suiClient: sui,
    uploadRelay: { host: env.sui.walrusUploadRelayUrl, sendTip: { max: UPLOAD_RELAY_MAX_TIP_MIST } },
  });
  const arcChain = defineChain({
    id: env.arc.chainId,
    name: "Arc",
    nativeCurrency: { name: "USDC", symbol: "USDC", decimals: 18 },
    rpcUrls: { default: { http: [env.arc.rpcUrl] } },
  });
  const arcPublic = createPublicClient({ chain: arcChain, transport: http(env.arc.rpcUrl) });
  const arcRead = new ArcReadClient(arcPublic as unknown as ArcPublicClientLike, env.arc);

  const enclave = await verifyEnclaveIdentity(sui, env.enclaveIdentity);
  if (normalizeSuiAddress(enclave.enclaveSuiAddress) === sponsorAddress) {
    throw new Error("WEB_SUI_SPONSOR_SECRET_KEY must not be the enclave's Sui address");
  }
  const pocBoxPackageId = normalizeSuiAddress(env.sui.pocBoxPackageId);
  const boxType = `${pocBoxPackageId}::poc_box::PocBox`;
  const morse = morseConfig({ network: env.sui.network });
  const sealKeyServerIds = env.sui.sealKeyServerIds ?? morse.sealKeyServers.map((server) => server.objectId);

  const sponsored = async (tx: Transaction, sender: string): Promise<Uint8Array> => {
    tx.setSender(sender);
    tx.setGasOwner(sponsorAddress);
    // empty payment: gas comes from the sponsor's address balance, and the SDK adds a ValidDuring expiration
    tx.setGasPayment([]);
    tx.setGasBudget(SPONSORED_TX_GAS_BUDGET);
    return tx.build({ client: sui });
  };

  return {
    enclaveId: enclave.enclaveId,
    enclaveSuiAddress: enclave.enclaveSuiAddress,
    pocBoxPackageId,
    sealKeyServerIds,
    sealThreshold: env.sui.sealThreshold,
    arc: {
      chainId: env.arc.chainId,
      usdcAddress: env.arc.usdcAddress,
      bountyPoolAddress: env.arc.bountyPoolAddress,
      escrowAddress: env.arc.escrowAddress,
      multicall3FromAddress: env.arc.multicall3FromAddress,
    },

    async sponsorHasGas() {
      const { balance } = await sui.getBalance({ owner: sponsorAddress });
      return BigInt(balance.addressBalance) >= MIN_SPONSOR_ADDRESS_BALANCE;
    },

    async buildCreateBoxTx(sender) {
      const tx = new Transaction();
      buildCreatePocBoxTx(tx, { packageId: pocBoxPackageId, enclaveSuiAddress: enclave.enclaveSuiAddress });
      return sponsored(tx, sender);
    },

    async readSubmittedJob(jobId, arcTxHash): Promise<SubmittedJob> {
      const hash = arcTxHash.toLowerCase() as Hex;
      const notSubmitted = { submitted: false, boxId: null };
      let receipt;
      try {
        receipt = await arcPublic.getTransactionReceipt({ hash });
      } catch (err) {
        if (err instanceof Error && err.name === "TransactionReceiptNotFoundError") return notSubmitted;
        throw err;
      }
      if (receipt.status !== "success") return notSubmitted;
      const job = await arcRead.getJob(jobId);
      if (job.status !== JobStatus.Submitted) return notSubmitted;
      if (job.evaluator !== env.arc.blindEvaluatorAddress.toLowerCase()) return notSubmitted;
      const events = await arcRead.getJobSubmittedLogs(receipt.blockNumber, receipt.blockNumber);
      const event = events.find((ev) => ev.jobId === jobId && ev.transactionHash.toLowerCase() === hash);
      if (event === undefined) return notSubmitted;
      return { submitted: true, boxId: await arcRead.getSubmittedBoxId(event) };
    },

    async readPocBox(boxId): Promise<PocBoxView | null> {
      let object;
      try {
        ({ object } = await sui.getObject({ objectId: boxId, include: { json: true } }));
      } catch {
        return null;
      }
      const json = object.json;
      if (!isRecord(json) || normalizeMoveType(object.type) !== boxType) return null;
      if (typeof json.creator !== "string" || typeof json.enclave !== "string") return null;
      return {
        creator: json.creator,
        enclave: json.enclave,
        finalized: unwrapMoveOption(json.job_id) !== null || unwrapMoveOption(json.blob_id) !== null,
      };
    },

    storeBlob: ({ ciphertext, owner, resume, onStep, signal }) => resetWalrusOnFailure(walrus, async () => {
      if (resume?.step === "uploaded") return resume;
      const flow = walrus.writeBlobFlow({ blob: ciphertext, ...(resume === undefined ? {} : { resume }) });
      let encoded: Awaited<ReturnType<typeof flow.encode>>;
      try {
        encoded = await flow.encode();
      } catch (err) {
        if (err instanceof WalrusClientError && err.message.startsWith("Resume blobId mismatch")) {
          throw new SubmitError(409, "different_file", "retry with the same encrypted file as the first attempt");
        }
        throw err;
      }
      let digest = resume?.txDigest;
      if (resume === undefined) {
        // the SDK makes the blob owner the sender; the sponsor must send it so it pays the WAL and the tip
        const register = flow.register({ epochs: config.blobEpochs, deletable: false, owner });
        register.setSender(sponsor.toSuiAddress());
        const executed = await sponsor.signAndExecuteTransaction({ transaction: register, client: sui });
        if (executed.FailedTransaction) {
          throw new WalrusClientError(`register blob failed (${executed.FailedTransaction.digest})`);
        }
        const registeredDigest = executed.Transaction.digest;
        const done = await sui.waitForTransaction({ digest: registeredDigest, include: { effects: true } });
        const created = (done.Transaction ?? done.FailedTransaction).effects.changedObjects
          .filter((object) => object.idOperation === "Created")
          .map((object) => object.objectId);
        const blobType = await walrus.getBlobType();
        const blob = (await sui.core.getObjects({ objectIds: created })).objects.find(
          (object) => !(object instanceof Error) && object.type === blobType,
        );
        if (blob === undefined || blob instanceof Error) {
          throw new WalrusClientError(`register blob created no blob (${registeredDigest})`);
        }
        onStep({
          step: "registered",
          blobId: encoded.blobId,
          blobObjectId: blob.objectId,
          txDigest: registeredDigest,
          ...(encoded.nonce === undefined ? {} : { nonce: encoded.nonce }),
        });
        digest = registeredDigest;
      }
      const uploaded = await flow.upload({ ...(digest === undefined ? {} : { digest }), signal });
      const step = {
        step: "uploaded" as const,
        blobId: uploaded.blobId,
        blobObjectId: uploaded.blobObjectId,
        ...(uploaded.txDigest === undefined ? {} : { txDigest: uploaded.txDigest }),
        certificate: uploaded.certificate,
      };
      onStep(step);
      return step;
    }),

    async buildFinalizeTx({ sender, boxId, jobId, uploaded }) {
      const certificate = WalrusCertificate.fromBase64(uploaded.certificate);
      const tx = walrus.certifyBlobTransaction({
        certificate: {
          signers: certificate.signers,
          serializedMessage: new Uint8Array(certificate.serializedMessage),
          signature: new Uint8Array(certificate.signature),
        },
        blobId: uploaded.blobId,
        blobObjectId: uploaded.blobObjectId,
        deletable: false,
      });
      buildFinalizePocBoxTx(tx, { packageId: pocBoxPackageId, boxId, jobId, blobId: uploaded.blobId });
      return sponsored(tx, sender);
    },

    async executeSponsored(txBytes, senderSignature): Promise<ExecutedTx> {
      const { signature } = await sponsor.signTransaction(txBytes);
      const result = await sui.executeTransaction({
        transaction: txBytes,
        signatures: [senderSignature, signature],
        include: { effects: true, objectTypes: true },
      });
      if (result.$kind !== "Transaction") {
        return { digest: result.FailedTransaction.digest, success: false, createdBoxId: null };
      }
      const executed = result.Transaction;
      await sui.waitForTransaction({ digest: executed.digest });
      const objectTypes = executed.objectTypes;
      const created = executed.effects.changedObjects.find(
        (change) =>
          change.idOperation === "Created" &&
          normalizeMoveType(objectTypes[change.objectId] ?? "") === boxType,
      );
      return {
        digest: executed.digest,
        success: executed.status.success,
        createdBoxId: created === undefined ? null : normalizeSuiAddress(created.objectId),
      };
    },
  };
}
