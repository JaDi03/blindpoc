/**
 * End-to-end run against Arc Testnet and Sui Testnet with the deployed contracts and the
 * registered enclave. Steps run one at a time so the evaluator host can be stopped between them:
 *
 *   node scripts/e2e-testnet.ts setup              publish the spec and fund a pool
 *   node scripts/e2e-testnet.ts submit fake|real   whitehat submits a PoC (checks provider == EOA)
 *   node scripts/e2e-testnet.ts junk <jobId>        another account finalizes a decoy PocBox for the job
 *   node scripts/e2e-testnet.ts decrypt <jobId>     pool owner tries to decrypt the job's PoC
 *   node scripts/e2e-testnet.ts wait <jobId>        waits until the job is settled and released
 *   node scripts/e2e-testnet.ts claim               whitehat claims returned bonds
 *
 * Reads the repo `.env` (or E2E_ENV_PATH). Progress is kept in E2E_STATE_PATH
 * (default `e2e-testnet-state.json`), which is git-ignored.
 */
import { readFile, writeFile } from "node:fs/promises";
import {
  AGENTIC_ESCROW_ABI,
  ArcReadClient,
  ArcWriteClient,
  JobStatus,
  buildCreatePocBoxTx,
  buildFinalizePocBoxTx,
  createBountyPool,
  decryptPaidPoc,
  loadEnvironmentConfig,
  parseSpecJson,
  publishSpec,
  submitWhitehatPoc,
  verifyEnclaveIdentity,
  type ArcPublicClientLike,
  type EnvironmentConfig,
  type PocStep,
  type RunSpec,
} from "@blindpoc/core";
import { DefaultWalrusReadAdapter, DefaultWalrusWriteAdapter, KeypairAdapter } from "@arcadiasystems/morse-sdk";
import { NoAccessError } from "@mysten/seal";
import { decodeEd25519SuiKey } from "../src/sui-key.ts";
import { SuiGrpcClient } from "@mysten/sui/grpc";
import { Ed25519Keypair } from "@mysten/sui/keypairs/ed25519";
import { Transaction } from "@mysten/sui/transactions";
import { createPublicClient, createWalletClient, defineChain, http, parseEventLogs, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";

const USDC = 1_000_000n;
const POOL = {
  payout: 1n * USDC,
  maxWinners: 2n,
  jobDuration: 2n * 60n * 60n,
  bond: (2n * USDC) / 10n,
  evaluationFee: USDC / 10n,
  feeBudget: (2n * USDC) / 10n,
  openForSeconds: 3n * 24n * 60n * 60n,
};
const WALRUS_EPOCHS = 5;
const UPLOAD_RELAY_MAX_TIP_MIST = 10_000_000;

interface E2eState {
  demo?: DemoName;
  poolId?: string;
  specHash?: Hex;
  specBlobId?: string;
  specJson?: string;
  jobs: Record<
    string,
    { kind: "fake" | "real"; boxId: string; blobId: string; sealIdHex: Hex; deliverable: Hex; arcTxHash: Hex }
  >;
  evidence: Record<string, unknown>;
}

interface ParitySuite {
  name: string;
  specJson: string;
  cases: { name: string; poc: { steps: { caller: string; to: string; data: Hex; value: string }[] } }[];
}

interface ParityFixtures {
  suites: ParitySuite[];
}

// each demo: the parity suite it runs, and its harmless and its winning PoC
const DEMOS = {
  native: { suite: "native_vault", fake: "fake_poc", real: "attacker_contract" },
  token: { suite: "token_vault", fake: "sweep_to_other", real: "sweep_to_attacker" },
} as const;
type DemoName = keyof typeof DEMOS;

function isDemoName(value: string | undefined): value is DemoName {
  return value === "native" || value === "token";
}

function parseEnvFile(text: string): Record<string, string> {
  const env: Record<string, string> = {};
  for (const line of text.split(/\r?\n/)) {
    const m = /^([A-Z0-9_]+)=(.*)$/.exec(line);
    if (m?.[1] !== undefined && m[2] !== undefined) env[m[1]] = m[2].trim();
  }
  return env;
}

function required(env: Record<string, string>, key: string): string {
  const value = env[key];
  if (value === undefined || value === "") throw new Error(`${key} must be set`);
  return value;
}

function suiSigner(env: Record<string, string>, key: string): Ed25519Keypair {
  return decodeEd25519SuiKey(required(env, key), key);
}

const repoRoot = new URL("../../../", import.meta.url);
const statePath = process.env.E2E_STATE_PATH ?? "e2e-testnet-state.json";

async function loadState(): Promise<E2eState> {
  try {
    return JSON.parse(await readFile(statePath, "utf8")) as E2eState;
  } catch {
    return { jobs: {}, evidence: {} };
  }
}

async function saveState(state: E2eState): Promise<void> {
  await writeFile(statePath, `${JSON.stringify(state, null, 2)}\n`);
}

function arcClients(config: EnvironmentConfig, privateKey: Hex) {
  const chain = defineChain({
    id: config.arc.chainId,
    name: "Arc Testnet",
    nativeCurrency: { name: "USDC", symbol: "USDC", decimals: 18 },
    rpcUrls: { default: { http: [config.arc.rpcUrl] } },
  });
  const publicClient = createPublicClient({ chain, transport: http(config.arc.rpcUrl) });
  const account = privateKeyToAccount(privateKey);
  const walletClient = createWalletClient({ account, chain, transport: http(config.arc.rpcUrl) });
  const read = new ArcReadClient(publicClient as unknown as ArcPublicClientLike, config.arc);
  return { publicClient, read, write: new ArcWriteClient(read, walletClient), address: account.address };
}

async function fixtures(): Promise<ParityFixtures> {
  const text = await readFile(new URL("enclave/parity/fixtures/cases.json", repoRoot), "utf8");
  return JSON.parse(text) as ParityFixtures;
}

function suiteOf(fx: ParityFixtures, demo: DemoName): ParitySuite {
  const found = fx.suites.find((s) => s.name === DEMOS[demo].suite);
  if (found === undefined) throw new Error(`fixture suite ${DEMOS[demo].suite} not found`);
  return found;
}

function stepsOf(fx: ParityFixtures, demo: DemoName, name: string): PocStep[] {
  const found = suiteOf(fx, demo).cases.find((c) => c.name === name);
  if (found === undefined) throw new Error(`fixture case ${name} not found`);
  return found.poc.steps.map((s) => ({ caller: s.caller, to: s.to, data: s.data, value: BigInt(s.value) }));
}

function log(event: string, data: Record<string, unknown>): void {
  console.log(JSON.stringify({ event, ...data }, (_k, v: unknown) => (typeof v === "bigint" ? v.toString() : v)));
}

async function main(): Promise<void> {
  const [step, arg] = process.argv.slice(2);
  const envPath = process.env.E2E_ENV_PATH ?? new URL(".env", repoRoot);
  const env = parseEnvFile(await readFile(envPath, "utf8"));
  const config = loadEnvironmentConfig(env);
  const suiClient = new SuiGrpcClient({ network: config.sui.network, baseUrl: config.sui.grpcUrl });
  const walrusConfig = {
    network: config.sui.network,
    suiClient,
    uploadRelay: { host: config.sui.walrusUploadRelayUrl, sendTip: { max: UPLOAD_RELAY_MAX_TIP_MIST } },
  };
  const state = await loadState();

  if (step === "setup") {
    const demo = arg ?? "native";
    if (!isDemoName(demo)) throw new Error("usage: setup [native|token]");
    const fx = await fixtures();
    const clientSui = suiSigner(env, "SUI_CLIENT_SECRET_KEY").toSuiAddress() as Hex;
    const spec: RunSpec = { ...parseSpecJson(suiteOf(fx, demo).specJson), clientSuiAddress: clientSui };
    // the spec is public, so any funded Sui account can store it on Walrus
    const uploader = suiSigner(env, "SUI_EVALUATOR_SECRET_KEY");
    const writer = DefaultWalrusWriteAdapter.fromConfig(walrusConfig, uploader);
    const published = await publishSpec(writer, spec, { epochs: WALRUS_EPOCHS, deletable: false });
    const owner = arcClients(config, required(env, "ARC_CLIENT_PRIVATE_KEY") as Hex);
    const now = BigInt(Math.floor(Date.now() / 1000));
    const pool = await createBountyPool(owner.write, {
      specHash: published.specHash,
      specUri: published.specUri,
      payout: POOL.payout,
      maxWinners: POOL.maxWinners,
      endTime: now + POOL.openForSeconds,
      jobDuration: POOL.jobDuration,
      bond: POOL.bond,
      evaluationFee: POOL.evaluationFee,
      feeBudget: POOL.feeBudget,
    });
    state.demo = demo;
    state.poolId = pool.poolId.toString();
    state.specHash = published.specHash;
    state.specBlobId = published.blobId;
    state.specJson = published.specJson;
    state.evidence.createPoolTx = pool.txHash;
    await saveState(state);
    log("pool_created", { poolId: pool.poolId, specUri: published.specUri, txHash: pool.txHash });
    return;
  }

  if (step === "submit") {
    if (arg !== "fake" && arg !== "real") throw new Error("usage: submit fake|real");
    if (state.poolId === undefined || state.specHash === undefined) throw new Error("run setup first");
    const fx = await fixtures();
    const whitehatSui = suiSigner(env, "SUI_WHITEHAT_SECRET_KEY");
    const whitehat = arcClients(config, required(env, "ARC_WHITEHAT_PRIVATE_KEY") as Hex);
    const res = await submitWhitehatPoc({
      suiClient,
      pocBoxPackageId: config.sui.pocBoxPackageId,
      sealThreshold: config.sui.sealThreshold,
      walrusWriter: DefaultWalrusWriteAdapter.fromConfig(walrusConfig, whitehatSui),
      walletAdapter: new KeypairAdapter(whitehatSui, suiClient),
      arcWriteClient: whitehat.write,
      enclaveIdentityConfig: config.enclaveIdentity,
      poolId: BigInt(state.poolId),
      specHash: state.specHash,
      steps: stepsOf(fx, state.demo ?? "native", DEMOS[state.demo ?? "native"][arg]),
      uploadOptions: { epochs: WALRUS_EPOCHS, deletable: false },
    });

    // Multicall3From must keep the whitehat EOA as the job's provider, or the host never evaluates it
    const receipt = await whitehat.publicClient.getTransactionReceipt({ hash: res.arcTxHash });
    const submitted = parseEventLogs({ abi: AGENTIC_ESCROW_ABI, eventName: "JobSubmitted", logs: receipt.logs });
    const provider = submitted[0]?.args.provider.toLowerCase();
    const providerIsEoa = provider === receipt.from.toLowerCase();
    const jobKey = res.jobId.toString();
    state.jobs[jobKey] = {
      kind: arg,
      boxId: res.boxId,
      blobId: res.blobId,
      sealIdHex: res.sealIdHex,
      deliverable: res.deliverable,
      arcTxHash: res.arcTxHash,
    };
    state.evidence[`job${jobKey}_submit`] = {
      arcTxHash: res.arcTxHash,
      txFrom: receipt.from,
      provider,
      providerIsEoa,
      createBoxDigest: res.createSuiDigest,
      finalizeDigest: res.suiDigest,
    };
    await saveState(state);
    log("submitted", { jobId: res.jobId, kind: arg, boxId: res.boxId, arcTxHash: res.arcTxHash, providerIsEoa });
    if (!providerIsEoa) throw new Error("JobSubmitted provider is not the transaction sender");
    return;
  }

  if (step === "junk") {
    if (arg === undefined || state.specBlobId === undefined) throw new Error("usage: junk <jobId> (after setup)");
    // a decoy box from another account, bound to the same job; the host must never read it
    const other = suiSigner(env, "SUI_EVALUATOR_SECRET_KEY");
    const wallet = new KeypairAdapter(other, suiClient);
    const { enclaveSuiAddress } = await verifyEnclaveIdentity(suiClient, config.enclaveIdentity);
    const createTx = new Transaction();
    buildCreatePocBoxTx(createTx, { packageId: config.sui.pocBoxPackageId, enclaveSuiAddress });
    const created = await wallet.signAndExecuteTransaction(createTx);
    const box = created.createdObjects.find((o) => o.objectType.endsWith("::poc_box::PocBox"));
    if (box === undefined) throw new Error("decoy PocBox not created");
    const finalizeTx = new Transaction();
    buildFinalizePocBoxTx(finalizeTx, {
      packageId: config.sui.pocBoxPackageId,
      boxId: box.objectId,
      jobId: BigInt(arg),
      blobId: state.specBlobId,
    });
    const finalized = await wallet.signAndExecuteTransaction(finalizeTx);
    state.evidence[`job${arg}_decoy`] = { boxId: box.objectId, createDigest: created.digest, finalizeDigest: finalized.digest };
    await saveState(state);
    log("decoy_finalized", { jobId: arg, decoyBoxId: box.objectId, finalizeDigest: finalized.digest });
    return;
  }

  if (step === "decrypt") {
    const job = arg === undefined ? undefined : state.jobs[arg];
    if (arg === undefined || job === undefined) throw new Error("usage: decrypt <jobId> (a submitted job)");
    try {
      const out = await decryptPaidPoc({
        suiClient,
        pocBoxPackageId: config.sui.pocBoxPackageId,
        sealThreshold: config.sui.sealThreshold,
        walrusReader: DefaultWalrusReadAdapter.fromConfig({ network: config.sui.network, suiClient }),
        signer: suiSigner(env, "SUI_CLIENT_SECRET_KEY"),
        fileId: job.boxId,
        sealId: job.sealIdHex,
        blobId: job.blobId,
        expectedDeliverable: job.deliverable,
      });
      state.evidence[`job${arg}_decrypt`] = { access: true, sha256MatchesDeliverable: out.deliverable === job.deliverable };
      await saveState(state);
      log("decrypted", { jobId: arg, deliverable: out.deliverable, matches: out.deliverable === job.deliverable });
    } catch (err) {
      const noAccess = err instanceof NoAccessError;
      state.evidence[`job${arg}_decrypt_${String(Date.now())}`] = {
        access: false,
        error: err instanceof Error ? err.name : "unknown",
      };
      await saveState(state);
      log("decrypt_refused", { jobId: arg, noAccessError: noAccess, error: err instanceof Error ? err.message : "" });
      if (!noAccess) throw err;
    }
    return;
  }

  if (step === "wait") {
    if (arg === undefined) throw new Error("usage: wait <jobId>");
    const reader = arcClients(config, required(env, "ARC_CLIENT_PRIVATE_KEY") as Hex).read;
    const deadline = Date.now() + 20 * 60 * 1000;
    for (;;) {
      const job = await reader.getJob(BigInt(arg));
      const entry = await reader.getEntry(BigInt(arg));
      const settled = job.status === JobStatus.Completed || job.status === JobStatus.Rejected;
      if (settled && entry.released) {
        state.evidence[`job${arg}_settled`] = { status: job.status, released: true };
        await saveState(state);
        log("settled", { jobId: arg, status: job.status === JobStatus.Completed ? "Completed" : "Rejected" });
        return;
      }
      if (Date.now() > deadline) throw new Error(`job ${arg} not settled after 20 minutes`);
      await new Promise((resolve) => setTimeout(resolve, 10_000));
    }
  }

  if (step === "claim") {
    const whitehat = arcClients(config, required(env, "ARC_WHITEHAT_PRIVATE_KEY") as Hex);
    const claimable = await whitehat.read.getClaimable(whitehat.address);
    if (claimable === 0n) {
      log("nothing_to_claim", {});
      return;
    }
    const tx = await whitehat.write.claim();
    state.evidence.whitehatClaim = { amount: claimable.toString(), txHash: tx.txHash };
    await saveState(state);
    log("claimed", { amount: claimable, txHash: tx.txHash });
    return;
  }

  throw new Error("usage: e2e-testnet.ts setup [native|token] | submit fake|real | junk <jobId> | decrypt <jobId> | wait <jobId> | claim");
}

void main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
