import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, it } from "node:test";
import {
  AGENTIC_ESCROW_ABI,
  ARC_TESTNET_DEFAULTS,
  ArcReadClient,
  ArcWriteClient,
  BLIND_EVALUATOR_VERDICT_TYPES,
  BOUNTY_POOL_ABI,
  ConfigError,
  MULTICALL3_FROM_ABI,
  EIP712_DOMAIN_NAME,
  EIP712_DOMAIN_VERSION,
  JobStatus,
  SUI_TESTNET_DEFAULTS,
  buildPoc,
  buildPocBoxSealId,
  buildPublicVerdict,
  buildSpec,
  formatDescription,
  formatWalrusSpecUri,
  serializeCanonicalVerdict,
  settledKeyFor,
  buildVerdictArtifact,
  VERDICT_ARTIFACT_FIELDS,
  type ArcJob,
  type ArcPool,
  type ArcPublicClientLike,
  type ArcWalletClientLike,
  type EnvironmentConfig,
  type RunSpec,
  type VerifiedEnclaveIdentity,
} from "@blindpoc/core";
import {
  encodeAbiParameters,
  encodeEventTopics,
  encodeFunctionData,
  keccak256,
  stringToBytes,
  type Hex,
  type Log,
  type TransactionReceipt,
} from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import {
  DailySpendLimitError,
  HandoverSponsorError,
  type ExpectedHandoverTx,
  type HandoverSponsor,
  type PreparedGas,
  EnclaveHttpClient,
  EvaluatorHostService,
  SealClockSkewError,
  SealNetworkError,
  SuiWalrusPocSource,
  type HostLogger,
  type PocSource,
  type SealKeyFetcher,
  type VerdictPublisher,
  loadHostState,
  sanitizeLogMessage,
  saveHostState,
} from "../src/index.ts";
import { EncryptedObject } from "@mysten/seal";

const BLOB_ID = "6v3wQZcfMsjYtCR7JpcdRfnW6QRplFVdCRcEGAUdhkw";
const ESCROW_ADDR: Hex = "0x0000000000000000000000000000000000000101";
const EVALUATOR_ADDR: Hex = "0x0000000000000000000000000000000000000102";
const POOL_ADDR: Hex = "0x0000000000000000000000000000000000000103";
const RELAYER_ADDR: Hex = "0x0000000000000000000000000000000000000201";
const WHITEHAT_ADDR: Hex = "0x0000000000000000000000000000000000000202";
const CLIENT_SUI: Hex = `0x${"cc".repeat(32)}`;
const ENCLAVE_SUI: Hex = `0x${"aa".repeat(32)}`;
const FILE_ID_1: Hex = `0x${"f1".repeat(32)}`;
const FILE_ID_2: Hex = `0x${"f2".repeat(32)}`;
const SEAL_ID_1: Hex = `0x${"51".repeat(35)}`;
const ENCRYPTED_POC_HEX: Hex = `0x${"be".repeat(96)}`;
const SEAL_RESPONSES_HEX = "cd".repeat(80);
const ENCODED_REQUEST_HEX = "ef".repeat(80);

const SAMPLE_SPEC: RunSpec = {
  deployer: "0x00000000000000000000000000000000000000d0",
  contracts: [{ name: "target", creationCode: "0x6080604052", constructorArgs: "0x" }],
  accounts: {
    attacker: { address: "0x2000000000000000000000000000000000000002", balance: 1_000_000n },
  },
  setup: [],
  attacker: "attacker",
  scope: ["target"],
  assets: { native: true, erc20: [] },
  clientSuiAddress: CLIENT_SUI,
};
const BUILT_SPEC = buildSpec(SAMPLE_SPEC);
const BUILT_POC = buildPoc(BUILT_SPEC.specHash, [
  { caller: "attacker", to: "target", data: "0xd0e30db0", value: 1n },
]);

interface FakeEnclaveBehavior {
  pass: boolean;
  signingKey?: Hex;
  tamperVerdictHash?: boolean;
  tamperJobId?: string;
  forceHttpStatus?: number;
  handoverHttpStatus?: number;
}

const HANDOVER_TX_B64 = "aGFuZG92ZXItdHg=";
const HANDOVER_SIG_B64 = "ZW5jbGF2ZS1zaWc=";

async function startFakeEnclave(
  behavior: FakeEnclaveBehavior,
  enclaveEvmAddress: Hex,
): Promise<{
  readonly url: string;
  readonly initCalls: { count: number };
  readonly evalCalls: { count: number };
  readonly handoverBodies: Record<string, unknown>[];
  close(): Promise<void>;
}> {
  const initCalls = { count: 0 };
  const evalCalls = { count: 0 };
  const handoverBodies: Record<string, unknown>[] = [];
  const activeKey = behavior.signingKey ?? generatePrivateKey();
  const signer = privateKeyToAccount(activeKey);

  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      void (async () => {
        if (req.method === "GET" && req.url === "/health_check") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ pk: "ab".repeat(32) }));
          return;
        }
        if (req.method === "POST" && req.url === "/init_seal_fetch") {
          initCalls.count += 1;
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              requestId: `req-${String(initCalls.count)}`,
              encodedRequest: ENCODED_REQUEST_HEX,
              enclaveSuiAddress: ENCLAVE_SUI,
            }),
          );
          return;
        }
        if (req.method === "POST" && req.url === "/handover") {
          const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>;
          handoverBodies.push(body);
          if (behavior.handoverHttpStatus !== undefined) {
            res.writeHead(behavior.handoverHttpStatus, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "Job is not Completed" }));
            return;
          }
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              txBytes: HANDOVER_TX_B64,
              enclaveSignature: HANDOVER_SIG_B64,
              transactionDigest: "HandoverDigest111111111111111111111111111111",
              enclaveSuiAddress: ENCLAVE_SUI,
              clientSuiAddress: CLIENT_SUI,
              fileId: body.fileId,
            }),
          );
          return;
        }
        if (req.method === "POST" && req.url === "/evaluate") {
          evalCalls.count += 1;
          if (behavior.forceHttpStatus !== undefined) {
            res.writeHead(behavior.forceHttpStatus, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "Forced error" }));
            return;
          }
          const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
            jobId: string;
            description: string;
            deliverable: Hex;
            chainId: number;
            verifyingContract: Hex;
          };
          const verdict = buildPublicVerdict({
            jobId: behavior.tamperJobId ?? body.jobId,
            specHash: BUILT_SPEC.specHash,
            deliverable: body.deliverable,
            enclaveEvmAddress,
            result: {
              broken: behavior.pass,
              assets: [
                {
                  asset: "native",
                  scopeLoss: behavior.pass ? 1_000_000n : 0n,
                  attackerGain: behavior.pass ? 1_000_000n : 0n,
                },
              ],
              trace: [{ index: 0, phase: "poc", caller: "attacker", ok: true, gasUsed: 23871n }],
            },
          });
          const serialized = serializeCanonicalVerdict(verdict);
          const verdictHash: Hex = behavior.tamperVerdictHash
            ? `0x${"99".repeat(32)}`
            : serialized.verdictHash;
          const descriptionHash = keccak256(stringToBytes(body.description)).toLowerCase() as Hex;
          const signature = await signer.signTypedData({
            domain: {
              name: EIP712_DOMAIN_NAME,
              version: EIP712_DOMAIN_VERSION,
              chainId: body.chainId,
              verifyingContract: body.verifyingContract,
            },
            types: BLIND_EVALUATOR_VERDICT_TYPES,
            primaryType: "Verdict",
            message: {
              jobId: BigInt(verdict.jobId),
              deliverable: body.deliverable,
              descriptionHash,
              pass: verdict.pass,
              verdictHash,
            },
          });

          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              verdict: serialized.verdict,
              verdictJson: serialized.verdictJson,
              verdictHash,
              descriptionHash,
              digest: `0x${"12".repeat(32)}`,
              signature,
              evmAddress: enclaveEvmAddress,
            }),
          );
          return;
        }
        res.writeHead(404);
        res.end();
      })();
    });
  });

  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      resolve();
    });
  });
  const addr = server.address();
  assert.ok(addr !== null && typeof addr === "object");

  return {
    url: `http://127.0.0.1:${String(addr.port)}`,
    initCalls,
    evalCalls,
    handoverBodies,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => {
          resolve();
        });
      }),
  };
}

interface MockChainState {
  latestBlock: bigint;
  poolSpecUri: string;
  jobs: Map<string, ArcJob>;
  entries: Map<string, { poolId: bigint; whitehat: Hex; bond: bigint; fee: bigint; released: boolean }>;
  votedJobs: Set<string>;
  voteTxCalls: { jobId: bigint; pass: boolean }[];
  releaseTxCalls: bigint[];
  logRanges: { from: bigint; to: bigint }[];
  /** PocBox each job's provider names in its submit; FILE_ID_1 when absent. */
  jobBoxes?: Map<string, Hex>;
  /** `BlindEvaluator.settledKey` per job, set by a vote; zero when absent. */
  settledKeys?: Map<string, Hex>;
}

const submitTxHash = (jobId: string): Hex => `0x${BigInt(jobId).toString(16).padStart(64, "5")}`;

function makeMockArc(state: MockChainState, config: EnvironmentConfig["arc"]) {
  const poolCreatedEvent = BOUNTY_POOL_ABI.find((x) => x.type === "event" && x.name === "PoolCreated");
  const entryOpenedEvent = BOUNTY_POOL_ABI.find((x) => x.type === "event" && x.name === "EntryOpened");
  assert.ok(poolCreatedEvent !== undefined && entryOpenedEvent !== undefined);

  const mockPub: ArcPublicClientLike = {
    async getBlockNumber() {
      await Promise.resolve();
      return state.latestBlock;
    },
    async readContract({ functionName, args }) {
      await Promise.resolve();
      if (functionName === "jobCount") return BigInt(state.jobs.size);
      if (functionName === "getJob") {
        const id = (args?.[0] as bigint).toString();
        const j = state.jobs.get(id);
        if (j === undefined) throw new Error(`missing job ${id}`);
        return j;
      }
      if (functionName === "entries") {
        const id = (args?.[0] as bigint).toString();
        const e = state.entries.get(id);
        if (e === undefined) return [0n, "0x0000000000000000000000000000000000000000", 0n, 0n, false];
        return [e.poolId, e.whitehat, e.bond, e.fee, e.released];
      }
      if (functionName === "pools") {
        const res: readonly unknown[] = [
          WHITEHAT_ADDR,
          BUILT_SPEC.specHash,
          1_000_000n,
          100_000n,
          10_000n,
          1_000_000n,
          10_000n,
          9_999_999n,
          3600,
          1,
          0,
          1,
        ] satisfies readonly [
          Hex,
          Hex,
          bigint,
          bigint,
          bigint,
          bigint,
          bigint,
          bigint,
          number,
          number,
          number,
          number,
        ] satisfies ArcPool extends never ? never : readonly unknown[];
        return res;
      }
      if (functionName === "signerSlot") return 1n;
      if (functionName === "settledKey") {
        return state.settledKeys?.get((args?.[0] as bigint).toString()) ?? `0x${"00".repeat(32)}`;
      }
      if (functionName === "hasVoted" || functionName === "slotHasVoted") {
        const id = (args?.[0] as bigint).toString();
        return state.votedJobs.has(id);
      }
      throw new Error(`unexpected readContract ${functionName}`);
    },
    async getLogs({ event, fromBlock, toBlock }) {
      await Promise.resolve();
      state.logRanges.push({ from: fromBlock, to: toBlock });
      if (fromBlock > 100n || toBlock < 100n) return [];
      const evtName = (event as { name?: string }).name;
      if (evtName === "PoolCreated") {
        const log: Log = {
          address: config.bountyPoolAddress,
          topics: encodeEventTopics({
            abi: BOUNTY_POOL_ABI,
            eventName: "PoolCreated",
            args: { poolId: 1n, owner: WHITEHAT_ADDR },
          }) as [`0x${string}`, ...`0x${string}`[]],
          data: encodeAbiParameters(
            [
              { type: "bytes32" },
              { type: "string" },
              { type: "uint256" },
              { type: "uint256" },
              { type: "uint256" },
              { type: "uint256" },
              { type: "uint256" },
              { type: "uint256" },
              { type: "uint256" },
            ],
            [
              BUILT_SPEC.specHash,
              state.poolSpecUri,
              1_000_000n,
              1n,
              9_999_999n,
              3600n,
              100_000n,
              10_000n,
              10_000n,
            ],
          ),
          blockHash: `0x${"00".repeat(32)}`,
          blockNumber: 100n,
          logIndex: 0,
          removed: false,
          transactionHash: `0x${"10".repeat(32)}`,
          transactionIndex: 0,
        };
        return [log];
      }
      if (evtName === "EntryOpened") {
        return [...state.entries.entries()].map(([jobIdStr, e], idx) => ({
          address: config.bountyPoolAddress,
          topics: encodeEventTopics({
            abi: BOUNTY_POOL_ABI,
            eventName: "EntryOpened",
            args: { poolId: e.poolId, jobId: BigInt(jobIdStr), whitehat: e.whitehat },
          }) as [`0x${string}`, ...`0x${string}`[]],
          data: "0x",
          blockHash: `0x${"00".repeat(32)}`,
          blockNumber: 100n,
          logIndex: idx + 1,
          removed: false,
          transactionHash: `0x${"11".repeat(32)}`,
          transactionIndex: 0,
        }));
      }
      if (evtName === "JobSubmitted") {
        return [...state.entries.entries()].map(([jobIdStr, e], idx) => ({
          address: config.escrowAddress,
          topics: encodeEventTopics({
            abi: AGENTIC_ESCROW_ABI,
            eventName: "JobSubmitted",
            args: { jobId: BigInt(jobIdStr), provider: e.whitehat },
          }) as [`0x${string}`, ...`0x${string}`[]],
          data: encodeAbiParameters([{ type: "bytes32" }], [state.jobs.get(jobIdStr)?.deliverable ?? `0x${"00".repeat(32)}`]),
          blockHash: `0x${"00".repeat(32)}`,
          blockNumber: 100n,
          logIndex: 100 + idx,
          removed: false,
          transactionHash: submitTxHash(jobIdStr),
          transactionIndex: 0,
        }));
      }
      return [];
    },
    async getTransaction({ hash }) {
      await Promise.resolve();
      const found = [...state.entries.entries()].find(([jobIdStr]) => submitTxHash(jobIdStr) === hash);
      if (found === undefined) throw new Error(`unknown tx ${hash}`);
      const [jobIdStr, e] = found;
      const box = state.jobBoxes?.get(jobIdStr) ?? FILE_ID_1;
      const deliverable = state.jobs.get(jobIdStr)?.deliverable ?? `0x${"00".repeat(32)}`;
      return {
        from: e.whitehat,
        to: config.multicall3FromAddress,
        input: encodeFunctionData({
          abi: MULTICALL3_FROM_ABI,
          functionName: "aggregate3",
          args: [
            [
              {
                target: config.bountyPoolAddress,
                allowFailure: false,
                callData: encodeFunctionData({ abi: BOUNTY_POOL_ABI, functionName: "open", args: [e.poolId] }),
              },
              {
                target: config.escrowAddress,
                allowFailure: false,
                callData: encodeFunctionData({
                  abi: AGENTIC_ESCROW_ABI,
                  functionName: "submit",
                  args: [BigInt(jobIdStr), deliverable, box],
                }),
              },
            ],
          ],
        }),
      };
    },
    async waitForTransactionReceipt({ hash }) {
      await Promise.resolve();
      const receipt: TransactionReceipt = {
        blockHash: `0x${"00".repeat(32)}`,
        blockNumber: 101n,
        contractAddress: null,
        cumulativeGasUsed: 100_000n,
        effectiveGasPrice: 20_000_000_000n,
        from: RELAYER_ADDR,
        gasUsed: 50_000n,
        logs: [],
        logsBloom: `0x${"00".repeat(256)}`,
        status: "success",
        to: config.blindEvaluatorAddress,
        transactionHash: hash,
        transactionIndex: 0,
        type: "eip1559",
      };
      return receipt;
    },
  };

  const mockWallet: ArcWalletClientLike = {
    account: { address: RELAYER_ADDR },
    async writeContract({ functionName, args }) {
      await Promise.resolve();
      if (functionName === "voteBySig") {
        const verdict = args?.[0] as { jobId: bigint; pass: boolean; verdictHash: Hex };
        const id = verdict.jobId.toString();
        state.settledKeys?.set(id, settledKeyFor(verdict.pass, verdict.verdictHash));
        state.votedJobs.add(id);
        state.voteTxCalls.push({ jobId: verdict.jobId, pass: verdict.pass });
        const existing = state.jobs.get(id);
        if (existing !== undefined) {
          state.jobs.set(id, {
            ...existing,
            status: verdict.pass ? JobStatus.Completed : JobStatus.Rejected,
          });
        }
        return `0x${"a1".repeat(32)}`;
      }
      if (functionName === "release") {
        const jobId = args?.[0] as bigint;
        const id = jobId.toString();
        state.releaseTxCalls.push(jobId);
        const existingEntry = state.entries.get(id);
        if (existingEntry !== undefined) {
          state.entries.set(id, { ...existingEntry, released: true });
        }
        return `0x${"b1".repeat(32)}`;
      }
      throw new Error(`unexpected writeContract ${functionName}`);
    },
  };

  const arcRead = new ArcReadClient(mockPub, config);
  const arcWrite = new ArcWriteClient(arcRead, mockWallet);
  return { arcRead, arcWrite };
}

function makeConfig(stateFilePath: string, enclaveBaseUrl: string, maxDailySpendWei = 1_000_000_000_000_000_000n): EnvironmentConfig {
  return {
    arc: {
      rpcUrl: "https://rpc.example.invalid",
      chainId: ARC_TESTNET_DEFAULTS.chainId,
      usdcAddress: ARC_TESTNET_DEFAULTS.usdcAddress,
      multicall3FromAddress: ARC_TESTNET_DEFAULTS.multicall3FromAddress,
      escrowAddress: ESCROW_ADDR,
      blindEvaluatorAddress: EVALUATOR_ADDR,
      bountyPoolAddress: POOL_ADDR,
      maxLogBlockRange: 10_000n,
      minMaxFeePerGasWei: 20_000_000_000n,
    },
    sui: {
      network: "testnet",
      grpcUrl: "https://fullnode.testnet.sui.io:443",
      walrusAggregatorUrl: "https://aggregator.walrus-testnet.walrus.space",
      walrusUploadRelayUrl: "https://upload-relay.testnet.walrus.space",
      pocBoxPackageId: SUI_TESTNET_DEFAULTS.pocBoxPackageId,
      sealThreshold: 2,
    },
    enclaveIdentity: {
      enclavePackageId: `0x${"11".repeat(32)}`,
      appPackageId: `0x${"22".repeat(32)}`,
      enclaveModuleName: "enclave",
      appModuleName: "blindpoc_spike",
      appTypeName: "BLINDPOC_SPIKE",
      enclaveConfigId: `0x${"33".repeat(32)}`,
      enclaveId: `0x${"44".repeat(32)}`,
      expectedPcrs: { pcr0: "aa".repeat(48), pcr1: "bb".repeat(48), pcr2: "cc".repeat(48) },
    },
    host: {
      enclaveBaseUrl,
      sealCliPath: "seal-cli",
      seedFilePath: "./enclave-seed.json",
      stateFilePath,
      pollIntervalMs: 100,
      maxDailySpendWei,
      arcStartBlock: 0n,
      httpTimeoutMs: 5000,
      clockSkewRetryDelayMs: 5,
      pocBlobMinEpochsLeft: 2,
      verdictBlobEpochs: 30,
      maxDailyVerdicts: 50,
    },
  };
}

function makeCapturedLogger(): { readonly logger: HostLogger; readonly lines: string[] } {
  const lines: string[] = [];
  const push = (level: string, entry: unknown) => {
    lines.push(JSON.stringify({ level, ...(entry as Record<string, unknown>) }));
  };
  return {
    lines,
    logger: {
      info: (e) => {
        push("info", e);
      },
      warn: (e) => {
        push("warn", e);
      },
      error: (e) => {
        push("error", e);
      },
    },
  };
}

const tempDirs: string[] = [];
afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) await rm(dir, { recursive: true, force: true });
  }
});

async function makeTempStateFile(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "blindpoc-host-"));
  tempDirs.push(dir);
  return join(dir, "state.json");
}

function makeIdentity(evmAddress: Hex): VerifiedEnclaveIdentity {
  return {
    enclaveId: `0x${"44".repeat(32)}`,
    enclaveConfigId: `0x${"33".repeat(32)}`,
    configVersion: 1n,
    publicKeyHex: "ab".repeat(32),
    enclaveSuiAddress: ENCLAVE_SUI,
    enclaveEvmAddress: evmAddress.toLowerCase() as Hex,
    attestedTimestampMs: 1000n,
  };
}

void describe("EvaluatorHostService", () => {
  void it("completes happy path (pass=true), reads a backlog one 10k range per cycle, and leaks zero secrets in logs", async () => {
    const key = generatePrivateKey();
    const evmAddr = privateKeyToAccount(key).address.toLowerCase() as Hex;
    const enclave = await startFakeEnclave({ pass: true, signingKey: key }, evmAddr);
    try {
      const statePath = await makeTempStateFile();
      const cfg = makeConfig(statePath, enclave.url);
      const chainState: MockChainState = {
        latestBlock: 15_001n,
        poolSpecUri: formatWalrusSpecUri(BLOB_ID),
        jobs: new Map([
          [
            "7",
            {
              id: 7n,
              client: POOL_ADDR,
              provider: WHITEHAT_ADDR,
              evaluator: EVALUATOR_ADDR,
              description: formatDescription(1n, BUILT_SPEC.specHash),
              budget: 1_000_000n,
              expiredAt: 9_999_999n,
              status: JobStatus.Submitted,
              hook: "0x0000000000000000000000000000000000000000",
              deliverable: BUILT_POC.deliverable,
              fundedAt: 100n,
            },
          ],
        ]),
        entries: new Map([["7", { poolId: 1n, whitehat: WHITEHAT_ADDR, bond: 100_000n, fee: 10_000n, released: false }]]),
        votedJobs: new Set(),
        voteTxCalls: [],
        releaseTxCalls: [],
        logRanges: [],
      };
      const { arcRead, arcWrite } = makeMockArc(chainState, cfg.arc);
      const { logger, lines } = makeCapturedLogger();

      const svc = new EvaluatorHostService({
        config: cfg,
        enclaveIdentity: makeIdentity(evmAddr),
        arcRead,
        arcWrite,
        enclaveClient: new EnclaveHttpClient(cfg.host.enclaveBaseUrl, 5000),
        sealFetcher: {
          async fetchKeys() {
            await Promise.resolve();
            return SEAL_RESPONSES_HEX;
          },
        },
        pocSource: {
          async findCandidatesForJob() {
            await Promise.resolve();
            return [
              {
                fileId: FILE_ID_1,
                initialSharedVersion: 123,
                sealId: SEAL_ID_1,
                encryptedPocHex: ENCRYPTED_POC_HEX,
              },
            ];
          },
        },
        specWalrusReader: {
          async readBlob() {
            await Promise.resolve();
            return BUILT_SPEC.specBytes;
          },
        },
        logger,
        sleep: async () => Promise.resolve(),
      });

      await svc.pollOnce();

      assert.equal(enclave.initCalls.count, 1);
      assert.equal(enclave.evalCalls.count, 1);
      assert.deepEqual(chainState.voteTxCalls, [{ jobId: 7n, pass: true }]);
      assert.deepEqual(chainState.releaseTxCalls, [7n]);
      // a backlog is read one range per cycle, and each cycle saves where it ended
      const savedBlock = async () =>
        (JSON.parse(await readFile(statePath, "utf8")) as { lastScannedBlock: string }).lastScannedBlock;
      assert.ok(chainState.logRanges.length > 0);
      assert.ok(chainState.logRanges.every((r) => r.from === 0n && r.to === 9999n));
      assert.equal(await savedBlock(), "9999");

      chainState.logRanges.length = 0;
      await svc.pollOnce();
      assert.ok(chainState.logRanges.length > 0);
      assert.ok(chainState.logRanges.every((r) => r.from === 10_000n && r.to === 15_001n));
      assert.equal(await savedBlock(), "15001");

      chainState.logRanges.length = 0;
      await svc.pollOnce();
      assert.deepEqual(chainState.logRanges, []);
      assert.equal(await savedBlock(), "15001");
      assert.deepEqual(chainState.voteTxCalls, [{ jobId: 7n, pass: true }]);

      const allLogs = lines.join("\n");
      assert.ok(!allLogs.includes(ENCRYPTED_POC_HEX.slice(2)));
      assert.ok(!allLogs.includes(SEAL_RESPONSES_HEX));
      assert.ok(!allLogs.includes(ENCODED_REQUEST_HEX));
      assert.ok(!allLogs.includes(BUILT_POC.pocJson));
      assert.ok(!allLogs.includes(key));
    } finally {
      await enclave.close();
    }
  });

  void it("settles reject path (pass=false)", async () => {
    const key = generatePrivateKey();
    const evmAddr = privateKeyToAccount(key).address.toLowerCase() as Hex;
    const enclave = await startFakeEnclave({ pass: false, signingKey: key }, evmAddr);
    try {
      const statePath = await makeTempStateFile();
      const cfg = makeConfig(statePath, enclave.url);
      const chainState: MockChainState = {
        latestBlock: 150n,
        poolSpecUri: formatWalrusSpecUri(BLOB_ID),
        jobs: new Map([
          [
            "7",
            {
              id: 7n,
              client: POOL_ADDR,
              provider: WHITEHAT_ADDR,
              evaluator: EVALUATOR_ADDR,
              description: formatDescription(1n, BUILT_SPEC.specHash),
              budget: 1_000_000n,
              expiredAt: 9_999_999n,
              status: JobStatus.Submitted,
              hook: "0x0000000000000000000000000000000000000000",
              deliverable: BUILT_POC.deliverable,
              fundedAt: 100n,
            },
          ],
        ]),
        entries: new Map([["7", { poolId: 1n, whitehat: WHITEHAT_ADDR, bond: 100_000n, fee: 10_000n, released: false }]]),
        votedJobs: new Set(),
        voteTxCalls: [],
        releaseTxCalls: [],
        logRanges: [],
      };
      const { arcRead, arcWrite } = makeMockArc(chainState, cfg.arc);
      const { logger } = makeCapturedLogger();
      const svc = new EvaluatorHostService({
        config: cfg,
        enclaveIdentity: makeIdentity(evmAddr),
        arcRead,
        arcWrite,
        enclaveClient: new EnclaveHttpClient(cfg.host.enclaveBaseUrl, 5000),
        sealFetcher: { fetchKeys: async () => Promise.resolve(SEAL_RESPONSES_HEX) },
        pocSource: {
          findCandidatesForJob: async () =>
            Promise.resolve([
              { fileId: FILE_ID_1, initialSharedVersion: 123, sealId: SEAL_ID_1, encryptedPocHex: ENCRYPTED_POC_HEX },
            ]),
        },
        specWalrusReader: { readBlob: async () => Promise.resolve(BUILT_SPEC.specBytes) },
        logger,
        sleep: async () => Promise.resolve(),
      });

      await svc.pollOnce();
      assert.deepEqual(chainState.voteTxCalls, [{ jobId: 7n, pass: false }]);
      assert.deepEqual(chainState.releaseTxCalls, [7n]);
      assert.equal(chainState.jobs.get("7")?.status, JobStatus.Rejected);
    } finally {
      await enclave.close();
    }
  });

  void it("R2-08: evaluates only the box named in the provider's submit, and nothing when none is named", async () => {
    const key = generatePrivateKey();
    const evmAddr = privateKeyToAccount(key).address.toLowerCase() as Hex;
    const enclave = await startFakeEnclave({ pass: false, signingKey: key }, evmAddr);
    try {
      const statePath = await makeTempStateFile();
      const cfg = makeConfig(statePath, enclave.url);
      const chainState: MockChainState = {
        latestBlock: 150n,
        poolSpecUri: formatWalrusSpecUri(BLOB_ID),
        jobs: new Map([
          [
            "7",
            {
              id: 7n,
              client: POOL_ADDR,
              provider: WHITEHAT_ADDR,
              evaluator: EVALUATOR_ADDR,
              description: formatDescription(1n, BUILT_SPEC.specHash),
              budget: 1_000_000n,
              expiredAt: 9_999_999n,
              status: JobStatus.Submitted,
              hook: "0x0000000000000000000000000000000000000000",
              deliverable: BUILT_POC.deliverable,
              fundedAt: 100n,
            },
          ],
        ]),
        entries: new Map([["7", { poolId: 1n, whitehat: WHITEHAT_ADDR, bond: 100_000n, fee: 10_000n, released: false }]]),
        votedJobs: new Set(),
        voteTxCalls: [],
        releaseTxCalls: [],
        logRanges: [],
        jobBoxes: new Map<string, Hex>([["7", "0x"]]),
      };
      const { arcRead, arcWrite } = makeMockArc(chainState, cfg.arc);
      const { logger, lines } = makeCapturedLogger();
      const askedBoxes: string[] = [];
      const svc = new EvaluatorHostService({
        config: cfg,
        enclaveIdentity: makeIdentity(evmAddr),
        arcRead,
        arcWrite,
        enclaveClient: new EnclaveHttpClient(cfg.host.enclaveBaseUrl, 5000),
        sealFetcher: { fetchKeys: async () => Promise.resolve(SEAL_RESPONSES_HEX) },
        pocSource: {
          findCandidatesForJob: async ({ boxId }) => {
            askedBoxes.push(boxId);
            return Promise.resolve([
              { fileId: boxId, initialSharedVersion: 123, sealId: SEAL_ID_1, encryptedPocHex: ENCRYPTED_POC_HEX },
            ]);
          },
        },
        specWalrusReader: { readBlob: async () => Promise.resolve(BUILT_SPEC.specBytes) },
        logger,
        sleep: async () => Promise.resolve(),
      });

      // the provider's submit carries no box: nothing is evaluated
      await svc.pollOnce();
      assert.equal(askedBoxes.length, 0);
      assert.equal(enclave.evalCalls.count, 0);
      assert.ok(lines.some((l) => l.includes("submit_without_box")));

      // a fresh host whose provider named FILE_ID_2 asks only for that box
      chainState.jobBoxes?.set("7", FILE_ID_2);
      const statePath2 = await makeTempStateFile();
      const cfg2 = makeConfig(statePath2, enclave.url);
      const svc2 = new EvaluatorHostService({
        config: cfg2,
        enclaveIdentity: makeIdentity(evmAddr),
        arcRead,
        arcWrite,
        enclaveClient: new EnclaveHttpClient(cfg2.host.enclaveBaseUrl, 5000),
        sealFetcher: { fetchKeys: async () => Promise.resolve(SEAL_RESPONSES_HEX) },
        pocSource: {
          findCandidatesForJob: async ({ boxId }) => {
            askedBoxes.push(boxId);
            return Promise.resolve([
              { fileId: boxId, initialSharedVersion: 123, sealId: SEAL_ID_1, encryptedPocHex: ENCRYPTED_POC_HEX },
            ]);
          },
        },
        specWalrusReader: { readBlob: async () => Promise.resolve(BUILT_SPEC.specBytes) },
        logger,
        sleep: async () => Promise.resolve(),
      });
      await svc2.pollOnce();
      assert.deepEqual(askedBoxes, [FILE_ID_2]);
      assert.deepEqual(chainState.voteTxCalls, [{ jobId: 7n, pass: false }]);
    } finally {
      await enclave.close();
    }
  });

  void it("recovers idempotently across mid-flight restarts without repeating votes or evaluations", async () => {
    const key = generatePrivateKey();
    const evmAddr = privateKeyToAccount(key).address.toLowerCase() as Hex;
    const enclave = await startFakeEnclave({ pass: true, signingKey: key }, evmAddr);
    try {
      const statePath = await makeTempStateFile();
      const cfg = makeConfig(statePath, enclave.url);

      // Scenario A: crashed after voteBySig (job Completed on-chain) and before release()
      const chainStateA: MockChainState = {
        latestBlock: 150n,
        poolSpecUri: formatWalrusSpecUri(BLOB_ID),
        jobs: new Map([
          [
            "7",
            {
              id: 7n,
              client: POOL_ADDR,
              provider: WHITEHAT_ADDR,
              evaluator: EVALUATOR_ADDR,
              description: formatDescription(1n, BUILT_SPEC.specHash),
              budget: 1_000_000n,
              expiredAt: 9_999_999n,
              status: JobStatus.Completed,
              hook: "0x0000000000000000000000000000000000000000",
              deliverable: BUILT_POC.deliverable,
              fundedAt: 100n,
            },
          ],
        ]),
        entries: new Map([["7", { poolId: 1n, whitehat: WHITEHAT_ADDR, bond: 100_000n, fee: 10_000n, released: false }]]),
        votedJobs: new Set(["7"]),
        voteTxCalls: [],
        releaseTxCalls: [],
        logRanges: [],
      };
      const { arcRead, arcWrite } = makeMockArc(chainStateA, cfg.arc);
      const { logger } = makeCapturedLogger();
      const svcA = new EvaluatorHostService({
        config: cfg,
        enclaveIdentity: makeIdentity(evmAddr),
        arcRead,
        arcWrite,
        enclaveClient: new EnclaveHttpClient(cfg.host.enclaveBaseUrl, 5000),
        sealFetcher: { fetchKeys: async () => Promise.resolve(SEAL_RESPONSES_HEX) },
        pocSource: { findCandidatesForJob: async () => Promise.resolve([]) },
        specWalrusReader: { readBlob: async () => Promise.resolve(BUILT_SPEC.specBytes) },
        logger,
        sleep: async () => Promise.resolve(),
      });
      await svcA.pollOnce();
      assert.equal(enclave.evalCalls.count, 0);
      assert.equal(chainStateA.voteTxCalls.length, 0);
      assert.deepEqual(chainStateA.releaseTxCalls, [7n]);

      // Scenario B: restart again after release() -> zero calls
      await svcA.pollOnce();
      assert.equal(chainStateA.releaseTxCalls.length, 1);

      // Scenario C: crashed after /evaluate and before voteBySig -> pendingVotes reused
      const statePathC = await makeTempStateFile();
      const cfgC = makeConfig(statePathC, enclave.url);
      const persisted = await loadHostState(statePathC, 0n);
      const verdict = buildPublicVerdict({
        jobId: "7",
        specHash: BUILT_SPEC.specHash,
        deliverable: BUILT_POC.deliverable,
        enclaveEvmAddress: evmAddr,
        result: { broken: true, assets: [{ asset: "native", scopeLoss: 1n, attackerGain: 1n }], trace: [] },
      });
      const ser = serializeCanonicalVerdict(verdict);
      const desc = formatDescription(1n, BUILT_SPEC.specHash);
      const descHash = keccak256(stringToBytes(desc)).toLowerCase() as Hex;
      const sig = await privateKeyToAccount(key).signTypedData({
        domain: {
          name: EIP712_DOMAIN_NAME,
          version: EIP712_DOMAIN_VERSION,
          chainId: cfgC.arc.chainId,
          verifyingContract: cfgC.arc.blindEvaluatorAddress,
        },
        types: BLIND_EVALUATOR_VERDICT_TYPES,
        primaryType: "Verdict",
        message: {
          jobId: 7n,
          deliverable: BUILT_POC.deliverable,
          descriptionHash: descHash,
          pass: true,
          verdictHash: ser.verdictHash,
        },
      });
      persisted.pendingVotes["7"] = {
        fileId: FILE_ID_1,
        verdict: {
          jobId: "7",
          deliverable: BUILT_POC.deliverable,
          descriptionHash: descHash,
          pass: true,
          verdictHash: ser.verdictHash,
        },
        signature: sig,
        signer: evmAddr,
      };
      await saveHostState(statePathC, persisted);

      const chainStateC: MockChainState = {
        latestBlock: 150n,
        poolSpecUri: formatWalrusSpecUri(BLOB_ID),
        jobs: new Map([
          [
            "7",
            {
              id: 7n,
              client: POOL_ADDR,
              provider: WHITEHAT_ADDR,
              evaluator: EVALUATOR_ADDR,
              description: desc,
              budget: 1_000_000n,
              expiredAt: 9_999_999n,
              status: JobStatus.Submitted,
              hook: "0x0000000000000000000000000000000000000000",
              deliverable: BUILT_POC.deliverable,
              fundedAt: 100n,
            },
          ],
        ]),
        entries: new Map([["7", { poolId: 1n, whitehat: WHITEHAT_ADDR, bond: 100_000n, fee: 10_000n, released: false }]]),
        votedJobs: new Set(),
        voteTxCalls: [],
        releaseTxCalls: [],
        logRanges: [],
      };
      const arcC = makeMockArc(chainStateC, cfgC.arc);
      const svcC = new EvaluatorHostService({
        config: cfgC,
        enclaveIdentity: makeIdentity(evmAddr),
        arcRead: arcC.arcRead,
        arcWrite: arcC.arcWrite,
        enclaveClient: new EnclaveHttpClient(cfgC.host.enclaveBaseUrl, 5000),
        sealFetcher: { fetchKeys: async () => Promise.resolve(SEAL_RESPONSES_HEX) },
        pocSource: { findCandidatesForJob: async () => Promise.resolve([]) },
        specWalrusReader: { readBlob: async () => Promise.resolve(BUILT_SPEC.specBytes) },
        logger,
        sleep: async () => Promise.resolve(),
      });
      await svcC.pollOnce();
      assert.equal(enclave.evalCalls.count, 0);
      assert.deepEqual(chainStateC.voteTxCalls, [{ jobId: 7n, pass: true }]);
      assert.deepEqual(chainStateC.releaseTxCalls, [7n]);

      // Scenario D: the pending vote was signed by an enclave that was rotated out -> evaluated again
      const statePathD = await makeTempStateFile();
      const cfgD = makeConfig(statePathD, enclave.url);
      const persistedD = await loadHostState(statePathD, 0n);
      const oldSigner = privateKeyToAccount(generatePrivateKey()).address.toLowerCase() as Hex;
      persistedD.activeJobIds.push("7");
      persistedD.jobBoxIds["7"] = FILE_ID_1;
      persistedD.usedFileIds[FILE_ID_1] = "7";
      persistedD.pendingVotes["7"] = { ...persisted.pendingVotes["7"], signer: oldSigner };
      await saveHostState(statePathD, persistedD);
      const jobC = chainStateC.jobs.get("7");
      assert.ok(jobC);
      const chainStateD: MockChainState = {
        ...chainStateC,
        jobs: new Map([["7", { ...jobC, status: JobStatus.Submitted }]]),
        entries: new Map([["7", { poolId: 1n, whitehat: WHITEHAT_ADDR, bond: 100_000n, fee: 10_000n, released: false }]]),
        votedJobs: new Set(),
        voteTxCalls: [],
        releaseTxCalls: [],
        logRanges: [],
      };
      const arcD = makeMockArc(chainStateD, cfgD.arc);
      const usedFileIdsSeen: Record<string, string>[] = [];
      const svcD = new EvaluatorHostService({
        config: cfgD,
        enclaveIdentity: makeIdentity(evmAddr),
        arcRead: arcD.arcRead,
        arcWrite: arcD.arcWrite,
        enclaveClient: new EnclaveHttpClient(cfgD.host.enclaveBaseUrl, 5000),
        sealFetcher: { fetchKeys: async () => Promise.resolve(SEAL_RESPONSES_HEX) },
        pocSource: {
          findCandidatesForJob: async (q) => {
            usedFileIdsSeen.push({ ...q.usedFileIds });
            return Promise.resolve([]);
          },
        },
        specWalrusReader: { readBlob: async () => Promise.resolve(BUILT_SPEC.specBytes) },
        logger,
        sleep: async () => Promise.resolve(),
      });
      await svcD.pollOnce();
      assert.deepEqual(chainStateD.voteTxCalls, []);
      assert.equal(usedFileIdsSeen.length, 1);
      assert.equal(usedFileIdsSeen[0]?.[FILE_ID_1], undefined);
      const afterD = await loadHostState(statePathD, 0n);
      assert.equal(afterD.pendingVotes["7"], undefined);
    } finally {
      await enclave.close();
    }
  });

  void it("refuses invalid enclave responses (wrong signer, tampered hash, HTTP 400) without retrying", async () => {
    const attestedKey = generatePrivateKey();
    const attestedAddr = privateKeyToAccount(attestedKey).address.toLowerCase() as Hex;
    const rogueKey = generatePrivateKey();

    for (const behavior of [
      { pass: true, signingKey: rogueKey },
      { pass: true, signingKey: attestedKey, tamperVerdictHash: true },
      { pass: true, signingKey: attestedKey, tamperJobId: "999" },
      { pass: true, signingKey: attestedKey, forceHttpStatus: 400 },
    ] satisfies FakeEnclaveBehavior[]) {
      const enclave = await startFakeEnclave(behavior, attestedAddr);
      try {
        const statePath = await makeTempStateFile();
        const cfg = makeConfig(statePath, enclave.url);
        const chainState: MockChainState = {
          latestBlock: 150n,
          poolSpecUri: formatWalrusSpecUri(BLOB_ID),
          jobs: new Map([
            [
              "7",
              {
                id: 7n,
                client: POOL_ADDR,
                provider: WHITEHAT_ADDR,
                evaluator: EVALUATOR_ADDR,
                description: formatDescription(1n, BUILT_SPEC.specHash),
                budget: 1_000_000n,
                expiredAt: 9_999_999n,
                status: JobStatus.Submitted,
                hook: "0x0000000000000000000000000000000000000000",
                deliverable: BUILT_POC.deliverable,
                fundedAt: 100n,
              },
            ],
          ]),
          entries: new Map([["7", { poolId: 1n, whitehat: WHITEHAT_ADDR, bond: 100_000n, fee: 10_000n, released: false }]]),
          votedJobs: new Set(),
          voteTxCalls: [],
          releaseTxCalls: [],
          logRanges: [],
        };
        const { arcRead, arcWrite } = makeMockArc(chainState, cfg.arc);
        const { logger } = makeCapturedLogger();
        const svc = new EvaluatorHostService({
          config: cfg,
          enclaveIdentity: makeIdentity(attestedAddr),
          arcRead,
          arcWrite,
          enclaveClient: new EnclaveHttpClient(cfg.host.enclaveBaseUrl, 5000),
          sealFetcher: { fetchKeys: async () => Promise.resolve(SEAL_RESPONSES_HEX) },
          pocSource: {
            findCandidatesForJob: async () =>
              Promise.resolve([
                { fileId: FILE_ID_1, initialSharedVersion: 123, sealId: SEAL_ID_1, encryptedPocHex: ENCRYPTED_POC_HEX },
              ]),
          },
          specWalrusReader: { readBlob: async () => Promise.resolve(BUILT_SPEC.specBytes) },
          logger,
          sleep: async () => Promise.resolve(),
        });
        await svc.pollOnce();
        assert.equal(enclave.evalCalls.count, 1);
        assert.equal(chainState.voteTxCalls.length, 0);
      } finally {
        await enclave.close();
      }
    }
  });

  void it("retries Seal on transient network error and once on H-10 clock skew", async () => {
    const key = generatePrivateKey();
    const evmAddr = privateKeyToAccount(key).address.toLowerCase() as Hex;
    const enclave = await startFakeEnclave({ pass: true, signingKey: key }, evmAddr);
    try {
      const statePath = await makeTempStateFile();
      const cfg = makeConfig(statePath, enclave.url);
      const chainState: MockChainState = {
        latestBlock: 150n,
        poolSpecUri: formatWalrusSpecUri(BLOB_ID),
        jobs: new Map([
          [
            "7",
            {
              id: 7n,
              client: POOL_ADDR,
              provider: WHITEHAT_ADDR,
              evaluator: EVALUATOR_ADDR,
              description: formatDescription(1n, BUILT_SPEC.specHash),
              budget: 1_000_000n,
              expiredAt: 9_999_999n,
              status: JobStatus.Submitted,
              hook: "0x0000000000000000000000000000000000000000",
              deliverable: BUILT_POC.deliverable,
              fundedAt: 100n,
            },
          ],
        ]),
        entries: new Map([["7", { poolId: 1n, whitehat: WHITEHAT_ADDR, bond: 100_000n, fee: 10_000n, released: false }]]),
        votedJobs: new Set(),
        voteTxCalls: [],
        releaseTxCalls: [],
        logRanges: [],
      };
      const { arcRead, arcWrite } = makeMockArc(chainState, cfg.arc);
      const { logger } = makeCapturedLogger();

      let attempts = 0;
      const sealFetcher: SealKeyFetcher = {
        async fetchKeys() {
          await Promise.resolve();
          attempts += 1;
          if (attempts === 1) throw new SealClockSkewError("creation time in the future");
          if (attempts === 2) throw new SealNetworkError("temporary timeout");
          return SEAL_RESPONSES_HEX;
        },
      };

      const sleepCalls: number[] = [];
      const svc = new EvaluatorHostService({
        config: cfg,
        enclaveIdentity: makeIdentity(evmAddr),
        arcRead,
        arcWrite,
        enclaveClient: new EnclaveHttpClient(cfg.host.enclaveBaseUrl, 5000),
        sealFetcher,
        pocSource: {
          findCandidatesForJob: async () =>
            Promise.resolve([
              { fileId: FILE_ID_1, initialSharedVersion: 123, sealId: SEAL_ID_1, encryptedPocHex: ENCRYPTED_POC_HEX },
            ]),
        },
        specWalrusReader: { readBlob: async () => Promise.resolve(BUILT_SPEC.specBytes) },
        logger,
        sleep: async (ms) => {
          await Promise.resolve();
          sleepCalls.push(ms);
        },
      });
      await svc.pollOnce();
      assert.equal(attempts, 3);
      assert.deepEqual(sleepCalls, [5, 500]);
      assert.deepEqual(chainState.voteTxCalls, [{ jobId: 7n, pass: true }]);
    } finally {
      await enclave.close();
    }
  });

  void it("enforces security invariants (A-01, SSRF specUri, loopback enclave, daily spend cap)", async () => {
    assert.throws(() => new EnclaveHttpClient("http://192.0.2.1:3000"), ConfigError);

    const key = generatePrivateKey();
    const evmAddr = privateKeyToAccount(key).address.toLowerCase() as Hex;
    const enclave = await startFakeEnclave({ pass: true, signingKey: key }, evmAddr);
    try {
      // 1. Non-BountyPool job ignored & copycat fileId reuse blocked (A-01)
      const statePath = await makeTempStateFile();
      const cfg = makeConfig(statePath, enclave.url);
      const chainState: MockChainState = {
        latestBlock: 150n,
        poolSpecUri: formatWalrusSpecUri(BLOB_ID),
        jobs: new Map([
          [
            "1",
            {
              id: 1n,
              client: WHITEHAT_ADDR, // NOT BountyPool!
              provider: WHITEHAT_ADDR,
              evaluator: EVALUATOR_ADDR,
              description: formatDescription(1n, BUILT_SPEC.specHash),
              budget: 1_000_000n,
              expiredAt: 9_999_999n,
              status: JobStatus.Submitted,
              hook: "0x0000000000000000000000000000000000000000",
              deliverable: BUILT_POC.deliverable,
              fundedAt: 100n,
            },
          ],
          [
            "2",
            {
              id: 2n,
              client: POOL_ADDR,
              provider: WHITEHAT_ADDR,
              evaluator: EVALUATOR_ADDR,
              description: formatDescription(1n, BUILT_SPEC.specHash),
              budget: 1_000_000n,
              expiredAt: 9_999_999n,
              status: JobStatus.Submitted,
              hook: "0x0000000000000000000000000000000000000000",
              deliverable: BUILT_POC.deliverable,
              fundedAt: 100n,
            },
          ],
          [
            "3",
            {
              id: 3n,
              client: POOL_ADDR,
              provider: WHITEHAT_ADDR,
              evaluator: EVALUATOR_ADDR,
              description: formatDescription(1n, BUILT_SPEC.specHash),
              budget: 1_000_000n,
              expiredAt: 9_999_999n,
              status: JobStatus.Submitted,
              hook: "0x0000000000000000000000000000000000000000",
              deliverable: BUILT_POC.deliverable,
              fundedAt: 100n,
            },
          ],
        ]),
        entries: new Map([
          ["2", { poolId: 1n, whitehat: WHITEHAT_ADDR, bond: 100_000n, fee: 10_000n, released: false }],
          ["3", { poolId: 1n, whitehat: WHITEHAT_ADDR, bond: 100_000n, fee: 10_000n, released: false }],
        ]),
        votedJobs: new Set(),
        voteTxCalls: [],
        releaseTxCalls: [],
        logRanges: [],
      };
      const { arcRead, arcWrite } = makeMockArc(chainState, cfg.arc);
      const { logger, lines } = makeCapturedLogger();
      const pocSource: PocSource = {
        async findCandidatesForJob({ usedFileIds }) {
          await Promise.resolve();
          const candidates = [
            { fileId: FILE_ID_1, initialSharedVersion: 123, sealId: SEAL_ID_1, encryptedPocHex: ENCRYPTED_POC_HEX },
          ];
          return candidates.filter((c) => !(c.fileId in usedFileIds));
        },
      };
      const svc = new EvaluatorHostService({
        config: cfg,
        enclaveIdentity: makeIdentity(evmAddr),
        arcRead,
        arcWrite,
        enclaveClient: new EnclaveHttpClient(cfg.host.enclaveBaseUrl, 5000),
        sealFetcher: { fetchKeys: async () => Promise.resolve(SEAL_RESPONSES_HEX) },
        pocSource,
        specWalrusReader: { readBlob: async () => Promise.resolve(BUILT_SPEC.specBytes) },
        logger,
        sleep: async () => Promise.resolve(),
      });
      await svc.pollOnce();
      // Only job 2 evaluates and wins FILE_ID_1; job 1 (not pool) ignored; job 3 (copycat reuse) blocked
      assert.deepEqual(chainState.voteTxCalls, [{ jobId: 2n, pass: true }]);

      // 2. SSRF specUri (http://) blocked
      const ssrfStatePath = await makeTempStateFile();
      const ssrfCfg = makeConfig(ssrfStatePath, enclave.url);
      const ssrfChain: MockChainState = {
        latestBlock: 150n,
        poolSpecUri: "http://127.0.0.1:3000/spec.json",
        jobs: new Map([
          [
            "1",
            {
              id: 1n,
              client: POOL_ADDR,
              provider: WHITEHAT_ADDR,
              evaluator: EVALUATOR_ADDR,
              description: formatDescription(1n, BUILT_SPEC.specHash),
              budget: 1_000_000n,
              expiredAt: 9_999_999n,
              status: JobStatus.Submitted,
              hook: "0x0000000000000000000000000000000000000000",
              deliverable: BUILT_POC.deliverable,
              fundedAt: 100n,
            },
          ],
        ]),
        entries: new Map([["1", { poolId: 1n, whitehat: WHITEHAT_ADDR, bond: 100_000n, fee: 10_000n, released: false }]]),
        votedJobs: new Set(),
        voteTxCalls: [],
        releaseTxCalls: [],
        logRanges: [],
      };
      const ssrfArc = makeMockArc(ssrfChain, ssrfCfg.arc);
      const ssrfSvc = new EvaluatorHostService({
        config: ssrfCfg,
        enclaveIdentity: makeIdentity(evmAddr),
        arcRead: ssrfArc.arcRead,
        arcWrite: ssrfArc.arcWrite,
        enclaveClient: new EnclaveHttpClient(ssrfCfg.host.enclaveBaseUrl, 5000),
        sealFetcher: { fetchKeys: async () => Promise.resolve(SEAL_RESPONSES_HEX) },
        pocSource: {
          findCandidatesForJob: async () =>
            Promise.resolve([
              { fileId: FILE_ID_2, initialSharedVersion: 123, sealId: SEAL_ID_1, encryptedPocHex: ENCRYPTED_POC_HEX },
            ]),
        },
        specWalrusReader: { readBlob: async () => Promise.resolve(BUILT_SPEC.specBytes) },
        logger,
        sleep: async () => Promise.resolve(),
      });
      await ssrfSvc.pollOnce();
      assert.equal(ssrfChain.voteTxCalls.length, 0);

      // 3. Daily spend cap blocks Arc writes
      const capStatePath = await makeTempStateFile();
      const capCfg = makeConfig(capStatePath, enclave.url, 1n); // 1 wei cap!
      const capChain: MockChainState = {
        latestBlock: 150n,
        poolSpecUri: formatWalrusSpecUri(BLOB_ID),
        jobs: new Map([
          [
            "1",
            {
              id: 1n,
              client: POOL_ADDR,
              provider: WHITEHAT_ADDR,
              evaluator: EVALUATOR_ADDR,
              description: formatDescription(1n, BUILT_SPEC.specHash),
              budget: 1_000_000n,
              expiredAt: 9_999_999n,
              status: JobStatus.Submitted,
              hook: "0x0000000000000000000000000000000000000000",
              deliverable: BUILT_POC.deliverable,
              fundedAt: 100n,
            },
          ],
        ]),
        entries: new Map([["1", { poolId: 1n, whitehat: WHITEHAT_ADDR, bond: 100_000n, fee: 10_000n, released: false }]]),
        votedJobs: new Set(),
        voteTxCalls: [],
        releaseTxCalls: [],
        logRanges: [],
      };
      const capArc = makeMockArc(capChain, capCfg.arc);
      const capSvc = new EvaluatorHostService({
        config: capCfg,
        enclaveIdentity: makeIdentity(evmAddr),
        arcRead: capArc.arcRead,
        arcWrite: capArc.arcWrite,
        enclaveClient: new EnclaveHttpClient(capCfg.host.enclaveBaseUrl, 5000),
        sealFetcher: { fetchKeys: async () => Promise.resolve(SEAL_RESPONSES_HEX) },
        pocSource: {
          findCandidatesForJob: async () =>
            Promise.resolve([
              { fileId: FILE_ID_2, initialSharedVersion: 123, sealId: SEAL_ID_1, encryptedPocHex: ENCRYPTED_POC_HEX },
            ]),
        },
        specWalrusReader: { readBlob: async () => Promise.resolve(BUILT_SPEC.specBytes) },
        logger,
        sleep: async () => Promise.resolve(),
      });
      // the capped job is logged and skipped; the poll itself goes on to the other jobs
      await capSvc.pollOnce();
      assert.equal(capChain.voteTxCalls.length, 0);
      assert.ok(
        lines.some((l) => l.includes('"job_processing_failed"') && l.includes(DailySpendLimitError.name)),
      );
    } finally {
      await enclave.close();
    }
  });

  void it("discovers finalized PocBox for jobId, blocks copycat blob prefix (R2-01), and sanitizes logs", async () => {
    const sanitized = sanitizeLogMessage(
      `error with "encryptedPoc":"0x1234" and 0x${"ab".repeat(40)}`,
    );
    assert.ok(!sanitized.includes("0x1234"));
    assert.ok(!sanitized.includes("abababab"));

    const pocBoxPkg = SUI_TESTNET_DEFAULTS.pocBoxPackageId;
    const blobBytes = Array.from(
      Buffer.from(`${BLOB_ID.replace(/-/g, "+").replace(/_/g, "/")}=`, "base64"),
    );
    const fullSealId = buildPocBoxSealId(FILE_ID_1, new Uint8Array(16).fill(9));

    const encBytes = EncryptedObject.serialize({
      version: 0,
      packageId: pocBoxPkg,
      id: Buffer.from(fullSealId).toString("hex"),
      services: [[`0x${"73".repeat(32)}`, 1]],
      threshold: 1,
      encryptedShares: {
        BonehFranklinBLS12381: {
          nonce: new Uint8Array(96).fill(1),
          encryptedShares: [new Uint8Array(32).fill(2)],
          encryptedRandomness: new Uint8Array(32).fill(3),
        },
      },
      ciphertext: {
        Aes256Gcm: {
          blob: new Uint8Array([1, 2, 3, 4]),
          aad: null,
        },
      },
    }).toBytes();

    const source = new SuiWalrusPocSource({
      checkBlobDurability: async () => Promise.resolve({ durable: true, blobObjectId: "0x1", endEpoch: 9 }),
      suiClient: {
        async listEvents() {
          await Promise.resolve();
          return {
            events: [
              {
                eventType: `${pocBoxPkg}::poc_box::PocBoxFinalized`,
                transactionDigest: "FinalizeDigest",
                json: {
                  box_id: FILE_ID_1,
                  job_id: "7",
                  blob_id: blobBytes,
                  enclave: ENCLAVE_SUI,
                },
              },
              {
                // R2-01 Attack 2: copycat opens job 8 with FILE_ID_2 pointing to victim's blob.
                eventType: `${pocBoxPkg}::poc_box::PocBoxFinalized`,
                transactionDigest: "CopycatFinalizeDigest",
                json: {
                  box_id: FILE_ID_2,
                  job_id: "8",
                  blob_id: blobBytes,
                  enclave: ENCLAVE_SUI,
                },
              },
            ],
            hasNextPage: false,
            endCursor: null,
          };
        },
        async getObject({ objectId }) {
          await Promise.resolve();
          const boundJob = objectId === FILE_ID_1 ? "7" : "8";
          return {
            object: {
              type: `${pocBoxPkg}::poc_box::PocBox`,
              owner: { $kind: "Shared" as const, Shared: { initialSharedVersion: "777" } },
              json: {
                creator: `0x${"c7".repeat(32)}`,
                enclave: ENCLAVE_SUI,
                job_id: boundJob,
                blob_id: Buffer.from(blobBytes).toString("base64"),
              },
            },
          };
        },
      },
      walrusReader: {
        async readBlob() {
          await Promise.resolve();
          return encBytes;
        },
      },
      pocBoxPackageId: pocBoxPkg,
    });

    const candidates = await source.findCandidatesForJob({
      jobId: 7n,
      boxId: FILE_ID_1,
      enclaveSuiAddress: ENCLAVE_SUI,
      usedFileIds: {},      requireDurableBlob: true,
    });
    assert.equal(candidates.length, 1);
    const firstCandidate = candidates[0];
    assert.ok(firstCandidate !== undefined);
    assert.equal(firstCandidate.fileId, FILE_ID_1);
    assert.equal(firstCandidate.initialSharedVersion, 777);
    assert.equal(firstCandidate.sealId, `0x${Buffer.from(fullSealId).toString("hex")}`);

    // Copycat job 8 pointing at victim's blob (whose Seal ID starts with FILE_ID_1 != FILE_ID_2) is rejected.
    const copycatCandidates = await source.findCandidatesForJob({
      jobId: 8n,
      boxId: FILE_ID_2,
      enclaveSuiAddress: ENCLAVE_SUI,
      usedFileIds: {},      requireDurableBlob: true,
    });
    assert.equal(copycatCandidates.length, 0);

    // Chain binding map for R2-04.
    const bindings = await source.listFinalizedBoxBindings(ENCLAVE_SUI);
    assert.equal(bindings[FILE_ID_1], "7");
    assert.equal(bindings[FILE_ID_2], "8");
  });

  void it("reconstructs usedFileIds from chain when local state file is lost (R2-04)", async () => {
    const statePath = await makeTempStateFile();
    const privateKey = generatePrivateKey();
    const evmAddr = privateKeyToAccount(privateKey).address.toLowerCase() as Hex;
    const enclave = await startFakeEnclave({ pass: true, signingKey: privateKey }, evmAddr);
    try {
      const cfg = makeConfig(statePath, enclave.url);
      const chainState: MockChainState = {
        latestBlock: 100n,
        poolSpecUri: formatWalrusSpecUri(BLOB_ID),
        jobs: new Map([
          [
            "1",
            {
              id: 1n,
              client: POOL_ADDR,
              provider: WHITEHAT_ADDR,
              evaluator: EVALUATOR_ADDR,
              description: formatDescription(1n, BUILT_SPEC.specHash),
              budget: 1_000_000n,
              expiredAt: 9_999_999n,
              status: JobStatus.Submitted,
              hook: "0x0000000000000000000000000000000000000000",
              deliverable: BUILT_POC.deliverable,
              fundedAt: 100n,
            },
          ],
        ]),
        entries: new Map([
          ["1", { poolId: 1n, whitehat: WHITEHAT_ADDR, bond: 100_000n, fee: 10_000n, released: false }],
        ]),
        votedJobs: new Set(),
        voteTxCalls: [],
        releaseTxCalls: [],
        logRanges: [],
      };
      const { arcRead, arcWrite } = makeMockArc(chainState, cfg.arc);
      const { logger } = makeCapturedLogger();
      const pocSource: PocSource = {
        async listFinalizedBoxBindings() {
          await Promise.resolve();
          return { [FILE_ID_1]: "1" };
        },
        async findCandidatesForJob({ usedFileIds }) {
          await Promise.resolve();
          if (FILE_ID_1 in usedFileIds) return [];
          return [
            {
              fileId: FILE_ID_1,
              initialSharedVersion: 123,
              sealId: SEAL_ID_1,
              encryptedPocHex: ENCRYPTED_POC_HEX,
            },
          ];
        },
      };

      const svc1 = new EvaluatorHostService({
        config: cfg,
        enclaveIdentity: makeIdentity(evmAddr),
        arcRead,
        arcWrite,
        enclaveClient: new EnclaveHttpClient(cfg.host.enclaveBaseUrl, 5000),
        sealFetcher: { fetchKeys: async () => Promise.resolve(SEAL_RESPONSES_HEX) },
        pocSource,
        specWalrusReader: { readBlob: async () => Promise.resolve(BUILT_SPEC.specBytes) },
        logger,
        sleep: async () => Promise.resolve(),
      });
      await svc1.pollOnce();
      assert.equal(enclave.evalCalls.count, 1);

      // Simulate losing local state.json, then restart service from scratch.
      await rm(statePath, { force: true });

      const svc2 = new EvaluatorHostService({
        config: cfg,
        enclaveIdentity: makeIdentity(evmAddr),
        arcRead,
        arcWrite,
        enclaveClient: new EnclaveHttpClient(cfg.host.enclaveBaseUrl, 5000),
        sealFetcher: { fetchKeys: async () => Promise.resolve(SEAL_RESPONSES_HEX) },
        pocSource,
        specWalrusReader: { readBlob: async () => Promise.resolve(BUILT_SPEC.specBytes) },
        logger,
        sleep: async () => Promise.resolve(),
      });
      await svc2.pollOnce();
      assert.equal(enclave.evalCalls.count, 1);

      const rebuiltState = await loadHostState(statePath, cfg.host.arcStartBlock);
      assert.equal(rebuiltState.usedFileIds[FILE_ID_1], "1");
    } finally {
      await enclave.close();
    }
  });
});

function makeHandoverChain(): MockChainState {
  return {
    latestBlock: 150n,
    poolSpecUri: formatWalrusSpecUri(BLOB_ID),
    jobs: new Map([
      [
        "7",
        {
          id: 7n,
          client: POOL_ADDR,
          provider: WHITEHAT_ADDR,
          evaluator: EVALUATOR_ADDR,
          description: formatDescription(1n, BUILT_SPEC.specHash),
          budget: 1_000_000n,
          expiredAt: 9_999_999n,
          status: JobStatus.Submitted,
          hook: "0x0000000000000000000000000000000000000000",
          deliverable: BUILT_POC.deliverable,
          fundedAt: 100n,
        },
      ],
    ]),
    entries: new Map([["7", { poolId: 1n, whitehat: WHITEHAT_ADDR, bond: 100_000n, fee: 10_000n, released: false }]]),
    votedJobs: new Set(),
    voteTxCalls: [],
    releaseTxCalls: [],
    logRanges: [],
    settledKeys: new Map(),
  };
}

const SPONSOR_SUI = `0x${"5a".repeat(32)}`;
const SPONSOR_GAS: PreparedGas = {
  gasSponsor: SPONSOR_SUI,
  gasObjects: [{ objectId: `0x${"9a".repeat(32)}`, version: 7, digest: "11111111111111111111111111111111" }],
  gasPrice: 1000,
  gasBudget: 50_000_000,
  expirationEpoch: 901,
};

interface FakeSponsor extends HandoverSponsor {
  readonly cosignCalls: { txBytes: string; signature: string; expected: ExpectedHandoverTx }[];
  failPrepareTimes: number;
}

function makeFakeSponsor(): FakeSponsor {
  const sponsor: FakeSponsor = {
    address: SPONSOR_SUI,
    cosignCalls: [],
    failPrepareTimes: 0,
    async prepareGas() {
      await Promise.resolve();
      if (sponsor.failPrepareTimes > 0) {
        sponsor.failPrepareTimes -= 1;
        throw new HandoverSponsorError("gas sponsor balance is below the handover gas budget", false);
      }
      return SPONSOR_GAS;
    },
    async cosignAndExecute(txBytes, signature, expected) {
      await Promise.resolve();
      sponsor.cosignCalls.push({ txBytes, signature, expected });
      return "SuiHandoverDigest";
    },
  };
  return sponsor;
}

async function makeHandoverService(
  behavior: FakeEnclaveBehavior,
  sponsor: HandoverSponsor | undefined,
  verdictPublisher?: VerdictPublisher,
) {
  const key = generatePrivateKey();
  const evmAddr = privateKeyToAccount(key).address.toLowerCase() as Hex;
  const enclave = await startFakeEnclave({ ...behavior, signingKey: key }, evmAddr);
  const statePath = await makeTempStateFile();
  const cfg = makeConfig(statePath, enclave.url);
  const chainState = makeHandoverChain();
  const { arcRead, arcWrite } = makeMockArc(chainState, cfg.arc);
  const { logger, lines } = makeCapturedLogger();
  const durabilityRequired: boolean[] = [];
  const svc = new EvaluatorHostService({
    config: cfg,
    enclaveIdentity: makeIdentity(evmAddr),
    arcRead,
    arcWrite,
    enclaveClient: new EnclaveHttpClient(cfg.host.enclaveBaseUrl, 5000),
    sealFetcher: { fetchKeys: async () => Promise.resolve(SEAL_RESPONSES_HEX) },
    pocSource: {
      findCandidatesForJob: async (q) => {
        durabilityRequired.push(q.requireDurableBlob);
        return Promise.resolve([
          { fileId: FILE_ID_1, initialSharedVersion: 123, sealId: SEAL_ID_1, encryptedPocHex: ENCRYPTED_POC_HEX },
        ]);
      },
    },
    specWalrusReader: { readBlob: async () => Promise.resolve(BUILT_SPEC.specBytes) },
    logger,
    ...(sponsor === undefined ? {} : { handoverSponsor: sponsor }),
    ...(verdictPublisher === undefined ? {} : { verdictPublisher }),
    sleep: async () => Promise.resolve(),
  });
  return { svc, enclave, chainState, statePath, cfg, lines, durabilityRequired, key, evmAddr };
}

void describe("EvaluatorHostService handover after payment", () => {
  void it("hands the paid PoC over once, with the sponsor's gas, and records the Sui digest", async () => {
    const sponsor = makeFakeSponsor();
    const { svc, enclave, chainState, statePath, cfg, lines, durabilityRequired } = await makeHandoverService(
      { pass: true },
      sponsor,
    );
    try {
      await svc.pollOnce();
      assert.deepEqual(chainState.releaseTxCalls, [7n]);
      assert.equal(enclave.handoverBodies.length, 1);
      // the blob is checked before evaluating, never before handing a paid PoC over
      assert.deepEqual(durabilityRequired, [true, false]);
      const body = enclave.handoverBodies[0];
      assert.equal(body?.jobId, "7");
      assert.equal(body.fileId, FILE_ID_1);
      assert.equal(body.specJson, BUILT_SPEC.specJson);
      assert.equal(body.gasSponsor, SPONSOR_SUI);
      assert.deepEqual(body.gasObjects, SPONSOR_GAS.gasObjects);
      assert.equal(body.gasBudget, SPONSOR_GAS.gasBudget);
      assert.equal(body.expirationEpoch, SPONSOR_GAS.expirationEpoch);
      assert.equal(sponsor.cosignCalls.length, 1);
      assert.equal(sponsor.cosignCalls[0]?.txBytes, HANDOVER_TX_B64);
      assert.equal(sponsor.cosignCalls[0].signature, HANDOVER_SIG_B64);
      assert.equal(sponsor.cosignCalls[0].expected.enclaveSuiAddress, ENCLAVE_SUI);
      assert.equal(sponsor.cosignCalls[0].expected.pocBoxPackageId, cfg.sui.pocBoxPackageId);

      const saved = await loadHostState(statePath, cfg.host.arcStartBlock);
      assert.equal(saved.completedJobs["7"]?.handoverDigest, "SuiHandoverDigest");
      assert.ok(lines.some((l) => l.includes("handover_submitted")));

      await svc.pollOnce();
      assert.equal(enclave.handoverBodies.length, 1);
      assert.equal(sponsor.cosignCalls.length, 1);
    } finally {
      await enclave.close();
    }
  });

  void it("never hands over a rejected PoC", async () => {
    const sponsor = makeFakeSponsor();
    const { svc, enclave, chainState } = await makeHandoverService({ pass: false }, sponsor);
    try {
      await svc.pollOnce();
      await svc.pollOnce();
      assert.deepEqual(chainState.releaseTxCalls, [7n]);
      assert.equal(enclave.handoverBodies.length, 0);
      assert.equal(sponsor.cosignCalls.length, 0);
    } finally {
      await enclave.close();
    }
  });

  void it("records an enclave refusal once and does not retry it", async () => {
    const sponsor = makeFakeSponsor();
    const { svc, enclave, statePath, cfg } = await makeHandoverService(
      { pass: true, handoverHttpStatus: 400 },
      sponsor,
    );
    try {
      await svc.pollOnce();
      await svc.pollOnce();
      assert.equal(enclave.handoverBodies.length, 1);
      assert.equal(sponsor.cosignCalls.length, 0);
      const saved = await loadHostState(statePath, cfg.host.arcStartBlock);
      assert.match(saved.completedJobs["7"]?.handoverError ?? "", /Enclave HTTP 400/);
      assert.equal(saved.completedJobs["7"]?.handoverDigest, undefined);
    } finally {
      await enclave.close();
    }
  });

  void it("retries a handover the enclave could not finish because a dependency failed", async () => {
    const sponsor = makeFakeSponsor();
    const { svc, enclave, statePath, cfg, lines } = await makeHandoverService(
      { pass: true, handoverHttpStatus: 503 },
      sponsor,
    );
    try {
      await svc.pollOnce();
      await svc.pollOnce();
      assert.ok(enclave.handoverBodies.length >= 2);
      const saved = await loadHostState(statePath, cfg.host.arcStartBlock);
      assert.equal(saved.completedJobs["7"]?.handoverError, undefined);
      assert.ok(lines.some((l) => l.includes("handover_retry_later")));
    } finally {
      await enclave.close();
    }
  });

  void it("still hands over a paid job when another job fails in the same poll", async () => {
    const sponsor = makeFakeSponsor();
    const { svc, enclave, chainState, statePath, cfg, lines } = await makeHandoverService({ pass: true }, sponsor);
    // job 8 has a pool entry but no escrow job, so processing it throws
    chainState.entries.set("8", { poolId: 1n, whitehat: WHITEHAT_ADDR, bond: 100_000n, fee: 10_000n, released: false });
    try {
      await svc.pollOnce();
      assert.ok(lines.some((l) => l.includes('"job_processing_failed"') && l.includes('"jobId":"8"')));
      const saved = await loadHostState(statePath, cfg.host.arcStartBlock);
      assert.equal(saved.completedJobs["7"]?.handoverDigest, "SuiHandoverDigest");
    } finally {
      await enclave.close();
    }
  });

  void it("retries a handover that failed for lack of sponsor gas", async () => {
    const sponsor = makeFakeSponsor();
    sponsor.failPrepareTimes = 1;
    const { svc, enclave, statePath, cfg } = await makeHandoverService({ pass: true }, sponsor);
    try {
      await svc.pollOnce();
      let saved = await loadHostState(statePath, cfg.host.arcStartBlock);
      assert.equal(saved.completedJobs["7"]?.handoverError, undefined);
      assert.equal(sponsor.cosignCalls.length, 0);
      // only the evaluation opened a Seal session: none is opened while there is no gas for the handover
      assert.equal(enclave.initCalls.count, 1);

      await svc.pollOnce();
      saved = await loadHostState(statePath, cfg.host.arcStartBlock);
      assert.equal(saved.completedJobs["7"]?.handoverDigest, "SuiHandoverDigest");
      assert.equal(enclave.initCalls.count, 2);
      assert.equal(enclave.handoverBodies.length, 1);
    } finally {
      await enclave.close();
    }
  });

  void it("does not attempt a handover without a sponsor", async () => {
    const { svc, enclave } = await makeHandoverService({ pass: true }, undefined);
    try {
      await svc.pollOnce();
      assert.equal(enclave.handoverBodies.length, 0);
    } finally {
      await enclave.close();
    }
  });
});

function makeFakePublisher(failTimes = 0) {
  const published: Uint8Array[] = [];
  let failuresLeft = failTimes;
  const publisher: VerdictPublisher = {
    async publish(bytes) {
      await Promise.resolve();
      if (failuresLeft > 0) {
        failuresLeft -= 1;
        throw new Error("walrus upload relay unavailable");
      }
      published.push(bytes);
      return { blobId: "VerdictBlobId", blobObjectId: `0x${"b0".repeat(32)}` };
    },
  };
  return { publisher, published };
}

void describe("EvaluatorHostService public verdicts on Walrus", () => {
  void it("publishes the settled verdict with only the public fields, after the handover", async () => {
    const { publisher, published } = makeFakePublisher();
    const { svc, enclave, statePath, cfg, lines } = await makeHandoverService(
      { pass: true },
      makeFakeSponsor(),
      publisher,
    );
    try {
      await svc.pollOnce();
      assert.equal(enclave.handoverBodies.length, 1);
      assert.equal(published.length, 1);
      const artifact = JSON.parse(new TextDecoder().decode(published[0])) as Record<string, unknown>;
      assert.deepEqual(Object.keys(artifact), [...VERDICT_ARTIFACT_FIELDS]);
      assert.equal(artifact.jobId, "7");
      const saved = await loadHostState(statePath, cfg.host.arcStartBlock);
      assert.deepEqual(saved.publishedVerdicts["7"], { blobId: "VerdictBlobId", blobObjectId: `0x${"b0".repeat(32)}` });
      assert.deepEqual(saved.unpublishedVerdicts, {});
      assert.equal(saved.dailyVerdicts.count, 1);
      assert.ok(lines.some((l) => l.includes('"verdict_published"') && l.includes("VerdictBlobId")));

      await svc.pollOnce();
      assert.equal(published.length, 1);
    } finally {
      await enclave.close();
    }
  });

  void it("keeps the verdict when Walrus fails, without holding back the handover, and retries", async () => {
    const { publisher, published } = makeFakePublisher(1);
    const { svc, enclave, statePath, cfg, lines } = await makeHandoverService(
      { pass: true },
      makeFakeSponsor(),
      publisher,
    );
    try {
      await svc.pollOnce();
      let saved = await loadHostState(statePath, cfg.host.arcStartBlock);
      assert.equal(saved.completedJobs["7"]?.handoverDigest, "SuiHandoverDigest");
      assert.ok("7" in saved.unpublishedVerdicts);
      assert.ok(lines.some((l) => l.includes('"verdict_publish_failed"')));

      await svc.pollOnce();
      saved = await loadHostState(statePath, cfg.host.arcStartBlock);
      assert.equal(published.length, 1);
      assert.ok("7" in saved.publishedVerdicts);
      assert.equal(saved.dailyVerdicts.count, 2);
    } finally {
      await enclave.close();
    }
  });

  void it("never publishes a verdict Arc did not settle", async () => {
    const { publisher, published } = makeFakePublisher(1);
    const { svc, enclave, chainState, statePath, cfg, lines } = await makeHandoverService(
      { pass: true },
      makeFakeSponsor(),
      publisher,
    );
    try {
      await svc.pollOnce();
      chainState.settledKeys?.set("7", settledKeyFor(false, `0x${"99".repeat(32)}`));
      await svc.pollOnce();
      const saved = await loadHostState(statePath, cfg.host.arcStartBlock);
      assert.equal(published.length, 0);
      assert.deepEqual(saved.unpublishedVerdicts, {});
      assert.equal(saved.publishedVerdicts["7"], undefined);
      assert.ok(lines.some((l) => l.includes('"verdict_not_published"') && l.includes("not the one settled on Arc")));
    } finally {
      await enclave.close();
    }
  });

  void it("waits while Arc has not settled the job", async () => {
    const { publisher, published } = makeFakePublisher();
    const { svc, enclave, chainState, statePath, cfg } = await makeHandoverService(
      { pass: true },
      makeFakeSponsor(),
      publisher,
    );
    try {
      delete chainState.settledKeys;
      await svc.pollOnce();
      const saved = await loadHostState(statePath, cfg.host.arcStartBlock);
      assert.equal(published.length, 0);
      assert.ok("7" in saved.unpublishedVerdicts);
    } finally {
      await enclave.close();
    }
  });

  void it("stops at the daily cap and keeps the verdict for the next day", async () => {
    const { publisher, published } = makeFakePublisher();
    const { svc, enclave, statePath, cfg } = await makeHandoverService(
      { pass: true },
      makeFakeSponsor(),
      publisher,
    );
    try {
      const initial = await loadHostState(statePath, cfg.host.arcStartBlock);
      initial.dailyVerdicts = { dateUtc: new Date().toISOString().slice(0, 10), count: cfg.host.maxDailyVerdicts };
      await saveHostState(statePath, initial);
      await svc.pollOnce();
      const saved = await loadHostState(statePath, cfg.host.arcStartBlock);
      assert.equal(published.length, 0);
      assert.ok("7" in saved.unpublishedVerdicts);
      assert.equal(saved.dailyVerdicts.count, cfg.host.maxDailyVerdicts);
    } finally {
      await enclave.close();
    }
  });

  void it("uploads at most one verdict per poll", async () => {
    const { publisher, published } = makeFakePublisher();
    const { svc, enclave, chainState, statePath, cfg, key, evmAddr } = await makeHandoverService(
      { pass: true },
      makeFakeSponsor(),
      publisher,
    );
    try {
      const initial = await loadHostState(statePath, cfg.host.arcStartBlock);
      for (const jobId of ["8", "9"]) {
        const verdict = buildPublicVerdict({
          jobId,
          specHash: BUILT_SPEC.specHash,
          deliverable: BUILT_POC.deliverable,
          enclaveEvmAddress: evmAddr,
          result: { broken: true, assets: [{ asset: "native", scopeLoss: 1n, attackerGain: 1n }], trace: [] },
        });
        const descriptionHash = keccak256(stringToBytes(`job ${jobId}`));
        const { verdictHash } = serializeCanonicalVerdict(verdict);
        const signature = await privateKeyToAccount(key).signTypedData({
          domain: {
            name: EIP712_DOMAIN_NAME,
            version: EIP712_DOMAIN_VERSION,
            chainId: cfg.arc.chainId,
            verifyingContract: cfg.arc.blindEvaluatorAddress,
          },
          types: BLIND_EVALUATOR_VERDICT_TYPES,
          primaryType: "Verdict",
          message: { jobId: BigInt(jobId), deliverable: BUILT_POC.deliverable, descriptionHash, pass: true, verdictHash },
        });
        initial.unpublishedVerdicts[jobId] = buildVerdictArtifact({
          chainId: cfg.arc.chainId,
          verifyingContract: cfg.arc.blindEvaluatorAddress,
          verdict,
          descriptionHash,
          signature,
        });
        chainState.settledKeys?.set(jobId, settledKeyFor(true, verdictHash));
      }
      await saveHostState(statePath, initial);

      await svc.pollOnce();
      assert.equal(published.length, 1);
      await svc.pollOnce();
      assert.equal(published.length, 2);
      await svc.pollOnce();
      assert.equal(published.length, 3);
      const saved = await loadHostState(statePath, cfg.host.arcStartBlock);
      assert.deepEqual(Object.keys(saved.publishedVerdicts).sort(), ["7", "8", "9"]);
    } finally {
      await enclave.close();
    }
  });
});
