import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  decodeFunctionData,
  encodeFunctionData,
  encodeEventTopics,
  encodeAbiParameters,
  type Hex,
  type Log,
  type TransactionReceipt,
} from "viem";
import {
  ARC_TESTNET_DEFAULTS,
  AGENTIC_ESCROW_ABI,
  ArcReadClient,
  ArcWriteClient,
  BOUNTY_POOL_ABI,
  MULTICALL3_FROM_ABI,
  extractSubmittedBoxId,
  type ArcEnvironmentConfig,
  type ArcPublicClientLike,
  type ArcWalletClientLike,
} from "../src/index.ts";

const ARC_CFG: ArcEnvironmentConfig = {
  rpcUrl: "https://rpc.example.invalid",
  chainId: ARC_TESTNET_DEFAULTS.chainId,
  usdcAddress: ARC_TESTNET_DEFAULTS.usdcAddress,
  multicall3FromAddress: ARC_TESTNET_DEFAULTS.multicall3FromAddress,
  escrowAddress: "0x0000000000000000000000000000000000000101",
  blindEvaluatorAddress: "0x0000000000000000000000000000000000000102",
  bountyPoolAddress: "0x0000000000000000000000000000000000000103",
  maxLogBlockRange: 10_000n,
  minMaxFeePerGasWei: 20_000_000_000n,
};

void describe("ArcReadClient and ArcWriteClient", () => {
  void it("chunks log queries into <= 10,000-block ranges", async () => {
    const ranges: { from: bigint; to: bigint }[] = [];
    const mockPub: ArcPublicClientLike = {
      async getBlockNumber() {
        await Promise.resolve();
        return 25_000n;
      },
      async readContract() {
        await Promise.resolve();
        return 0n;
      },
      async getLogs({ fromBlock, toBlock }) {
        await Promise.resolve();
        ranges.push({ from: fromBlock, to: toBlock });
        return [];
      },
      async getTransaction() {
        await Promise.resolve();
        throw new Error("unused");
      },
      async waitForTransactionReceipt() {
        await Promise.resolve();
        throw new Error("unused");
      },
    };

    const read = new ArcReadClient(mockPub, ARC_CFG);
    const logs = await read.getEntryOpenedLogs(0n, 25_000n);
    assert.equal(logs.length, 0);
    assert.deepEqual(ranges, [
      { from: 0n, to: 9999n },
      { from: 10_000n, to: 19_999n },
      { from: 20_000n, to: 25_000n },
    ]);
  });

  void it("batches open + submit via Multicall3From with predicted jobId and parses events", async () => {
    const whitehat: Hex = "0x0000000000000000000000000000000000000201";
    const deliverable: Hex = `0x${"aa".repeat(32)}`;
    const writes: { address: Hex; functionName: string; args?: readonly unknown[]; maxFeePerGas?: bigint }[] = [];

    const entryOpenedEvent = BOUNTY_POOL_ABI.find((x) => x.type === "event" && x.name === "EntryOpened");
    const jobSubmittedEvent = AGENTIC_ESCROW_ABI.find((x) => x.type === "event" && x.name === "JobSubmitted");
    assert.ok(entryOpenedEvent !== undefined && jobSubmittedEvent !== undefined);

    const mockLogs: Log[] = [
      {
        address: ARC_CFG.bountyPoolAddress,
        topics: encodeEventTopics({
          abi: BOUNTY_POOL_ABI,
          eventName: "EntryOpened",
          args: { poolId: 1n, jobId: 8n, whitehat },
        }) as [`0x${string}`, ...`0x${string}`[]],
        data: "0x",
        blockHash: `0x${"00".repeat(32)}`,
        blockNumber: 100n,
        logIndex: 0,
        removed: false,
        transactionHash: `0x${"12".repeat(32)}`,
        transactionIndex: 0,
      },
      {
        address: ARC_CFG.escrowAddress,
        topics: encodeEventTopics({
          abi: AGENTIC_ESCROW_ABI,
          eventName: "JobSubmitted",
          args: { jobId: 8n, provider: whitehat },
        }) as [`0x${string}`, ...`0x${string}`[]],
        data: encodeAbiParameters([{ type: "bytes32" }], [deliverable]),
        blockHash: `0x${"00".repeat(32)}`,
        blockNumber: 100n,
        logIndex: 1,
        removed: false,
        transactionHash: `0x${"12".repeat(32)}`,
        transactionIndex: 0,
      },
    ];

    const mockPub: ArcPublicClientLike = {
      async getBlockNumber() {
        await Promise.resolve();
        return 100n;
      },
      async readContract({ functionName }) {
        await Promise.resolve();
        if (functionName === "pools") {
          return [whitehat, `0x${"11".repeat(32)}`, 1_000_000n, 100_000n, 10_000n, 1_000_000n, 10_000n, 999999n, 3600, 1, 0, 0];
        }
        if (functionName === "allowance") return 0n;
        if (functionName === "jobCount") return 7n;
        throw new Error(`unexpected readContract ${functionName}`);
      },
      async getLogs() {
        await Promise.resolve();
        return [];
      },
      async getTransaction() {
        await Promise.resolve();
        throw new Error("unused");
      },
      async waitForTransactionReceipt({ hash }) {
        await Promise.resolve();
        return {
          blockHash: `0x${"00".repeat(32)}`,
          blockNumber: 100n,
          contractAddress: null,
          cumulativeGasUsed: 100_000n,
          effectiveGasPrice: 20_000_000_000n,
          from: whitehat,
          gasUsed: 100_000n,
          logs: mockLogs,
          logsBloom: `0x${"00".repeat(256)}`,
          status: "success",
          to: ARC_CFG.multicall3FromAddress,
          transactionHash: hash,
          transactionIndex: 0,
          type: "eip1559",
        } as TransactionReceipt;
      },
    };

    const mockWallet: ArcWalletClientLike = {
      account: { address: whitehat },
      async writeContract(params) {
        await Promise.resolve();
        writes.push(params);
        const txHash: Hex = `0x${"ab".repeat(32)}`;
        return txHash;
      },
    };

    const write = new ArcWriteClient(new ArcReadClient(mockPub, ARC_CFG), mockWallet);
    const boxId: Hex = `0x${"b0".repeat(32)}`;
    await assert.rejects(write.openAndSubmitViaMulticall3From(1n, deliverable, "0x1234"));
    const res = await write.openAndSubmitViaMulticall3From(1n, deliverable, boxId);

    assert.equal(res.jobId, 8n);
    assert.equal(writes.length, 2);
    const firstWrite = writes[0];
    const secondWrite = writes[1];
    assert.ok(firstWrite !== undefined && secondWrite !== undefined);
    assert.equal(firstWrite.functionName, "approve");
    assert.equal(secondWrite.address, ARC_CFG.multicall3FromAddress);
    assert.equal(secondWrite.functionName, "aggregate3");
    assert.equal(secondWrite.maxFeePerGas, ARC_CFG.minMaxFeePerGasWei);

    const calls = (secondWrite.args?.[0] ?? []) as readonly {
      target: Hex;
      allowFailure: boolean;
      callData: Hex;
    }[];
    assert.equal(calls.length, 2);
    const call0 = calls[0];
    const call1 = calls[1];
    assert.ok(call0 !== undefined && call1 !== undefined);
    assert.equal(call0.target, ARC_CFG.bountyPoolAddress);
    assert.equal(call0.allowFailure, false);
    const decodedOpen = decodeFunctionData({ abi: BOUNTY_POOL_ABI, data: call0.callData });
    assert.equal(decodedOpen.functionName, "open");
    assert.deepEqual(decodedOpen.args, [1n]);

    assert.equal(call1.target, ARC_CFG.escrowAddress);
    const decodedSubmit = decodeFunctionData({ abi: AGENTIC_ESCROW_ABI, data: call1.callData });
    assert.equal(decodedSubmit.functionName, "submit");
    assert.deepEqual(decodedSubmit.args, [8n, deliverable, boxId]);
    assert.equal(MULTICALL3_FROM_ABI[0].name, "aggregate3");
  });
});

void describe("R2-08: PocBox named in the provider's own submit", () => {
  const box: Hex = `0x${"b0".repeat(32)}`;
  const deliverable: Hex = `0x${"de".repeat(32)}`;
  const submit = (jobId: bigint, opt: Hex): Hex =>
    encodeFunctionData({ abi: AGENTIC_ESCROW_ABI, functionName: "submit", args: [jobId, deliverable, opt] });
  const open: Hex = encodeFunctionData({ abi: BOUNTY_POOL_ABI, functionName: "open", args: [1n] });
  const multicall = (calls: readonly { target: Hex; callData: Hex }[]): Hex =>
    encodeFunctionData({
      abi: MULTICALL3_FROM_ABI,
      functionName: "aggregate3",
      args: [calls.map((c) => ({ ...c, allowFailure: false }))],
    });

  void it("reads the box from open+submit through Multicall3From", () => {
    const input = multicall([
      { target: ARC_CFG.bountyPoolAddress, callData: open },
      { target: ARC_CFG.escrowAddress, callData: submit(8n, box) },
    ]);
    assert.equal(extractSubmittedBoxId({ to: ARC_CFG.multicall3FromAddress, input }, 8n, ARC_CFG), box);
  });

  void it("reads the box from a direct submit to the escrow", () => {
    assert.equal(extractSubmittedBoxId({ to: ARC_CFG.escrowAddress, input: submit(8n, box) }, 8n, ARC_CFG), box);
  });

  void it("fails closed on another job, two submits, empty or zero box, or an unknown router", () => {
    const other: Hex = `0x${"c0".repeat(32)}`;
    const two = multicall([
      { target: ARC_CFG.escrowAddress, callData: submit(8n, box) },
      { target: ARC_CFG.escrowAddress, callData: submit(8n, other) },
    ]);
    assert.equal(extractSubmittedBoxId({ to: ARC_CFG.escrowAddress, input: submit(9n, box) }, 8n, ARC_CFG), null);
    assert.equal(extractSubmittedBoxId({ to: ARC_CFG.multicall3FromAddress, input: two }, 8n, ARC_CFG), null);
    assert.equal(extractSubmittedBoxId({ to: ARC_CFG.escrowAddress, input: submit(8n, "0x") }, 8n, ARC_CFG), null);
    assert.equal(
      extractSubmittedBoxId({ to: ARC_CFG.escrowAddress, input: submit(8n, `0x${"00".repeat(32)}`) }, 8n, ARC_CFG),
      null,
    );
    assert.equal(
      extractSubmittedBoxId({ to: "0x00000000000000000000000000000000000000ee", input: submit(8n, box) }, 8n, ARC_CFG),
      null,
    );
    assert.equal(extractSubmittedBoxId({ to: null, input: submit(8n, box) }, 8n, ARC_CFG), null);
  });

  void it("ignores a transaction not sent by the provider of the JobSubmitted log", async () => {
    const provider: Hex = "0x0000000000000000000000000000000000000202";
    const stranger: Hex = "0x0000000000000000000000000000000000000203";
    let from: Hex = stranger;
    const pub: ArcPublicClientLike = {
      getBlockNumber: () => Promise.resolve(1n),
      readContract: () => Promise.reject(new Error("unused")),
      getLogs: () => Promise.resolve([]),
      waitForTransactionReceipt: () => Promise.reject(new Error("unused")),
      getTransaction: () => Promise.resolve({ from, to: ARC_CFG.escrowAddress, input: submit(8n, box) }),
    };
    const read = new ArcReadClient(pub, ARC_CFG);
    const txHash: Hex = `0x${"12".repeat(32)}`;
    const ev = { jobId: 8n, provider, transactionHash: txHash, blockNumber: 1n };
    assert.equal(await read.getSubmittedBoxId(ev), null);
    from = provider;
    assert.equal(await read.getSubmittedBoxId(ev), box);
  });

  void it("reads the settled verdict key and refuses a malformed one", async () => {
    let answer: unknown = `0x${"AB".repeat(32)}`;
    const calls: unknown[] = [];
    const mockPub: ArcPublicClientLike = {
      getBlockNumber: async () => Promise.resolve(0n),
      async readContract({ functionName, args }) {
        await Promise.resolve();
        calls.push([functionName, args]);
        return answer;
      },
      getLogs: async () => Promise.resolve([]),
      getTransaction: async () => Promise.reject(new Error("unused")),
      waitForTransactionReceipt: async () => Promise.reject(new Error("unused")),
    };
    const read = new ArcReadClient(mockPub, ARC_CFG);
    assert.equal(await read.getSettledKey(3n), `0x${"ab".repeat(32)}`);
    assert.deepEqual(calls, [["settledKey", [3n]]]);
    answer = "0x1234";
    await assert.rejects(read.getSettledKey(3n), /invalid value/);
  });
});
