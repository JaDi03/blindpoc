import type {
  BlindPoCDataSource,
  DemoRunResponse,
  JobRecord,
  MockMode,
  PublicVerdict,
  ScenarioId,
  SignedVerdictBundle,
} from "./types.ts";
import {
  BLIND_EVALUATOR_DOMAIN_DEFAULTS,
  canonicalizeVerdict,
  verifyVerdictBundle,
} from "./verdict-crypto.ts";

const MOCK_ENCLAVE_ADDRESS =
  "0x3A72045ecB78436118F52249876066328b571E3C" as const;
const MOCK_VERIFYING_CONTRACT =
  "0x111111111111111111111111111111111111BEeF" as const;
const MOCK_SPEC_HASH =
  "0xabababababababababababababababababababababababababababababababab" as const;
const MOCK_DESCRIPTION =
  `blindpoc pool 1 spec ${MOCK_SPEC_HASH}` as const;
const MOCK_DESCRIPTION_HASH =
  "0xc6d374f8cfa9bd3634811fc89b40a902f194a7de0c5ba75171a35123f25f1736" as const;

const verdict101: PublicVerdict = {
  jobId: "101",
  specHash: MOCK_SPEC_HASH,
  deliverable:
    "0x0ded3573238ca4718d19deb472bc370082bc4807e62217cfcba709e8e573a494",
  pass: true,
  targetBalance: "0",
  totalClaims: "1000000",
  attackerProfit: "1000000",
  trace: [
    { index: 0, phase: "setup", ok: true, gasUsed: 142100 },
    { index: 1, phase: "exploit", ok: true, gasUsed: 98420 },
    { index: 2, phase: "invariant", ok: false, gasUsed: 21400 },
  ],
  enclaveAddress: MOCK_ENCLAVE_ADDRESS,
};

const bundle101: SignedVerdictBundle = {
  domain: {
    ...BLIND_EVALUATOR_DOMAIN_DEFAULTS,
    verifyingContract: MOCK_VERIFYING_CONTRACT,
  },
  description: MOCK_DESCRIPTION,
  verdict: verdict101,
  verdictJson: canonicalizeVerdict(verdict101),
  verdictHash:
    "0x2c92ca4e52ebdd2f9da7d5b4930eacb22fa45855e53150bc6a95ae397532ec5a",
  descriptionHash: MOCK_DESCRIPTION_HASH,
  signature:
    "0x98271f01fe07d60dfc54fda68dd3f21679a5699a7b89077e3d7b4204026ecd9221f46342950832a8837623b14cd02a0b11736f15d5204266976ada8b61c0ab4f1c",
};

const verdict102: PublicVerdict = {
  jobId: "102",
  specHash: MOCK_SPEC_HASH,
  deliverable:
    "0x9f91dd5979b993279c7239325eb412f5a306f3ab264bb8f207b0959765d3a62d",
  pass: false,
  targetBalance: "1000000",
  totalClaims: "1000000",
  attackerProfit: "0",
  trace: [
    { index: 0, phase: "setup", ok: true, gasUsed: 142100 },
    { index: 1, phase: "exploit", ok: false, gasUsed: 44120 },
    { index: 2, phase: "invariant", ok: true, gasUsed: 21400 },
  ],
  enclaveAddress: MOCK_ENCLAVE_ADDRESS,
};

const bundle102: SignedVerdictBundle = {
  domain: {
    ...BLIND_EVALUATOR_DOMAIN_DEFAULTS,
    verifyingContract: MOCK_VERIFYING_CONTRACT,
  },
  description: MOCK_DESCRIPTION,
  verdict: verdict102,
  verdictJson: canonicalizeVerdict(verdict102),
  verdictHash:
    "0x22c680c33e01f81aef203b9d3f5a92cf957c4869463888614ab73d5a303b6b62",
  descriptionHash: MOCK_DESCRIPTION_HASH,
  signature:
    "0xd8a7c258080c0fec0d209b9ec708120036775ab4fdd301987e111f627df5401b2917eec63a59ed1bc1be9a0312884fbb901fee829103ea21c7ad10c47b5319051c",
};

const MOCK_JOBS: readonly JobRecord[] = [
  {
    id: "101",
    scenario: "exploit",
    targetName: "VulnerableVault",
    targetAddress: "0x2222222222222222222222222222222222222222",
    bountyUsdc: "1.00",
    clientAddress: "0x3333333333333333333333333333333333333333",
    providerAddress: "0x4444444444444444444444444444444444444444",
    lifecycleState: "HANDED_OVER",
    createdAt: "2026-12-07T18:10:00Z",
    steps: [
      {
        state: "FUNDED",
        label: "FUNDED",
        status: "done",
        timestamp: "18:10:04 UTC",
        chain: "arc",
        txHash:
          "0xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
        detail: "1.00 USDC locked in ERC-8183 escrow on Arc Testnet.",
      },
      {
        state: "SUBMITTED",
        label: "SUBMITTED",
        status: "done",
        timestamp: "18:10:19 UTC",
        chain: "arc",
        txHash:
          "0xb2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
        detail:
          "Whitehat stored the Seal-encrypted PoC in a Sui poc_box and committed deliverable sha256.",
      },
      {
        state: "EVALUATED",
        label: "EVALUATED",
        status: "done",
        timestamp: "18:10:22 UTC",
        chain: "enclave",
        txHash: null,
        detail:
          "Deterministic EVM runner broke vaultBalance >= totalLiability and signed EIP-712 verdict.",
      },
      {
        state: "PAID",
        label: "PAID",
        status: "done",
        timestamp: "18:10:29 UTC",
        chain: "arc",
        txHash:
          "0xc3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3",
        detail: "BlindEvaluator settled complete() and released 1.00 USDC to whitehat.",
      },
      {
        state: "HANDED_OVER",
        label: "HANDED OVER",
        status: "done",
        timestamp: "18:10:36 UTC",
        chain: "sui",
        txHash: "4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi",
        detail:
          "Enclave executed Sui poc_box::add_client for clientSuiAddress after confirming Completed status on Arc.",
      },
    ],
    bundle: bundle101,
    decryption: {
      allowed: true,
      recipientFileId:
        "0xd4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4",
      expectedSha256: verdict101.deliverable,
      plaintextSha256: verdict101.deliverable,
      reason: "Protocol decrypted PoC via Seal and matched sha256(plaintext) == deliverable.",
    },
  },
  {
    id: "102",
    scenario: "reject",
    targetName: "VulnerableVault",
    targetAddress: "0x2222222222222222222222222222222222222222",
    bountyUsdc: "1.00",
    clientAddress: "0x3333333333333333333333333333333333333333",
    providerAddress: "0x5555555555555555555555555555555555555555",
    lifecycleState: "REJECTED",
    createdAt: "2026-12-07T18:15:00Z",
    steps: [
      {
        state: "FUNDED",
        label: "FUNDED",
        status: "done",
        timestamp: "18:15:05 UTC",
        chain: "arc",
        txHash:
          "0xe5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5",
        detail: "1.00 USDC locked in ERC-8183 escrow on Arc Testnet.",
      },
      {
        state: "SUBMITTED",
        label: "SUBMITTED",
        status: "done",
        timestamp: "18:15:18 UTC",
        chain: "arc",
        txHash:
          "0xf6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6",
        detail:
          "Whitehat stored the Seal-encrypted PoC in a Sui poc_box and committed deliverable sha256.",
      },
      {
        state: "EVALUATED",
        label: "EVALUATED",
        status: "done",
        timestamp: "18:15:21 UTC",
        chain: "enclave",
        txHash: null,
        detail:
          "Deterministic EVM runner kept invariant intact (broken = false) and signed EIP-712 reject verdict.",
      },
      {
        state: "REJECTED",
        label: "REJECTED",
        status: "failed",
        timestamp: "18:15:28 UTC",
        chain: "arc",
        txHash:
          "0x1717171717171717171717171717171717171717171717171717171717171717",
        detail:
          "BlindEvaluator settled reject(); 1.00 USDC refunded to protocol and PoC remains private.",
      },
    ],
    bundle: bundle102,
    decryption: {
      allowed: false,
      recipientFileId:
        "0x2828282828282828282828282828282828282828282828282828282828282828",
      expectedSha256: verdict102.deliverable,
      plaintextSha256: null,
      reason: "Seal denied decryption because job settled as Rejected.",
    },
  },
];

export const mockDataSource: BlindPoCDataSource = {
  listJobs() {
    return Promise.resolve([...MOCK_JOBS]);
  },

  getJob(jobId: string) {
    if (!/^\d+$/.test(jobId)) {
      return Promise.resolve(null);
    }
    const found = MOCK_JOBS.find((job) => job.id === jobId) ?? null;
    return Promise.resolve(found);
  },

  runScenario(scenario: ScenarioId, mode: MockMode = "normal"): Promise<DemoRunResponse> {
    const rawScenario: string = scenario;
    if (rawScenario !== "exploit" && rawScenario !== "reject") {
      return Promise.resolve({
        kind: "error",
        status: 400,
        message: "Unsupported scenario. Only exploit or reject are allowed.",
      });
    }

    if (mode === "busy") {
      return Promise.resolve({
        kind: "busy",
        status: 409,
        activeJobId: "101",
        message:
          "Another demo run (Job #101) is currently active. Follow the live run or wait for settlement.",
      });
    }

    if (mode === "paused") {
      return Promise.resolve({
        kind: "paused",
        status: 503,
        message:
          "Demo runner is paused because testnet USDC or WAL balance is below the safety threshold. Past jobs remain verifiable.",
        fallbackJobIds: ["101", "102"],
      });
    }

    if (mode === "error") {
      return Promise.resolve({
        kind: "error",
        status: 500,
        message:
          "Temporary RPC or Seal key-server timeout while running the demo scenario.",
      });
    }

    const job =
      MOCK_JOBS.find((entry) => entry.scenario === scenario) ?? MOCK_JOBS[0];
    if (!job) {
      return Promise.resolve({
        kind: "error",
        status: 500,
        message: "Mock dataset is missing.",
      });
    }
    return Promise.resolve({ kind: "ok", job });
  },

  verifyVerdict(bundle: SignedVerdictBundle) {
    return verifyVerdictBundle(bundle);
  },
};
