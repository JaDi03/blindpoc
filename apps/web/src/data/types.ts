export type ScenarioId = "reject" | "exploit";

export type JobLifecycleState =
  | "FUNDED"
  | "SUBMITTED"
  | "EVALUATED"
  | "PAID"
  | "HANDED_OVER"
  | "REJECTED";

export type JobStepStatus = "done" | "active" | "pending" | "failed";

export interface StepRecord {
  state: JobLifecycleState;
  label: string;
  status: JobStepStatus;
  timestamp: string | null;
  chain: "arc" | "sui" | "enclave";
  txHash: string | null;
  detail: string;
}

export interface TraceStep {
  index: number;
  phase: "setup" | "exploit" | "invariant";
  ok: boolean;
  gasUsed: number;
}

export interface PublicVerdict {
  jobId: string;
  specHash: `0x${string}`;
  deliverable: `0x${string}`;
  pass: boolean;
  targetBalance: string;
  totalClaims: string;
  attackerProfit: string;
  trace: TraceStep[];
  enclaveAddress: `0x${string}`;
}

export interface Eip712DomainConfig {
  name: string;
  version: string;
  chainId: number;
  verifyingContract: `0x${string}`;
}

export interface SignedVerdictBundle {
  domain: Eip712DomainConfig;
  description: string;
  verdict: PublicVerdict;
  verdictJson: string;
  verdictHash: `0x${string}`;
  descriptionHash: `0x${string}`;
  signature: `0x${string}`;
}

export interface DecryptionResult {
  allowed: boolean;
  recipientFileId: string;
  plaintextSha256: `0x${string}` | null;
  expectedSha256: `0x${string}`;
  reason: string;
}

export interface JobRecord {
  id: string;
  scenario: ScenarioId;
  targetName: string;
  targetAddress: `0x${string}`;
  bountyUsdc: string;
  clientAddress: `0x${string}`;
  providerAddress: `0x${string}`;
  lifecycleState: JobLifecycleState;
  createdAt: string;
  steps: StepRecord[];
  bundle: SignedVerdictBundle;
  decryption: DecryptionResult;
}

export type MockMode = "normal" | "busy" | "paused" | "error";

export type DemoRunResponse =
  | { kind: "ok"; job: JobRecord }
  | { kind: "busy"; status: 409; activeJobId: string; message: string }
  | { kind: "paused"; status: 503; message: string; fallbackJobIds: string[] }
  | { kind: "error"; status: 400 | 500; message: string };

export interface VerificationReport {
  valid: boolean;
  verdictHashMatches: boolean;
  computedVerdictHash: `0x${string}`;
  expectedVerdictHash: `0x${string}`;
  computedDescriptionHash: `0x${string}`;
  expectedDescriptionHash: `0x${string}`;
  descriptionHashMatches: boolean;
  digest: `0x${string}`;
  recoveredAddress: `0x${string}` | null;
  expectedEnclaveAddress: `0x${string}`;
  signerMatches: boolean;
  error: string | null;
}

export interface BlindPoCDataSource {
  listJobs(): Promise<JobRecord[]>;
  getJob(jobId: string): Promise<JobRecord | null>;
  runScenario(scenario: ScenarioId, mode?: MockMode): Promise<DemoRunResponse>;
  verifyVerdict(bundle: SignedVerdictBundle): Promise<VerificationReport>;
}
