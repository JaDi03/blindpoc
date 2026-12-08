export {
  EnclaveHttpClient,
  EnclaveNetworkError,
  EnclaveRejectedError,
  type EnclaveHealthResponse,
  type EvaluatePayload,
  type EvaluateResult,
  type InitSealFetchPayload,
  type InitSealFetchResult,
} from "./enclave-client.ts";

export {
  createConsoleLogger,
  sanitizeLogMessage,
  type HostLogger,
  type LogLevel,
  type SafeLogEntry,
} from "./logger.ts";

export {
  SealCliKeyFetcher,
  SealClockSkewError,
  SealNetworkError,
  SealPermanentError,
  fetchKeysWithRetry,
  type RetryFetchOptions,
  type SealCliConfig,
  type SealKeyFetcher,
} from "./seal-fetcher.ts";

export {
  EvaluatorHostService,
  type HostServiceDeps,
} from "./service.ts";

export {
  DailySpendGuard,
  DailySpendLimitError,
} from "./spend-guard.ts";

export {
  createInitialHostState,
  loadHostState,
  saveHostState,
  utcDateKey,
  type CompletedJobRecord,
  type DailySpendRecord,
  type HostState,
  type PendingVoteRecord,
} from "./state.ts";

export {
  MAX_ENCRYPTED_POC_BYTES,
  MAX_FILE_CANDIDATES_PER_JOB,
  SuiWalrusPocSource,
  type PocSource,
  type SuiPocCandidate,
  type SuiPocSourceDeps,
} from "./sui-poc-source.ts";
