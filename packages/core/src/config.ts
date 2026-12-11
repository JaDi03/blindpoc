import { isAddress, type Hex } from "viem";

export const ARC_TESTNET_DEFAULTS = {
  chainId: 5042002,
  usdcAddress: "0x3600000000000000000000000000000000000000" as Hex,
  multicall3FromAddress: "0x522fAf9A91c41c443c66765030741e4AaCe147D0" as Hex,
  maxLogBlockRange: 10_000n,
  minMaxFeePerGasWei: 20_000_000_000n,
} as const;

export const SUI_TESTNET_DEFAULTS = {
  network: "testnet" as const,
  grpcUrl: "https://fullnode.testnet.sui.io:443",
  walrusAggregatorUrl: "https://aggregator.walrus-testnet.walrus.space",
  walrusUploadRelayUrl: "https://upload-relay.testnet.walrus.space",
  uploadRelayMaxTipMist: 10_000_000,
  pocBoxPackageId: "0x389b1b4cc91573968bfe1df107437a95758d085651f28601feaee501e26fee21" as Hex,
  enclaveModuleName: "enclave",
  appModuleName: "blindpoc_spike",
  appTypeName: "BLINDPOC_SPIKE",
} as const;

const WALRUS_BLOB_ID_RE = /^[A-Za-z0-9_-]{43}$/;
const WALRUS_SPEC_URI_RE = /^walrus:\/\/([A-Za-z0-9_-]{43})$/;
const HEX_32_LOWER = /^0x[0-9a-f]{64}$/;
const PCR_HEX_48 = /^(?:0x)?[0-9a-fA-F]{96}$/;
const POSITIVE_INT_RE = /^[1-9][0-9]*$/;
const NON_NEGATIVE_BIGINT_RE = /^(?:0|[1-9][0-9]*)$/;

export class ConfigError extends Error {
  override readonly name = "ConfigError";
}

export interface ArcEnvironmentConfig {
  readonly rpcUrl: string;
  readonly chainId: number;
  readonly usdcAddress: Hex;
  readonly multicall3FromAddress: Hex;
  readonly escrowAddress: Hex;
  readonly blindEvaluatorAddress: Hex;
  readonly bountyPoolAddress: Hex;
  readonly maxLogBlockRange: bigint;
  readonly minMaxFeePerGasWei: bigint;
}

export interface EnclaveExpectedPcrs {
  readonly pcr0: string;
  readonly pcr1: string;
  readonly pcr2: string;
}

export interface EnclaveIdentityConfig {
  readonly enclavePackageId: Hex;
  readonly appPackageId: Hex;
  readonly enclaveModuleName: string;
  readonly appModuleName: string;
  readonly appTypeName: string;
  readonly enclaveConfigId: Hex;
  readonly enclaveId: Hex;
  readonly expectedPcrs: EnclaveExpectedPcrs;
}

export interface SuiMorseEnvironmentConfig {
  readonly network: "testnet" | "mainnet";
  readonly grpcUrl: string;
  readonly walrusAggregatorUrl: string;
  readonly walrusUploadRelayUrl: string;
  readonly pocBoxPackageId: Hex;
  readonly morsePackageId?: Hex;
  readonly morseOriginalPackageId?: Hex;
  readonly morseEventOriginPackageId?: Hex;
  readonly sealKeyServerIds?: readonly Hex[];
  readonly sealThreshold: number;
}

export interface HostOperationalConfig {
  readonly enclaveBaseUrl: string;
  readonly sealCliPath: string;
  readonly stateFilePath: string;
  /** Where the host keeps the enclave's sealed key seed for the next boot. */
  readonly seedFilePath: string;
  readonly pollIntervalMs: number;
  readonly maxDailySpendWei: bigint;
  readonly arcStartBlock: bigint;
  readonly httpTimeoutMs: number;
  readonly clockSkewRetryDelayMs: number;
  /** Walrus epochs a PoC blob must still have left when it is evaluated. */
  readonly pocBlobMinEpochsLeft: number;
  /** Walrus epochs each public verdict is stored for. */
  readonly verdictBlobEpochs: number;
  /** Most verdicts the host publishes to Walrus per UTC day. */
  readonly maxDailyVerdicts: number;
}

export interface EnvironmentConfig {
  readonly arc: ArcEnvironmentConfig;
  readonly sui: SuiMorseEnvironmentConfig;
  readonly enclaveIdentity: EnclaveIdentityConfig;
  readonly host: HostOperationalConfig;
}

function requireNonEmpty(env: Readonly<Record<string, string | undefined>>, key: string): string {
  const val = env[key]?.trim();
  if (val === undefined || val.length === 0) {
    throw new ConfigError(`Missing required environment variable ${key}`);
  }
  return val;
}

function optionalTrimmed(
  env: Readonly<Record<string, string | undefined>>,
  key: string,
): string | undefined {
  const val = env[key]?.trim();
  return val !== undefined && val.length > 0 ? val : undefined;
}

function requireEvmAddress(
  env: Readonly<Record<string, string | undefined>>,
  key: string,
  fallback?: Hex,
): Hex {
  const raw = optionalTrimmed(env, key) ?? fallback;
  if (raw === undefined || !isAddress(raw, { strict: false })) {
    throw new ConfigError(`Invalid EVM address in ${key}`);
  }
  return raw.toLowerCase() as Hex;
}

function requireSuiObjectId(env: Readonly<Record<string, string | undefined>>, key: string): Hex {
  const raw = requireNonEmpty(env, key).toLowerCase();
  if (!HEX_32_LOWER.test(raw)) {
    throw new ConfigError(`Invalid Sui 32-byte object id in ${key}`);
  }
  return raw as Hex;
}

function optionalSuiObjectId(
  env: Readonly<Record<string, string | undefined>>,
  key: string,
): Hex | undefined {
  const raw = optionalTrimmed(env, key)?.toLowerCase();
  if (raw === undefined) return undefined;
  if (!HEX_32_LOWER.test(raw)) {
    throw new ConfigError(`Invalid Sui 32-byte object id in ${key}`);
  }
  return raw as Hex;
}

function normalizePcrHex(raw: string, key: string): string {
  if (!PCR_HEX_48.test(raw)) {
    throw new ConfigError(`Invalid 48-byte hex PCR in ${key}`);
  }
  return (raw.startsWith("0x") ? raw.slice(2) : raw).toLowerCase();
}

function parsePositiveInt(
  raw: string | undefined,
  fallback: number,
  key: string,
): number {
  if (raw === undefined) return fallback;
  if (!POSITIVE_INT_RE.test(raw)) {
    throw new ConfigError(`${key} must be a positive integer`);
  }
  const num = Number(raw);
  if (!Number.isSafeInteger(num) || num <= 0) {
    throw new ConfigError(`${key} is out of safe integer range`);
  }
  return num;
}

function parseNonNegativeBigInt(
  raw: string | undefined,
  fallback: bigint,
  key: string,
): bigint {
  if (raw === undefined) return fallback;
  if (!NON_NEGATIVE_BIGINT_RE.test(raw)) {
    throw new ConfigError(`${key} must be a non-negative integer`);
  }
  return BigInt(raw);
}

/** Validates and enforces loopback-only HTTP URL (`http://127.0.0.1:<port>`) for the enclave. */
export function assertLoopbackEnclaveUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new ConfigError("ENCLAVE_URL must be a valid URL");
  }
  if (parsed.protocol !== "http:") {
    throw new ConfigError("ENCLAVE_URL must use http:// on loopback");
  }
  if (parsed.hostname !== "127.0.0.1") {
    throw new ConfigError("ENCLAVE_URL host must be 127.0.0.1");
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new ConfigError("ENCLAVE_URL must not contain credentials");
  }
  if (parsed.port === "") {
    throw new ConfigError("ENCLAVE_URL must include an explicit port");
  }
  if ((parsed.pathname !== "" && parsed.pathname !== "/") || parsed.search !== "" || parsed.hash !== "") {
    throw new ConfigError("ENCLAVE_URL must not contain a path, query, or fragment");
  }
  return `http://127.0.0.1:${parsed.port}`;
}

/** Formats a Walrus blob id into the canonical `walrus://<blobId>` spec URI. */
export function formatWalrusSpecUri(blobId: string): string {
  if (!WALRUS_BLOB_ID_RE.test(blobId)) {
    throw new ConfigError("Invalid Walrus blobId for specUri");
  }
  return `walrus://${blobId}`;
}

/**
 * Parses a `specUri` strictly as `walrus://<43-char-base64url>` so untrusted pool creators
 * cannot trigger SSRF against arbitrary HTTP or loopback URLs.
 */
export function parseWalrusSpecUri(specUri: string): string {
  const match = WALRUS_SPEC_URI_RE.exec(specUri);
  const blobId = match?.[1];
  if (blobId === undefined) {
    throw new ConfigError("specUri must match walrus://<43-char-base64url>");
  }
  return blobId;
}

/** Loads and validates environment-specific configuration from an env map (e.g. `process.env`). */
export function loadEnvironmentConfig(
  env: Readonly<Record<string, string | undefined>>,
): EnvironmentConfig {
  const rpcUrl = requireNonEmpty(env, "ARC_RPC_URL");
  const chainId = parsePositiveInt(
    optionalTrimmed(env, "ARC_CHAIN_ID"),
    ARC_TESTNET_DEFAULTS.chainId,
    "ARC_CHAIN_ID",
  );
  const maxLogBlockRange = parseNonNegativeBigInt(
    optionalTrimmed(env, "ARC_MAX_LOG_BLOCK_RANGE"),
    ARC_TESTNET_DEFAULTS.maxLogBlockRange,
    "ARC_MAX_LOG_BLOCK_RANGE",
  );
  if (maxLogBlockRange === 0n || maxLogBlockRange > ARC_TESTNET_DEFAULTS.maxLogBlockRange) {
    throw new ConfigError("ARC_MAX_LOG_BLOCK_RANGE must be between 1 and 10000");
  }

  const suiNetworkRaw = optionalTrimmed(env, "SUI_NETWORK") ?? SUI_TESTNET_DEFAULTS.network;
  if (suiNetworkRaw !== "testnet" && suiNetworkRaw !== "mainnet") {
    throw new ConfigError("SUI_NETWORK must be testnet or mainnet");
  }

  const keyServerIdsRaw = optionalTrimmed(env, "SEAL_KEY_SERVER_IDS");
  const sealKeyServerIds =
    keyServerIdsRaw === undefined
      ? undefined
      : keyServerIdsRaw.split(",").map((entry) => {
          const trimmed = entry.trim().toLowerCase();
          if (!HEX_32_LOWER.test(trimmed)) {
            throw new ConfigError("Invalid key server object id in SEAL_KEY_SERVER_IDS");
          }
          return trimmed as Hex;
        });

  const pocBoxPackageId =
    optionalSuiObjectId(env, "SUI_POC_BOX_PACKAGE_ID") ??
    (suiNetworkRaw === "testnet" ? SUI_TESTNET_DEFAULTS.pocBoxPackageId : undefined);
  if (pocBoxPackageId === undefined) {
    throw new ConfigError("Missing required environment variable SUI_POC_BOX_PACKAGE_ID");
  }

  const morsePackageId = optionalSuiObjectId(env, "MORSE_PACKAGE_ID");
  const morseOriginalPackageId = optionalSuiObjectId(env, "MORSE_ORIGINAL_PACKAGE_ID");
  const morseEventOriginPackageId = optionalSuiObjectId(env, "MORSE_EVENT_ORIGIN_PACKAGE_ID");

  const enclaveBaseUrl = assertLoopbackEnclaveUrl(
    optionalTrimmed(env, "ENCLAVE_URL") ?? "http://127.0.0.1:3000",
  );

  return {
    arc: {
      rpcUrl,
      chainId,
      usdcAddress: requireEvmAddress(env, "USDC_ADDRESS", ARC_TESTNET_DEFAULTS.usdcAddress),
      multicall3FromAddress: requireEvmAddress(
        env,
        "MULTICALL3_FROM_ADDRESS",
        ARC_TESTNET_DEFAULTS.multicall3FromAddress,
      ),
      escrowAddress: requireEvmAddress(env, "ESCROW_ADDRESS"),
      blindEvaluatorAddress: requireEvmAddress(env, "BLIND_EVALUATOR_ADDRESS"),
      bountyPoolAddress: requireEvmAddress(env, "BOUNTY_POOL_ADDRESS"),
      maxLogBlockRange,
      minMaxFeePerGasWei: parseNonNegativeBigInt(
        optionalTrimmed(env, "ARC_MIN_MAX_FEE_PER_GAS_WEI"),
        ARC_TESTNET_DEFAULTS.minMaxFeePerGasWei,
        "ARC_MIN_MAX_FEE_PER_GAS_WEI",
      ),
    },
    sui: {
      network: suiNetworkRaw,
      grpcUrl: optionalTrimmed(env, "SUI_GRPC_URL") ?? SUI_TESTNET_DEFAULTS.grpcUrl,
      walrusAggregatorUrl:
        optionalTrimmed(env, "WALRUS_AGGREGATOR_URL") ?? SUI_TESTNET_DEFAULTS.walrusAggregatorUrl,
      walrusUploadRelayUrl:
        optionalTrimmed(env, "WALRUS_UPLOAD_RELAY_URL") ??
        SUI_TESTNET_DEFAULTS.walrusUploadRelayUrl,
      pocBoxPackageId,
      ...(morsePackageId === undefined ? {} : { morsePackageId }),
      ...(morseOriginalPackageId === undefined ? {} : { morseOriginalPackageId }),
      ...(morseEventOriginPackageId === undefined ? {} : { morseEventOriginPackageId }),
      ...(sealKeyServerIds === undefined ? {} : { sealKeyServerIds }),
      sealThreshold: parsePositiveInt(
        optionalTrimmed(env, "SEAL_THRESHOLD"),
        2,
        "SEAL_THRESHOLD",
      ),
    },
    enclaveIdentity: {
      enclavePackageId: requireSuiObjectId(env, "SUI_ENCLAVE_PACKAGE_ID"),
      appPackageId: requireSuiObjectId(env, "SUI_APP_PACKAGE_ID"),
      enclaveModuleName:
        optionalTrimmed(env, "SUI_ENCLAVE_MODULE") ?? SUI_TESTNET_DEFAULTS.enclaveModuleName,
      appModuleName:
        optionalTrimmed(env, "SUI_APP_MODULE") ?? SUI_TESTNET_DEFAULTS.appModuleName,
      appTypeName: optionalTrimmed(env, "SUI_APP_TYPE") ?? SUI_TESTNET_DEFAULTS.appTypeName,
      enclaveConfigId: requireSuiObjectId(env, "SUI_ENCLAVE_CONFIG_ID"),
      enclaveId: requireSuiObjectId(env, "SUI_ENCLAVE_ID"),
      expectedPcrs: {
        pcr0: normalizePcrHex(requireNonEmpty(env, "ENCLAVE_PCR0"), "ENCLAVE_PCR0"),
        pcr1: normalizePcrHex(requireNonEmpty(env, "ENCLAVE_PCR1"), "ENCLAVE_PCR1"),
        pcr2: normalizePcrHex(requireNonEmpty(env, "ENCLAVE_PCR2"), "ENCLAVE_PCR2"),
      },
    },
    host: {
      enclaveBaseUrl,
      sealCliPath: optionalTrimmed(env, "SEAL_CLI_PATH") ?? "seal-cli",
      stateFilePath: optionalTrimmed(env, "HOST_STATE_PATH") ?? "./evaluator-host-state.json",
      seedFilePath: optionalTrimmed(env, "HOST_SEED_PATH") ?? "./enclave-seed.json",
      pollIntervalMs: parsePositiveInt(
        optionalTrimmed(env, "HOST_POLL_INTERVAL_MS"),
        5000,
        "HOST_POLL_INTERVAL_MS",
      ),
      maxDailySpendWei: parseNonNegativeBigInt(
        optionalTrimmed(env, "HOST_MAX_DAILY_SPEND_WEI"),
        1_000_000_000_000_000_000n,
        "HOST_MAX_DAILY_SPEND_WEI",
      ),
      arcStartBlock: parseNonNegativeBigInt(
        optionalTrimmed(env, "ARC_START_BLOCK"),
        0n,
        "ARC_START_BLOCK",
      ),
      httpTimeoutMs: parsePositiveInt(
        optionalTrimmed(env, "HOST_HTTP_TIMEOUT_MS"),
        30_000,
        "HOST_HTTP_TIMEOUT_MS",
      ),
      clockSkewRetryDelayMs: parsePositiveInt(
        optionalTrimmed(env, "SEAL_CLOCK_SKEW_WAIT_MS"),
        5500,
        "SEAL_CLOCK_SKEW_WAIT_MS",
      ),
      pocBlobMinEpochsLeft: parsePositiveInt(
        optionalTrimmed(env, "POC_BLOB_MIN_EPOCHS_LEFT"),
        2,
        "POC_BLOB_MIN_EPOCHS_LEFT",
      ),
      verdictBlobEpochs: parsePositiveInt(optionalTrimmed(env, "VERDICT_BLOB_EPOCHS"), 30, "VERDICT_BLOB_EPOCHS"),
      maxDailyVerdicts: parsePositiveInt(
        optionalTrimmed(env, "HOST_MAX_DAILY_VERDICTS"),
        50,
        "HOST_MAX_DAILY_VERDICTS",
      ),
    },
  };
}
