import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { isSealClockSkewError } from "@blindpoc/core";

const execFileAsync = promisify(execFile);
const HEX_ONLY_RE = /^[0-9a-fA-F]+$/;

export interface SealKeyFetcher {
  fetchKeys(encodedRequestHex: string): Promise<string>;
}

export class SealNetworkError extends Error {
  override readonly name = "SealNetworkError";
}

export class SealClockSkewError extends Error {
  override readonly name = "SealClockSkewError";
}

export class SealPermanentError extends Error {
  override readonly name = "SealPermanentError";
}

export interface SealCliConfig {
  readonly cliPath: string;
  readonly keyServerIds: readonly string[];
  readonly threshold: number;
  readonly network: "testnet" | "mainnet";
  readonly timeoutMs?: number;
}

/**
 * Fetches BCS-encoded `Vec<(Address, FetchKeyResponse)>` via `seal-cli fetch-keys`
 * (since `@mysten/seal@1.5.4` does not accept an external enclave `encodedRequest`).
 * Spawns `execFile` directly with an argument array (never a shell).
 */
export class SealCliKeyFetcher implements SealKeyFetcher {
  readonly config: SealCliConfig;

  constructor(config: SealCliConfig) {
    if (config.keyServerIds.length === 0) {
      throw new SealPermanentError("At least one Seal key server id is required");
    }
    this.config = config;
  }

  async fetchKeys(encodedRequestHex: string): Promise<string> {
    const cleanReq = encodedRequestHex.startsWith("0x")
      ? encodedRequestHex.slice(2)
      : encodedRequestHex;
    if (cleanReq.length === 0 || cleanReq.length % 2 !== 0 || !HEX_ONLY_RE.test(cleanReq)) {
      throw new SealPermanentError("encodedRequest must be even-length hex");
    }

    const args = [
      "fetch-keys",
      "--request",
      cleanReq,
      "-k",
      this.config.keyServerIds.join(","),
      "-t",
      String(this.config.threshold),
      "-n",
      this.config.network,
    ];

    let stdout: string;
    try {
      const res = await execFileAsync(this.config.cliPath, args, {
        timeout: this.config.timeoutMs ?? 30_000,
        maxBuffer: 1024 * 1024,
      });
      stdout = res.stdout;
    } catch (err) {
      const stderr =
        err instanceof Error && "stderr" in err && typeof err.stderr === "string"
          ? err.stderr
          : err instanceof Error
            ? err.message
            : "seal-cli failed";
      if (isSealClockSkewError(err) || isSealClockSkewError(new Error(stderr))) {
        throw new SealClockSkewError(stderr);
      }
      if (
        stderr.toLowerCase().includes("no access") ||
        stderr.toLowerCase().includes("invalid")
      ) {
        throw new SealPermanentError(stderr);
      }
      throw new SealNetworkError(stderr);
    }

    const match = /Encoded seal responses:\s*"?([0-9a-fA-F]+)"?/.exec(stdout);
    const hex = match?.[1];
    if (hex === undefined || hex.length === 0 || hex.length % 2 !== 0) {
      throw new SealPermanentError("Failed to parse encoded seal responses from seal-cli output");
    }
    return hex.toLowerCase();
  }
}

export interface RetryFetchOptions {
  readonly clockSkewRetryDelayMs?: number;
  readonly networkRetryBaseDelayMs?: number;
  readonly maxNetworkRetries?: number;
  readonly sleep?: (ms: number) => Promise<void>;
}

const defaultSleep = (ms: number): Promise<void> =>
  new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Invokes `SealKeyFetcher.fetchKeys` with:
 * - at most 1 delayed retry on Seal clock-skew errors (H-10);
 * - bounded exponential backoff on transient network failures;
 * - immediate throw on permanent errors.
 */
export async function fetchKeysWithRetry(
  fetcher: SealKeyFetcher,
  encodedRequestHex: string,
  opts: RetryFetchOptions = {},
): Promise<string> {
  const clockSkewDelayMs = opts.clockSkewRetryDelayMs ?? 5500;
  const networkBaseDelayMs = opts.networkRetryBaseDelayMs ?? 500;
  const maxNetworkRetries = opts.maxNetworkRetries ?? 3;
  const sleep = opts.sleep ?? defaultSleep;

  let clockSkewRetried = false;
  let networkAttempts = 0;

  for (;;) {
    try {
      return await fetcher.fetchKeys(encodedRequestHex);
    } catch (err) {
      if (err instanceof SealClockSkewError || isSealClockSkewError(err)) {
        if (clockSkewRetried) throw err;
        clockSkewRetried = true;
        await sleep(clockSkewDelayMs);
        continue;
      }
      if (err instanceof SealNetworkError) {
        if (networkAttempts >= maxNetworkRetries) throw err;
        const delayMs = networkBaseDelayMs * 2 ** networkAttempts;
        networkAttempts += 1;
        await sleep(delayMs);
        continue;
      }
      throw err;
    }
  }
}
