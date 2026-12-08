export type LogLevel = "info" | "warn" | "error";

export interface SafeLogEntry {
  readonly event: string;
  readonly jobId?: string;
  readonly poolId?: string;
  readonly fileId?: string;
  readonly status?: string;
  readonly pass?: boolean;
  readonly verdictHash?: string;
  readonly txHash?: string;
  readonly blobId?: string;
  readonly blockNumber?: string;
  readonly spentTodayWei?: string;
  readonly attempt?: number;
  readonly errorCode?: string;
  readonly message?: string;
}

export interface HostLogger {
  info(entry: SafeLogEntry): void;
  warn(entry: SafeLogEntry): void;
  error(entry: SafeLogEntry): void;
}

const LONG_HEX_RE = /(?:0x)?[0-9a-fA-F]{66,}/g;
const PRIVATE_KEY_JSON_RE = /"(?:encryptedPoc|sealResponses|encodedRequest|poc|steps|privateKey|secretKey)"\s*:\s*"[^"]*"/gi;

/** Strips long hex payloads (ciphertext, Seal responses, keys) from error strings. */
export function sanitizeLogMessage(raw: string): string {
  return raw
    .replace(PRIVATE_KEY_JSON_RE, "[redacted-field]")
    .replace(LONG_HEX_RE, "[redacted-hex]")
    .slice(0, 240);
}

function formatLine(level: LogLevel, entry: SafeLogEntry): string {
  const safe: Record<string, unknown> = {
    ts: new Date().toISOString(),
    level,
    event: entry.event,
  };
  if (entry.jobId !== undefined) safe.jobId = entry.jobId;
  if (entry.poolId !== undefined) safe.poolId = entry.poolId;
  if (entry.fileId !== undefined) safe.fileId = entry.fileId;
  if (entry.status !== undefined) safe.status = entry.status;
  if (entry.pass !== undefined) safe.pass = entry.pass;
  if (entry.verdictHash !== undefined) safe.verdictHash = entry.verdictHash;
  if (entry.txHash !== undefined) safe.txHash = entry.txHash;
  if (entry.blockNumber !== undefined) safe.blockNumber = entry.blockNumber;
  if (entry.spentTodayWei !== undefined) safe.spentTodayWei = entry.spentTodayWei;
  if (entry.attempt !== undefined) safe.attempt = entry.attempt;
  if (entry.errorCode !== undefined) safe.errorCode = entry.errorCode;
  if (entry.message !== undefined) safe.message = sanitizeLogMessage(entry.message);
  return JSON.stringify(safe);
}

/** Structured JSON logger writing only allowlisted non-sensitive fields. */
export function createConsoleLogger(sink: (line: string) => void = console.log): HostLogger {
  return {
    info(entry) {
      sink(formatLine("info", entry));
    },
    warn(entry) {
      sink(formatLine("warn", entry));
    },
    error(entry) {
      sink(formatLine("error", entry));
    },
  };
}
