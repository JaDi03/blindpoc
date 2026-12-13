import "server-only";
import { createSubmitChain, loadSubmitChainConfig } from "./chain.ts";
import { SubmitError } from "./errors.ts";
import { sponsorWalrusLock } from "../sponsor-lock.ts";
import { DEFAULT_SUBMIT_LIMITS, SubmitService } from "./service.ts";
import { FileSubmitStateStore } from "./state.ts";
import { getWalrusHealth } from "../walrus-health.ts";

let service: Promise<SubmitService> | null = null;

function positiveInt(raw: string | undefined, fallback: number, name: string): number {
  if (raw === undefined || raw.trim() === "") return fallback;
  const value = Number(raw);
  if (!Number.isInteger(value) || value < 1) throw new Error(`${name} must be a positive integer`);
  return value;
}

async function create(): Promise<SubmitService> {
  const config = loadSubmitChainConfig(process.env);
  if (config === null) {
    throw new SubmitError(503, "disabled", "sponsored submissions are not enabled on this server");
  }
  const chain = await createSubmitChain(config);
  const statePath = process.env.SUBMIT_STATE_PATH?.trim();
  const store = new FileSubmitStateStore(statePath === undefined || statePath === "" ? "./.data/submit-state.json" : statePath);
  return new SubmitService(chain, store, {
    ...DEFAULT_SUBMIT_LIMITS,
    dailyTotal: positiveInt(process.env.SUBMIT_DAILY_TOTAL, DEFAULT_SUBMIT_LIMITS.dailyTotal, "SUBMIT_DAILY_TOTAL"),
    dailyPerClient: positiveInt(
      process.env.SUBMIT_DAILY_PER_CLIENT,
      DEFAULT_SUBMIT_LIMITS.dailyPerClient,
      "SUBMIT_DAILY_PER_CLIENT",
    ),
  }, Date.now, sponsorWalrusLock(), getWalrusHealth(config.env.sui.network));
}

/** The one submit service of this process, built on first use; a failed start is retried on the next call. */
export function getSubmitService(): Promise<SubmitService> {
  service ??= create().catch((err: unknown) => {
    service = null;
    throw err;
  });
  return service;
}
