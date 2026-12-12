import type { PocStep, RunResult } from "@blindpoc/core/runner";
import { formatEther, type Hex } from "viem";

export interface TryRequest {
  readonly specJson: string;
  readonly specHash: Hex;
  readonly steps: readonly PocStep[];
}

export type TryResponse = { readonly ok: true; readonly result: RunResult } | { readonly ok: false; readonly error: string };

/** Longest a local run may take before it is stopped. */
export const TRY_TIMEOUT_MS = 30_000;

export class TryPocError extends Error {
  override readonly name = "TryPocError";
}

/** Runs the PoC in a worker of this browser with the evaluator's runner; nothing is sent anywhere. */
export function tryPoc(request: TryRequest, timeoutMs: number = TRY_TIMEOUT_MS): Promise<RunResult> {
  const worker = new Worker(new URL("./poc-runner.worker.ts", import.meta.url), { type: "module" });
  return new Promise<RunResult>((resolve, reject) => {
    const timer = setTimeout(() => {
      worker.terminate();
      reject(new TryPocError(`The run took longer than ${String(timeoutMs / 1000)} seconds and was stopped.`));
    }, timeoutMs);
    worker.onmessage = (event: MessageEvent<TryResponse>) => {
      clearTimeout(timer);
      worker.terminate();
      if (event.data.ok) resolve(event.data.result);
      else reject(new TryPocError(`The PoC could not run: ${event.data.error}.`));
    };
    worker.onerror = () => {
      clearTimeout(timer);
      worker.terminate();
      reject(new TryPocError("The runner could not start in this browser."));
    };
    worker.postMessage(request);
  });
}

export interface ResultSummary {
  readonly broken: boolean;
  readonly headline: string;
  readonly assets: readonly { readonly asset: string; readonly scopeLoss: string; readonly attackerGain: string }[];
  readonly steps: readonly { readonly label: string; readonly ok: boolean; readonly gasUsed: string }[];
}

function amount(asset: string, value: bigint): string {
  return asset === "native" ? `${formatEther(value)} native` : `${value.toString()} token units`;
}

/** What the researcher reads after a local run, in the words of the bounty rule. */
export function summarizeResult(result: RunResult): ResultSummary {
  const failed = result.trace.find((step) => !step.ok);
  const headline = result.broken
    ? "Broken: the contracts in scope lose an asset and the attacker gains it. The evaluator would pay this PoC."
    : failed !== undefined
      ? `Not broken: ${failed.phase === "setup" ? "setup" : "PoC"} step ${String(failed.index + 1)} reverts. Submitting it now would lose your bond.`
      : "Not broken: no listed asset moves from the scope to the attacker. Submitting it now would lose your bond.";
  return {
    broken: result.broken,
    headline,
    assets: result.assets.map((a) => ({
      asset: a.asset,
      scopeLoss: amount(a.asset, a.scopeLoss),
      attackerGain: amount(a.asset, a.attackerGain),
    })),
    steps: result.trace
      .filter((step) => step.phase === "poc")
      .map((step) => ({ label: `Step ${String(step.index + 1)}`, ok: step.ok, gasUsed: step.gasUsed.toString() })),
  };
}
