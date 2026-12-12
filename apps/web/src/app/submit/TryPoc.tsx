"use client";

import type { PocStep } from "@blindpoc/core/browser";
import { useEffect, useState } from "react";
import type { Hex } from "viem";
import { cx } from "../../lib/cx.ts";
import { summarizeResult, tryPoc, type ResultSummary } from "./try-poc.ts";
import styles from "./Submit.module.css";

interface TryPocProps {
  readonly specJson: string;
  readonly specHash: Hex;
  readonly steps: readonly PocStep[] | null;
  readonly disabled: boolean;
}

/** Runs the PoC in this browser with the evaluator's runner, before any bond is locked. */
export function TryPoc({ specJson, specHash, steps, disabled }: TryPocProps) {
  const [running, setRunning] = useState(false);
  const [summary, setSummary] = useState<ResultSummary | null>(null);
  const [error, setError] = useState<string | null>(null);

  // a result belongs to the steps it ran; editing them clears it
  useEffect(() => {
    setSummary(null);
    setError(null);
  }, [steps]);

  async function run() {
    if (steps === null) return;
    setRunning(true);
    setSummary(null);
    setError(null);
    try {
      setSummary(summarizeResult(await tryPoc({ specJson, specHash, steps })));
    } catch (err) {
      setError(err instanceof Error ? err.message : "The PoC could not run.");
    } finally {
      setRunning(false);
    }
  }

  return (
    <div className={styles.stack}>
      <div className={styles.row}>
        <button type="button" className={styles.secondary} disabled={disabled || running || steps === null} onClick={() => void run()}>
          {running ? "Running…" : "Try it here"}
        </button>
        <span className={styles.muted}>Free, and nothing leaves this browser. Same runner and rule as the evaluator.</span>
      </div>
      {error !== null ? (
        <p className={styles.error} role="alert">
          {error}
        </p>
      ) : null}
      {summary !== null ? (
        <div role="status" className={cx(styles.tryResult, summary.broken ? styles.tryBroken : styles.tryKept)}>
          <p className={styles.label}>{summary.headline}</p>
          <table className={styles.tryTable}>
            <thead>
              <tr>
                <th scope="col">Asset</th>
                <th scope="col">Scope lost</th>
                <th scope="col">Attacker gained</th>
              </tr>
            </thead>
            <tbody>
              {summary.assets.map((a) => (
                <tr key={a.asset}>
                  <td className={styles.mono}>{a.asset}</td>
                  <td className="tabular">{a.scopeLoss}</td>
                  <td className="tabular">{a.attackerGain}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <ul className={styles.tryTrace}>
            {summary.steps.map((s) => (
              <li key={s.label}>
                {s.label}: {s.ok ? "ran" : "reverted"}, gas <span className="tabular">{s.gasUsed}</span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}
