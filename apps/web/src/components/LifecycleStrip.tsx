import { buildArcTxUrl, buildSuiTxUrl } from "../config/network.ts";
import { cx } from "../lib/cx.ts";
import type { StepRecord } from "../data/types.ts";
import { HashValue } from "./HashValue.tsx";
import styles from "./LifecycleStrip.module.css";

interface LifecycleStripProps {
  steps: StepRecord[];
}

function getStatusLabel(status: StepRecord["status"]): string {
  switch (status) {
    case "done":
      return "DONE";
    case "active":
      return "IN PROGRESS";
    case "failed":
      return "FAILED";
    case "pending":
      return "PENDING";
  }
}

export function LifecycleStrip({ steps }: LifecycleStripProps) {
  return (
    <ol className={styles.list} aria-label="Job lifecycle steps">
      {steps.map((step, index) => {
        const txUrl =
          step.txHash === null
            ? null
            : step.chain === "arc"
              ? buildArcTxUrl(step.txHash)
              : step.chain === "sui"
                ? buildSuiTxUrl(step.txHash)
                : null;

        const itemClass = cx(
          styles.item,
          step.status === "active" && styles.itemActive,
          step.status === "failed" && styles.itemFailed,
        );

        const tagClass = cx(
          styles.statusTag,
          step.status === "done" && styles.statusDone,
          step.status === "active" && styles.statusActive,
          step.status === "active" && "activeIndicator",
          step.status === "failed" && styles.statusFailed,
          step.status === "pending" && styles.statusPending,
        );

        return (
          <li key={`${step.state}-${String(index)}`} className={itemClass}>
            <div className={styles.topRow}>
              <span className={styles.stateName}>
                {index + 1}. {step.label}
              </span>
              <span className={tagClass}>{getStatusLabel(step.status)}</span>
            </div>
            <p className={styles.detail}>{step.detail}</p>
            <div className={styles.meta}>
              <span>Chain: {step.chain}</span>
              <span className="tabular">
                Time: {step.timestamp ?? "pending"}
              </span>
              {step.txHash ? (
                <HashValue
                  value={step.txHash}
                  label={`${step.label} transaction`}
                  explorerUrl={txUrl}
                />
              ) : null}
            </div>
          </li>
        );
      })}
    </ol>
  );
}
