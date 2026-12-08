"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { HashValue } from "../../components/HashValue.tsx";
import { LifecycleStrip } from "../../components/LifecycleStrip.tsx";
import { cx } from "../../lib/cx.ts";
import { dataSource } from "../../data/index.ts";
import type {
  DemoRunResponse,
  JobRecord,
  MockMode,
  ScenarioId,
  StepRecord,
} from "../../data/types.ts";
import styles from "./DemoConsole.module.css";

interface DemoConsoleProps {
  initialScenario: ScenarioId;
}

function buildProgressSteps(steps: StepRecord[], visibleCount: number): StepRecord[] {
  return steps.map((step, index) => {
    if (index < visibleCount - 1) {
      return { ...step, status: "done" };
    }
    if (index === visibleCount - 1) {
      return {
        ...step,
        status: visibleCount === steps.length ? step.status : "active",
      };
    }
    return { ...step, status: "pending", timestamp: null, txHash: null };
  });
}

export function DemoConsole({ initialScenario }: DemoConsoleProps) {
  const [scenario, setScenario] = useState<ScenarioId>(initialScenario);
  const [mockMode, setMockMode] = useState<MockMode>("normal");
  const [running, setRunning] = useState(false);
  const [statusMessage, setStatusMessage] = useState("");
  const [response, setResponse] = useState<DemoRunResponse | null>(null);
  const [visibleSteps, setVisibleSteps] = useState<number>(0);

  useEffect(() => {
    if (response?.kind !== "ok") return;
    const total = response.job.steps.length;
    if (visibleSteps >= total) {
      setRunning(false);
      setStatusMessage(
        `Scenario ${response.job.scenario} completed for job #${response.job.id}.`,
      );
      return;
    }

    const timer = window.setTimeout(() => {
      setVisibleSteps((prev) => Math.min(total, prev + 1));
    }, 350);

    return () => {
      window.clearTimeout(timer);
    };
  }, [response, visibleSteps]);

  async function handleRun(overrideMode?: MockMode) {
    const modeToUse = overrideMode ?? mockMode;
    setRunning(true);
    setResponse(null);
    setVisibleSteps(0);
    setStatusMessage(`Starting ${scenario} scenario...`);

    const result = await dataSource.runScenario(scenario, modeToUse);
    setResponse(result);

    if (result.kind === "ok") {
      setVisibleSteps(1);
      setStatusMessage(`Running job #${result.job.id} (${result.job.scenario}).`);
    } else {
      setRunning(false);
      setStatusMessage(result.message);
    }
  }

  async function handleViewActiveJob(jobId: string) {
    setRunning(true);
    setStatusMessage(`Loading live run for job #${jobId}...`);
    const job = await dataSource.getJob(jobId);
    if (job) {
      setResponse({ kind: "ok", job });
      setVisibleSteps(job.steps.length);
      setStatusMessage(`Showing active run for job #${job.id}.`);
    } else {
      setResponse({
        kind: "error",
        status: 500,
        message: "Active job could not be loaded.",
      });
    }
    setRunning(false);
  }

  const activeJob: JobRecord | null =
    response?.kind === "ok" ? response.job : null;
  const displayedSteps =
    activeJob === null
      ? []
      : buildProgressSteps(activeJob.steps, visibleSteps);
  const isFinished =
    activeJob !== null && visibleSteps >= activeJob.steps.length;

  return (
    <div className={styles.stack}>
      <section className={styles.intro} aria-labelledby="demo-title">
        <h1 id="demo-title">Demo Console</h1>
        <p className="proseMeasure">
          Select one of the two fixed scenarios. No PoC bytes, addresses, or
          bounty amounts leave your browser; the server executes only the chosen
          scenario ID.
        </p>
      </section>

      <section className={styles.panel} aria-label="Scenario controls">
        <fieldset className={styles.fieldset}>
          <legend className={styles.legend}>Scenario</legend>
          <div className={styles.radioRow}>
            <label
              className={cx(
                styles.radioLabel,
                scenario === "exploit" && styles.radioLabelSelected,
              )}
            >
              <input
                type="radio"
                name="scenario"
                value="exploit"
                checked={scenario === "exploit"}
                onChange={() => {
                  setScenario("exploit");
                }}
              />
              <span>exploit (valid PoC breaks invariant)</span>
            </label>
            <label
              className={cx(
                styles.radioLabel,
                scenario === "reject" && styles.radioLabelSelected,
              )}
            >
              <input
                type="radio"
                name="scenario"
                value="reject"
                checked={scenario === "reject"}
                onChange={() => {
                  setScenario("reject");
                }}
              />
              <span>reject (invalid PoC keeps invariant)</span>
            </label>
          </div>
        </fieldset>

        <div className={styles.controlRow}>
          <div className={styles.fieldGroup}>
            <label htmlFor="mock-mode-select" className={styles.fieldLabel}>
              Local mock state
            </label>
            <select
              id="mock-mode-select"
              className={styles.selectInput}
              value={mockMode}
              onChange={(event) => {
                setMockMode(event.target.value as MockMode);
              }}
            >
              <option value="normal">Normal run</option>
              <option value="busy">409 Busy (run in progress)</option>
              <option value="paused">503 Paused (low demo balance)</option>
              <option value="error">500 Error (unexpected failure)</option>
            </select>
          </div>

          <button
            type="button"
            className={styles.primaryButton}
            disabled={running}
            onClick={() => {
              void handleRun();
            }}
          >
            {running ? "Running..." : "Run scenario"}
          </button>
        </div>

        <p role="status" className={styles.liveStatus}>
          {statusMessage}
        </p>
      </section>

      {response?.kind === "busy" ? (
        <section className={styles.noticeBox} role="status">
          <h2>Demo run already in progress (409)</h2>
          <p className="proseMeasure">{response.message}</p>
          <div>
            <button
              type="button"
              className={styles.secondaryButton}
              onClick={() => {
                void handleViewActiveJob(response.activeJobId);
              }}
            >
              Watch live run (Job #{response.activeJobId})
            </button>
          </div>
        </section>
      ) : null}

      {response?.kind === "paused" ? (
        <section className={styles.noticeBox} role="status">
          <h2>Demo paused (503)</h2>
          <p className="proseMeasure">{response.message}</p>
          <div className={styles.radioRow}>
            {response.fallbackJobIds.map((id) => (
              <Link
                key={id}
                href={`/verify?job=${id}`}
                className={styles.secondaryButton}
              >
                Verify past job #{id}
              </Link>
            ))}
          </div>
        </section>
      ) : null}

      {response?.kind === "error" ? (
        <section className={styles.alertBox} role="alert">
          <h2>Execution error ({response.status})</h2>
          <p className="proseMeasure">{response.message}</p>
          <div>
            <button
              type="button"
              className={styles.secondaryButton}
              onClick={() => {
                void handleRun("normal");
              }}
            >
              Retry with normal run
            </button>
          </div>
        </section>
      ) : null}

      {activeJob ? (
        <section className={styles.panel} aria-labelledby="run-output-title">
          <div className={styles.resultHeader}>
            <h2 id="run-output-title">
              Job #{activeJob.id} ({activeJob.scenario})
            </h2>
            <span
              className={
                activeJob.bundle.verdict.pass
                  ? styles.badgePass
                  : styles.badgeFail
              }
            >
              {activeJob.bundle.verdict.pass ? "PASS / PAID" : "FAIL / REFUNDED"}
            </span>
          </div>

          <LifecycleStrip steps={displayedSteps} />

          {isFinished ? (
            <div className={styles.noticeBox}>
              <h3>Protocol decryption and handover</h3>
              <dl className={styles.metaGrid}>
                <dt>Seal access</dt>
                <dd>
                  {activeJob.decryption.allowed
                    ? "GRANTED to protocol"
                    : "DENIED (whitehat PoC stays secret)"}
                </dd>
                <dt>Reason</dt>
                <dd>{activeJob.decryption.reason}</dd>
                <dt>RecipientFile</dt>
                <dd>
                  <HashValue
                    value={activeJob.decryption.recipientFileId}
                    label="RecipientFile ID"
                  />
                </dd>
                <dt>Expected sha256</dt>
                <dd>
                  <HashValue
                    value={activeJob.decryption.expectedSha256}
                    label="Expected sha256"
                  />
                </dd>
                <dt>Decrypted sha256</dt>
                <dd>
                  {activeJob.decryption.plaintextSha256 ? (
                    <HashValue
                      value={activeJob.decryption.plaintextSha256}
                      label="Decrypted sha256"
                    />
                  ) : (
                    "Unavailable (access denied)"
                  )}
                </dd>
              </dl>
              <div>
                <Link
                  href={`/verify?job=${activeJob.id}`}
                  className={styles.secondaryButton}
                >
                  Open in Public Verifier
                </Link>
              </div>
            </div>
          ) : null}
        </section>
      ) : null}
    </div>
  );
}
