"use client";

import { buildPoc } from "@blindpoc/core/browser";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState, type ChangeEvent } from "react";
import { formatUnits } from "viem";
import { WagmiProvider, useConnect, useConnection, useConnectors, useDisconnect } from "wagmi";
import { buildArcTxUrl, buildSuiObjectUrl, buildSuiTxUrl } from "../../config/network.ts";
import type { SubmitPublicConfig } from "../../lib/submit-protocol.ts";
import { cx } from "../../lib/cx.ts";
import {
  STAGES,
  SubmitFlowError,
  SubmitSession,
  loadPublicConfig,
  parseStepsJson,
  readLatestOpenPool,
  readPool,
  readUsdcDecimals,
  type PoolView,
  type StageId,
  type StageState,
  type SubmitResult,
} from "./submit-flow.ts";
import { wagmiConfig } from "../../lib/wagmi-config.ts";
import styles from "./Submit.module.css";

const queryClient = new QueryClient();

export function SubmitClient({ initialPoolId }: { initialPoolId: string | null }) {
  return (
    <WagmiProvider config={wagmiConfig}>
      <QueryClientProvider client={queryClient}>
        <SubmitForm initialPoolId={initialPoolId} />
      </QueryClientProvider>
    </WagmiProvider>
  );
}

const EMPTY_STAGES: Record<StageId, StageState> = {
  box: "pending",
  encrypt: "pending",
  arc: "pending",
  store: "pending",
  seal: "pending",
};

const STAGE_STATE_TEXT: Record<StageState, string> = {
  pending: "Waiting",
  active: "In progress",
  done: "Done",
  error: "Failed",
};

function formatUsdc(amount: bigint, decimals: number): string {
  return `${formatUnits(amount, decimals)} USDC`;
}

function SubmitForm({ initialPoolId }: { initialPoolId: string | null }) {
  const connection = useConnection();
  const connectors = useConnectors();
  const connect = useConnect();
  const disconnect = useDisconnect();
  const account = connection.address;

  const [publicConfig, setPublicConfig] = useState<SubmitPublicConfig | null>(null);
  const [configError, setConfigError] = useState<string | null>(null);
  const [decimals, setDecimals] = useState<number | null>(null);
  const [pool, setPool] = useState<PoolView | null>(null);
  const [poolLoading, setPoolLoading] = useState(true);
  const [poolInput, setPoolInput] = useState(initialPoolId ?? "");
  const [poolError, setPoolError] = useState<string | null>(null);
  const [exploitText, setExploitText] = useState("");
  const [stages, setStages] = useState(EMPTY_STAGES);
  const [running, setRunning] = useState(false);
  const [runError, setRunError] = useState<SubmitFlowError | null>(null);
  const [result, setResult] = useState<SubmitResult | null>(null);
  const session = useRef<SubmitSession | null>(null);

  useEffect(() => {
    loadPublicConfig()
      .then(async (config) => {
        setPublicConfig(config);
        setDecimals(await readUsdcDecimals(wagmiConfig, config.arc));
      })
      .catch(() => {
        setConfigError("Submissions are paused right now. Try again later.");
      });
  }, []);

  const requestedPool = initialPoolId;
  useEffect(() => {
    if (publicConfig === null) return;
    let cancelled = false;
    setPoolLoading(true);
    const load =
      requestedPool !== null
        ? readPool(wagmiConfig, publicConfig.arc, BigInt(requestedPool), account)
        : readLatestOpenPool(wagmiConfig, publicConfig.arc, account);
    load
      .then((found) => {
        if (cancelled) return;
        setPool(found);
        if (found !== null) setPoolInput(found.id.toString());
      })
      .catch(() => {
        if (!cancelled) setPoolError("Could not read the pools from Arc. Reload the page to try again.");
      })
      .finally(() => {
        if (!cancelled) setPoolLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [publicConfig, requestedPool, account]);

  // leaving mid-run would drop the temporary key the last steps need
  useEffect(() => {
    if (!running) return;
    const warn = (event: BeforeUnloadEvent) => {
      event.preventDefault();
    };
    window.addEventListener("beforeunload", warn);
    return () => {
      window.removeEventListener("beforeunload", warn);
    };
  }, [running]);

  const exploitCheck = useMemo((): { error: string | null; steps: ReturnType<typeof parseStepsJson> | null } => {
    if (exploitText.trim() === "") return { error: null, steps: null };
    try {
      const steps = parseStepsJson(exploitText);
      if (pool !== null) buildPoc(pool.specHash, steps);
      return { error: null, steps };
    } catch (err) {
      return { error: err instanceof Error ? err.message : "The exploit is not valid.", steps: null };
    }
  }, [exploitText, pool]);

  async function changePool() {
    if (publicConfig === null || !/^[1-9][0-9]{0,18}$/.test(poolInput)) {
      setPoolError("Enter a pool number, for example 1.");
      return;
    }
    setPoolError(null);
    setPoolLoading(true);
    try {
      setPool(await readPool(wagmiConfig, publicConfig.arc, BigInt(poolInput), account));
    } catch {
      setPoolError("Could not read that pool from Arc.");
    } finally {
      setPoolLoading(false);
    }
  }

  async function loadFile(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (file === undefined) return;
    setExploitText(await file.text());
  }

  async function submit() {
    if (publicConfig === null || pool === null || exploitCheck.steps === null) return;
    const steps = exploitCheck.steps;
    let current = session.current;
    if (current === null) {
      setStages(EMPTY_STAGES);
      current = new SubmitSession({
        config: wagmiConfig,
        publicConfig,
        poolId: pool.id,
        steps,
        onStage: (stage, state) => {
          setStages((prev) => ({ ...prev, [stage]: state }));
        },
      });
      session.current = current;
    }
    setRunning(true);
    setRunError(null);
    try {
      setResult(await current.run());
      session.current = null;
    } catch (err) {
      const flowError = err instanceof SubmitFlowError ? err : new SubmitFlowError("Something failed. Try again.", true);
      setRunError(flowError);
      // before the Arc job exists a fixed exploit or pool starts over; after it, only this session can finish
      if (!flowError.retryable && !current.submittedOnArc) session.current = null;
    } finally {
      setRunning(false);
    }
  }

  const injectedConnector = connectors[0];
  const canSubmit =
    account !== undefined &&
    publicConfig !== null &&
    pool !== null &&
    pool.closedReason === null &&
    exploitCheck.steps !== null &&
    !running;
  const lockedSession = session.current?.submittedOnArc === true;
  const missing =
    running || runError !== null
      ? null
      : account === undefined
        ? "Connect your wallet to continue."
        : pool?.closedReason !== null
          ? "Choose a pool that is open."
          : exploitCheck.steps === null
            ? "Paste or choose the exploit to continue."
            : null;

  if (configError !== null) {
    return (
      <div className={styles.stack}>
        <Intro />
        <p className={styles.notice} role="alert">
          {configError}
        </p>
      </div>
    );
  }

  if (result !== null) {
    return (
      <div className={styles.stack}>
        <Intro />
        <section className={styles.panel} aria-labelledby="result-heading">
          <h2 id="result-heading" className={styles.heading}>
            Exploit submitted to job #{result.jobId.toString()}
          </h2>
          <p className={styles.muted}>
            The evaluator decrypts it inside its enclave and runs it. The pool owner sees it only if it is paid.
          </p>
          <dl className={styles.facts}>
            <dt>Arc transaction</dt>
            <dd>
              <ExternalLink href={buildArcTxUrl(result.arcTxHash)} text={result.arcTxHash} />
            </dd>
            <dt>Private box on Sui</dt>
            <dd>
              <ExternalLink href={buildSuiObjectUrl(result.boxId)} text={result.boxId} />
            </dd>
            <dt>Walrus blob</dt>
            <dd className={styles.mono}>{result.blobId}</dd>
            <dt>Sui transaction</dt>
            <dd>
              <ExternalLink href={buildSuiTxUrl(result.suiDigest)} text={result.suiDigest} />
            </dd>
          </dl>
        </section>
      </div>
    );
  }

  return (
    <div className={styles.stack}>
      <Intro />

      <section className={styles.panel} aria-labelledby="wallet-heading">
        <h2 id="wallet-heading" className={styles.heading}>
          Wallet
        </h2>
        {account !== undefined ? (
          <div className={styles.row}>
            <span className={styles.mono}>{account}</span>
            <button type="button" className={styles.secondary} onClick={() => {
              disconnect.mutate();
            }} disabled={running}>
              Disconnect
            </button>
          </div>
        ) : injectedConnector === undefined ? (
          <p className={styles.muted}>Install a browser wallet such as MetaMask or Rabby to submit.</p>
        ) : (
          <div className={styles.row}>
            <button
              type="button"
              className={styles.primary}
              onClick={() => {
                connect.mutate({ connector: injectedConnector });
              }}
              disabled={connect.isPending}
            >
              {connect.isPending ? "Connecting…" : "Connect wallet"}
            </button>
            {connect.error !== null && (
              <span className={styles.error} role="alert">
                The wallet did not connect. Open it and try again.
              </span>
            )}
          </div>
        )}
        <p className={styles.muted}>You pay the bond and the Arc gas. Sui gas and Walrus storage are paid by BlindPoC.</p>
      </section>

      <section className={styles.panel} aria-labelledby="pool-heading" aria-busy={poolLoading}>
        <h2 id="pool-heading" className={styles.heading}>
          Bounty pool
        </h2>
        {poolLoading && pool === null ? (
          <p className={styles.placeholder}>Reading pools from Arc…</p>
        ) : pool === null ? (
          <p className={styles.muted}>There are no pools on Arc yet.</p>
        ) : (
          <dl className={styles.facts}>
            <dt>Pool</dt>
            <dd>#{pool.id.toString()}</dd>
            <dt>Payout</dt>
            <dd>{decimals === null ? "…" : formatUsdc(pool.payout, decimals)}</dd>
            <dt>Your bond</dt>
            <dd>{decimals === null ? "…" : `${formatUsdc(pool.bond, decimals)}, returned if you are paid or the evaluator does not answer; lost if the exploit is rejected`}</dd>
            <dt>Closes</dt>
            <dd>
              {new Date(Number(pool.endTime) * 1000).toLocaleString("en-US", { dateStyle: "medium", timeStyle: "short" })}
            </dd>
          </dl>
        )}
        {pool?.closedReason != null && (
          <p className={styles.error} role="status">
            {pool.closedReason}
          </p>
        )}
        <div className={styles.row}>
          <label htmlFor="pool-number" className={styles.label}>
            Pool number
          </label>
          <input
            id="pool-number"
            className={styles.input}
            inputMode="numeric"
            value={poolInput}
            onChange={(event) => {
              setPoolInput(event.target.value.trim());
            }}
            disabled={running || lockedSession}
          />
          <button type="button" className={styles.secondary} onClick={() => void changePool()} disabled={running || lockedSession}>
            Show pool
          </button>
        </div>
        {poolError !== null && (
          <p className={styles.error} role="alert">
            {poolError}
          </p>
        )}
      </section>

      <section className={styles.panel} aria-labelledby="exploit-heading">
        <h2 id="exploit-heading" className={styles.heading}>
          Exploit
        </h2>
        <p className={styles.muted}>
          Paste the steps as JSON, or choose a file. It is encrypted in this browser; nobody reads it before the evaluator
          runs it.
        </p>
        <textarea
          aria-label="Exploit steps as JSON"
          className={styles.textarea}
          rows={10}
          spellCheck={false}
          placeholder='{ "steps": [{ "caller": "attacker", "to": "vault", "data": "0x…", "value": "0" }] }'
          value={exploitText}
          onChange={(event) => {
            setExploitText(event.target.value);
          }}
          disabled={running || lockedSession}
        />
        <div className={styles.row}>
          <label htmlFor="exploit-file" className={styles.label}>
            Or choose a JSON file
          </label>
          <input
            id="exploit-file"
            className={styles.file}
            type="file"
            accept="application/json,.json"
            onChange={(event) => void loadFile(event)}
            disabled={running || lockedSession}
          />
        </div>
        {exploitCheck.error !== null && (
          <p className={styles.error} role="alert">
            {exploitCheck.error}
          </p>
        )}
      </section>

      <section className={styles.panel} aria-labelledby="send-heading">
        <h2 id="send-heading" className={styles.heading}>
          Submit
        </h2>
        <button type="button" className={styles.primary} onClick={() => void submit()} disabled={!canSubmit}>
          {running
            ? "Submitting…"
            : runError !== null && session.current !== null
              ? "Try again"
              : pool !== null && decimals !== null
                ? `Submit exploit and lock ${formatUsdc(pool.bond, decimals)}`
                : "Submit exploit"}
        </button>
        {running && <p className={styles.muted}>Keep this tab open until every step is done.</p>}
        {missing !== null && <p className={styles.muted}>{missing}</p>}
        <ol className={styles.stages} aria-live="polite">
          {STAGES.map((stage) => (
            <li key={stage.id} className={cx(styles.stage, styles[`stage_${stages[stage.id]}`])}>
              <span>{stage.label}</span>
              <span className={styles.stageState}>{STAGE_STATE_TEXT[stages[stage.id]]}</span>
            </li>
          ))}
        </ol>
        {runError !== null && (
          <p className={styles.error} role="alert">
            {runError.message}
            {lockedSession && " Your job is on Arc: use Try again in this tab to finish it."}
          </p>
        )}
      </section>
    </div>
  );
}

function Intro() {
  return (
    <header className={styles.intro}>
      <h1 className={styles.title}>Submit an exploit</h1>
      <p className={styles.muted}>
        Your exploit is encrypted for the evaluator&apos;s enclave before it leaves this browser. If it breaks the target, the
        pool pays you on Arc; the owner reads it only after paying.
      </p>
    </header>
  );
}

function ExternalLink({ href, text }: { href: string | null; text: string }) {
  if (href === null) return <span className={styles.mono}>{text}</span>;
  return (
    <a href={href} target="_blank" rel="noreferrer" className={styles.mono}>
      {text}
    </a>
  );
}
